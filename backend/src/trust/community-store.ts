import { createHash } from "node:crypto";

export type CommunityArchetype =
  | "phishing_impersonation"
  | "investment_crypto"
  | "fake_ecommerce"
  | "job_task_scam"
  | "ato_bec";

export interface CommunityRecord {
  sha3Hash: string;
  defangedIndicator: string;
  indicatorType: "domain" | "upi" | "other";
  category: CommunityArchetype;
  reportCount: number;
  verifiedCount: number;
  status: "community_reported" | "community_verified";
  note: string;
  lastReportedAt: string;
}

export interface CommunityLookupResult {
  matched: boolean;
  queryNormalized: string;
  sha3Hash: string;
  indicatorType: "domain" | "upi" | "other";
  status: "community_verified" | "community_reported" | "unseen";
  record: CommunityRecord | null;
}

export function normalizeIndicator(raw: string): {
  normalized: string;
  defanged: string;
  type: "domain" | "upi" | "other";
} {
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) {
    return { normalized: "", defanged: "", type: "other" };
  }
  if (trimmed.startsWith("upi://")) {
    try {
      const parsed = new URL(trimmed);
      const pa = parsed.searchParams.get("pa")?.trim().toLowerCase() ?? "";
      if (pa) {
        return {
          normalized: `upi:${pa}`,
          defanged: pa.replaceAll(".", "[.]"),
          type: "upi",
        };
      }
    } catch {
      // fall through
    }
  }
  if (/^[a-z0-9._-]{2,64}@[a-z0-9]{2,32}$/i.test(trimmed)) {
    return {
      normalized: `upi:${trimmed}`,
      defanged: trimmed.replaceAll(".", "[.]"),
      type: "upi",
    };
  }
  try {
    const candidate = /^https?:\/\//i.test(trimmed)
      ? trimmed
      : `https://${trimmed}`;
    const parsed = new URL(candidate);
    const host = parsed.hostname.toLowerCase().replace(/^www\./, "");
    if (host) {
      return {
        normalized: `domain:${host}`,
        defanged: host.replaceAll(".", "[.]"),
        type: "domain",
      };
    }
  } catch {
    // fall through
  }
  return {
    normalized: `other:${trimmed.slice(0, 120)}`,
    defanged: trimmed.slice(0, 120).replaceAll(".", "[.]"),
    type: "other",
  };
}

export function hashIndicator(normalized: string): string {
  return createHash("sha3-256").update(normalized).digest("hex");
}

export class CommunityTrustStore {
  private readonly records = new Map<string, CommunityRecord>();

  lookup(raw: string): CommunityLookupResult {
    const { normalized, type } = normalizeIndicator(raw);
    const sha3Hash = hashIndicator(normalized || "empty");
    const found = normalized ? (this.records.get(sha3Hash) ?? null) : null;
    return {
      matched: Boolean(found),
      queryNormalized: normalized,
      sha3Hash,
      indicatorType: type,
      status: found ? found.status : "unseen",
      record: found,
    };
  }

  lookupMany(rawIndicators: string[]): CommunityLookupResult[] {
    const seen = new Set<string>();
    const results: CommunityLookupResult[] = [];
    for (const raw of rawIndicators) {
      const result = this.lookup(raw);
      if (!result.queryNormalized || seen.has(result.sha3Hash)) continue;
      seen.add(result.sha3Hash);
      results.push(result);
    }
    return results;
  }

  report(input: {
    indicator: string;
    category: CommunityArchetype;
    note?: string;
  }): CommunityRecord {
    const { normalized, defanged, type } = normalizeIndicator(input.indicator);
    if (!normalized) {
      throw new Error("Indicator cannot be empty");
    }
    const sha3Hash = hashIndicator(normalized);
    const existing = this.records.get(sha3Hash);
    const now = new Date().toISOString();
    if (existing) {
      existing.reportCount += 1;
      // Anonymous repetition is not independent verification.
      existing.status = "community_reported";
      existing.lastReportedAt = now;
      if (input.note?.trim()) {
        existing.note = input.note.trim().slice(0, 200);
      }
      return existing;
    }
    const created: CommunityRecord = {
      sha3Hash,
      defangedIndicator: defanged,
      indicatorType: type,
      category: input.category,
      reportCount: 1,
      verifiedCount: 0,
      status: "community_reported",
      note:
        input.note?.trim().slice(0, 200) ||
        "Reported indicator (pending corroboration).",
      lastReportedAt: now,
    };
    // Bound this ephemeral demo store. Reports are not durable evidence.
    if (this.records.size >= 10_000) {
      const oldest = this.records.keys().next().value;
      if (oldest) this.records.delete(oldest);
    }
    this.records.set(sha3Hash, created);
    return created;
  }

  summary(): {
    totalIndicators: number;
    totalReports: number;
    byCategory: Record<CommunityArchetype, number>;
    recent: CommunityRecord[];
  } {
    const byCategory: Record<CommunityArchetype, number> = {
      phishing_impersonation: 0,
      investment_crypto: 0,
      fake_ecommerce: 0,
      job_task_scam: 0,
      ato_bec: 0,
    };
    let totalReports = 0;
    const all = Array.from(this.records.values());
    for (const rec of all) {
      byCategory[rec.category] += rec.reportCount;
      totalReports += rec.reportCount;
    }
    all.sort((a, b) => b.lastReportedAt.localeCompare(a.lastReportedAt));
    return {
      totalIndicators: all.length,
      totalReports,
      byCategory,
      recent: all.slice(0, 12),
    };
  }
}
