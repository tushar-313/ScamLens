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
  seeded: boolean;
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
  // Bare UPI handle like user@ybl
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

function makeSeed(
  rawIndicator: string,
  category: CommunityArchetype,
  reportCount: number,
  verifiedCount: number,
  note: string,
  daysAgo: number,
): CommunityRecord {
  const { normalized, defanged, type } = normalizeIndicator(rawIndicator);
  return {
    sha3Hash: hashIndicator(normalized),
    defangedIndicator: defanged,
    indicatorType: type,
    category,
    reportCount,
    verifiedCount,
    status: verifiedCount >= 3 ? "community_verified" : "community_reported",
    note,
    seeded: true,
    lastReportedAt: new Date(Date.now() - daysAgo * 86_400_000).toISOString(),
  };
}

export class CommunityTrustStore {
  private readonly records = new Map<string, CommunityRecord>();

  constructor() {
    // Clearly labeled demo seed records for the Top 5 global scam archetypes
    const seeds = [
      makeSeed(
        "hdfc-kyc-verify.support",
        "phishing_impersonation",
        47,
        9,
        "Demo seed: reported KYC SMS phishing portal harvesting OTPs.",
        1,
      ),
      makeSeed(
        "binance-airdrop-claim.xyz",
        "investment_crypto",
        33,
        6,
        "Demo seed: reported fake airdrop wallet-drain landing page.",
        2,
      ),
      makeSeed(
        "amazon-clearance-deals.shop",
        "fake_ecommerce",
        29,
        4,
        "Demo seed: reported copycat flash-sale storefront requesting prepaid UPI.",
        3,
      ),
      makeSeed(
        "refund-desk@ybl",
        "phishing_impersonation",
        18,
        5,
        "Demo seed: reported UPI handle used in cashback/refund quishing QR codes.",
        1,
      ),
      makeSeed(
        "vip-daily-tasks-hr.top",
        "job_task_scam",
        24,
        4,
        "Demo seed: reported Telegram prepaid-task job scam domain.",
        4,
      ),
      makeSeed(
        "accounts-invoice-portal.click",
        "ato_bec",
        14,
        3,
        "Demo seed: reported BEC vendor bank-detail swap portal.",
        2,
      ),
    ];
    for (const seed of seeds) {
      this.records.set(seed.sha3Hash, seed);
    }
  }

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
      if (existing.reportCount >= 5) {
        existing.verifiedCount += 1;
      }
      existing.status =
        existing.verifiedCount >= 3
          ? "community_verified"
          : "community_reported";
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
        "Community-submitted indicator (pending corroboration).",
      seeded: false,
      lastReportedAt: now,
    };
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
