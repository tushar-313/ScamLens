export interface UrlSignal {
  original: string;
  defanged: string;
  scheme: string;
  host: string;
  tld: string;
  subdomain_count: number;
  is_ip_literal: boolean;
  has_punycode: boolean;
  has_userinfo: boolean;
  is_shortener: boolean;
  has_suspicious_tld: boolean;
  has_risky_port: boolean;
  is_http_only: boolean;
  lookalike_brand: string | null;
  suspicious_path_terms: string[];
  domain_age_days: number | null;
  domain_created_at: string | null;
  rdap_status: "found" | "unavailable" | "skipped" | "not_applicable";
  flags: string[];
}

const INLINE_URL_PATTERN = /https?:\/\/[^\s<>'"()]+/gi;
const SUSPICIOUS_TLDS = new Set([
  "xyz",
  "top",
  "zip",
  "click",
  "gq",
  "tk",
  "ml",
  "cf",
  "pw",
  "icu",
  "buzz",
  "support",
  "rest",
  "loan",
  "live",
  "info",
]);
const SHORTENERS = new Set([
  "bit.ly",
  "tinyurl.com",
  "t.co",
  "rb.gy",
  "cutt.ly",
  "is.gd",
  "shorturl.at",
  "ow.ly",
  "tiny.cc",
]);
const SENSITIVE_PATH_TERMS = [
  "login",
  "signin",
  "verify",
  "kyc",
  "update",
  "secure",
  "account",
  "wallet",
  "claim",
  "otp",
  "password",
  "auth",
  "airdrop",
  "refund",
  "reward",
  "rewards",
  "cashback",
  "prize",
  "lottery",
  "bonus",
  "giveaway",
  "upi",
];

const HOST_LURE_TERMS = new Set([
  "free",
  "winner",
  "winners",
  "win",
  "winning",
  "iphone",
  "macbook",
  "lucky",
  "draw",
  "luckydraw",
  "gift",
  "gifts",
  "giftcard",
  "giveaway",
  "refund",
  "refunds",
  "reward",
  "rewards",
  "cashback",
  "prize",
  "prizes",
  "lottery",
  "jackpot",
  "bonus",
  "claim",
  "claims",
  "offer",
  "offers",
  "clearance",
  "discount",
  "flashsale",
  "loot",
  "deal",
  "deals",
  "promo",
  "coupon",
  "airdrop",
  "mint",
  "staking",
  "wallet",
  "crypto",
  "usdt",
  "btc",
  "eth",
  "forex",
  "trading",
  "profit",
  "profits",
  "roi",
  "kyc",
  "otp",
  "upi",
  "pin",
  "cvv",
  "verify",
  "verification",
  "login",
  "signin",
  "password",
  "passcode",
  "auth",
  "unlock",
  "suspended",
  "blocked",
  "alert",
  "urgent",
  "notice",
  "billing",
  "invoice",
  "payout",
  "payroll",
  "salary",
  "earn",
  "task",
  "tasks",
  "job",
  "jobs",
  "hiring",
  "loan",
  "loans",
  "tax",
  "customs",
  "parcel",
  "courier",
  "delivery",
  "police",
  "warrant",
  "helpdesk",
  "recovery",
  "seed",
  "aadhaar",
  "aadhar",
  "pan",
  "challan",
  "passport",
  "electricity",
  "update",
  "sim",
]);

const TRUSTED_ROOT_DOMAINS = new Set([
  "google.com",
  "google.co.in",
  "youtube.com",
  "apple.com",
  "icloud.com",
  "microsoft.com",
  "live.com",
  "outlook.com",
  "amazon.com",
  "amazon.in",
  "flipkart.com",
  "paypal.com",
  "github.com",
  "netflix.com",
  "linkedin.com",
  "npci.org.in",
  "rbi.org.in",
  "hdfcbank.com",
  "icicibank.com",
  "sbi.co.in",
  "axisbank.com",
  "phonepe.com",
  "paytm.com",
  "razorpay.com",
  "stripe.com",
  "binance.com",
  "coinbase.com",
  "metamask.io",
  "chase.com",
  "whatsapp.com",
]);

const OFFICIAL_DOMAINS: Record<string, string[]> = {
  paypal: ["paypal.com"],
  google: ["google.com", "google.co.in", "accounts.google.com"],
  microsoft: ["microsoft.com", "live.com", "outlook.com"],
  apple: ["apple.com", "icloud.com"],
  amazon: ["amazon.com", "amazon.in"],
  chase: ["chase.com"],
  sbi: ["sbi.co.in", "onlinesbi.sbi"],
  hdfc: ["hdfcbank.com"],
  icici: ["icicibank.com"],
  axis: ["axisbank.com"],
  metamask: ["metamask.io"],
  binance: ["binance.com"],
  coinbase: ["coinbase.com"],
  netflix: ["netflix.com"],
  whatsapp: ["whatsapp.com"],
};

function defangUrl(raw: string): string {
  return raw
    .replace(/^http:\/\//i, "hxxp://")
    .replace(/^https:\/\//i, "hxxps://")
    .replaceAll(".", "[.]");
}

function isIpLiteral(host: string): boolean {
  const bare = host.replace(/^\[|\]$/g, "");
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(bare)) return true;
  if (bare.includes(":")) return true;
  return false;
}

function isPrivateOrNonPublicHost(host: string): boolean {
  if (!host || !host.includes(".") || isIpLiteral(host)) return true;
  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".test") ||
    host.endsWith(".invalid")
  ) {
    return true;
  }
  return false;
}

function rootDomain(host: string): string {
  const parts = host.split(".").filter(Boolean);
  if (parts.length <= 2) return host;
  const lastTwo = parts.slice(-2).join(".");
  if (
    ["co.in", "co.uk", "org.in", "gov.in", "ac.in", "com.au"].includes(
      lastTwo,
    ) &&
    parts.length >= 3
  ) {
    return parts.slice(-3).join(".");
  }
  return lastTwo;
}

function detectLookalike(host: string): string | null {
  for (const [brand, allowed] of Object.entries(OFFICIAL_DOMAINS)) {
    const isOfficial = allowed.some(
      (domain) => host === domain || host.endsWith(`.${domain}`),
    );
    if (isOfficial) continue;
    if (host.includes(brand)) return brand;
    // Basic homoglyph substitution normalization (0->o, 1->l, 3->e, 5->s)
    const normalized = host
      .replaceAll("0", "o")
      .replaceAll("1", "l")
      .replaceAll("3", "e")
      .replaceAll("5", "s")
      .replaceAll("rn", "m");
    if (normalized.includes(brand) && brand.length >= 4) return brand;
  }
  return null;
}

async function lookupDomainAge(
  host: string,
  fetchImpl: typeof fetch,
): Promise<{
  ageDays: number | null;
  createdAt: string | null;
  status: UrlSignal["rdap_status"];
}> {
  if (isPrivateOrNonPublicHost(host)) {
    return { ageDays: null, createdAt: null, status: "not_applicable" };
  }
  const registrable = rootDomain(host);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 2500);
  try {
    const response = await fetchImpl(
      `https://rdap.org/domain/${encodeURIComponent(registrable)}`,
      {
        signal: controller.signal,
        redirect: "error",
        headers: { Accept: "application/rdap+json, application/json" },
      },
    );
    if (!response.ok) {
      return { ageDays: null, createdAt: null, status: "unavailable" };
    }
    const payload: unknown = await response.json();
    const events =
      typeof payload === "object" &&
      payload !== null &&
      "events" in payload &&
      Array.isArray(payload.events)
        ? payload.events
        : [];
    const regEvent = events.find(
      (event: unknown) =>
        typeof event === "object" &&
        event !== null &&
        "eventAction" in event &&
        event.eventAction === "registration" &&
        "eventDate" in event &&
        typeof event.eventDate === "string",
    ) as { eventDate: string } | undefined;
    if (!regEvent) {
      return { ageDays: null, createdAt: null, status: "unavailable" };
    }
    const createdMs = Date.parse(regEvent.eventDate);
    if (!Number.isFinite(createdMs) || createdMs > Date.now()) {
      return { ageDays: null, createdAt: null, status: "unavailable" };
    }
    const ageDays = Math.max(
      0,
      Math.floor((Date.now() - createdMs) / (1000 * 60 * 60 * 24)),
    );
    return {
      ageDays,
      createdAt: new Date(createdMs).toISOString().slice(0, 10),
      status: "found",
    };
  } catch {
    return { ageDays: null, createdAt: null, status: "unavailable" };
  } finally {
    clearTimeout(timer);
  }
}

export function collectUrls(text: string, explicitUrl?: string): string[] {
  const seen = new Set<string>();
  const add = (raw: string) => {
    const trimmed = raw.trim().replace(/[.,;:!?]+$/, "");
    if (trimmed) seen.add(trimmed);
  };
  if (explicitUrl) add(explicitUrl);
  for (const match of text.matchAll(INLINE_URL_PATTERN)) {
    if (match[0]) add(match[0]);
  }
  return Array.from(seen).slice(0, 5);
}

export async function analyzeUrlSignals(
  urls: string[],
  options: { enableRdap: boolean; fetchImpl?: typeof fetch },
): Promise<UrlSignal[]> {
  const fetchImpl = options.fetchImpl ?? fetch;
  const results: UrlSignal[] = [];

  for (const raw of urls) {
    const candidate = /^https?:\/\//i.test(raw) ? raw : `https://${raw}`;
    let parsed: URL;
    try {
      parsed = new URL(candidate);
    } catch {
      results.push({
        original: raw,
        defanged: defangUrl(raw),
        scheme: "",
        host: "",
        tld: "",
        subdomain_count: 0,
        is_ip_literal: false,
        has_punycode: false,
        has_userinfo: false,
        is_shortener: false,
        has_suspicious_tld: false,
        has_risky_port: false,
        is_http_only: false,
        lookalike_brand: null,
        suspicious_path_terms: [],
        domain_age_days: null,
        domain_created_at: null,
        rdap_status: "not_applicable",
        flags: ["malformed_url"],
      });
      continue;
    }

    const host = parsed.hostname.toLowerCase();
    const parts = host.split(".").filter(Boolean);
    const tld = parts.length > 1 ? (parts[parts.length - 1] ?? "") : "";
    const ip = isIpLiteral(host);
    const subdomainCount = ip ? 0 : Math.max(0, parts.length - 2);
    const punycode = host.includes("xn--");
    const userinfo = Boolean(parsed.username || parsed.password);
    const shortener = SHORTENERS.has(host);
    const suspTld = SUSPICIOUS_TLDS.has(tld);
    const httpOnly = parsed.protocol === "http:";
    const riskyPort = Boolean(
      parsed.port && parsed.port !== "80" && parsed.port !== "443",
    );
    const lookalike = ip ? null : detectLookalike(host);
    const isTrustedRoot = !ip && TRUSTED_ROOT_DOMAINS.has(rootDomain(host));
    const hostWithoutTld =
      parts.length > 1 ? parts.slice(0, -1).join(".") : host;
    const hostTokens = hostWithoutTld.split(/[^a-z0-9]+/).filter(Boolean);
    const hostLureTerms = isTrustedRoot
      ? []
      : Array.from(new Set(hostTokens.filter((tok) => HOST_LURE_TERMS.has(tok))));
    const pathAndQuery = `${parsed.pathname}${parsed.search}`.toLowerCase();
    const suspiciousPathTerms = isTrustedRoot
      ? []
      : SENSITIVE_PATH_TERMS.filter((term) => pathAndQuery.includes(term));

    const flags: string[] = [];
    if (ip) flags.push("ip_literal_host");
    if (punycode) flags.push("punycode_idn_host");
    if (userinfo) flags.push("userinfo_at_trick");
    if (shortener) flags.push("url_shortener");
    if (suspTld) flags.push("suspicious_tld");
    if (httpOnly) flags.push("unencrypted_http");
    if (riskyPort) flags.push("non_standard_port");
    if (lookalike) flags.push(`lookalike_${lookalike}`);
    if (subdomainCount >= 3) flags.push("excessive_subdomains");
    if (hostLureTerms.length > 0) {
      flags.push("host_lure_keywords");
      for (const term of hostLureTerms.slice(0, 4)) {
        flags.push(`host_lure_${term}`);
      }
    }
    if (suspiciousPathTerms.length > 0) flags.push("credential_path_terms");

    let domainAgeDays: number | null = null;
    let domainCreatedAt: string | null = null;
    let rdapStatus: UrlSignal["rdap_status"] = "skipped";
    if (options.enableRdap) {
      const rdap = await lookupDomainAge(host, fetchImpl);
      domainAgeDays = rdap.ageDays;
      domainCreatedAt = rdap.createdAt;
      rdapStatus = rdap.status;
      if (domainAgeDays !== null && domainAgeDays < 30) {
        flags.push("newly_registered_domain");
      }
    }

    results.push({
      original: raw,
      defanged: defangUrl(raw),
      scheme: parsed.protocol.replace(":", "").toLowerCase(),
      host,
      tld,
      subdomain_count: subdomainCount,
      is_ip_literal: ip,
      has_punycode: punycode,
      has_userinfo: userinfo,
      is_shortener: shortener,
      has_suspicious_tld: suspTld,
      has_risky_port: riskyPort,
      is_http_only: httpOnly,
      lookalike_brand: lookalike,
      suspicious_path_terms: suspiciousPathTerms,
      domain_age_days: domainAgeDays,
      domain_created_at: domainCreatedAt,
      rdap_status: rdapStatus,
      flags,
    });
  }

  return results;
}
