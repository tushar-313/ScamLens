import { useState } from "react";

type TrendTab = "brands" | "emerging";

const IMPERSONATED_BRANDS = [
  {
    rank: 1,
    name: "Major Banks (HDFC, SBI, ICICI, Axis)",
    category: "BANKING",
    description:
      "Fake KYC-expiry texts, \"account will be blocked today\" alerts, and links asking for OTPs or net-banking logins.",
  },
  {
    rank: 2,
    name: "Courier & Delivery (FedEx, DHL, India Post)",
    category: "DELIVERY",
    description:
      "Missed-delivery or customs-hold messages pointing to lookalike links asking for a small redelivery fee.",
  },
  {
    rank: 3,
    name: "Payment & UPI Apps (PayPal, PhonePe, Paytm)",
    category: "PAYMENTS",
    description:
      "Fake invoices, unauthorized-charge warnings, and QR codes disguised as cashback or pending refunds.",
  },
  {
    rank: 4,
    name: "Online Marketplaces (Amazon, Flipkart, Myntra)",
    category: "RETAIL",
    description:
      "\"Order problem\" refund texts, 90%-off copycat storefronts, and sellers pushing prepaid UPI off-platform.",
  },
  {
    rank: 5,
    name: "Big Tech (Apple, Google, Microsoft)",
    category: "BIG TECH",
    description:
      "Fake subscription charge alerts and urgent support prompts trying to get remote-access apps installed.",
  },
  {
    rank: 6,
    name: "Crypto Platforms (Binance, Coinbase, MetaMask)",
    category: "CRYPTO",
    description:
      "Fake airdrop claim pages, \"verify wallet\" pop-ups, and prompts asking for your 12- or 24-word recovery phrase.",
  },
];

const EMERGING_TRENDS = [
  {
    category: "UPI & QR",
    title: "\"Scan this QR to receive your refund\"",
    detail:
      "Scammers send payment requests disguised as cashback, refunds, or buyer deposits. Scanning a payment QR or entering your UPI PIN always sends money out — never in.",
  },
  {
    category: "JOBS",
    title: "Paid-to-like videos & hotel-rating traps",
    detail:
      "Unsolicited \"shortlisted\" messages move candidates to WhatsApp or Telegram with promises of high daily pay, then lock earnings behind prepaid task deposits.",
  },
  {
    category: "DELIVERY",
    title: "Missed-package & customs-hold texts",
    detail:
      "Shortened or freshly registered domains mimic parcel carriers and ask for a small fee to reschedule delivery — capturing full card details on the form.",
  },
  {
    category: "ALERTS",
    title: "Fake charge alerts designed to make you call fast",
    detail:
      "An alarming receipt for an unfamiliar purchase gives a short countdown and a callback number so you react privately instead of checking your real banking app.",
  },
  {
    category: "SHOPPING",
    title: "Copycat flash-sale stores with prepaid-only checkout",
    detail:
      "Lookalike storefronts advertise extreme discounts with countdown timers, disable Cash on Delivery, and take direct UPI or gift-card payments with no returns.",
  },
  {
    category: "WORKPLACE",
    title: "Urgent bank-detail swaps & executive pretexts",
    detail:
      "Messages claiming to be a manager or vendor open with \"Are you at your desk?\" and request wiring an overdue invoice to a new beneficiary account.",
  },
];

export default function ScamTrendsSection() {
  const [tab, setTab] = useState<TrendTab>("brands");

  return (
    <section
      aria-label="Scam trends watch list"
      className="border-t border-aegis-border pt-12"
    >
      <div className="mx-auto max-w-2xl text-center">
        <span className="ui-pill text-aegis-gold-soft">Watch list</span>
        <h2 className="mt-3 text-2xl font-semibold tracking-tight text-aegis-text md:text-3xl">
          Scam trends to watch for
        </h2>
        <p className="mt-2 text-sm leading-relaxed text-aegis-secondary">
          Who scammers commonly impersonate, what lures are circulating, and how
          to spot them quickly.
        </p>
        <p className="mt-2 text-xs text-aegis-muted">
          Curated reference patterns for awareness — not live global volume
          rankings.
        </p>
      </div>

      <div className="mt-10 grid gap-8 md:grid-cols-12">
        {/* Left navigation rail */}
        <div
          role="tablist"
          aria-label="Trend categories"
          className="flex flex-row gap-2 md:col-span-3 md:flex-col md:gap-1"
        >
          <button
            type="button"
            role="tab"
            aria-selected={tab === "brands"}
            onClick={() => setTab("brands")}
            className={`cursor-pointer rounded-lg px-4 py-2.5 text-left text-sm font-medium transition ${
              tab === "brands"
                ? "bg-[var(--aegis-gold-tint)] text-aegis-gold-soft"
                : "text-aegis-secondary hover:bg-aegis-panel-2 hover:text-aegis-text"
            }`}
          >
            Impersonated brands
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === "emerging"}
            onClick={() => setTab("emerging")}
            className={`cursor-pointer rounded-lg px-4 py-2.5 text-left text-sm font-medium transition ${
              tab === "emerging"
                ? "bg-[var(--aegis-gold-tint)] text-aegis-gold-soft"
                : "text-aegis-secondary hover:bg-aegis-panel-2 hover:text-aegis-text"
            }`}
          >
            Emerging patterns
          </button>
        </div>

        {/* Right content panel */}
        <div className="md:col-span-9">
          {tab === "brands" ? (
            <div>
              <div className="pb-5">
                <h3 className="text-xl font-semibold tracking-tight text-aegis-text">
                  Commonly impersonated brands
                </h3>
                <p className="mt-1 text-sm text-aegis-secondary">
                  The trusted names scammers hide behind to earn a quick click.
                </p>
              </div>
              <ol className="divide-y divide-aegis-border border-t border-aegis-border">
                {IMPERSONATED_BRANDS.map((brand) => (
                  <li key={brand.rank} className="space-y-1.5 py-5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <p className="text-[15px] font-semibold text-aegis-text">
                        <span className="tabular mr-2 font-mono text-sm text-aegis-muted">
                          {brand.rank}.
                        </span>
                        {brand.name}
                      </p>
                      <span className="rounded border border-aegis-border bg-aegis-panel-2 px-2 py-0.5 font-mono text-[10px] font-medium tracking-wider text-aegis-gold-soft">
                        {brand.category}
                      </span>
                    </div>
                    <p className="max-w-2xl text-sm leading-relaxed text-aegis-secondary">
                      {brand.description}
                    </p>
                  </li>
                ))}
              </ol>
            </div>
          ) : (
            <div>
              <div className="pb-5">
                <h3 className="text-xl font-semibold tracking-tight text-aegis-text">
                  Emerging scam patterns
                </h3>
                <p className="mt-1 text-sm text-aegis-secondary">
                  Tactics to recognize before replying, scanning, or paying.
                </p>
              </div>
              <div className="divide-y divide-aegis-border border-t border-aegis-border">
                {EMERGING_TRENDS.map((trend) => (
                  <article key={trend.title} className="space-y-2 py-5">
                    <span className="inline-block rounded border border-aegis-border bg-aegis-panel-2 px-2 py-0.5 font-mono text-[10px] font-medium tracking-wider text-aegis-gold-soft">
                      {trend.category}
                    </span>
                    <h4 className="text-[15px] font-semibold text-aegis-text">
                      {trend.title}
                    </h4>
                    <p className="max-w-2xl text-sm leading-relaxed text-aegis-secondary">
                      {trend.detail}
                    </p>
                  </article>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
