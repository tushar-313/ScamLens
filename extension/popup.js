const API_BASE = "http://127.0.0.1:3001";
const WEB_APP = "http://127.0.0.1:5173";

const urlInput = document.getElementById("target-url");
const textInput = document.getElementById("target-text");
const scanBtn = document.getElementById("scan-btn");
const openAppBtn = document.getElementById("open-app-btn");
const resultBox = document.getElementById("result-box");

function escapeHtml(raw) {
  return String(raw)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

function renderResult(data, offlineNote) {
  const band = data.risk_band || "guarded";
  const matched = (data.community_matches || []).find((m) => m.matched && m.record);
  const items = (data.evidence || []).slice(0, 4);

  resultBox.className = "result";
  resultBox.innerHTML = `
    <div class="score-row">
      <span class="score band-${escapeHtml(band)}">${escapeHtml(data.risk_score)}/100</span>
      <span class="badge">${escapeHtml(band)} · ±${escapeHtml(data.uncertainty?.margin ?? 15)}</span>
    </div>
    <p class="summary"><strong>${escapeHtml(data.primary_threat)}</strong></p>
    <p class="summary" style="margin-top:4px">${escapeHtml(data.summary)}</p>
    ${
      matched
        ? `<div class="community-hit">Community match: ${escapeHtml(matched.record.defangedIndicator)} (${escapeHtml(matched.record.reportCount)} reports)</div>`
        : ""
    }
    ${
      items.length
        ? `<ul class="evidence-list">${items.map((e) => `<li>${escapeHtml(e.title)}</li>`).join("")}</ul>`
        : ""
    }
    ${offlineNote ? `<p class="summary" style="margin-top:6px;color:#fbbf24">${escapeHtml(offlineNote)}</p>` : ""}
  `;
}

function localFallbackScan(url, text) {
  const flags = [];
  const lowUrl = (url || "").toLowerCase();
  const lowText = (text || "").toLowerCase();
  if (lowUrl.startsWith("http://")) flags.push("Unencrypted HTTP link");
  if (/(\.xyz|\.support|\.top|\.click|\.shop)/.test(lowUrl)) flags.push("High-abuse TLD");
  if (/(otp|kyc|seed phrase|recovery phrase|guaranteed return|registration fee)/.test(lowText))
    flags.push("High-risk scam phrase detected");
  const score = Math.min(100, flags.length * 30);
  renderResult(
    {
      risk_score: score,
      risk_band: score >= 60 ? "elevated" : score >= 25 ? "guarded" : "low",
      primary_threat: flags.length ? "Offline Quick-Scan Flag" : "No Offline Red Flags",
      summary: "Start the local Trust Gateway (port 3001) for full Top-5 scam + RDAP + community analysis.",
      uncertainty: { margin: 25 },
      evidence: flags.map((title) => ({ title })),
    },
    "Local gateway offline — showing lightweight syntax checks.",
  );
}

async function runScan() {
  const url = urlInput.value.trim();
  const text = textInput.value.trim();
  if (!url && !text) return;
  scanBtn.disabled = true;
  scanBtn.textContent = "Scanning…";
  try {
    const res = await fetch(`${API_BASE}/trust/analyze`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        text: text || `Browser tab URL scan: ${url}`,
        url: url || undefined,
        source_channel: "extension",
      }),
    });
    if (!res.ok) throw new Error("Gateway error");
    const data = await res.json();
    renderResult(data);
  } catch {
    localFallbackScan(url, text);
  } finally {
    scanBtn.disabled = false;
    scanBtn.textContent = "Inspect Now";
  }
}

scanBtn.addEventListener("click", () => void runScan());
openAppBtn.addEventListener("click", () => chrome.tabs.create({ url: WEB_APP }));

chrome.storage.local.get(["pendingScan"], (store) => {
  if (store.pendingScan) {
    if (store.pendingScan.url) urlInput.value = store.pendingScan.url;
    if (store.pendingScan.text) textInput.value = store.pendingScan.text;
    chrome.storage.local.remove("pendingScan");
    void runScan();
    return;
  }
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    const activeUrl = tabs[0]?.url || "";
    if (activeUrl.startsWith("http")) {
      urlInput.value = activeUrl;
    }
  });
});
