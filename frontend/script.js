/**
 * PhishGuard — Frontend Logic
 * Handles API calls, UI updates, history, batch scanning
 */

const API_BASE = "http://localhost:5000";
let scanHistory = JSON.parse(localStorage.getItem("phishguard_history") || "[]");

// ── Tab navigation ────────────────────────────────────────────────────────────
function showTab(name) {
  document.querySelectorAll(".tab").forEach(t => t.classList.remove("active"));
  document.querySelectorAll(".nav-item").forEach(n => n.classList.remove("active"));
  document.getElementById("tab-" + name).classList.add("active");
  document.querySelectorAll(".nav-item").forEach(n => {
    if (n.textContent.toLowerCase().includes(name)) n.classList.add("active");
  });
}

// ── API health check ──────────────────────────────────────────────────────────
async function checkAPIStatus() {
  const dot = document.getElementById("apiStatus");
  try {
    const res = await fetch(API_BASE + "/health", { signal: AbortSignal.timeout(2000) });
    if (res.ok) {
      dot.classList.add("online");
      dot.title = "API Online";
    } else {
      dot.classList.add("offline");
      dot.title = "API Error";
    }
  } catch {
    dot.classList.add("offline");
    dot.title = "API Offline — start app.py";
  }
}

// ── Input helpers ─────────────────────────────────────────────────────────────
function clearInput() {
  document.getElementById("urlInput").value = "";
  document.getElementById("urlInput").focus();
  document.getElementById("resultPanel").classList.add("hidden");
}

function testURL(url) {
  document.getElementById("urlInput").value = url;
  analyzeURL();
}

// ── Main analyze function ─────────────────────────────────────────────────────
async function analyzeURL() {
  const input = document.getElementById("urlInput");
  const url = input.value.trim();

  if (!url) {
    input.style.borderColor = "var(--red)";
    setTimeout(() => input.style.borderColor = "", 800);
    return;
  }

  setLoading(true);

  try {
    const res = await fetch(API_BASE + "/predict", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });

    const data = await res.json();

    if (data.error) {
      showError(data.error);
      return;
    }

    renderResult(data);
    addToHistory(data);

  } catch (err) {
    showError("Cannot reach API. Make sure Flask server is running:\n  python3 backend/app.py");
  } finally {
    setLoading(false);
  }
}

function setLoading(loading) {
  const btn = document.getElementById("analyzeBtn");
  const text = btn.querySelector(".btn-text");
  const loader = btn.querySelector(".btn-loader");
  btn.disabled = loading;
  text.classList.toggle("hidden", loading);
  loader.classList.toggle("hidden", !loading);
}

// ── Render result ─────────────────────────────────────────────────────────────
function renderResult(data) {
  const panel = document.getElementById("resultPanel");
  panel.classList.remove("hidden");

  // Verdict banner
  const banner = document.getElementById("verdictBanner");
  banner.className = "verdict-banner " + data.severity;

  const icons = { safe: "✅", high: "🚨", medium: "⚠️", low: "🟡" };
  document.getElementById("verdictIcon").textContent = icons[data.severity] || "❓";
  document.getElementById("verdictLabel").textContent =
    data.verdict + " — " + data.confidence_label;
  document.getElementById("verdictURL").textContent = data.url;

  // Probability ring
  const prob = data.phishing_probability;
  const circumference = 201;
  const offset = circumference - (prob / 100) * circumference;
  const ring = document.getElementById("ringFill");
  const probVal = document.getElementById("probValue");

  ring.style.strokeDashoffset = circumference; // reset
  setTimeout(() => {
    ring.style.strokeDashoffset = offset;
  }, 50);

  // Ring color
  if (prob >= 85) ring.style.stroke = "var(--red)";
  else if (prob >= 60) ring.style.stroke = "var(--yellow)";
  else if (prob >= 40) ring.style.stroke = "var(--yellow)";
  else ring.style.stroke = "var(--green)";

  probVal.textContent = Math.round(prob) + "%";
  probVal.style.color = prob >= 60 ? "var(--red)" : prob >= 40 ? "var(--yellow)" : "var(--green)";

  // Feature grid
  const grid = document.getElementById("featureGrid");
  grid.innerHTML = "";
  data.feature_breakdown.forEach(f => {
    const cls = f.flag ? "flagged" : "ok";
    grid.innerHTML += `
      <div class="feature-item ${cls}">
        <div class="feature-name">${f.name}</div>
        <div class="feature-val">${f.value}</div>
        <div class="feature-note">${f.note}</div>
      </div>`;
  });

  // Risk factors
  const riskCol = document.getElementById("riskFactors");
  riskCol.innerHTML = `<div class="factors-title">⚠ Risk Signals</div>`;
  if (data.risk_factors.length === 0) {
    riskCol.innerHTML += `<div class="factor-empty">No major risk signals detected</div>`;
  } else {
    data.risk_factors.forEach(r => {
      riskCol.innerHTML += `
        <div class="factor-item">
          <span class="factor-dot" style="color:var(--red)">●</span>
          <span>${r}</span>
        </div>`;
    });
  }

  // Safe factors
  const safeCol = document.getElementById("safeFactors");
  safeCol.innerHTML = `<div class="factors-title">✓ Safe Signals</div>`;
  if (data.safe_factors.length === 0) {
    safeCol.innerHTML += `<div class="factor-empty">No safe indicators found</div>`;
  } else {
    data.safe_factors.forEach(s => {
      safeCol.innerHTML += `
        <div class="factor-item">
          <span class="factor-dot" style="color:var(--green)">●</span>
          <span>${s}</span>
        </div>`;
    });
  }

  // Scroll to result
  panel.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

// ── History ───────────────────────────────────────────────────────────────────
function addToHistory(data) {
  scanHistory.unshift({
    url: data.url,
    verdict: data.verdict,
    severity: data.severity,
    prob: data.phishing_probability,
    ts: Date.now(),
  });
  scanHistory = scanHistory.slice(0, 20); // keep last 20
  localStorage.setItem("phishguard_history", JSON.stringify(scanHistory));
  renderHistory();
}

function renderHistory() {
  const panel = document.getElementById("historyPanel");
  const list = document.getElementById("historyList");

  if (scanHistory.length === 0) {
    panel.classList.remove("visible");
    return;
  }

  panel.classList.add("visible");
  list.innerHTML = "";

  scanHistory.forEach(item => {
    const el = document.createElement("div");
    el.className = "history-item";
    el.onclick = () => testURL(item.url);
    el.innerHTML = `
      <span class="h-severity ${item.severity}">${item.verdict}</span>
      <span class="h-url">${item.url}</span>
      <span class="h-prob ${item.severity}">${item.prob}%</span>`;
    list.appendChild(el);
  });
}

function clearHistory() {
  scanHistory = [];
  localStorage.removeItem("phishguard_history");
  renderHistory();
}

// ── Batch scanner ─────────────────────────────────────────────────────────────
async function batchAnalyze() {
  const raw = document.getElementById("batchInput").value;
  const urls = raw.split("\n").map(u => u.trim()).filter(u => u.length > 0);

  if (urls.length === 0) return;

  const resultsDiv = document.getElementById("batchResults");
  resultsDiv.innerHTML = `<div style="color:var(--text-dim);font-family:var(--mono);font-size:12px;padding:12px 0">Analyzing ${urls.length} URL(s)...</div>`;

  try {
    const res = await fetch(API_BASE + "/batch", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ urls }),
    });
    const data = await res.json();

    if (data.error) { showError(data.error); return; }

    resultsDiv.innerHTML = "";
    data.results.forEach((r, i) => {
      setTimeout(() => {
        const row = document.createElement("div");
        row.className = "batch-row " + (r.severity || "");
        if (r.error) {
          row.innerHTML = `<span class="batch-url">${r.url}</span><span class="batch-verdict" style="color:var(--text-dim)">ERROR</span>`;
        } else {
          row.innerHTML = `
            <span class="batch-url">${r.url}</span>
            <span class="batch-verdict">${r.verdict} — ${r.phishing_probability}%</span>`;
        }
        resultsDiv.appendChild(row);
      }, i * 80);
    });

  } catch {
    resultsDiv.innerHTML = `<div style="color:var(--red);font-family:var(--mono);font-size:12px;padding:12px 0">API unreachable. Start Flask server.</div>`;
  }
}

// ── Error display ─────────────────────────────────────────────────────────────
function showError(msg) {
  const panel = document.getElementById("resultPanel");
  panel.classList.remove("hidden");
  panel.innerHTML = `
    <div style="
      background:rgba(255,59,92,.08); border:1px solid rgba(255,59,92,.3);
      border-radius:10px; padding:20px; font-family:var(--mono); font-size:13px;
      color:var(--red); white-space:pre-line;">
      ⚠ ${msg}
    </div>`;
}

// ── Enter key ─────────────────────────────────────────────────────────────────
document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("urlInput").addEventListener("keydown", e => {
    if (e.key === "Enter") analyzeURL();
  });

  // Restore history
  renderHistory();

  // Check API status
  checkAPIStatus();
  setInterval(checkAPIStatus, 10000);
});
