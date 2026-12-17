// PhishGuard popup displays backend results separately from any local pre-screen.

import { resolveBackendConfig } from './config.js';
import { getValidToken, setToken, clearToken, migrateLegacyToken } from './authStore.js';

const STATE_CONFIG = {
  safe: {
    emoji: "✓",
    label: "SAFE",
    sub: "The backend completed an analysis and returned a safe ensemble result.",
    dotClass: "safe",
  },
  suspicious: {
    emoji: "⚠",
    label: "SUSPICIOUS",
    sub: "The backend ensemble result requires review.",
    dotClass: "suspicious",
  },
  phishing: {
    emoji: "✕",
    label: "PHISHING",
    sub: "The backend ensemble result classified this URL as phishing.",
    dotClass: "phishing",
  },
  loading: {
    emoji: null,
    label: "ANALYZING...",
    sub: "Connecting to the PhishGuard backend...",
    dotClass: "loading",
  },
  offline: {
    emoji: "?",
    label: "SERVER OFFLINE",
    sub: "Unable to reach the PhishGuard analysis server.",
    dotClass: "error",
  },
  error: {
    emoji: "!",
    label: "ANALYSIS ERROR",
    sub: "The server responded, but analysis did not complete.",
    dotClass: "error",
  },
  unavailable: {
    emoji: "?",
    label: "UNAVAILABLE",
    sub: "No final ensemble score was returned.",
    dotClass: "error",
  },
};

function truncate(str, n) {
  return str && str.length > n ? str.slice(0, n) + "…" : str;
}

function renderRedirectAnalysis(analysis) {
  const box = document.getElementById("redirect-box");
  if (!analysis || typeof analysis !== "object") {
    box.style.display = "none";
    return;
  }

  const state = analysis.resolution_state || "unavailable";
  const labels = {
    completed: "Destination resolved successfully",
    blocked: "Redirect resolution blocked",
    failed: "Redirect resolution failed",
    loop: "Redirect loop detected",
    limit_exceeded: "Redirect limit exceeded",
    unavailable: "Redirect resolution unavailable",
  };
  const tone = state === "completed"
    ? ""
    : ["blocked", "loop", "limit_exceeded"].includes(state) ? "warning" : "failed";
  const count = Number.isFinite(analysis.num_redirects) ? analysis.num_redirects : 0;
  const summary = document.getElementById("redirect-summary");
  summary.className = `redirect-summary ${tone}`;
  summary.textContent = count > 0
    ? `${count} redirect${count === 1 ? "" : "s"} detected — ${labels[state] || state.replaceAll("_", " ")}.`
    : (labels[state] || state.replaceAll("_", " "));

  const destination = document.getElementById("redirect-destination");
  destination.textContent = "";
  if (analysis.final_url) {
    const label = document.createElement("strong");
    label.textContent = "Final destination: ";
    destination.appendChild(label);
    destination.appendChild(document.createTextNode(truncate(analysis.final_url, 100)));
  }

  const flags = document.getElementById("redirect-flags");
  flags.innerHTML = "";
  const flagTexts = [];
  if (analysis.suspicious_redirects) flagTexts.push("Suspicious chain indicator");
  if (analysis.loop_detected) flagTexts.push("Loop detected");
  if (analysis.has_meta_refresh) flagTexts.push("Meta refresh");
  flagTexts.forEach(text => {
    const flag = document.createElement("span");
    flag.className = "redirect-flag";
    flag.textContent = text;
    flags.appendChild(flag);
  });
  box.style.display = "block";
}

const CAMPAIGN_LABELS = {
  strong_candidate: "STRONG CANDIDATE",
  possible: "POSSIBLE",
  weak: "WEAK",
};

function renderCampaignMatch(match) {
  const box = document.getElementById("campaign-box");
  const summary = document.getElementById("campaign-summary");
  const meta = document.getElementById("campaign-meta");
  const reasons = document.getElementById("campaign-reasons");
  reasons.replaceChildren();
  if (!match || typeof match !== "object") {
    box.style.display = "none";
    return;
  }
  const label = CAMPAIGN_LABELS[match.classification] || String(match.classification || "possible").toUpperCase();
  summary.textContent = `This site shows ${label.toLowerCase()} similarity to a previously observed phishing-related site${match.related_domain ? ` (${match.related_domain})` : ""}. This is a heuristic association, not confirmed attribution.`;
  const parts = [];
  if (Number.isFinite(match.score_percent)) parts.push(`${match.score_percent}% similarity`);
  if (Number.isFinite(match.dimensions_matched)) parts.push(`${match.dimensions_matched} evidence dimension(s)`);
  if (match.campaign_id) parts.push(`campaign ${match.campaign_id}`);
  meta.textContent = parts.join(" · ");
  (Array.isArray(match.reasons_for) ? match.reasons_for : []).slice(0, 3).forEach(text => {
    const li = document.createElement("li");
    li.textContent = `+ ${text}`;
    reasons.appendChild(li);
  });
  box.style.display = "block";
}

function renderState(data) {
  lastResultData = data || null;
  updateReportButton();
  const state = data?.state || "loading";
  const config = STATE_CONFIG[state] || STATE_CONFIG.unavailable;
  const backendStatus = data?.backend_status || "connecting";
  const indicator = document.getElementById("backend-indicator");
  const statusLabels = {
    connecting: "CONNECTING TO PHISHGUARD...",
    online: "● PHISHGUARD ONLINE",
    offline: "● PHISHGUARD OFFLINE",
    unknown: "● BACKEND STATUS UNKNOWN",
  };
  indicator.textContent = statusLabels[backendStatus] || statusLabels.unknown;
  indicator.className = `footer-brand ${backendStatus}`;

  const dot = document.getElementById("status-dot");
  dot.className = `status-dot ${config.dotClass}`;
  dot.innerHTML = state === "loading"
    ? `<div class="spinner"></div>`
    : `<span style="font-size:20px">${config.emoji}</span>`;

  const label = document.getElementById("status-label");
  label.className = `status-label ${config.dotClass}`;
  label.textContent = /timed out/i.test(data?.error || "")
    ? "BACKEND TIMEOUT"
    : config.label;

  let sub = config.sub;
  if (state === "loading" && data?.message) sub = data.message;
  if (state === "offline" && data?.error) sub = data.error;
  if (state === "error" && data?.error) sub = data.error;
  if (state === "unavailable" && data?.analysis_status === "partial") {
    sub = "Backend returned a partial analysis without a final ensemble score.";
  }
  if (data?.analysis_status === "partial" && ["safe", "suspicious", "phishing"].includes(state)) {
    sub = `Partial backend analysis. Final Ensemble Risk: ${state}. See individual engine status below.`;
  }
  document.getElementById("status-sub").textContent = sub;

  const scoreRow = document.getElementById("conf-row");
  const score = data?.ensemble_score_percent;
  if (backendStatus === "online" && typeof score === "number" && Number.isFinite(score)) {
    scoreRow.style.display = "block";
    document.getElementById("conf-val").textContent = `${score.toFixed(2)}%`;
    const fill = document.getElementById("conf-fill");
    fill.className = `conf-fill ${["safe", "suspicious", "phishing"].includes(state) ? state : "loading"}`;
    setTimeout(() => { fill.style.width = `${Math.max(0, Math.min(100, score))}%`; }, 50);
  } else {
    scoreRow.style.display = "none";
    document.getElementById("conf-fill").style.width = "0";
  }

  const reasonBox = document.getElementById("reason-box");
  const summary = data?.xai_summary || "";
  if (summary) {
    reasonBox.style.display = "block";
    reasonBox.replaceChildren();
    const heading = document.createElement("strong");
    heading.textContent = "XAI SUMMARY //";
    const text = document.createElement("p");
    text.textContent = summary;
    reasonBox.append(heading, text);
  } else if (data?.error) {
    reasonBox.style.display = "block";
    reasonBox.replaceChildren();
    const heading = document.createElement("strong");
    heading.textContent = "SERVER RESPONSE //";
    const text = document.createElement("p");
    text.textContent = data.error;
    reasonBox.append(heading, text);
  } else {
    reasonBox.style.display = "none";
    reasonBox.replaceChildren();
  }

  renderEngineSignals(data);
  renderCampaignMatch(data?.campaign_match);
  renderRedirectAnalysis(data?.redirect_analysis);
  renderLocalPreScreen(data?.local_pre_screen);

  const urlBox = document.getElementById("url-box");
  if (data?.url) {
    urlBox.style.display = "flex";
    document.getElementById("url-text").textContent = truncate(data.url, 60);
  } else {
    urlBox.style.display = "none";
  }

  const retryButton = document.getElementById("retry-button");
  retryButton.style.display = state === "loading" ? "none" : "block";
  retryButton.disabled = state === "loading";
}

function renderEngineSignals(data) {
  const box = document.getElementById("signals-box");
  const list = document.getElementById("signals-list");
  list.replaceChildren();
  const signals = Array.isArray(data?.engine_signals) ? data.engine_signals : [];
  if (signals.length === 0) {
    box.style.display = "none";
    return;
  }

  const labels = {
    url_ml: "URL ML Signal · Original URL",
    nlp: "NLP Signal · Submitted Text",
    vision: "Vision Signal · Submitted Image",
    domain_intelligence: "Domain Risk Signal · Final URL",
    threat_intelligence: "Threat Intelligence Signal · Final URL",
  };
  signals.forEach(signal => {
    const row = document.createElement("div");
    row.className = "engine-signal";
    const title = document.createElement("strong");
    title.textContent = labels[signal.source] || signal.engine;
    const value = document.createElement("span");
    if (signal.source === "threat_intelligence" && signal.match_status) {
      value.textContent = signal.match_status;
    } else if (signal.score_type === "engine_signal" && Number.isFinite(signal.score)) {
      value.textContent = `${signal.score.toFixed(2)}%`;
    } else {
      value.textContent = String(signal.status || "unavailable").toUpperCase();
    }
    const detail = document.createElement("small");
    detail.textContent = signal.reason || `${signal.status || "unavailable"}${signal.url_scope ? ` · ${signal.url_scope.replaceAll("_", " ")}` : ""}`;
    row.append(title, value, detail);
    list.appendChild(row);
  });
  box.style.display = "block";
}

function renderLocalPreScreen(preScreen) {
  const box = document.getElementById("local-prescreen");
  if (!preScreen) {
    box.style.display = "none";
    return;
  }
  document.getElementById("local-prescreen-risk").textContent =
    `${String(preScreen.risk_level || "unavailable").toUpperCase()} · Local ONNX phishing signal: ${preScreen.phishing_probability_percent}%`;
  box.style.display = "block";
}

// Auth Handlers
// Token expiry/malformed checks live in authStore.js (M36).

async function handleAuth(action) {
  const username = document.getElementById("auth-username").value.trim();
  const password = document.getElementById("auth-password").value;
  const errorDiv = document.getElementById("auth-error");
  const loginBtn = document.getElementById("auth-login-btn");
  const registerBtn = document.getElementById("auth-register-btn");

  if (!username || !password) {
    errorDiv.textContent = "Please enter username and password";
    return;
  }
  if (password.length > 512) {
    errorDiv.textContent = "Password is too long";
    return;
  }
  if (loginBtn.disabled) return; // request already in flight

  // DEP-01.1 — one submission at a time; buttons stay disabled until the
  // request settles so a slow backend cannot be double-submitted.
  loginBtn.disabled = true;
  registerBtn.disabled = true;
  errorDiv.textContent = "Authenticating…";
  try {
    const cfg = await resolveBackendConfig();
    const body = { username, password };
    // Invite-mode registration: an operator may store an invite code under
    // pg_invite_code (chrome.storage.local); sent only when present.
    if (action === "register") {
      try {
        const stored = await chrome.storage.local.get("pg_invite_code");
        if (stored?.pg_invite_code) body.invite_code = stored.pg_invite_code;
      } catch { /* storage unavailable — register without code */ }
    }
    const res = await fetch(`${cfg.apiBaseUrl}/${action}/`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body)
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      // FastAPI errors use {detail}; legacy shapes use {error} /
      // {non_field_errors}. Surface the server's sanitized message.
      errorDiv.textContent =
        (typeof data.detail === "string" && data.detail) ||
        data.error ||
        (Array.isArray(data.non_field_errors) && data.non_field_errors[0]) ||
        (res.status === 429
          ? "Too many attempts — wait and try again"
          : res.status === 403
            ? "Registration is not permitted on this server"
            : "Authentication failed");
      return;
    }

    // Save token (session-scoped storage — M36). Never logged.
    await setToken(data.token);
    document.getElementById("auth-overlay").style.display = "none";
    init();
  } catch (e) {
    errorDiv.textContent = "Network error. Is the server running?";
  } finally {
    loginBtn.disabled = false;
    registerBtn.disabled = false;
  }
}

document.getElementById("auth-login-btn").addEventListener("click", () => handleAuth("login"));
document.getElementById("auth-register-btn").addEventListener("click", () => handleAuth("register"));

// Password visibility toggle + Enter-to-authenticate (UI polish only).
const authPassword = document.getElementById("auth-password");
const authEye = document.getElementById("auth-eye");
authEye.addEventListener("click", () => {
  const show = authPassword.type === "password";
  authPassword.type = show ? "text" : "password";
  authEye.setAttribute("aria-label", show ? "Hide password" : "Show password");
  authEye.title = show ? "Hide password" : "Show password";
});
for (const field of [document.getElementById("auth-username"), authPassword]) {
  field.addEventListener("keydown", (e) => {
    if (e.key === "Enter") handleAuth("login");
  });
}

const logoutButton = document.getElementById("logout-button");
logoutButton.addEventListener("click", async () => {
  await clearToken();
  logoutButton.style.display = "none";
  document.getElementById("auth-overlay").style.display = "flex";
  document.getElementById("auth-error").textContent = "";
  document.getElementById("auth-username").value = "";
  document.getElementById("auth-password").value = "";
});

let activeTabId = null;
let lastResultData = null;

// ─── M34 — User-triggered SOC reporting ─────────────────────────────────────
// Explicit user action only: submits the currently displayed URL as a
// unified investigation (kind=url) via /api/investigations/.  Requires an
// analyst token — reporting is never anonymous.

const reportButton = document.getElementById("report-button");
const reportStatus = document.getElementById("report-status");

function updateReportButton() {
  const hasResult = lastResultData && lastResultData.url &&
    ["safe", "suspicious", "phishing"].includes(lastResultData.state);
  reportButton.style.display = hasResult ? "block" : "none";
  if (!hasResult) reportStatus.style.display = "none";
}

reportButton.addEventListener("click", async () => {
  const data = lastResultData;
  if (!data?.url) return;
  reportButton.disabled = true;
  reportStatus.style.display = "block";
  reportStatus.textContent = "Submitting investigation…";
  try {
    const token = await getValidToken();
    if (!token) {
      reportStatus.textContent = "Sign in with an analyst account to report.";
      return;
    }
    const cfg = await resolveBackendConfig();
    const form = new FormData();
    form.append("kind", "url");
    form.append("url", data.url);
    form.append("client", "extension");
    // M56 — idempotency key: backend dedupes (org_id, creator,
    // client_request_id) so a retried submission can't double-record.
    form.append("client_request_id",
      (crypto.randomUUID ? crypto.randomUUID() :
        `${Date.now()}-${Math.random().toString(16).slice(2)}`));
    const res = await fetch(`${cfg.apiBaseUrl}/investigations/`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}` },
      body: form,
    });
    const body = await res.json().catch(() => ({}));
    if (res.status === 401) {
      await clearToken();
      reportStatus.textContent = "Session expired — sign in again.";
      return;
    }
    if (!res.ok) {
      reportStatus.textContent = body.detail || `Report failed (${res.status})`;
      return;
    }
    const inv = body.investigation || {};
    reportStatus.textContent = inv.soc_incident_id
      ? `Investigation ${inv.investigation_id} → SOC incident ${inv.soc_incident_id}`
      : `Investigation ${inv.investigation_id} recorded — link it to a SOC incident from the dashboard.`;
  } catch (e) {
    reportStatus.textContent = `Report failed: ${e.message}`;
  } finally {
    reportButton.disabled = false;
  }
});

async function requestActiveTabScan(force = false) {
  renderState({
    state: "loading",
    backend_status: "connecting",
    message: "Connecting to the PhishGuard analysis server...",
  });
  try {
    const response = await chrome.runtime.sendMessage({
      type: "PHISHGUARD_SCAN_ACTIVE_TAB",
      force,
    });
    if (!response?.ok) {
      renderState({
        state: "error",
        backend_status: "unknown",
        error: response?.error || "The extension could not start a scan.",
      });
      return;
    }
    activeTabId = response.tabId;
    const stored = await chrome.storage.local.get(`tab_${activeTabId}`);
    if (stored[`tab_${activeTabId}`]) renderState(stored[`tab_${activeTabId}`]);
  } catch (error) {
    renderState({
      state: "offline",
      backend_status: "offline",
      error: `Unable to contact the extension service worker: ${error.message}`,
      server_url: (await resolveBackendConfig()).baseUrl,
    });
  }
}

chrome.storage.onChanged.addListener((changes, areaName) => {
  if (areaName !== "local" || activeTabId === null) return;
  const change = changes[`tab_${activeTabId}`];
  if (change?.newValue) renderState(change.newValue);
});

document.getElementById("retry-button").addEventListener("click", () => {
  requestActiveTabScan(true);
});

// DEP-01.1 — reflect the backend's registration policy on the
// "Initialize Account" button. The mode string is public health info;
// the authoritative check still happens server-side at /api/register/.
async function applyRegistrationMode() {
  const btn = document.getElementById("auth-register-btn");
  try {
    const cfg = await resolveBackendConfig();
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 5000);
    const res = await fetch(cfg.healthUrl, { signal: ctrl.signal });
    clearTimeout(timer);
    if (!res.ok) return;
    const health = await res.json();
    const mode = health?.auth?.registration_mode;
    if (mode === "disabled") {
      btn.disabled = true;
      btn.title = "Registration is disabled on this server";
      btn.textContent = "Registration Disabled";
    }
  } catch {
    // Backend unreachable — leave the button enabled; /api/register/
    // will return an honest error if it is attempted.
  }
}

// Recheck backend health and analyze the current tab whenever the popup opens.
async function init() {
  try {
    await migrateLegacyToken(); // M36: move any legacy local token to session storage
    const tokenValid = Boolean(await getValidToken());
    logoutButton.style.display = tokenValid ? "inline-block" : "none";
    document.getElementById("auth-overlay").style.display = tokenValid ? "none" : "flex";
    void applyRegistrationMode();
    await requestActiveTabScan(false);
  } catch (err) {
    console.error("PhishGuard popup error:", err);
    renderState({
      state: "error",
      backend_status: "unknown",
      error: `Popup could not initialize: ${err.message}`,
    });
  }
}

init();
