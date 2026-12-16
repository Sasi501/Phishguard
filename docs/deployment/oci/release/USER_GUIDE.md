# PhishGuard AI — Beta User Guide

Version: backend API contract 1.0 · Web beta · Extension 2.0.0 · Android Aegis 1.0.0

## What PhishGuard does

Multi-engine phishing detection: URL/ML analysis, NLP text analysis, image/
vision analysis, domain intelligence, document/QR analysis, threat-intel
correlation — with SHAP-based explanations ("why" scores, not just verdicts).

## Access

| Client | How |
|--------|-----|
| Web dashboard | `https://<deployment-domain>` (or SSH tunnel `ssh -L 8080:127.0.0.1:8080 <vm>` → `http://127.0.0.1:8080`) |
| Chrome extension | Load `phishguard-extension-oci06-beta.zip` via `chrome://extensions` → Developer mode → "Load unpacked". Set backend URL in extension storage key `pg_backend_url` = `https://<domain>` (HTTPS required for remote backends) |
| Android Aegis | Install beta APK → Settings → backend base URL = `https://<domain>` |

## Scanning

- **Web**: paste URL (and optional text/image) → ensemble verdict with per-engine status and XAI explanation.
- **Extension**: automatic scan on navigation; popup shows verdict; click for details. Works offline via on-device ONNX model.
- **Android**: share sheet / scan / document import; results persisted locally (Room DB).

## Reading results honestly

- `safe` / `suspicious` / `phishing` / `inconclusive` — `inconclusive` means
  detectors could not complete; it is **never** reported as safe.
- Engine `unavailable`/`degraded` states mean that engine did not run —
  check `/api/health/` engine flags.
- Scores are model outputs, not guarantees. Treat `suspicious`+ as caution.

## Accounts

- Public scan endpoints need no account (rate-limited per IP).
- Analyst features (HITL, evidence, feedback, SOC, investigations) require
  login (`/api/login/`) → Bearer token (1 h expiry).
- Admin functions require `X-ADMIN-KEY` (admins only).

## Privacy

- Scans send the URL/text/image you submit to the backend; nothing else.
- Analyst tokens stored client-side only (extension: session storage;
  Android: private prefs). No telemetry, no analytics, no third-party sharing.
- Server logs contain request metadata only; error responses are sanitized.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---------|--------------|-----|
| "Unable to reach the analysis server" | backend down/VPN/URL wrong | check `https://<domain>/api/health/`; verify backend URL setting |
| Slow first scan (~1–3 min) | lazy model load on ARM | one-time per engine; subsequent scans faster |
| Scan returns `inconclusive` | engine failure (e.g. corrupt document, fetch blocked) | expected honest behavior; retry or check engine status |
| 429 errors | per-IP rate limit (60 req/min) | wait; analyst endpoints have separate quotas |
| Extension shows old verdict | tab navigated before scan finished | rescan via popup |
