# PhishGuard AI

Multi-modal AI phishing detection platform — URL analysis, ensemble ML scoring,
explainable evidence, and security-operations workspaces across web, browser
extension, and Android.

## Capabilities

- **URL scanning** — lexical/structural analysis, CatBoost URL ML, domain
  intelligence (WHOIS/DNS heuristics), redirect-chain forensics, threat-feed
  correlation, and ensemble risk scoring. Guest access, no account required.
- **Explainable AI** — per-engine evidence signals, XAI summaries, and an
  evidence matrix so users can see *why* a verdict was reached.
- **Deep & specialized analysis** — deep scan, email intelligence, document
  analysis, threat-intelligence fusion, campaign correlation, relation graph,
  and scan analytics.
- **Security operations** — SOC incident center, investigations, threat
  hunting, compliance & audit, early warning, analyst dashboard, HITL review
  queue, and model registry/evaluation (authenticated, role-gated).
- **Surfaces** — React web dashboard, Chrome MV3 extension with on-device ONNX
  inference and warning interstitials, and a native Android app.

## Architecture

```
phishguard/
├── backend/      FastAPI + Motor (MongoDB) — detection engines, ensemble,
│                 XAI, auth (JWT), rate limiting, HITL, persistence
├── frontend/     React 19 + TypeScript + Vite — routed enterprise dashboard
├── extension/    Chrome Manifest V3 — service worker, content script,
│                 Secure Gateway auth, warning overlay, ONNX model
├── android/      Kotlin Android app (USB-debug build)
├── services/     Optional distributed inference API packaging
└── deploy/       OCI/Docker deployment configs and release scripts
```

Detection pipeline: URL features → URL ML (CatBoost) → domain/redirect/TI
engines → ensemble fusion → calibrated verdict + explainable evidence.
Unavailable engines report honest `unavailable`/`limited` status — never
silent safe defaults.

## Technology stack

Python 3.13 · FastAPI · Motor/PyMongo · CatBoost · ONNX Runtime ·
Transformers (DistilBERT NLP) · React 19 · TypeScript · Vite · Kotlin
(Android) · Chrome MV3 · MongoDB Atlas · Node.js gateway (production edge).

## Quick start (Docker-free)

Prerequisites: Python 3.13 venv, Node.js 20+, MongoDB Atlas URI, Chrome,
Android SDK + device (optional).

```bash
# Backend — http://127.0.0.1:8000
cd phishguard/backend
python -m venv venv_win
venv_win/Scripts/python -m pip install -r requirements.txt
venv_win/Scripts/python -m uvicorn main:app --host 0.0.0.0 --port 8000

# Frontend — http://127.0.0.1:5173
cd phishguard/frontend
npm install
npm run dev

# Unified launcher (alternative)
cd phishguard && python run.py
```

Copy `phishguard/backend/.env.example` → `.env` and fill in values.

## Production (Node gateway, no Docker)

Temporary public-review deployment on this machine. Architecture: React
production build (`frontend/dist`) + hardened Node gateway on `127.0.0.1:8080`
+ FastAPI backend on `127.0.0.1:8000` + existing MongoDB. Deployment files live
in `D:\Works\phishguard-review-deploy\`.

```powershell
# Build the frontend once (and after frontend changes)
cd phishguard\frontend; npm run build; cd ..\..

# Start backend + gateway (validates prereqs, waits for health, prints URLs)
powershell -ExecutionPolicy Bypass -File D:\Works\phishguard-review-deploy\start-review.ps1
# or double-click D:\Works\phishguard-review-deploy\start-review.bat

# Graceful stop — kills only the recorded project PIDs
powershell -ExecutionPolicy Bypass -File D:\Works\phishguard-review-deploy\stop-review.ps1
# or double-click D:\Works\phishguard-review-deploy\stop-review.bat
```

- Dashboard: `http://127.0.0.1:8080` · Health: `/api/health/` · Logs: `phishguard-review-deploy\logs\`
- PIDs tracked in `phishguard-review-deploy\run\*.pid`; the stop script verifies
  each live process command line before terminating, so unrelated
  node/python processes are never touched. Re-running start is idempotent.
- Logs are trimmed at ~5 MB on startup; the backend redacts URLs/secrets in its
  own log output (see "Privacy & data handling").

The gateway serves `frontend/dist`, proxies `/api/*` to `127.0.0.1:8000`,
strips client-supplied forwarding headers (client IP comes only from the
Cloudflare edge header), enforces per-IP rate limits, a 25 MB body cap, bounded
in-flight concurrency, SPA fallback for direct routes, and emits
CSP/HSTS/security headers.

### Temporary public exposure (Cloudflare Quick Tunnel)

Requires explicit approval before running — this exposes the app publicly:

```powershell
cloudflared tunnel --url http://127.0.0.1:8080
```

`cloudflared` prints a random `https://*.trycloudflare.com` URL. This is a
**temporary review tunnel only** — the laptop-hosted Quick Tunnel is not a
permanent production hosting solution (no SLA, ephemeral URL, laptop must stay
on). After approval, verify through the tunnel URL: HTTPS redirect, guest URL
scan, a protected endpoint returns 401, and response headers include CSP/HSTS.

### Rollback

```powershell
# Stop services
.\stop-review.bat
# Revert code: git checkout -- <paths>  (or git restore)
# Rebuild frontend if frontend files changed: cd phishguard\frontend; npm run build
# Restart: .\start-review.bat
```

## Chrome extension

`chrome://extensions` → Developer mode → **Load unpacked** → select
`phishguard/extension`. Sign in via the Secure Gateway popup or use guest
scanning. Unit tests: `cd phishguard/extension && npm test`.

## Android

Open `phishguard/android` in Android Studio, or build via the existing Gradle
wrapper. Point the app at the backend (`http://127.0.0.1:8000` via
`adb reverse tcp:8000 tcp:8000` for USB debugging). Release APKs live under
`phishguard/android/release-delivery/`.

## Environment variables (backend `.env`)

Key variables: `MONGODB_URI`, `APP_SECRET_KEY`, `ADMIN_API_KEY`,
`REGISTRATION_MODE` (`development`/`invite`/`disabled`),
`REGISTRATION_INVITE_CODE`, `TRUSTED_PROXIES`, `RATE_LIMIT_REQUESTS`,
`RATE_LIMIT_WINDOW`, `ALLOWED_HOSTS`, `CORS_ORIGINS`, `SCREENSHOT_ENABLED`,
scan concurrency/cache limits, and optional `GEMINI_API_KEY` for SOC copilot
features. See `.env.example` for the full annotated list. Never commit `.env`.

## Authentication & guest access

- **Guest**: URL scanning, results, explanations, public dashboard.
- **Account**: scan history persistence, document analysis.
- **Analyst/Admin**: SOC, investigations, hunting, compliance, early warning,
  analyst dashboard, HITL, model registry/evaluation — enforced server-side via
  role dependencies; the UI shows an AccessGate sign-in prompt.

## Testing

```bash
cd phishguard/backend && venv_win/Scripts/python -m pytest -q   # backend suite
cd phishguard/frontend && npm run test:status && npm run build  # frontend
cd phishguard/extension && npm test                             # extension
```

## Known limitations

- NLP text analysis and vision engines may report `unavailable`/`limited`
  depending on deployed weights; results remain honest about this.
- Ensemble scores are model outputs, not calibrated probabilities.
- Scan history in the web dashboard is session-scoped; authenticated history
  persists via the backend.
- First-call XLM-R text analysis may download large model weights.

## Security

See `docs/SECURITY.md`. Registration is invite-gated in non-dev modes, auth and
global rate limits are enforced, request bodies are size-capped, SSRF protections
apply to fetch-based engines, and the edge gateway strips client-supplied
forwarding headers. Report vulnerabilities privately — do not open public issues
with exploit details.

## Privacy & data handling

- **No telemetry or analytics** — the dashboard, extension, and Android app
  contain no tracking, advertising, or usage-reporting code.
- **Scan payloads go only to your configured backend.** The extension sends
  the page URL (and user-submitted text) to the backend base URL you configure;
  remote backends are required to use HTTPS. The Android app sends scan
  requests to the backend URL set in Settings. Neither app contacts any other
  third party.
- **Investigation recording is opt-in** — scan results are persisted only when
  the client explicitly requests recording (`record_investigation`); public
  scans are stateless by default. Stored URLs have embedded credentials and
  sensitive query parameters (tokens, codes, keys) redacted.
- **Uploaded files are analyzed in memory and never stored** — email and
  document endpoints keep only compact, sanitized evidence summaries.
- **Tokens**: web dashboard keeps session tokens in memory only; the extension
  stores the analyst token in `chrome.storage.session` (memory-backed, not
  readable by content scripts); Android keeps an optional analyst token in
  private SharedPreferences excluded from backup.
- **Optional external processors** (disabled unless configured): the SOC
  copilot sends a sanitized, org-scoped evidence bundle to Google Gemini when
  `GEMINI_API_KEY`/`GEMINI_API_KEYS` is set; `PG_REMOTE_*` inference endpoints
  receive raw URL/text/image payloads only when an operator configures them;
  webhook subscriptions deliver event payloads only to endpoints an org admin
  explicitly registers. Threat-intelligence feeds are fetched inbound only —
  no user data is sent to them.
- **Client IPs** are used transiently for rate limiting and are not persisted
  to the database.

## Documentation

- `docs/` — architecture, API, models/evaluation, security, testing, deployment
- `docs/deployment/oci/release/` — user/admin guides and known limitations
- Historical milestone and audit reports are archived outside the repository.

## License

See repository license files. Third-party model and dataset licenses are
recorded in the archived model cards under the local documentation archive.
