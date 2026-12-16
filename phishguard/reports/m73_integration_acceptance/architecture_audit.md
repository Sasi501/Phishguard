# M73 Architecture Audit

## Components
| Component | Path | Stack | Role |
|---|---|---|---|
| Backend | `phishguard/backend/` | FastAPI + Motor (MongoDB) | Single API surface ~90 endpoints in `main.py` |
| Web dashboard | `phishguard/frontend/` | React + Vite + TS | Analyst console; calls `/api/*` same-origin via vite proxy |
| Chrome extension | `phishguard/extension/` | MV3, ES modules, no build step | `background.js` SW auto-scans tabs; `popup.html/js` verdict UI; `config.js` backend URL (default `http://127.0.0.1:8000`, https enforced remotely); `authStore.js` token mgmt; ONNX model in `model/` for local pre-screen |
| Android | `phishguard/android/` | Kotlin + Jetpack Compose + Retrofit | `PhishGuardApi.kt` Retrofit interface; `SettingsStore` base URL default `http://10.0.2.2:8000` (emulator loopback) |

## Contracts
- **Scan**: `POST /api/scan/` (multipart `url`) — used by **extension AND Android** (`PhishGuardApi.kt` comment confirms "same contract as the extension"). Web uses `POST /api/analyze-ensemble/` — **two scan endpoints exist**; both returned identical verdicts for example.com (2.65% / safe).
- **Auth**: `POST /api/login/`, `/api/register/` → JWT (HS256, `exp` claim). Web stores per-panel token state; extension `authStore.js` w/ legacy migration; Android token persistence in DataStore (per prior milestones).
- **RBAC**: `require_admin`, `require_analyst` dependencies; org scoping via `org_id` (verified `"org_id":"default"` in investigations).
- **Persistence**: MongoDB — health endpoint reports connectivity; investigations/incidents/orgs persisted.

## Disconnected / incomplete paths found
1. **Two scan APIs** (`/api/scan/` vs `/api/analyze-ensemble/`) — functional overlap; both live, verdicts consistent, but contract duplication is a maintenance risk (documented, not a defect).
2. **Android build tooling absent** — no `gradlew` wrapper, empty `gradle/wrapper/`; fresh APK build not possible in this env (prebuilt APK exists in `release-delivery/`).
3. **Extension E2E requires manual load** — branded Chrome 158 ignores `--load-extension`; automation needed Playwright Chromium (now installed).
4. Extension popup auth is **separate** from web session (per-browser token) — by design.
