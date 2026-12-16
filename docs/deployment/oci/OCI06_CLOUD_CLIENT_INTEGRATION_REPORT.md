# OCI06 — Frontend, Extension & Android Cloud Integration Report

Date: 2026-12-14 · Prerequisite status: **OCI05 BLOCKED** — no cloud backend
exists yet. All client-side readiness was implemented and verified against
the **local backend** (`127.0.0.1:8000`, still operational). Cloud-dependent
acceptance items are marked BLOCKED, not assumed.

## Verdict: CONDITIONAL — clients are cloud-ready; cloud acceptance pending OCI05

---

## 1. Frontend (React/Vite)

| Item | Status | Evidence |
|------|--------|----------|
| Production build | **PASS** | `npm run build` → `dist/` (index 279 kB js / 115 kB css, gzip ~92 kB total); chunk-size warning only |
| API configuration | **DONE — zero-code-change design** | All 90 call sites use relative `/api/*`. Two approved hosting paths: (a) **OCI nginx** (OCI03) proxies `/api` same-origin — works today, no CORS; (b) **Cloudflare Pages** via new `functions/api/[[catchall]].ts` proxy → `API_ORIGIN` env — added this milestone |
| Local dev preserved | PASS | `vite.config.ts` proxy → `127.0.0.1:8000` untouched |
| CORS | Configured | Backend `CORS_ORIGINS` env (OCI04) must list the Pages domain if path (b) is used; path (a) needs no CORS |
| Backend-unavailable honesty | PASS (by design) | `useAnalysis.ts` surfaces network errors explicitly (`Unable to reach the analysis server`); engine `unavailable`/`degraded` states rendered from `/api/health/` |
| Dashboard features / scan modes | UNVERIFIED end-to-end | Requires running backend + browser session; unit tests exist (`npm run test:status`) |

**New file:** `phishguard/frontend/functions/api/[[catchall]].ts` —
Cloudflare Pages Function proxying `/api/*` → `API_ORIGIN`, streaming
pass-through, 120 s upstream timeout (covers slow ARM scans), strips
hop-by-hop headers. Not deployed (no CF account action taken).

## 2. Chrome Extension (MV3 v2.0.0)

| Item | Status | Evidence |
|------|--------|----------|
| Cloud endpoint config | **ALREADY SUPPORTED** | `config.js`: `pg_backend_url` storage override; remote hosts MUST be `https://`; credentials-in-URL rejected; invalid → safe localhost fallback |
| Local backend preserved | PASS | `DEFAULT_BACKEND_URL=http://127.0.0.1:8000` unchanged |
| Permissions | Minimal — unchanged | `tabs, activeTab, storage, webNavigation` + `<all_urls>` host perms (required for scanning) |
| Auth/credential storage | PASS | analyst token in `chrome.storage.session` (cleared on close); backend URL in `storage.local` |
| Dedup / bounded requests | PASS (code-verified) | `pendingScans` per-tab map: duplicate nav returns in-flight promise; `force` aborts prior; abort on tab close; 45 s `REQUEST_TIMEOUT_MS`; on-device ONNX inference = zero backend calls when offline-capable |
| Never-SAFE-on-failure | PASS (code-verified) | timeout/error paths return explicit error states, not safe verdicts |
| Unit tests | **23/23 PASS** | `npm test` — incl. backend-config validation, timeout, abort propagation |
| Beta artifact | **BUILT (unsigned)** | `reports/PhishGuard-extension-oci06-beta.zip` — 3,270,336 B, sha256 `8af29a038255013191362b14606c66fc36ab1b0e19657ae6d8baf143d48e2084` (manifest+src+model+vendor+icons; tests excluded). Load via `chrome://extensions` → Developer mode. **Not published to Web Store.** |

## 3. Android Aegis

| Item | Status | Evidence |
|------|--------|----------|
| Cloud endpoint config | READY | `SettingsStore.baseUrl()` user-configurable; default `http://10.0.2.2:8000` (emulator); set `https://<domain>` for cloud |
| HTTPS enforcement | PASS | release `network_security_config.xml`: `cleartextTrafficPermitted="false"`; debug overrides for dev |
| Auth/session | READY | optional analyst Bearer token in private SharedPreferences (`MODE_PRIVATE`); sent only to configured backend |
| Offline/unavailable states | Code-present (M78 work) | uncommitted changes in `ScanRepository.kt` + screens handle service-unavailable; **device verification pending** |
| Physical device tests | **NOT VERIFIED** | `adb devices` → empty; no device attached |
| Beta APK | **BLOCKED — toolchain absent** | No `gradlew`/wrapper jar, no system Gradle, no Android Studio CLI on this machine. Existing artifacts are **STALE** (pre-latest source changes): `PhishGuard-Aegis-v1.0.0-debug.apk` sha256 `3c0981de…` (2026-11-29), `…-release-UNSIGNED.apk` sha256 `b7841e5b…` (2026-11-29), `app-debug.apk` sha256 `eb3b1f32…` (2026-12-01). Rebuild requires Android Studio/Gradle — signing credentials untouched |

## 4. Cross-platform fixture baseline (LOCAL backend — cloud comparison BLOCKED)

| Fixture | Endpoint | Result |
|---------|----------|--------|
| Phishing-ish text (PayPal-lure) | `POST /api/analyze-text/` | `nlp_score 0.6726`, `suspicious`, model `distilbert-english`, SHAP features returned |
| `https://www.wikipedia.org` | `POST /api/scan/` (extension path) | `ensemble 7.3%`, `safe`, `analysis_status: complete`, engines honestly reported |

Consistency vs cloud: **cannot compare** — no cloud backend (OCI05 blocked).
Once deployed, rerun identical fixtures through all four clients; expected
parity ±0.5 pp (OCI02 tolerance) since identical model bytes.

⚠️ Carried-forward anomaly: `example.com` scored 71.55% phishing in OCI01 —
`wikipedia.org` scores 7.3% safe, so likely fixture-specific FP, still open
as OCI01 P1-4.

## 5. Deliverables status

| Deliverable | Status |
|-------------|--------|
| Frontend URL | PENDING — `http://127.0.0.1:8080` (compose dev) or Pages deploy; build artifact ready in `frontend/dist/` |
| Backend API URL | PENDING OCI05 — local `http://127.0.0.1:8000` verified |
| Extension beta artifact | DONE — zip + sha256 above |
| Android beta APK | BLOCKED — needs Gradle/Android Studio; stale APKs listed |
| Version/checksum info | extension 2.0.0 (zip sha256 above); app v1.0.0 (stale APK sha256s above); frontend build hash `dist/assets/index-DMVq5DGV.js` |
| Cross-platform consistency report | PARTIAL — API-level baseline only (§4) |
| Remaining known issues | §6 |

## 6. Remaining known issues

1. **OCI05 blocker** — no cloud backend; all cloud acceptance deferred.
2. Android APK rebuild + physical-device QA (QR camera, permission denial,
   mobile-data/Wi-Fi scans) — NOT VERIFIED.
3. Pages Function proxy written but not deployed/tested on Cloudflare.
4. Frontend end-to-end dashboard verification pending a running stack.
5. Example.com FP anomaly (OCI01 P1-4) still open.
6. Extension Web Store publication NOT done (per restrictions).
