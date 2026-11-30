# PC-ONLY AUDIT 5 — Cross-Platform Integration & Release Readiness

PC-only audit. No physical device used or claimed. Source inspection is not treated as runtime acceptance.

## Environment

- Frontend: Node/npm, `frontend/` — `npm run build` = `tsc -b && vite build`
- Extension: Node v26.7.0 unit tests; Chrome **158.0.8127.88** present (branded)
- Android: JDK 23 present; Android SDK at `%LOCALAPPDATA%/Android/Sdk` (platforms android-36/36.1, build-tools 35–37); **no Gradle** (empty `gradle/wrapper/`, no `gradlew`, no gradle binary, empty `~/.gradle`)

---

## PART A — Web frontend: **PASS**

| Check | Command / method | Result |
|---|---|---|
| TypeScript + build | `npm run build` | clean, built in ~515 ms |
| Unit tests | `npm run test:status` | **9/9 pass** (engineStatusState, evidenceProvenance, analysisResponse) |
| Lint | `npm run lint` (oxlint) | 1 cosmetic warning (fast-refresh export, non-blocking) |
| Login/session | source: `InvestigationsPanel.tsx`, `SocPanel.tsx` | POST `/api/login/` → token held in `useState` only — **session-scoped, never persisted**; logout clears state |
| Panel integration | source | InvestigationsPanel + SocPanel wired in NavigationBar/App; org-scoped history, detail, link-to-incident actions present |
| API compatibility | grep of `src/` fetch paths | `/api/investigations/`, `/api/soc/incidents|notes/`, `/api/login/`, `/api/health/`, `/api/email/analyze/` etc. — all match current backend routes |
| Error/optional fields | source review | optional chaining (`?.`) on response fields; 401 handling clears token state |

## PART B — Chrome extension: **PASS (code) / NOT TESTED (real browser)**

| Check | Result |
|---|---|
| Node tests | `npm test` → **23/23 pass** (authStore 10, config 4, http 9) |
| Syntax | `node --check` on all 7 `src/*.js` → clean |
| MV3 manifest | verified: CSP `script-src 'self' 'wasm-unsafe-eval'`, permissions `tabs,activeTab,storage,webNavigation`, `<all_urls>` host perms, WAR limited to model files |
| Vendored ONNX | `ort.min.js` = ONNX Runtime Web **v1.19.2** (header-stamped); `ort-wasm-simd-threaded.{js,wasm}` (11 MB) + `model/*.onnx` + `model_meta.json` all present; no remote code imports |
| Packaging | `extension/phishguard-extension.zip` rebuilt via Python zipfile — **30 entries, forward-slash paths, 3.27 MB**, manifest+wasm+onnx verified inside (PowerShell Compress-Archive produced backslash entries — replaced) |
| **Real-browser E2E** | **NOT TESTED** — attempted: branded Chrome 158 logs `--load-extension is not allowed in Google Chrome, ignoring`; all candidate extension IDs returned `ERR_BLOCKED_BY_CLIENT` via CDP. No Chromium/Chrome-for-Testing on machine. Login/logout/scan/report flows verified only at unit/code level. |

## PART C — Android source & build readiness: **PARTIAL**

| Check | Result |
|---|---|
| Gradle wrapper | **absent** — `gradle/wrapper/` empty, no `gradlew`, no system gradle |
| Compilation | **NOT TESTED** — JDK 23 + SDK platforms exist but no Gradle/AGP toolchain; Kotlin compile not attempted (would need full dependency resolution) |
| Project config | `build.gradle.kts`: namespace `com.phishguard.aegis`, compileSdk 36, **minSdk 26** (preserved), targetSdk 36; AGP 8.13.0, Kotlin 2.1.21, KSP, Compose BOM 2025.04.01, Room 2.7.2, Retrofit 2.11, OkHttp 4.12, ML Kit barcode — all version-catalog pinned |
| Manifest | minimal permissions: INTERNET, POST_NOTIFICATIONS, CAMERA (runtime); `allowBackup="false"`; share-sheet SEND/SEND_MULTIPLE + VIEW intent filters on MainActivity only; no exported services/receivers |
| Network security | release `network_security_config`: cleartext **denied**; debug override permits cleartext only to `10.0.2.2`/`localhost`/`127.0.0.1`/`192.168.1.4` — never ships in release |
| Room migration | `AppDatabase` v1→v2: `ALTER TABLE scan_history ADD COLUMN investigationId TEXT` (nullable) — correct, registered via `addMigrations` |
| Token storage | `SettingsStore` → SharedPreferences `MODE_PRIVATE` `analyst_token` — plaintext but app-sandboxed; cleared via setAnalystToken(null). Weaker than extension's session storage but platform-appropriate; noted |
| Backend URL | `DEFAULT_BASE_URL=http://10.0.2.2:8000` (emulator loopback); `UrlValidator` is conservative for scan targets (http/https only, IDN→punycode, sensitive-param masking in display URLs); settings URL validation exists in SettingsViewModel (source-reviewed) |
| API client | `PhishGuardApi`: `/api/health/`, `/api/scan/` (multipart + `record_investigation`), `/api/phase2/scan/`, `/api/investigations/` POST multipart (kind/client/url/file + optional Bearer) + GET list — **matches backend contracts exactly** |
| Unit tests | 17 JVM test files + 3 instrumented tests exist (ScanRepository, ViewModels, UrlValidator, parsers, notifier) — **cannot run without Gradle** |
| Device features | camera/QR/notifications/share-sheet: source-present, **physical acceptance NOT TESTED** (no device, per task) |

## PART D — Cross-platform compatibility: **PASS (contract level)**

| Contract | Web | Extension | Android | Backend |
|---|---|---|---|---|
| Public scan | `/api/scan/` family | `/api/scan/` + campaign match | `/api/scan/` + `/api/phase2/scan/` | public + rate-limited ✓ |
| Investigation submit | POST `/api/investigations/` (kind url/text/email/document/qr) | POST same (kind=url) | POST same (multipart, optional Bearer) | kinds `(url,text,email,document,image,qr)` ✓ |
| Investigation history | GET list + `/{id}/` | n/a (report-only) | GET list | org-scoped, analyst-gated ✓ |
| SOC link | `POST /{id}/incident/` | via report response `soc_incident_id` | `socIncidentId` DTO field | creates/links incident ✓ |
| Auth | Bearer in memory | Bearer in `storage.session` | Bearer in SharedPreferences | HMAC token, 401 on invalid ✓ |
| Unified ID | `investigation_id`/`inv-`/`soc-` displayed | shown in report status | `unifiedInvestigationId` persisted in Room | `unified_investigation_id` on scan responses + `record_investigation` flag ✓ |
| Optional fields | `?.` chaining | `?.`/`||` fallbacks | nullable DTO defaults | backward-compatible additive fields ✓ |

No contract drift found. Android `record_investigation=1` on scan/deepScan matches backend flag; extension auto-scan deliberately does not record (by design, documented M34).

## PART E — Consolidated findings

See `FINAL_GAP_ANALYSIS.md` for the classified gap list. Headlines:

- **Verified & accepted:** backend security controls (Audit 3), dependency remediation 102→0 (Audit 1), extension credential hardening (Audit 2), all client↔backend contracts, frontend build+tests, extension unit tests+packaging.
- **Code defects:** DNS-rebinding TOCTOU in fetch validation (Medium, documented); `require_admin` non-constant-time compare; NAT64 gap; registry 500 leak **fixed** in Audit 3.
- **Environment-bound pending:** Android compile/device, MongoDB live, real-browser extension E2E (branded Chrome blocks `--load-extension` — needs Chrome for Testing or manual load), SIEM live connectors.
- **Physical-device pending:** camera, QR decode, notifications, share-sheet on real hardware.
- **Production blockers:** Android never compiled, Mongo never live-tested, SIEM `tested:false`, silent Mongo memory-fallback + zero unique indexes (Audit 4).

## Changed/added files this audit

- `extension/phishguard-extension.zip` — new build artifact (30 entries, clean paths)
- `reports/m36_security_review/05_cross_platform_readiness.md`, `FINAL_GAP_ANALYSIS.md`
- `backend/main.py` — one-line `_internal_error` fix (Audit 3, verified)
- Temp probe scripts in `/tmp` (not in repo); Chrome test profile in `%TEMP%` (not in repo)

Nothing staged or committed; all prior uncommitted work preserved.
