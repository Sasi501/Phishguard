# M67 — Local Deployment & Live Verification Report

## Verdict: **RUNNING** (backend + frontend + extension verified live;
Android APK built & unit-tested, device E2E pending — no device attached)

## 1. Environment

- Git: `main` @ `c3e63a4`, clean except 5 known untracked strays
- OS: Windows, repo `D:\Works\phishguard`
- Python env: `phishguard/backend/venv_win` (canonical)
- Node: frontend `node_modules` present; extension zero-dep + vendored ONNX
- Android: Gradle 8.13 (`C:\Users\sasim\tools\gradle-8.13`), Java 23,
  AGP 8.13.0 / Kotlin 2.1.21 / compileSdk 36

## 2. Services running now

| Service | URL | Status |
|---|---|---|
| FastAPI backend | `http://127.0.0.1:8000` | RUNNING — `/api/health/` → `status:ok`, all engines ready, MongoDB `connected`/`auto`/`reachable`, memory fallback inactive |
| API docs | `http://127.0.0.1:8000/docs` | 200 |
| React dashboard | `http://localhost:5173` | RUNNING — Vite dev, `/api` proxied to :8000 (verified via proxied health call) |
| Chrome extension dir | `phishguard/extension/` | VERIFIED — load unpacked (see §5) |

Start/stop: backend `cd phishguard/backend && venv_win\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8000`; frontend `cd phishguard/frontend && npm run dev`. Or `python run.py` / `start_project.bat` for both.

## 3. Backend evidence

- `GET /api/health/` → ok; engines url_ml/nlp/vision/domain/xai/hitl/ensemble all `ready:true`; `database.ready:true`
- Vision engine reports screenshot acquisition disabled (`SCREENSHOT_ENABLED=0`) — expected per `.env`
- `POST /api/scan/` (form, `url=https://example.com`) → `ensemble_risk_level:safe`, score 2.65%, `analysis_status:complete`
- `POST /api/investigations/` without token → `401 Valid analyst auth token required` (auth boundary enforced)
- Register+login (`/api/register/`, `/api/login/`) → signed token issued; MongoDB `users` collection live
- Authenticated investigation submit (form fields, M45 envelope) → `inv-b20c4f9a95d7`, org `default`, intake `intake-1.0.0`, risk safe; **idempotent resubmit returned same ID**; `GET /api/investigations/` lists it

## 4. Frontend evidence

- `tsc -b && vite build` clean (verified G02); dev server serves 200
- API connectivity via Vite proxy confirmed (`/api/health/` through :5173)
- Browser console/network inspection: **manual check pending owner**

## 5. Chrome extension evidence

- Manifest MV3 v2.0.0 valid; CSP allows `'wasm-unsafe-eval'` for ONNX
- Vendored runtime present: `vendor/onnx/ort-wasm-simd-threaded.{js,wasm}` + `ort.min.js`; model `model/phishguard_url_classifier.onnx` (6.1 MB) + meta
- `node --check` clean on background/content/popup; **23/23 node tests pass**
- Backend default `http://127.0.0.1:8000` — matches running backend; override key `pg_backend_url` (HTTPS or loopback-HTTP only — secure by design)
- **Owner steps**: chrome://extensions → Developer mode → Load unpacked → select `D:\Works\phishguard\phishguard\extension`. Popup login uses analyst token; logout clears `authStore`. Live popup/scan/SOC-report verification is manual (no browser automation used).

## 6. Android evidence

- **APK**: `phishguard/android/app/build/outputs/apk/debug/app-debug.apk`
  - package `com.phishguard.aegis.debug`, versionName 1.0.0, versionCode 1
  - minSdk 26 / targetSdk 36, size 43,164,931 bytes
  - SHA-256 `676d693729ed5a63b79042a107d139974ac12b6121bfc38b9e7fd72b17c001d0`
- **Unit tests**: `testDebugUnitTest` — **166 tests, 0 failures, 0 errors** (15 suites)
- **Instrumentation tests**: **NOT RUN** — wireless ADB dropped; `adb devices` empty at verification time
- Backend URL: default `http://10.0.2.2:8000` (emulator). For the physical RMX3870, set `http://192.168.1.4:8000` in app Settings — **backend currently binds 127.0.0.1 only**, so LAN restart required first (see §8)
- Existing installed v1.0.0 app untouched; new APK not installed (no device)

## 7. Unified verification matrix

| Flow | Result |
|---|---|
| Dashboard → scan | Code path live; manual UI check pending |
| Backend → investigation persistence | PASS (inv-b20c4f9a95d7, idempotent) |
| Extension → backend | Config-compatible; live scan pending manual load |
| Android → backend | APK ready; needs LAN backend + device |
| Auth boundaries | PASS (401 without token) |
| Same backend for all clients | YES — all point to :8000 |

## 8. Known errors / blockers

1. **Wireless ADB offline** — `adb devices` empty; physical-device E2E (M57 continuation) blocked until re-paired (`adb pair`/`adb connect 192.168.1.6:43577`)
2. **Backend localhost-only** — for Android physical device, restart with `--host 0.0.0.0` (or `192.168.1.4`) and set app base URL to `http://192.168.1.4:8000`; debug network config already permits cleartext to that IP
3. Vision engine idle — screenshots disabled by env (intentional)
4. Instrumentation tests (3 suites: AppLaunch, Navigation, QrDecode) unrun — need device

## 9. Credentials

See `credentials_checklist.md` — all required vars SET; nothing missing; no values exposed.

## 10. Owner manual checklist

1. Open http://localhost:5173 — scan `https://example.com`, open Investigations/SOC panels
2. Load extension unpacked from `phishguard/extension`; sign in with an analyst account; scan a page; try Report to SOC
3. For Android: reconnect wireless ADB → `gradle :app:connectedDebugAndroidTest` → install APK → Settings → base URL `http://192.168.1.4:8000` → restart backend on LAN interface
