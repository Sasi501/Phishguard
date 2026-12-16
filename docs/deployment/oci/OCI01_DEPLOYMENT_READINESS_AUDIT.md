# OCI01 — Comprehensive Deployment Readiness Audit

Date: 2026-12-14 · Mode: READ-ONLY · Repo: `D:\Works\phishguard` (branch `main`)
Companion deliverables: `OCI01_MODEL_INVENTORY.md`, `OCI01_RESOURCE_BENCHMARK.md`,
`OCI01_DEPLOYMENT_BLOCKERS.md`.

Classification: **P0** blocker · **P1** pre-beta requirement · **P2** improvement.

---

## 1. Repository structure & git state

- Root contains project docs, `phishguard/` (the actual monorepo), stray
  artifacts (`ui.py`, `ui_dump.xml`, `prefs.xml`, `Source Code/` — P2 hygiene).
- `phishguard/` subprojects: `backend/` (FastAPI), `frontend/` (React 19 + Vite 8 + TS),
  `extension/` (MV3 vanilla JS ES modules), `android/` (Kotlin, AGP 8.13,
  Compose, Room, Retrofit/OkHttp, CameraX, ML Kit), plus `docs/`, `reports/`,
  `tests/`.
- Git: `main` tracks `origin/main`, in sync. **44 modified + 57 untracked**
  entries (~2,134 insertions across tracked files). Includes in-flight
  Android document/QR work and backend `document_module` changes. All
  preserved; audit did not modify anything.
- Local branches: `phase1-audit-fixes`, `phase2-module1-credential-guardian`,
  `agents/run-project-with-cmd-and-port-links`.

## 2. Component architecture

### Backend (`phishguard/backend/main.py`, 3,401 lines, ~120 endpoints)

Single-file FastAPI app mounting ~25 module packages. Endpoint groups:
health/stats, auth (login/register → HMAC tokens), scan endpoints
(`analyze-ensemble`, `analyze-text`, `analyze-vision`, `analyze-domain`,
`screenshot`, `scan`, `unwrap-redirect`), HITL queue, email/document/phase2
scans, SOC suite (incidents, orchestration, copilot), graph, intel feeds,
infra collectors, predictive drift, hunt, attack-surface, forensics,
compliance, investigations, discovery, dashboard.

Engines wired at import (`main.py:31-59`) with honest `*_READY` flags:
`ml.ml_service`, `nlp.nlp_service`, `vision_module.vision_service`,
`domain_module.domain_service`, `ensemble_module.fusion_engine`.

### Frontend

React 19 + TypeScript, Vite 8, i18next, oxlint. ~40 components (dashboards,
SOC, HITL, intel, campaign panels). All API calls relative `/api/*`
(`useAnalysis.ts:5` and panel files). Dev proxy → `127.0.0.1:8000`
(`vite.config.ts`). Tests: `npm run test:status` (node --test on 3 unit
test files). Build: `tsc -b && vite build`.

### Chrome extension (`phishguard/extension/`)

MV3, ES-module service worker, content script on `<all_urls>`, on-device
ONNX inference (`extension/model/*.onnx`, 6.2 MB) + vendored WASM runtime
(`vendor/`, ~11 MB). Backend URL: `DEFAULT_BACKEND_URL=http://127.0.0.1:8000`,
overridable via `chrome.storage.local["pg_backend_url"]` with strict
validation — remote endpoints MUST be `https://`, credentials-in-URL
rejected (`config.js:32-51`). Tests: `node --test tests/*.test.mjs` (3 files).

### Android (`phishguard/android/`)

Kotlin + Compose, AGP 8.13/Kotlin 2.1.21, Room DB, Retrofit/OkHttp,
Kotlinx serialization, CameraX + ML Kit barcode. `DEFAULT_BASE_URL =
"http://10.0.2.2:8000"` (emulator loopback), user-configurable in settings;
release `network_security_config` = cleartext **denied** (debug overrides
for dev). Unit tests present (e.g. `ScanRepositoryTest`, Document tests —
176 tests per M79 closeout).

## 3. Detection engines & integration

| Engine | Path | Integration |
|--------|------|-------------|
| URL ML (CatBoost) | `ml/ml_service.py` | `analyze-ensemble`, `analyze-domain` |
| NLP (DistilBERT en + XLM-R xnli multilingual + keyword fallback) | `nlp/nlp_service.py` | `analyze-text`, ensemble text input |
| Vision (EfficientNet-B3) | `vision_module/` | `analyze-vision`, ensemble image input |
| Domain intelligence | `domain_module/` | WHOIS/DNS/redirect chains, SSRF-guarded fetch |
| Ensemble fusion + XAI (SHAP/meta-learner) | `ensemble_module/fusion_engine.py` | `analyze-ensemble`, registry model selection |
| Email | `email_module/` | `api/email/analyze` |
| Document (PDF/DOCX/XLSX/QR) | `document_module/` | `api/documents/analyze`, `phase2/scan` |
| Threat intel, SOC, graph, hunt, campaign, compliance, forensics, predictive, infra, attack-surface, discovery, realtime, enterprise, eval, investigation, dashboard, advanced, behavior, earlywarn, credential guardian | respective `*_module/` dirs | dedicated `/api/*` route groups |

## 4. Dependencies

- **Python**: `requirements.txt` (63 lines, ranges) + `requirements-lock.txt`
  (162 pins, pip-audit clean 2026-11-20 per PRODUCTION.md). Heavy: torch
  2.14, transformers 5.17, catboost 1.2.10, sklearn 1.9.1, onnxruntime
  1.30, opencv-headless 5.1, pymupdf 1.28, rapidocr 3.10, shap 0.52,
  pandas 3.0.6, numpy 2.5.3. Selenium + webdriver-manager present
  (screenshot path, gated by `SCREENSHOT_ENABLED`).
- **Node**: Vite 8, React 19, TS ~6.0.2, oxlint, axe-core (dev only).
- **Java/Android**: AGP 8.13, Kotlin 2.1.21, KSP, Compose BOM 2025.04,
  Retrofit 2.11, OkHttp 4.12, Room 2.7, CameraX 1.4, ML Kit barcode 17.3.
- **Native/system**: `libzbar0` needed for pyzbar (QR decode; graceful
  fallback claimed); Chrome/Chromium only if screenshot path enabled
  (currently uses external screenshot API when enabled).
- **Platform-specific code**: backend is platform-clean — Windows refs only
  in tests. `run.py` auto-detects `venv_win` (Windows) vs `venv` (Unix).
  Dockerfiles target Linux — venv dirs must be dockerignored.

## 5. Model inventory

See `OCI01_MODEL_INVENTORY.md`. Summary: 6 backend models (~300 MB
vendored + ~2.2 GB runtime HF download for XLM-R), 1 client ONNX (6.2 MB).
All CPU inference; no GPU needed or used. Licences permissive
(Apache-2.0/MIT/BSD); XLM-R fine-tune licence flagged for verification.

## 6. Database & persistence

- MongoDB via Motor (`db.py`): bounded reconnect (30 s backoff), TLS
  validation on by default, PBKDF2 password hashing, graceful degradation
  (scan path works without DB; strict mode via `PHASE2_PERSISTENCE_MODE`).
- `phase2_store.py` reports backend honestly via `X-PhishGuard-Persistence`
  header (`mongodb`/`memory`/`unknown`).
- Local `.env` contains an Atlas `mongodb+srv://` URI (unreachable at audit
  time → degraded mode verified live). In-VM Mongo container is the ₹0-safe
  alternative — decision pending (P1-6).
- No migrations framework; `scripts/create_indexes.py` exists.

## 7. Docker / deploy configuration

- `backend/Dockerfile`: python:3.11-slim, installs `requirements.txt`,
  `COPY . .`, **broken CMD** (`detector.wsgi` missing) — P0.
- `frontend/Dockerfile`: node:18 build → nginx static, **no /api proxy** — P0.
- No compose, no nginx/Caddy conf, no TLS assets, no `.dockerignore` — P0.
- Lockfile exists but untested on ARM64; Python-version alignment needed.

## 8. Windows-specific paths / platform deps

- `run.py`, `start_project.ps1/.bat`, `venv_win/` are dev-only Windows
  conveniences — none are imported by the FastAPI app.
- `backend/venv/` is documented stale; `venv_win/` is canonical on Windows.
- No `C:\` paths inside runtime code; tests only.

## 9. Hardcoded localhost / dev config

- Backend CORS regex allows only localhost + chrome-extension (`main.py:115`)
  — **blocks cloud domain** (P0-4).
- Frontend `/api` relative + vite dev proxy to `127.0.0.1:8000`.
- Extension default `http://127.0.0.1:8000` (https enforced remotely).
- Android default `http://10.0.2.2:8000` (emulator), cleartext blocked in
  release builds.
- `TRUSTED_HOSTS` unset by default (middleware only added when configured).
- ~30 `qa_m*.py` scripts hardcode localhost — dev artifacts, exclude from image.

## 10. Environment variables & external services

App-level (from code, not deps): `APP_SECRET_KEY`/`DJANGO_SECRET_KEY`,
`ADMIN_API_KEY`, `MONGODB_URI`, `REDIS_URL` (optional), `TRUSTED_HOSTS`,
`RATE_LIMIT_WINDOW`, `RATE_LIMIT_REQUESTS`, `SCREENSHOT_ENABLED`,
`PHASE2_PERSISTENCE_MODE`, `DB_RETRY_INTERVAL_SECONDS`,
`MONGODB_TLS_ALLOW_INVALID_CERTIFICATES` (keep false), `GEMINI_API_KEY(s)`,
`GEMINI_MODEL`, `GOOGLE_GENAI_API_KEY`, `PHISHGUARD_COPILOT_MODEL`,
`SOC_LEAD_USERS`, `PHISHGUARD_MALWAREBAZAAR_KEY`, `PHISHGUARD_PASSIVE_DNS_URL`,
`PHISHGUARD_YARA_RULES`, `PHISHGUARD_ADVANCED_FETCH_JS`, `TI_CACHE_TTL_SECONDS`,
`INFRA_*` (timeouts/budgets), `REDIRECT_*`, plus HF hub vars if XLM-R vendored.
External services: MongoDB (Atlas or container), optional Redis, Gemini API
(optional narrative), HuggingFace hub (XLM-R), threat-intel feeds (openphish/
urlhaus/phishtank — currently unavailable per health output), optional
screenshot API.

## 11. AuthN / AuthZ / SSRF / privacy / abuse prevention

- Admin: `X-ADMIN-KEY` shared secret, deny-by-default when unset (verified).
- Analyst: HMAC-SHA256 signed tokens, 1 h expiry, constant-time compare;
  identity from token `sub`, never client-supplied.
- Public scan endpoints are intentionally unauthenticated + per-IP rate
  limited (60 req/60 s default; Redis-backed optional).
- SSRF: `netsec/pinning.py` closes DNS-rebinding TOCTOU — every fetch
  re-resolves, validates all IPs against private/loopback/link-local/
  metadata ranges (incl. NAT64, CGNAT, TEST-NETs), pins connect to validated
  IP while preserving SNI/Host. Enforced in redirect unwrapper, shorteners,
  TI, domain intel. Tests: `test_ssrf_pinning.py` 59/59.
- Error sanitization: unhandled → generic 500; persistence honesty header.
- Privacy: analyst tokens in `chrome.storage.session` (not local);
  feedback endpoints expose usernames → analyst-gated (M24).
- Gaps (P1/P2): shared admin key (no per-user RBAC for admin paths);
  org_admin/viewer/lead success paths NOT VERIFIED; no session model for
  dashboard.

## 12. Background jobs / schedulers

- No APScheduler/Celery. Async tasks via `asyncio` in: attack-surface
  service (job runner), redirect_unwrapper, enterprise webhooks,
  intelligence evidence, realtime bus (SSE). Attack-surface exposes
  `jobs/run-due` endpoint — on-demand, not cron.
- Threat-intel feed sync is admin-triggered (`/api/ti/refresh/`,
  `/api/intel/feeds/sync/`), not scheduled — no cron needed on VM; document
  optional external scheduler if feeds should auto-refresh.
- Recommendation: none required for beta; optional systemd timer/cron for
  feed sync later (P2).

## 13. Tests & verification evidence

- Backend: `backend/tests/` ~70 test files; review1 evidence: **1318 passed,
  0 failed, 12 skipped, 2 environmental errors** (2026-10-02), SSRF suite
  59/59 isolated. Evidence-consistency audit: PASS.
- Frontend: 3 node unit-test files via `npm run test:status`.
- Extension: 3 `node --test` files.
- Android: 176 unit tests (M79), instrumented/device QA partial — QR live
  camera & permission-denial NOT VERIFIED (needs physical device).
- Live-verified this audit (Windows): server boot, health endpoint,
  degraded-Mongo honesty, NLP cold/warm latency, ensemble scan, concurrency.

## Resource benchmark

See `OCI01_RESOURCE_BENCHMARK.md`. Headline: import ~16 s, idle ~0.43 GB,
~0.8 GB with models, warm scans 8–10 s Win → est. 15–35 s ARM64,
concurrency effectively serial. Fits 2 OCPU/12 GB; latency is the constraint.

## Remaining unknowns

- OCI tenancy limits & A1 capacity (M1, needs credentials).
- aarch64 wheel availability for exact lockfile pins (esp. torch 2.14,
  catboost 1.2.10, onnxruntime 1.30, opencv 5.1, pymupdf 1.28, pandas 3.0.6).
- XLM-R licence + whether to vendor it.
- MongoDB: Atlas free-tier reachability vs in-VM container decision.
- Domain name availability for TLS.
- Whether `example.com → 71.55% phishing` is a systematic FP (P1-4).

## Milestone verdict

**OCI01 AUDIT: CONDITIONAL PASS.** Audit complete, all scope areas
investigated, deliverables written. Deployment itself remains **BLOCKED**
on P0 items (broken Dockerfiles, no compose/proxy/TLS/.dockerignore, CORS
domain, OCI credentials) — all packaging/config work, no architectural
redesign required.
