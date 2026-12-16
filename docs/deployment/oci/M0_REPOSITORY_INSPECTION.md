# M0 — Repository Inspection Report

Date: 2026-12-14 · Scope: read-only inspection of `D:\Works\phishguard`
No cloud resources provisioned. No application source modified.

## 1. Repository state

- Branch `main`, tracking `origin/main`, in sync.
- **~50 modified tracked files** (uncommitted) across:
  - `phishguard/backend` — `main.py`, `document_module/*`, `tests/*`
  - `phishguard/frontend` — many components, `App.tsx`, `theme.ts`, `package*.json`
  - `phishguard/android` — `ScanRepository.kt`, screens, tests
- **Untracked**: backend QA scripts (`qa_m7x_*.py`), new tests, frontend
  components (`DataTable`, `CopyButton`), report dirs `reports/m67…m79`,
  `review1_*`, extension zip artifacts, stray root files (`ui.py`,
  `ui_dump.xml`, `prefs.xml`).
- **Disposition**: all uncommitted work preserved untouched. Stray root
  artifacts flagged for later cleanup decision — not removed.

## 2. Component inventory

| Component | Path | Stack | Deployable artifact |
|-----------|------|-------|---------------------|
| Backend | `phishguard/backend` | FastAPI (`main.py`, `app = FastAPI(...)`) | `Dockerfile` exists but **stale/broken** |
| Frontend | `phishguard/frontend` | React + Vite | `Dockerfile` exists (nginx static) but **no API proxy** |
| Extension | `phishguard/extension` | MV3, vanilla JS, on-device ONNX | Load-unpacked / zip; backend URL configurable |
| Android | `phishguard/android` | Kotlin (Aegis) | Gradle build; not part of OCI stack |

## 3. Backend details

- Entry: `uvicorn`/`gunicorn` → `main:app` (FastAPI). Dockerfile currently
  targets `detector.wsgi:application` — **`detector/` has no `wsgi.py`** →
  image build would fail. Fix required (M2).
- Persistence: MongoDB via Motor (`backend/db.py`). Graceful degradation
  when MongoDB is absent (scan path does not hard-require DB).
- Env config: `APP_SECRET_KEY`/`DJANGO_SECRET_KEY`, `ADMIN_API_KEY`,
  `TRUSTED_HOSTS`, `RATE_LIMIT_*`, optional `REDIS_URL`,
  `MONGODB_TLS_ALLOW_INVALID_CERTIFICATES` (default false — good),
  Gemini/LLM key for narrative summaries, `PHASE2_PERSISTENCE_MODE`.
- CORS middleware present (`main.py:114`) — allowed origins must be set
  explicitly for the cloud domain.
- Rate limiting built in (in-memory default; Redis optional).

## 4. ML / model assets (must be preserved in image)

- `backend/ml/models/catboost_model.cbm` (+ metrics/reproducibility JSON)
- `backend/ensemble_module/models/meta_learner.pkl`
- `backend/registry/models/meta_learner/{v2,v11}/meta_learner.pkl`
- `backend/ml/export_onnx.py`, `feature_extractor.py`, `ml_service.py`
- Vision module ~42 MB (`backend/vision_module`) — check for bundled model
  weights needed at runtime.
- Extension ONNX: `extension/model/phishguard_url_classifier.onnx` +
  `model_meta.json` (client-side, not needed in backend image).

## 5. Frontend ↔ backend contract

- All API calls use relative `/api/...` paths → production requires reverse
  proxy stripping/preserving `/api` prefix to backend port 8000.
- Vite dev proxy exists only for `vite dev`.
- Frontend Dockerfile serves `dist/` via default nginx — needs custom
  `nginx.conf` with `/api` → `backend:8000` and SPA fallback.

## 6. Extension ↔ backend contract

- `extension/src/config.js`: `DEFAULT_BACKEND_URL = 'http://127.0.0.1:8000'`;
  non-localhost requires `https://` → cloud deployment **must** have valid
  TLS for extension cloud mode. On-device ONNX inference remains the
  offline path.

## 7. Docker / compose readiness

- `backend/Dockerfile`: `python:3.11-slim` + requirements; **wrong CMD**.
- `frontend/Dockerfile`: node:18 build → nginx; **no proxy conf**.
- No `docker-compose.yml`, no `.env.example`, no TLS config anywhere.
- `requirements.txt` is unpinned (ranges); `requirements-lock.txt` exists —
  evaluate for reproducible builds.

## 8. OCI-relevant risks

- torch/transformers/catboost/onnxruntime/opencv aarch64 wheels: generally
  available on PyPI for linux/arm64, but image will be multi-GB and build
  slow on 2 OCPU — plan for long build or pre-built base.
- `pyzbar` requires `zbar` system lib (`apt install libzbar0`) — must add to
  Dockerfile.
- MongoDB official image multi-arch (arm64) for 6.x/7.x/8.x — pin version.
- Always Free A1 capacity in `ap-hyderabad-1` historically constrained —
  live verification required (M1).
- Boot volume 200 GB total free-tier block storage — ample for images+DB.

## 9. Acceptance for M0

Inspection complete; findings recorded in tracker. No blockers to starting
M1 (OCI verification) once credentials are provided.
