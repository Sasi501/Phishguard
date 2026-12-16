# OCI_DEPLOYMENT_TRACKER — PhishGuard AI → Oracle Cloud (Always Free)

Master directive: deploy the existing PhishGuard ecosystem to OCI
(ARM64 `VM.Standard.A1.Flex`, Ubuntu LTS, Docker Compose, ₹0 recurring)
without degrading detection quality or breaking existing clients.

Status legend: NOT STARTED / IN PROGRESS / PASS / CONDITIONAL PASS / FAIL / BLOCKED

---

## Milestone status

| # | Milestone | Status | Evidence | Notes |
|---|-----------|--------|----------|-------|
| M0 | Repository inspection & risk assessment | PASS | `docs/deployment/oci/M0_REPOSITORY_INSPECTION.md` | Uncommitted work protected |
| OCI01 | Comprehensive readiness audit (read-only) | CONDITIONAL PASS | `docs/deployment/oci/OCI01_*.md` (4 deliverables) | P0 packaging blockers documented; benchmarks measured on Windows |
| OCI02 | ARM64 compatibility engineering | CONDITIONAL PASS | `docs/deployment/oci/OCI02_ARM64_COMPATIBILITY_REPORT.md`; changed `backend/Dockerfile`, added `backend/.dockerignore` | 162/162 deps have aarch64 wheels; **no ARM64 runtime test possible on this host** — native verification pending on OCI VM |
| OCI03 | Production Docker architecture | CONDITIONAL PASS | `docs/deployment/oci/OCI03_DOCKER_PRODUCTION_REPORT.md`; new `deploy/oci/` (compose, Caddyfile, .env.example, MODEL_MANIFEST.json, README); improved `frontend/Dockerfile`+`nginx.conf` | All artifacts authored; **zero builds/tests run — no Docker on host**; acceptance commands documented |
| OCI04 | Security hardening & acceptance | READY FOR PRIVATE CLOUD DEPLOYMENT (conditional) | `docs/deployment/oci/OCI04_PRODUCTION_SECURITY_ACCEPTANCE.md`; changed `backend/main.py` (CORS_ORIGINS env, SCAN_MAX_CONCURRENT semaphore ×15 endpoints), env templates | pip-audit clean; 36 regression tests pass; container tests PENDING-ON-VM |
| OCI05 | OCI provisioning & deployment | **BLOCKED — no OCI access** | `docs/deployment/oci/OCI05_ORACLE_DEPLOYMENT_REPORT.md` | No `oci` CLI, no `~/.oci` config, no credentials. Manual runbook + minimal steps provided; awaiting user access |
| OCI06 | Client cloud integration | CONDITIONAL — clients ready, cloud acceptance pending OCI05 | `docs/deployment/oci/OCI06_CLOUD_CLIENT_INTEGRATION_REPORT.md`; added `frontend/functions/api/[[catchall]].ts`; built ext beta zip | Frontend build PASS; ext tests 23/23 + beta zip; Android APK BLOCKED (no Gradle), device tests NOT VERIFIED |
| OCI07 | Native ARM64 perf/reliability | **BLOCKED — no OCI infra** | `docs/deployment/oci/OCI07_NATIVE_PERFORMANCE_BENCHMARK.md`; added `deploy/oci/benchmark.py` (verified working locally) | Extended Win baseline (vision/doc/domain/ensemble/concurrency); native runbook + stop conditions ready |
| OCI08 | Final release acceptance | **NOT READY** (infra absent) | `docs/deployment/oci/OCI08_FINAL_RELEASE_ACCEPTANCE.md` + `docs/deployment/oci/release/` (user guide, admin guide, known-limitations/demo pack) | Per-category verdicts; release docs prepared; path-to-ready documented |
| OCI09 | CI/CD + release mgmt + rollback | **CONDITIONAL PASS** (authored, unrun) | `docs/deployment/oci/OCI09_CICD_AUTOMATION_REPORT.md`; `.github/workflows/{ci,images,deploy,rollback}.yml`; `deploy/oci/release/*.sh|py`; `backend/fetch_models.py`; manifest moved into build context | Multi-arch GHCR builds, Trivy+gitleaks, digest-pinned SSH deploy w/ approval envs, backup→deploy→verify→auto-rollback; needs model artifact + secrets + VM for first run |
| OCI10 | Production optimization | **CONDITIONAL** (3 landed, 15 blocked on telemetry) | `docs/deployment/oci/OCI10_PRODUCTION_OPTIMIZATION_REPORT.md` | Fixed event-loop blocking (to_thread), added bounded scan cache (40.5s→0.017s warm), rate-store memory bound; 68 tests pass; rest pending OCI05 telemetry |
| OCI11 | Independent implementation audit | **NOT READY — 1×P0, 7×P1 found** | `docs/deployment/oci/OCI11_INDEPENDENT_IMPLEMENTATION_AUDIT.md` | P0: NLP model = 6-sample/9-step toy fine-tune (checkpoint-9==deployed weights). P1s: mongo no --auth, rate-limit sees proxy IP, deploy.sh skips caddy/TLS, semaphore bypass on cancel, example.com FP unexplained, CI lacks mongo svc, model artifact unpublished. Prior OCI02–OCI10 statuses superseded where contradicted |
| OCI12 | Detection accuracy recovery | **PASS** | `docs/deployment/oci/OCI12_DETECTION_ACCURACY_RECOVERY_REPORT.md` | Root cause = M41-documented bare-domain OOD defect (path="" vs "/"), masked nondeterministically by domain-age moderation. Fixed via path canonicalisation in Python+JS extractors. example.com raw ml 98.6%→0.45%; ensemble 0.01% safe; eval F1 0.649→0.981, FPR→0.000. 55 backend + 23 extension tests pass |
| OCI13 | Model provenance & integrity | **PASS** | `docs/deployment/oci/OCI13_MODEL_PROVENANCE_AND_INTEGRITY_REPORT.md` | Full BOM; nlp/models proven LOCAL fine-tune (checkpoint-9 bytes); XLM-R pinned to immutable rev; fetch_models hardened (traversal guard, opt-in fallback); package_models.sh cd-bug fixed; local artifact dist/models-oci13-2026-12-16.tar.gz (287MB, sha256 bb2fb19e…) built, hash-verified, extraction+inference parity proven |
| OCI14 | Concurrency, cache privacy & resource safety | **PASS (local)** | `docs/deployment/oci/OCI14_CONCURRENCY_CACHE_SECURITY_REPORT.md` | Fixed OCI11 P1-4: _run_inference executor + in-worker accounting (cancel can't free slot); bounded queue→503; ensemble/domain/screenshot/unwrap moved off event loop; model-load locks ×4; cache now model-fingerprint-keyed + 64MiB byte bound + sensitive-input bypass; TRUSTED_PROXIES XFF resolution. 12 new tests; live: health 0.2s during inference, cache 5.02s→0.007s. Residual: fusion to_thread orphan threads (bounded), langdetect nondeterminism |
| OCI15 | MongoDB persistence recovery | **PASS (runtime-container BLOCKED)** | `docs/deployment/oci/OCI15_DATABASE_PERSISTENCE_RECOVERY_REPORT.md` | Root cause of "Atlas failure" = 500ms serverSelectionTimeout + 0.5s ping timeout vs 1–3s Atlas cold discovery — false negatives, cluster alive (8.0.40 verified). Fixed timeouts (5s/3s env-tunable), MONGO_DB_NAME isolation, reset_db_client close, authed mongo healthcheck. HITL test passes in isolated phishguard_test_m24 DB. Recommends self-hosted mongo:8.0 for OCI (₹0, no egress); Atlas works for dev. No docker locally → compose runtime checks pending |
| OCI16 | Docker environment recovery | **CONDITIONAL PASS** | `docs/deployment/oci/OCI16_DOCKER_ENVIRONMENT_RECOVERY_REPORT.md` | Host has no container runtime (Win11 Home, i3-1215U x64, 8GB/~0.7GB free, 14GB disk, WSL no distros). Chose Option D: GH Actions native ARM64+amd64 — new `docker-env` CI job verifies daemon/compose/buildx/test-container exec permanently. Docker Desktop documented but not installed (disk/RAM constraints, approval-gated). Image build still gated on MODELS_ARTIFACT_URL secret, not Docker |
| OCI17 | Executable container acceptance | **BLOCKED (harness ready)** | `docs/deployment/oci/OCI17_EXECUTABLE_CONTAINER_ACCEPTANCE_REPORT.md` | Found+fixed: compose didn't forward model build args; frontend missing .dockerignore (98MB context). Authored full acceptance: oci17_acceptance.sh + oci17_checks.py (engines, auth, persistence, security negatives, restart/mongo-restart/volume/backup-restore/graceful-shutdown, perf snapshot) + oci17-acceptance.yml on native ARM64 runner w/ secret gate. Blocked only on MODELS_ARTIFACT_URL/_SHA256 — user supplying private URL |
| OCI17.1 | Private model artifact distribution | **PASS (mechanism verified; 1 user secret pending)** | `docs/deployment/oci/OCI17_1_PRIVATE_MODEL_ARTIFACT_REPORT.md` | Private repo Sasi501/phishguard-models + release asset 890336946 (287MB, sha256 bb2fb19e… verified pre-upload; caught 45-byte stub twin). fetch_models: token-file auth, cross-host auth-strip, exact Accept octet-stream, missing-set-only extraction (fixed CRLF-overwrite exit-6 bug). E2E local proof: auth→302→download→sha256→extract 9→verify→exit 0. images.yml push gated on PUBLISH_IMAGES (public GHCR would leak private weights). Set: MODELS_ARTIFACT_URL+SHA256 secrets. Pending: user fine-grained PAT → MODELS_ARTIFACT_TOKEN |
| M1 | OCI tenancy/limit verification & capacity check | NOT STARTED | — | Requires OCI CLI/config + tenancy access from user |
| M2 | Provisioning runbook + docker-compose stack (backend, MongoDB, frontend/nginx proxy, TLS) | NOT STARTED | — | Blocked on M1 credentials; compose files do not exist yet |
| M3 | Backend image build & health verification on ARM64 | NOT STARTED | — | Existing Dockerfile is stale (see risks) |
| M4 | Frontend build + `/api` reverse proxy + HTTPS | NOT STARTED | — | Frontend Dockerfile lacks proxy config |
| M5 | Persistence, backups, rollback | NOT STARTED | — | MongoDB volume strategy TBD |
| M6 | Extension + Android client compatibility against cloud backend | NOT STARTED | — | Extension backend URL is configurable (`extension/src/config.js`) |
| M7 | Security hardening (no public DB, secrets via env, rate limits) | NOT STARTED | — | |
| M8 | Beta acceptance & documentation sign-off | NOT STARTED | — | |

---

## Verified repository facts (M0)

- Layout: `phishguard/backend` (FastAPI, `main.py`), `phishguard/frontend`
  (React/Vite), `phishguard/extension` (MV3 Chrome ext), `phishguard/android`
  (Kotlin "Aegis").
- Persistence: MongoDB via `motor`/`pymongo` in `backend/db.py` — no SQLite.
- ML assets present: `backend/ml/models/catboost_model.cbm`,
  `backend/ensemble_module/models/meta_learner.pkl`,
  `backend/registry/models/meta_learner/{v2,v11}/meta_learner.pkl`,
  extension ONNX model under `extension/model/`.
- Heavy deps in `backend/requirements.txt`: torch, transformers, catboost,
  scikit-learn, onnxruntime, opencv, pymupdf, rapidocr → large ARM64 image.
- Frontend calls relative `/api/...` (`frontend/src/hooks/useAnalysis.ts`);
  Vite dev proxy → `127.0.0.1:8000`. Production needs nginx `/api` proxy.
- Extension `DEFAULT_BACKEND_URL = http://127.0.0.1:8000`
  (`extension/src/config.js`); http allowed only for loopback → cloud backend
  must be HTTPS.
- Env-driven secrets: `APP_SECRET_KEY`/`DJANGO_SECRET_KEY`, `ADMIN_API_KEY`,
  `MONGODB_URI` (implied), Gemini key for LLM summaries, optional `REDIS_URL`.

## Known risks / blockers

1. **Stale backend Dockerfile** — `backend/Dockerfile` runs
   `gunicorn detector.wsgi:application`, but `detector/` contains no
   `wsgi.py` (only HITL files). Build will fail as-is. Must repoint to
   `main:app` (uvicorn/gunicorn+uvicorn workers).
2. **Stale frontend Dockerfile** — nginx serves static files only; no `/api`
   proxy config, so the deployed UI cannot reach the backend.
3. **No docker-compose / reverse-proxy / TLS assets exist** — all must be
   authored (milestone work, not yet started).
4. **ARM64 capacity** — OCI Always Free A1 shapes in Hyderabad frequently
   return "Out of capacity"; may require retry loop or alternate AD/region.
   Must verify live limits before provisioning (M1).
5. **Uncommitted work** — ~50 modified files + many untracked QA/report
   artifacts across backend/frontend/android. Must not be reverted or lost.
6. **Large dependency surface** — torch/transformers/catboost/onnxruntime on
   aarch64; verify wheel availability and image size vs 50 GB boot-volume
   free-tier limit (boot volumes are block storage, generous, but image
   build time on 2 OCPU will be long).
7. **pyzbar** needs native `zbar` libs in image (requirements note says
   optional fallback — verify).
8. **MongoDB on ARM64** — official `mongo` images are multi-arch for recent
   versions; pin a verified version. DB must not be publicly exposed.
9. **Secrets** — no `.env` committed (good); deployment needs a secrets
   strategy (OCI Vault or env file with 0600 perms).

## Changed files

- `docs/deployment/oci/M0_REPOSITORY_INSPECTION.md` (new)
- `OCI_DEPLOYMENT_TRACKER.md` (new)

## Dependencies / prerequisites for next milestone

- OCI tenancy access: `oci` CLI configured or API key + tenancy OCID,
  compartment, region (Hyderabad `ap-hyderabad-1`), and confirmation of
  current Always Free A1 limits.
- Decision: single-VM docker-compose (backend + mongo + frontend/nginx +
  Caddy/nginx TLS) vs separate services — proposed single-VM to stay ₹0.
- Domain name for trusted TLS (needed for extension HTTPS backend and
  browser clients).

## Next actions

1. Obtain OCI CLI credentials/tenancy details from user.
2. Verify free-tier limits + A1 capacity in `ap-hyderabad-1` (M1).
3. Author `docker-compose.yml`, fixed Dockerfiles, nginx `/api` proxy, TLS
   termination, `.env.example` (no secrets) under `deploy/oci/` (M2).
