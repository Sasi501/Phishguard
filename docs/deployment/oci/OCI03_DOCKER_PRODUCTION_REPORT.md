# OCI03 — Production Docker Architecture Report

Date: 2026-12-14 · Milestone: production container packaging for OCI ARM64
**Execution environment: Windows 11, no Docker/WSL — NO image was built or
run.** Every acceptance test below is marked NOT RUN with the exact command
required on a Docker-capable host (the OCI VM itself). Nothing was deployed
or published, per milestone constraints.

## Verdict: CONDITIONAL PASS (artifacts complete; runtime verification pending)

---

## 1. Artifacts delivered

| Artifact | Path | Status |
|----------|------|--------|
| Backend Dockerfile (ARM64+x86_64) | `phishguard/backend/Dockerfile` | rewritten OCI02; `python:3.13-slim`, lockfile install, `libzbar0`, non-root `appuser`, HEALTHCHECK, `uvicorn main:app --workers 1` |
| Backend build hygiene | `phishguard/backend/.dockerignore` | excludes venvs/.env/`nlp/results` (767 MB)/QA/tests |
| Frontend Dockerfile | `phishguard/frontend/Dockerfile` | multi-stage `node:22-alpine` → `nginx:1.27-alpine`; `npm ci` from lockfile (was `node:18`+`npm install` — **Node 18 cannot run Vite 8**, fixed) |
| Frontend proxy/TLS-ready nginx | `phishguard/frontend/nginx.conf` | SPA fallback, `/api/*`→`backend:8000`, 120 s upstream timeouts, security headers, gzip, immutable asset caching |
| Compose stack | `phishguard/deploy/oci/docker-compose.yml` | mongo + backend + frontend + optional caddy(TLS) |
| TLS edge | `phishguard/deploy/oci/Caddyfile` | automatic Let's Encrypt, HTTP/3, HSTS |
| Env template | `phishguard/deploy/oci/.env.example` | placeholders only, no secrets |
| Model manifest | `phishguard/backend/MODEL_MANIFEST.json` (moved into build context in OCI09) | SHA-256 + size for 13 runtime artifacts + XLM-R download policy |
| Ops docs | `phishguard/deploy/oci/README.md` | provision/config/build/verify/operate/rollback |

## 2. Architecture decisions

- **Single-VM compose** (₹0): backend, mongo, frontend on one private bridge
  network; only `127.0.0.1:8080` (dev) or Caddy `80/443` (tls profile)
  published. Backend/mongo have **no host ports**.
- **MongoDB 8.0 container** with auth (`MONGO_INITDB_ROOT_*`) — preserves the
  existing Motor/MongoDB architecture; named volume `mongo-data`.
  Atlas remains an option via `MONGODB_URI` override.
- **Registry persistence**: `registry-data` volume at `/app/registry/models`
  — Docker seeds it from image content on first mount, so baked baseline
  models survive and admin-promoted versions persist across recreation.
- **HF cache**: `hf-cache` volume at `/data/hf-cache` (`HF_HOME`) — the
  ~2.2 GB XLM-R download happens **once ever**, not per restart/recreate.
  `HF_HUB_OFFLINE=1` can be set after first fetch to prevent uncontrolled
  re-downloads.
- **read_only rootfs** on backend + tmpfs `/tmp` (512m); all cache envs
  (`XDG_CACHE_HOME`, `MPLCONFIGDIR`) redirected to tmpfs so numba/matplotlib/
  HF never write to the image layer.
- **Hardening**: `cap_drop: ALL` + `no-new-privileges`, non-root users,
  per-service memory/CPU limits (backend 4 G/1.75 CPU, mongo 1 G,
  frontend+caddy 256 M each — total ~5.7 G ceiling, fits 12 GB A1 with OS
  headroom), `restart: unless-stopped`, `stop_grace_period: 90s` for
  in-flight scans, healthchecks on all services, `depends_on:
  service_healthy` ordering.
- **Bounded concurrency**: single uvicorn worker (model singletons are
  per-process; GIL-bound inference — documented in Dockerfile).
- **Egress**: bridge network allows outbound (required for URL scanning,
  feeds, HF). Host/metadata isolation is provided by OCI NSG rules +
  backend SSRF pinning; consider `internal: true` + explicit egress proxy
  later if stricter isolation is required (P2).

## 3. Model packaging & integrity

- All runtime models ship inside the backend image via `COPY . .`
  (verified paths: `ml/models/catboost_model.cbm`, `nlp/models/*` 255 MB
  DistilBERT, `vision_module/models/*.pth` 41 MB, `ensemble_module` +
  `registry/models/*`).
- `MODEL_MANIFEST.json` records SHA-256 + bytes for every artifact —
  generated from live files 2026-12-14. Verify pre-build with the snippet
  in `deploy/oci/README.md`.
- No retraining, no model substitution, no engine disabled.
- Redistribution: all base architectures permissive (Apache-2.0/MIT/BSD);
  `joeddav/xlm-roberta-large-xnli` fine-tune licence flagged for
  confirmation before any image publication (not publishing per milestone).

## 4. Acceptance tests — execution status

| Test | Status | Evidence / command |
|------|--------|--------------------|
| Clean Docker build from fresh checkout | **NOT RUN** — no Docker on audit host | `cd phishguard/deploy/oci && docker compose build` |
| Image size recorded | **ESTIMATED** ~3.5–5 GB backend (torch/transformers/scipy/opencv wheels), ~50 MB frontend, ~1 GB mongo | measure with `docker images` on host |
| All model files in image | Static-verified (paths exist, manifest hashed); in-image check pending | `docker run --rm phishguard-backend:oci03 ls -la /app/ml/models /app/nlp/models` |
| Actual model inference | **NOT RUN in container**; Windows baseline exists (NLP 0.7143 phishing sample, ensemble live scan) | `curl -X POST .../api/analyze-text/` inside stack |
| Frontend↔backend comms | Configured (nginx `/api` proxy → `backend:8000`); unverified | `curl http://127.0.0.1:8080/api/health/` |
| DB persistence survives recreation | Volume defined; unverified | `docker compose down && up`, check `mongo-data` |
| Restart recovery | `restart: unless-stopped` + healthchecks; unverified | `docker compose restart backend` |
| No secrets in image | `.dockerignore` excludes `.env*`; env injected at runtime via `env_file`; verify with `docker history`/` dive` on host | `docker run --rm img env` should show no secrets |
| Detection behavior compatible | No runtime source changed since OCI01 baseline | rerun fixture corpus on host |
| No engine silently disabled | All `*_READY` flags must be true in `/api/health/` | `curl /api/health/` |

## 5. Estimated resource footprint (for OCI01 benchmark cross-check)

- Backend idle RSS ~0.5–0.8 GB → ~1.5–2.5 GB with models resident;
  compose limit 4 G is adequate; XLM-R path adds ~2.5 GB if exercised —
  still within 4 G but tight with concurrent scans.
- Total compose ceiling ~5.7 GB < 12 GB A1. Disk: images ~5–6 GB +
  volumes (mongo ~1 GB, hf-cache ~2.5 GB after first multilingual scan,
  registry ~0.3 GB) ≪ 200 GB free-tier block storage.

## 6. Known gaps / risks carried forward

1. **No build/test executed** — first `docker compose build` on the VM is
   the real gate; watch for: pip resolution of lockfile on arm64 (expected
   clean per OCI02), `libzbar0` presence, non-root write attempts
   (read_only fs — if a module writes outside tmpfs/volumes it will fail;
   mitigation: `docker compose exec backend` debug or relax `read_only`).
2. Caddy TLS requires a real domain + open 80/443 in the OCI security list.
3. `SCREENSHOT_ENABLED=0` default preserved; enabling needs Chrome —
   unavailable on arm64 (OCI02 P2).
4. Frontend `npm ci` requires `package-lock.json` in sync — it is committed
   and was modified in working tree; build will use current lock.
5. Mongo `cap_add` set is the documented minimum for the official image;
   tune if the container fails to start.

## 7. Next milestone prerequisites

- Docker-capable host (the OCI VM) to execute §4 acceptance tests.
- OCI credentials for M1 provisioning.
- Domain name for TLS profile.
