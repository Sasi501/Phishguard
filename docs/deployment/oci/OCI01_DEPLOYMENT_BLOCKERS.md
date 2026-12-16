# OCI01 — Deployment Blockers & Readiness Audit

Date: 2026-12-14 · Mode: READ-ONLY — no source modified, nothing provisioned.
Companion docs: `OCI01_DEPLOYMENT_READINESS_AUDIT.md`,
`OCI01_MODEL_INVENTORY.md`, `OCI01_RESOURCE_BENCHMARK.md`.

Severity: **P0** = deployment blocker · **P1** = required before unrestricted
public beta · **P2** = post-deployment improvement.

---

## P0 — Deployment blockers

| # | Finding | Evidence | Required fix |
|---|---------|----------|--------------|
| P0-1 | **Backend Dockerfile is broken** — `CMD gunicorn detector.wsgi:application`, but `detector/` contains no `wsgi.py` | `backend/Dockerfile:7`; `ls backend/detector` | Repoint to `main:app` via uvicorn workers or gunicorn+uvicorn worker class |
| P0-2 | **No working container orchestration** — no docker-compose, no reverse proxy, no TLS config anywhere in repo | repo-wide search; only two standalone Dockerfiles | Author `deploy/oci/docker-compose.yml` + nginx/Caddy config |
| P0-3 | **Frontend cannot reach backend in prod** — all calls are relative `/api/*`; vite proxy is dev-only; frontend nginx image has no proxy config | `frontend/src/hooks/useAnalysis.ts:5`, `vite.config.ts`, `frontend/Dockerfile` | Add nginx `location /api/ → backend:8000` + SPA fallback |
| P0-4 | **CORS rejects the cloud frontend domain** — `allow_origin_regex` permits only localhost + `chrome-extension://` | `backend/main.py:113-119` | Add prod origin (env-driven, e.g. `CORS_ORIGINS`) — small source change, needs milestone approval |
| P0-5 | **No `.dockerignore`** — `COPY . .` would ship `venv/`, `venv_win/`, `nlp/results/` (767 MB checkpoints), tests, QA scripts into the image | no `.dockerignore` in repo; `du` measurements | Add `.dockerignore` before first build |
| P0-6 | **OCI access not yet available** — free-tier limits/A1 capacity in `ap-hyderabad-1` unverified; no tenancy credentials in session | M1 not started | User must provide OCI CLI config or run verification |

## P1 — Required before unrestricted public beta

| # | Finding | Evidence | Mitigation |
|---|---------|----------|------------|
| P1-1 | XLM-R large (`joeddav/xlm-roberta-large-xnli`, ~2.2 GB) downloads from HF hub at first multilingual scan — cold-start + egress + licence check needed | `nlp/nlp_service.py:47` | Pre-bake model into image or document cold-start; verify licence |
| P1-2 | Lockfile pins may lack aarch64 wheels / Python mismatch (lock generated on 3.13; Dockerfile is 3.11) | `requirements-lock.txt` vs `Dockerfile` | Test `pip install -r requirements-lock.txt` on `python:3.13-slim` arm64 early (M3 spike) |
| P1-3 | Single uvicorn worker + GIL-bound inference → scans serialize; warm NLP ~8 s Win → est. 15–35 s ARM; ensemble est. 15–30 s+ | benchmark doc | Keep 1 worker (memory), set client timeouts ≥90 s, tune `RATE_LIMIT_*`; consider warmup at deploy |
| P1-4 | `example.com` returned `ensemble_score 71.55% / "phishing"` on a benign URL — single-sample sanity concern | live curl, this audit | Re-verify with fixture corpus before beta; do NOT ship if systematic FP |
| P1-5 | Secrets strategy undefined for VM — `.env` currently holds Atlas URI etc.; need OCI Vault or 0600 env file; `APP_SECRET_KEY`, `ADMIN_API_KEY`, `GEMINI_API_KEY(S)` required | `.env.example`, `PRODUCTION.md` | Document in M2; never commit |
| P1-6 | MongoDB decision: existing `.env` points at Atlas (`*.mongodb.net`, currently unreachable/timing out); directive says preserve DB architecture — containerised Mongo on same VM is ₹0 but loses Atlas data | `db.py`, health output | Decide: Atlas free tier (M0, external dependency) vs in-VM mongo container (self-contained). Recommend in-VM for ₹0 certainty + backups to Object Storage |
| P1-7 | `pyzbar` needs `libzbar0` native package in image | `requirements.txt:49` | `apt-get install libzbar0` in Dockerfile (verify optional-fallback path) |
| P1-8 | Extension cloud mode requires HTTPS backend URL — self-signed cert won't satisfy `validateBackendUrl`? (it requires https scheme; cert validity checked by browser) → need real domain + trusted cert (Caddy/Let's Encrypt) | `extension/src/config.js:44` | Domain name required; otherwise extension stays on-device-ONNX/local mode |
| P1-9 | Android cleartext disabled in release — cloud backend must be HTTPS; base URL user-configurable (`SettingsStore`) | `network_security_config.xml`, `SettingsStore.kt` | Same domain/TLS requirement as P1-8 |
| P1-10 | `TRUSTED_HOSTS`, `CORS`, `RATE_LIMIT_*`, `SCREENSHOT_ENABLED=0` must be set for prod | `PRODUCTION.md` matrix | Encode in compose env template |

## P2 — Post-deployment improvements

| # | Finding |
|---|---------|
| P2-1 | `requirements.txt` unpinned ranges vs 162-pin lockfile — standardise on lockfile for builds |
| P2-2 | Duplicate `meta_learner.pkl` copies (ensemble_module + registry v2/v11) |
| P2-3 | Stray root artifacts (`ui.py`, `ui_dump.xml`, `prefs.xml`, `Source Code/` dir) — repo hygiene |
| P2-4 | `backend/venv` stale per PRODUCTION.md — remove/regenerate |
| P2-5 | HITL admin key is shared-secret model; per-user RBAC success paths remain NOT VERIFIED (review1 report) |
| P2-6 | Android physical-device acceptance still partial (QR camera, permission denial NOT VERIFIED) |
| P2-7 | Consider OCI Vault/Secrets for key rotation; backup Mongo to OCI Object Storage (free tier) |

## Verified strengths (no action needed)

- SSRFF hardening is real and integrated: `netsec/pinning.py` DNS-rebinding
  TOCTOU closed; `validate_url_for_fetch` enforced at every fetch hop;
  59/59 pinning tests + full suite 1318 passed (review1 evidence).
- Auth model documented & tested: deny-by-default admin, HMAC analyst
  tokens, sanitized 500s, persistence-backend honesty header.
- Degraded-mode honesty: health endpoint reports `degraded`/`unavailable`
  rather than faking readiness — aligns with "never report failed as SAFE".
- Extension enforces HTTPS for remote backends; Android blocks cleartext
  in release — secure defaults already present.
- `.env` git-ignored; `.env.example` has placeholders only.

## Shortest safe deployment path (recommended)

1. **M1** — Verify OCI free-tier A1 limits/capacity (needs user credentials).
2. **M2** — Single-VM docker-compose: `backend` (fixed Dockerfile +
   `.dockerignore` + lockfile install), `mongo` (pinned arm64 image,
   volume, no public port), `frontend` (nginx + `/api` proxy), `caddy` or
   nginx TLS on 443→80. All on private docker network; only 443 public.
3. Pre-bake DistilBERT; defer XLM-R (or prefetch at build).
4. Domain + Let's Encrypt via Caddy (simplest) — satisfies extension/Android.
5. Beta gate: re-run fixture corpus incl. benign-URL FP check (P1-4),
   verify `/api/health/` persistence= mongodb, load-test 5 concurrent scans.

## Verdict

**CONDITIONAL PASS for planning → FAIL as-is for deployment.**
The application code, engines, models and security posture are substantially
deployment-ready and well-documented; however zero working deployment
artifacts exist (broken Dockerfiles, no compose/proxy/TLS/.dockerignore),
CORS blocks the future domain, and OCI eligibility is unverified. No P0
requires redesign — all are config/packaging work plus one small env-driven
CORS change.
