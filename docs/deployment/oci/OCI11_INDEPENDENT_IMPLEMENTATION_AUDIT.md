# OCI11 — Independent Oracle Deployment Implementation Audit

Date: 2026-12-16 · Mode: READ-ONLY · Auditor: independent re-verification of
OCI01–OCI10 claims against the actual repository. No source modified, no
infrastructure provisioned. Prior reports were treated as claims, not facts.

**Verification environment:** Windows host, local uvicorn + live requests.
No Docker/WSL exists on this machine — every container/ARM64 claim below is
explicitly marked UNVERIFIED, consistent with prior milestones.

---

## P0 — Release blockers

### P0-1 · The production "NLP engine" is a 6-sample, 9-gradient-step toy model

**Evidence (verified this audit):**
- `phishguard/backend/nlp/data/phishing_nlp_dataset.csv` = **6 data rows**.
- `phishguard/backend/nlp/train_nlp.py:61` loads
  `distilbert-base-uncased` with `num_labels=2` → **random-init classification
  head**, then trains 3 epochs → `trainer_state.json` shows
  `global_step: 9`, `max_steps: 9`, `log_history: []`.
- `nlp/models/model.safetensors` SHA-256 =
  `b2b53d22…281ae` — **byte-identical** to
  `nlp/results/checkpoint-9/model.safetensors`. The deployed weights ARE the
  checkpoint-9 toy fine-tune.
- Live probe: benign "weather/park" text → `nlp_score 0.5248 suspicious`;
  phishing text → `0.7243 phishing`. A ~0.20 gap on trivially separable
  inputs indicates near-random discrimination — consistent with an
  untrained head.

**Impact:** every verdict, report, and demo that cites "NLP engine verified"
verified *that inference runs*, not that it detects anything. This is the
most plausible root cause of the unstable `example.com` score (71.55% in
OCI01 vs 2.65% today — see P1-5).

**Reproduction:** `sha256sum nlp/models/model.safetensors
nlp/results/checkpoint-9/model.safetensors` → identical; inspect
`trainer_state.json`; `wc -l nlp/data/phishing_nlp_dataset.csv` → 7 lines.

**Remediation:** retrain on a real labelled corpus before any beta claim;
until then label the NLP engine "experimental/low-confidence" in all client
UIs and reports. Do NOT ship `distilbert-base-uncased` stock weights either
(random head) — the HF fallback in `fetch_models.py` would fail manifest
verification anyway (see P2-3).

---

## P1 — Required before cloud deployment / public beta

### P1-1 · MongoDB container runs with NO authentication

`phishguard/deploy/oci/docker-compose.yml` mongo service (lines ~16–38)
sets `MONGO_INITDB_ROOT_*` but has **no `command: mongod --auth`**.
`MONGO_INITDB_*` only *creates* users; without `--auth`, mongod accepts
unauthenticated connections. The compose header comment "mongo (auth,
internal only)" is incorrect. The healthcheck `mongosh … db.adminCommand('ping')`
works precisely because auth is off.

**Impact:** any container/process reaching the `internal` bridge network
gets full unauthenticated DB read/write. Network isolation is the only
control — a single SSRR/container escape = full data compromise.

**Reproduction:** `docker compose exec mongo mongosh --eval 'db.runCommand({connectionStatus:1})'`
shows `authInfo.authenticatedUsers: []` and no auth required.

**Remediation:** add `command: ["mongod","--auth","--bind_ip_all"]` (verify
healthcheck then needs `-u/-p` credentials), keep mongo off all published
ports (already true), re-test backend connectivity.

### P1-2 · Rate limiter sees the proxy IP, not the client IP

`main.py` `rate_limiter` middleware uses `request.client.host`
(main.py:~190). The uvicorn CMD (`backend/Dockerfile:38`) has **no
`--proxy-headers` and no `--forwarded-allow-ips`**. nginx sets
`X-Forwarded-For` (nginx.conf:40) and Caddy sets it too, but uvicorn ignores
these headers by default → every external user appears as the frontend
container's docker-bridge IP.

**Impact:** the 60 req/min limit becomes a single **aggregate** bucket for
ALL users → trivial self-DoS (60 requests/minute total) and per-IP limiting
is meaningless. Also affects any IP-based logic.

**Reproduction:** send requests through nginx; backend logs/middleware see
one client IP.

**Remediation:** run uvicorn with `--proxy-headers --forwarded-allow-ips=<docker-net>`
(e.g. `172.16.0.0/12` or the compose subnet), or resolve client IP from
`X-Forwarded-For` only when the immediate peer is a trusted proxy.

### P1-3 · deploy.sh never starts Caddy — TLS path is dead

`deploy/oci/release/deploy.sh` runs `docker compose up -d --no-build
--remove-orphans backend frontend`. The `caddy` service has
`profiles: ["tls"]` (compose:117) → it is never started, `DOMAIN` is unused,
and no HTTPS endpoint exists after a pipeline deploy.

**Impact:** extension/Android require HTTPS for remote backends → the
automated deploy cannot produce a usable production endpoint.

**Remediation:** `export COMPOSE_PROFILES=${COMPOSE_PROFILES:-tls}` in
deploy.sh (or `docker compose --profile tls up -d …`), and verify
`verify_release.py` checks `https://$DOMAIN/api/health/` when TLS is on.

### P1-4 · Inference threads outlive cancelled requests — concurrency bound bypass

`bounded_scan_slot` (main.py:~195) releases the semaphore when the request
task is cancelled (client disconnect/timeout). `asyncio.to_thread` threads
**cannot be cancelled** — the inference keeps burning CPU/GIL after the
slot is freed. An abort storm (clients disconnecting during slow scans)
lets unbounded inference threads accumulate → the `SCAN_MAX_CONCURRENT=4`
resource bound is not actually enforced under cancellation.

**Reproduction:** fire N slow `/api/analyze-text/` requests, disconnect
each mid-inference, repeat — thread count exceeds 4 while semaphore shows
idle slots.

**Remediation:** track in-flight `to_thread` completions (e.g. a counter
decremented in `finally` inside the thread, or wrap inference so the
semaphore is held until the thread finishes — move acquisition inside the
worker or use a bounded `ThreadPoolExecutor` whose queue length IS the
bound). At minimum document the bound as best-effort.

### P1-5 · `example.com` score instability — UNRESOLVED discrepancy

OCI01 recorded `example.com` → **71.55% phishing**; today's live re-test via
`POST /api/analyze-ensemble/ -F url=https://example.com` → **2.65% safe,
status complete** (took 22.4 s). Same endpoint family, same URL, opposite
verdicts. Candidate causes: different endpoint used in OCI01 (`/api/scan/`
vs `/api/analyze-ensemble/`), fetched-page-content variance, domain-cache
state, or ensemble input nondeterminism. **Not root-caused.**

**Reproduction:** repeat the ensemble call; compare `/api/scan/` output for
the same URL; diff the per-engine subscores in the response JSON.

**Remediation:** pin a fixture (URL + expected score band) in CI; investigate
which engine subscores flipped. Combined with P0-1, treat all current
score-level claims as unvalidated.

### P1-6 · CI pipeline will go red on first run — environment-dependent tests

`ci.yml` runs the full pytest suite with no MongoDB and no `.env` (gitignored,
absent in CI checkout). Tests like
`test_m24_auth_hardening.py::test_hitl_submit_with_analyst_token` require a
reachable Mongo (failed locally with `ServerSelectionTimeoutError` against
Atlas). In CI these fail → the deploy gate (which requires all checks green)
can never pass.

**Remediation:** add a `mongo:8.0` service container to the backend-tests
job with `MONGODB_URI` pointing at it, or mark Atlas-dependent tests to skip
when `MONGODB_URI` is unset. First CI run will reveal the full set.

### P1-7 · Model artifact not yet published — image builds fail closed (known, restated)

`backend/nlp/models/` is gitignored; `fetch_models.py` correctly refuses to
build without `MODELS_ARTIFACT_URL`/`_SHA256` secrets or a passing HF
fallback — and the HF fallback **cannot** pass manifest verification because
the deployed weights are the fine-tuned checkpoint (P0-1), not stock
`distilbert-base-uncased`. Until `package_models.sh` output is published and
the secrets set, `images.yml` fails at the Docker `RUN python fetch_models.py`
step. This is safe (fail-closed) but means zero deployable images exist.

---

## P2 — Improvements / hygiene

| # | Finding | Evidence | Remediation |
|---|---------|----------|-------------|
| P2-1 | `fetch_models.py` tarfile extraction does not sanitize `member.name` — `../` entries could write outside `BACKEND_DIR`. Mitigated by SHA-256-pinned artifact, but defense-in-depth absent. | fetch_models.py ~line 95 | Reject members whose normalized path escapes the target root. |
| P2-2 | HF fallback in `fetch_models.py` is effectively dead code: stock `distilbert-base-uncased` ≠ fine-tuned weights → always fails manifest verify → build fails. Misleading; also a random-head model would be wrong anyway. | fetch_models.py `hf_fallback()` | Remove or gate behind explicit `ALLOW_HF_FALLBACK=1` + warning. |
| P2-3 | `requirements-arm64.lock.txt` does **not exist** — claimed in working notes; OCI02 report itself correctly references `requirements-lock.txt` (the tracked file the Dockerfile uses). Documentation discrepancy only. | `ls requirements*` | None needed; Dockerfile is correct. Note for tracker accuracy. |
| P2-4 | `SCAN_CACHE_*` env vars (OCI10) absent from `deploy/oci/.env.example` — defaults work via `env_file`, but operators can't discover them. | .env.example | Add the three vars with comments. |
| P2-5 | Scan cache worst case ~512 × (result+SHAP) ≈ tens–100 MB — unbudgeted in the 4 GB backend limit; acceptable but unmeasured. | main.py `_scan_cache_set` | Measure RSS with cache warm; consider byte-budget eviction. |
| P2-6 | `mongo:8.0` and `caddy:2-alpine` are mutable tags — no digest pinning (backend/frontend are digest-pinned via pipeline). Supply-chain gap. | compose:17,114 | Pin `mongo@sha256:…`, `caddy@sha256:…` after first pull. |
| P2-7 | `pre_deploy_backup.sh` writes to `/opt/phishguard-backups` — deploy user may lack write permission → backup fails → deploy aborts (safe but blocking). | release/pre_deploy_backup.sh | Document sudoers or default to `$HOME/phishguard-backups`. |
| P2-8 | Stray untracked files: `extid.py`, `make_sheets.py` (backend), `ui.py`, `prefs.xml`, `ui_dump.xml` (repo root), `phishguard-extension.zip`, `phishguard-extension-v2.0.0.zip` binaries in `reports/`. Not imported anywhere (verified) — hygiene/repo-bloat only. | git status | Delete or gitignore before commit. |
| P2-9 | **Nothing is committed.** 48 modified + ~60 untracked files mix OCI changes with unrelated M67–M79 UI/Android work — no clean rollback point, and CI/deploy cannot run until committed+pushed. | git status | Commit OCI deliverables separately from UI milestone work. |
| P2-10 | Extension `REQUEST_TIMEOUT_MS = 45000` (extension/src/config.js:13) vs measured cold NLP 40.5–55.6 s → cold first scans time out client-side. Fails honestly (not SAFE) but poor UX. | config.js:13 | Warm-up post-deploy + consider raising to 90 s or retry-once. |
| P2-11 | `transformers_version: 5.15.0` in model config vs lock `transformers==5.17.0` — loads fine, but version drift unverified on ARM64. | nlp/models/config.json | Include in on-VM verification checklist. |
| P2-12 | OCI Always Free A1 is now **2 OCPU/12 GB** (halved June 2026, confirmed via Oracle docs/community) — target config still compliant; "out of host capacity" is a known recurring blocker. Compose limits (~5.7 GB) fit. | web verification | Re-check limits at provisioning time; have AD fallback ready. |
| P2-13 | `catboost_info/` writes at inference time may hit the read-only rootfs (compose `read_only: true`) — CatBoost typically warns rather than fails, but unverified without a container run. | compose backend `read_only` | Test on VM; add tmpfs for `/app/catboost_info` if needed. |
| P2-14 | `verify_release.py --strict-persistence` requires mongodb — correct for prod; dev deploys must omit the flag (documented only in script docstring). | release/verify_release.py | Add to deploy docs per-environment. |

## Verified CORRECT (claims that held up)

- **mongo:8.0 has linux/arm64v8** manifests (docker-library official-images).
- **Lockfile completeness**: all runtime deps present incl. opencv-headless,
  pymupdf, pyzbar, rapidocr, selenium; 161 pins; no imports of
  `.dockerignore`-excluded dirs (`tests/`, `qa_*`, `scripts/`).
- **`.dockerignore`** correctly excludes venvs, `.env`, `nlp/results`,
  `eval_data`; `fetch_models.py` + `MODEL_MANIFEST.json` ARE included in the
  image context.
- **CORS** env-allowlist implementation correct (main.py:116–127);
  `CORS_ORIGINS` reaches the container via `env_file`.
- **Semaphores** bound 15 heavy endpoints; cache returns deep copies;
  `cache_hit` flag additive; URL/ensemble correctly NOT cached.
- **`asyncio.to_thread`** usage correct (kwargs preserved for
  `analyze_visual_intelligence`); health stays ~0.2–0.5 s during inference.
- **Rate-limit sweep** correct; only provably-stale IPs removed.
- **nginx** `/api` proxy, timeouts, SPA fallback, security headers correct;
  **Caddyfile** TLS + timeouts correct; **CF Pages function** sane.
- **Workflows**: YAML valid; gate polling logic sound; secrets never echoed;
  no OCI API credentials anywhere → paid-resource creation structurally
  impossible; rollback env-var precedence fixed correctly.
- **OCI free-tier**: A1 2 OCPU/12 GB still Always-Free eligible (post-June-2026
  reduction); block storage 50 GB boot volume within free allowance.

## Discrepancies vs prior milestone reports

1. **OCI02/summary**: `requirements-arm64.lock.txt` "created" — file does not
   exist (P2-3). Dockerfile uses `requirements-lock.txt`; harmless but the
   record is wrong.
2. **OCI01**: `example.com` 71.55% phishing — does not reproduce (2.65% today);
   root cause unidentified (P1-5), likely compounded by P0-1.
3. **OCI03/06**: "NLP engine verified" — inference verified, model quality
   never validated (P0-1).
4. **OCI04**: "mongo (auth)" in compose comments — auth not actually enabled
   (P1-1); OCI04 audited code-level authz, not the compose mongo service.
5. **OCI10**: "rate limiter memory bound" — true, but the limiter itself is
   blind behind the proxy (P1-2), so the bound protects a bucket that isn't
   per-user anyway.
6. **OCI09**: deploy path incomplete — caddy/TLS never deployed (P1-3);
   CI will fail environmentally (P1-6); model artifact unpublished (P1-7).

## Verdict

**NOT READY — and further from ready than OCI08 indicated.** The architecture
and packaging work is largely sound, but the audit surfaced one P0 (toy NLP
model undermining detection-quality claims) and seven P1s, several of which
are cheap fixes (mongo `--auth`, proxy headers, caddy profile, CI mongo
service) and two of which are structural (cancellation-safe concurrency,
model artifact + retraining). No Docker or ARM64 execution has ever occurred;
that remains the gating unknown for OCI05–OCI10 acceptance.
