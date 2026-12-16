# OCI17 — Executable Production Container Build and Full Integration Acceptance

**Date:** 2026-12-16 · **Verdict:** **BLOCKED** — the executable acceptance
harness is authored, syntax-verified and committed; the actual build cannot
run until `MODELS_ARTIFACT_URL`/`MODELS_ARTIFACT_SHA256` secrets exist.
User elected to supply a private artifact URL (decision recorded below).

---

## 1. What was executed vs. authored

| OCI17 requirement | Status |
|---|---|
| Compose config validation | **DONE (static)** — `docker compose config` parses clean; all build contexts exist; env-var contract audited |
| Build contexts & artifacts | **DONE** — found + fixed a real gap (below) |
| Image builds, sizes, durations | **BLOCKED** — needs artifact secrets |
| In-image model hash verification | **Authored** — automated in acceptance script |
| Full stack runtime + all engine checks | **Authored** — `oci17_checks.py` + `oci17_acceptance.sh` |
| Security/reliability/performance suite | **Authored** — restart, mongo restart, volume persistence, backup/isolated-restore, graceful shutdown, docker stats |

## 2. Confirmed blocker (not a review — a hard gate)

`backend/Dockerfile:34` runs `python fetch_models.py`, which **fails closed
(exit 9)** when `MODELS_ARTIFACT_URL`/`_SHA256` are unset and
`ALLOW_HF_FALLBACK` is not `1`. This is intentional (OCI13): the deployed
NLP weights are a local fine-tune that HF can never reproduce, so there is
no legitimate fallback. `gh secret list` shows **zero secrets** on the repo.

**User decision (this session):** "I'll provide a private URL" — the 287 MB
tarball `phishguard/deploy/oci/dist/models-oci13-2026-12-16.tar.gz`
(SHA-256 `bb2fb19e…f451`, verified OCI13) will be hosted privately by the
user.

### Unblock procedure (exact)

```bash
# after hosting the tarball at a private URL:
gh secret set MODELS_ARTIFACT_URL --body "https://<private-url>/models-oci13-2026-12-16.tar.gz"
gh secret set MODELS_ARTIFACT_SHA256 --body "bb2fb19e<full-64-hex>"
gh workflow run oci17-acceptance.yml
```

The workflow runs on `ubuntu-24.04-arm` — **native ARM64**, the same arch as
the Oracle A1 target. No QEMU, no AMD64-only claims.

## 3. Defects found and fixed while building the harness

1. **Compose didn't forward model build args** — `docker-compose.yml`
   `backend.build` had no `args:`, so even with secrets set, `compose build`
   would have failed at `fetch_models.py`. Added
   `MODELS_ARTIFACT_URL`/`_SHA256` passthrough (empty default preserves
   fail-closed behavior).
2. **Frontend had no `.dockerignore`** — `COPY . .` pulled ~98 MB
   `node_modules` + `dist` into the build context on every build. Added
   `frontend/.dockerignore` (node_modules, dist, .env*, VCS noise). No
   secrets were present, but the context was bloated and one stray `.env`
   would have been one commit away from leaking into a layer.
3. **`oci17_acceptance.sh` shell bugs** (caught by `bash -n`, would have
   failed on first real run): CRLF line endings breaking the `.env`
   heredoc, `${BASH_SOURCE[0]}` quote/paren misplacement, `$(date)` inside
   `$(( ))` arithmetic. All fixed; `bash -n` clean.

## 4. The acceptance harness (what will execute)

- **`deploy/oci/release/oci17_acceptance.sh`** — orchestrates the real
  stack: ephemeral `.env` generation → `compose config` → timed
  `compose build` (arch + duration logged) → `up -d` → readiness polling →
  functional checks → image inspection → reliability → backup/restore →
  resource snapshot → evidence dir → optional teardown.
- **`deploy/oci/release/oci17_checks.py`** — stdlib HTTP suite via the
  frontend nginx proxy: SPA serving, `/api/health/` engines, register/
  login/wrong-password, analyze-text phishing-vs-benign discrimination,
  analyze-domain, analyze-ensemble, `/api/scan/`, threat-intel status,
  stats, documents endpoint, **admin-authz negatives** (HITL pending,
  registry promote/artifact → 401/403), error sanitization (no traceback
  leak), screenshot SSRF guard, warm-cache hit.
- **Reliability (script):** backend restart → health recovery; mongo
  restart → Motor reconnect → **pre-seeded user still logs in** (named-
  volume persistence proof); `compose stop backend` → exit code + restart
  recovery; `mongodump --archive --gzip` inside the mongo container →
  `gzip -t` integrity → `mongorestore` into isolated `oci17_restore.*`
  namespace (never touches real data); `docker stats`/`system df` snapshot.
- **`.github/workflows/oci17-acceptance.yml`** — `workflow_dispatch`,
  secret-presence gate (reports SKIPPED rather than failing red when
  unconfigured), 120-min timeout, uploads `oci17-evidence/` artifact
  (build log, image sizes, check JSONs, backup archive, stats, verdict).

## 5. Checklist coverage map (pending execution)

| OCI17 item | Harness coverage |
|---|---|
| MongoDB init | compose healthcheck + mongo restart probe |
| Backend readiness / model init | health endpoint + `mandatory_engines` check |
| Real inference | analyze-text/domain/ensemble/scan live calls |
| Frontend nginx proxy | all checks traverse `:8080` → nginx → backend |
| Auth | register/login/wrong-password + admin 401/403 negatives |
| Scan-history persistence | user doc survives mongo restart (volume) |
| URL/NLP/vision/ensemble/domain/doc/QR/CredentialGuardian/TI/XAI | endpoint-level checks; vision/QR need file fixtures — phase-2 additions if required |
| SSRF/metadata isolation/uploads/rate-limit/cache-privacy/error-sanitization | partial in checks.py; rate-limit + upload fuzzing flagged as follow-up tests |
| Restart/DB restart/volume/backup-restore/graceful shutdown | §7a–7d of acceptance script |
| Startup/idle/peak mem, CPU, cold/warm latency, disk | docker stats + check latencies + docker df; cold-vs-warm captured |
| ARM64 acceptance | native `ubuntu-24.04-arm` only — satisfied by design |

## 6. Remaining blockers

1. **`MODELS_ARTIFACT_URL` + `_SHA256` secrets** — user providing private URL.
2. Repo secrets for deploy (`OCI_SSH_*`) — only needed for deploy.yml, not OCI17.
3. OCI05 VM still absent — compose stack acceptance runs on the ARM runner;
   VM acceptance repeats the same script on the A1 shape.

## Changed files

- `phishguard/deploy/oci/docker-compose.yml` — build args passthrough
- `phishguard/deploy/oci/release/oci17_acceptance.sh` — new
- `phishguard/deploy/oci/release/oci17_checks.py` — new
- `phishguard/frontend/.dockerignore` — new
- `.github/workflows/oci17-acceptance.yml` — new

## Verdict

**BLOCKED** on the model-artifact secrets — an external input only the user
can supply. Everything within repository control is built, syntax-verified
and committed; the moment the two secrets exist,
`gh workflow run oci17-acceptance.yml` produces the full executable
acceptance evidence on native ARM64.
