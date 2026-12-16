# OCI09 — Automated CI/CD, Release Management and Rollback

Date: 2026-12-14 · Scope: GitHub Actions pipeline for PhishGuard → Oracle Cloud
Status: **AUTHORED + STATICALLY VERIFIED — first live run pending infra/secrets**

## What was delivered

### Workflows (`.github/workflows/`)

| File | Purpose |
|------|---------|
| `ci.yml` (rewritten) | Backend pytest on **Python 3.13** + locked deps, frontend lint/tests/build, extension `node --test`, gitleaks secret scan, model-manifest integrity check. Replaces the old workflow that ran Python 3.10 with `\|\| true` (could never fail). |
| `images.yml` | Multi-arch image builds → GHCR. Separate matrix jobs on `ubuntu-latest` (amd64) and `ubuntu-24.04-arm` (**native ARM64**, no QEMU). Per-arch digest artifacts → manifest-list merge → deployable `name@sha256:` refs in step summary. Trivy CRITICAL/HIGH gate (`ignore-unfixed`). **Smoke job actually runs the backend image** and asserts all 5 mandatory engines ready + a real NLP inference call. |
| `deploy.yml` | Push to `develop`→`dev`, `main`/`v*`→`prod`. Gate job polls check-runs until mandatory CI is green (45 min cap), waits for images (60 min cap). SSH deploy: checkout commit → `pre_deploy_backup.sh` → `deploy.sh` → `verify_release.py --strict-persistence` → record last-known-good. Auto-rollback on failure. Slack notify on failure. `environment:` gives approval gates + deployment history. |
| `rollback.yml` | Manual dispatch, prod approval, restores last-known-good or explicit image refs. |

### On-VM release scripts (`phishguard/deploy/oci/release/`)

- `pre_deploy_backup.sh` — timestamped `mongodump --archive --gzip`, gzip
  integrity test, size sanity check, rotation (keep 14). Aborts deploy on bad backup.
- `deploy.sh` — digest-pinned `docker compose pull` + `up -d --no-build`,
  6-min health gate inside the backend container.
- `verify_release.py` — stdlib verifier: health ok, `api_contract_version`,
  all mandatory engines ready, `persistence=mongodb` (strict mode), frontend
  serving, running container image refs match expected. Exit-code contract.
- `rollback.sh` — restores last-known-good env or explicit refs, health-gated.
- `package_models.sh` — builds the versioned model-artifact tarball + sha256
  for the `MODELS_ARTIFACT_URL` build path.

### Source/config changes required by the pipeline

- `backend/fetch_models.py` (new) — **closes a real packaging gap**: `nlp/models/`
  (257 MB DistilBERT) is gitignored, so CI checkouts could not produce a
  complete image. Now: verify existing → download versioned artifact
  (tarball sha256 + per-file manifest sha256) → pinned-HF fallback
  (`distilbert/distilbert-base-uncased@12040acc`). **Fails closed** on any
  hash mismatch — no silent model substitution.
- `backend/Dockerfile` — `ARG/ENV MODELS_ARTIFACT_*` + `RUN python fetch_models.py`
  before non-root user. Models now baked into every image.
- `backend/MODEL_MANIFEST.json` — **moved** from `deploy/oci/` into the backend
  build context (manifest was unreachable inside the image build). README +
  OCI03 report updated.
- `deploy/oci/docker-compose.yml` — `BACKEND_IMAGE`/`FRONTEND_IMAGE` env
  overrides so deploys use registry refs while local builds still work.

## Requirements coverage

| Requirement | Implementation | Status |
|---|---|---|
| Dev/prod branches | `develop`→dev env, `main`/`v*`→prod env | Authored; `develop` branch not yet created (only `main` exists) |
| Automated regression | ci.yml: pytest suite, frontend tests, ext tests | Authored; first run pending |
| ARM64 image builds | Native `ubuntu-24.04-arm` runner matrix | Authored; runner availability for public repos = free tier |
| Versioned model artifacts | `package_models.sh` tarball + sha256 + manifest | Script ready; **artifact must be published once** (see below) |
| Container vuln scanning | Trivy CRITICAL/HIGH, `ignore-unfixed`, exit 1 | Authored |
| Secret scanning | gitleaks-action on every push/PR | Authored |
| Image integrity | Per-arch digests → manifest list → `@sha256:` deploy refs; in-image manifest verification | Authored |
| Controlled prod approval | GitHub `environment: prod` required reviewers | **Must be configured in repo settings** |
| Protected credentials | SSH key/known_hosts as secrets, `BatchMode`, key validated not echoed; no OCI API keys anywhere → pipeline cannot create paid resources | Authored |
| Pre-deploy DB backup | `pre_deploy_backup.sh` before every deploy; aborts on failure | Authored |
| Health/model readiness | `deploy.sh` health gate + `verify_release.py` engine checks | Authored |
| Graceful replacement | compose `stop_grace_period: 90s`, health-gated `depends_on`, `--no-build` | Authored |
| Tested rollback | `rollback.sh` + auto-rollback on verify failure + manual workflow | Authored; **untested until first deploy** |
| Deployment logs/history | GH `environment` deployment records + step summaries + versioned GHCR tags | Authored |
| Failure notifications | Auto-rollback + optional `SLACK_WEBHOOK_URL` | Authored (Slack optional) |
| No paid resources | No OCI credentials in workflows; SSH-only to existing VM; document guardrail | By design |

## Verification evidence (this session)

- All 4 workflow YAMLs parse cleanly; all shell scripts pass `bash -n`;
  `verify_release.py`/`fetch_models.py` pass `py_compile`.
- `fetch_models.py` executed locally: **all backend model artifacts present
  and SHA-256 verified** against the manifest.
- Image-build path traced end-to-end: checkout → `COPY . .` →
  `fetch_models.py` → manifest verification → non-root runtime.

## Blockers / required one-time setup

1. **Model artifact publication (REQUIRED before first green image build).**
   `nlp/models` is gitignored. Either:
   - run `deploy/oci/release/package_models.sh` → upload tarball+sha256 to a
     release/OCI bucket → set repo secrets `MODELS_ARTIFACT_URL` +
     `MODELS_ARTIFACT_SHA256`; **or**
   - rely on pinned-HF fallback — only correct if local `nlp/models` is stock
     `distilbert-base-uncased` weights. If it was fine-tuned, the manifest
     check will (correctly) fail the build → artifact path is mandatory.
   *Action for user: confirm whether nlp/models is fine-tuned; publish artifact.*
2. **GitHub secrets**: `OCI_SSH_HOST`, `OCI_SSH_USER`, `OCI_SSH_PRIVATE_KEY`,
   `OCI_SSH_KNOWN_HOSTS`; repo/environment `prod` required reviewers;
   vars `OCI_DEPLOY_PATH` (default `/opt/phishguard`).
3. **VM prep**: repo checkout at `OCI_DEPLOY_PATH` with `origin` → GitHub,
   `/opt/phishguard-backups/` writable, passwordless sudo for deploy user.
4. **`develop` branch** does not exist yet — create when dev deploys are wanted.
5. **GHCR package visibility**: packages pushed via `GITHUB_TOKEN` may default
   to private — the OCI VM's docker login (deploy docs) must be configured, or
   packages linked to the public repo.
6. **Untested live**: no workflow has executed (requires push + secrets + VM).
   First `develop` push is the real test — expect iteration on runner labels,
   Trivy findings, and HF-fallback hash behavior.

## Known limitations

- Trivy `exit-code: 1` may block releases on base-image CVEs — tune severity
  or `.trivyignore` after first scan results.
- No cosign/keyless signing — digest pinning + registry tags provide integrity;
  add `sigstore/cosign-installer` + `id-token: write` later if required.
- Deploy waits are poll-based (45/60 min caps) — acceptable for low-frequency
  releases; consider `workflow_run` triggers later.
- `ubuntu-24.04-arm` runner label should be confirmed on first run (public
  preview for arm64 hosted runners).

## Verdict: **CONDITIONAL PASS** — pipeline complete and statically verified;
first live execution gated on model-artifact publication + secrets + VM.
