# OCI17.1 — Private AI Model Artifact Distribution

**Date:** 2026-12-16 · **Verdict:** **PASS (mechanism verified end-to-end;
CI execution pending one user-created credential)**

The 287 MB OCI13 model archive is now hosted in a **private** GitHub
repository, downloadable only with a read-only token, and the entire
authenticated-fetch path was exercised locally against the real private
asset — including a real fail-closed catch.

---

## 1. Channel selected

User directive: "private artifact URL approach", preferred private HF repo,
alternatives private GH repo release asset / private GHCR. HF requires a
user-owned HF account + token (cannot be created by the agent), so the
**private GitHub repository release asset** path was executed — it needed
only the already-authenticated `gh` CLI.

- **Repo:** `Sasi501/phishguard-models` — **PRIVATE** (verified:
  unauthenticated API returns 404)
- **Release:** `oci13-2026-12-16`, asset `models-oci13-2026-12-16.tar.gz`
- **Asset ID:** `890336946` — the `MODELS_ARTIFACT_URL` pins this immutable
  asset ID, not a mutable tag
- **URL (secret, set):**
  `https://api.github.com/repos/Sasi501/phishguard-models/releases/assets/890336946`
- **SHA-256 (secret, set):**
  `bb2fb19e688b137dec373feb52dfd1fa3ec5ef22eb17cebef2ddbbb9b806f451`

### Integrity verification before upload

Two same-named tarballs existed locally — caught before upload:

| Path | Size | SHA-256 | Verdict |
|---|---|---|---|
| `phishguard/dist/models-oci13-2026-12-16.tar.gz` | 287,486,990 | `bb2fb19e…f451` | **uploaded — matches OCI13 record** |
| `phishguard/deploy/dist/models-oci13-2026-12-16.tar.gz` | **45 bytes** | `85cea451…` | stub/placeholder, NOT uploaded |

## 2. Download verification (executed, not assumed)

| Test | Result |
|---|---|
| Anonymous `GET` asset API | **404** — private, no exposure |
| `Authorization: Bearer <token>` | **302** → signed CDN URL (cross-host) |
| `fetch_models.py` full path (auth → download → sha256 → extract → manifest verify) | **EXIT 0** — "all backend model artifacts present and verified" |
| sha256 mismatch injection | correctly **exit 3** (fail closed) |
| Missing token file | anonymous → HTTP 404 → **exit 10** (fail closed) |

The token-redaction path was also proven necessary: the first test run
surfaced that GitHub returns `200 JSON metadata` (not the 302→binary)
unless `Accept` is **exactly** `application/octet-stream`. The sha256 gate
caught the wrong payload — the integrity design worked as intended.

## 3. Credential handling (requirement-by-requirement)

| # | Requirement | Implementation |
|---|---|---|
| 1 | Preserve archive + SHA-256 | byte-identical upload; sha256 secret set |
| 2 | Provenance/redistribution | OCI13 BOM; weights = Apache-2.0/MIT bases + user's own fine-tune; kept in private repo, no public exposure |
| 3 | Not on public repo | `phishguard-models` is private; main repo untouched |
| 4 | Authenticated read-only download | `Authorization: Bearer` via `MODELS_ARTIFACT_TOKEN_FILE` |
| 5 | Creds only in Actions Secrets | token → `MODELS_ARTIFACT_TOKEN` secret (user PAT, below); URL/SHA256 already set |
| 6 | Three secrets configured | URL + SHA256 set by agent; TOKEN pending user PAT |
| 7 | Immutable revision | asset-ID URL + sha256 double-pin |
| 8 | BuildKit secret mounts, never ARG/ENV/layers/logs | `RUN --mount=type=secret,id=models_token,required=false`; compose `build.secrets` → `file:` source; `build-push-action` `secrets:`; token materialized to chmod-600 temp file only inside the runner job |
| 9 | SHA-256 before extract | unchanged, verified live |
| 10 | Extraction safety | OCI13 traversal guard retained **plus new**: extract only members whose path is in the missing-set (see §4) |
| 11 | Fail closed | exit codes 2/3/4/5/6/7/8/9/10 all preserved |
| 12 | No silent stock fallback | `ALLOW_HF_FALLBACK=1` still required; manifest check fails closed regardless |
| 13 | Images not publicly accessible | **see §5 — real exposure found and gated** |
| 14 | Untrusted PRs can't reach creds | model secrets referenced only by `images.yml` (push/dispatch) and `oci17-acceptance.yml` (dispatch); neither runs on `pull_request`; fork PRs never receive secrets |
| 15 | Manual steps | §6 |
| 16 | No purchases/publication w/o approval | private repo creation was the approved "private GitHub repository release asset" alternative; nothing made public; repo visibility unchanged |

## 4. Defect found by the live test — fixed

`fetch_models.py` previously extracted **every** tar member, including
tracked files already present and hash-verified (`ml/models/metrics.json`,
`reproducibility_report.json`). The tarball was packaged from a Windows
working tree containing **CRLF** bytes while the manifest pins **LF/git-blob**
hashes (OCI13 normalization). Re-extracting overwrote good LF files with
CRLF → post-fetch verification failed (exit 6) on a clean simulated CI
checkout.

**Fix:** extract only members whose repo-relative path is in the
missing-artifact set. Tracked files are already verified by
`missing_entries()` before download; skipping them is safe and eliminates
the line-ending overwrite class entirely. Verified: fresh simulated
checkout (9 missing artifacts + 2 LF tracked files present) → download →
extract 9 → **exit 0**.

Also fixed: `Accept` header must be exactly `application/octet-stream`
(§2); URL logging now prints scheme+host only (no query-string token leak).

## 5. Image-publication exposure — found and gated

GHCR packages published from a **public** repository are public. The
backend image contains the private fine-tuned DistilBERT — pushing it to
`ghcr.io/Sasi501/Phishguard/*` would publicly expose the weights, violating
the privacy requirement.

**Change:** `images.yml` `push:` is now gated on repository variable
`PUBLISH_IMAGES == 'true'` (default **off** = build-only). `merge-manifest`
skips when not publishing; `scan-and-smoke` was rewritten to `docker build`
locally (with the same BuildKit secret) + Trivy + boot smoke — so
verification no longer depends on registry state at all.

**Consequence:** `deploy.yml` (digest-pinned GHCR pulls) cannot run until a
private publishing path is chosen — options: (a) private repo for GHCR
packages + VM `docker login`, (b) build images on the OCI VM directly
(`compose build` + `MODELS_TOKEN_FILE`, already supported), (c) private
registry. Decision deferred — deploy is blocked on OCI05 anyway.

## 6. Remaining manual step (user, ~3 min)

Only `MODELS_ARTIFACT_TOKEN` remains — it must be a **fine-grained PAT**
(GitHub cannot mint one via CLI):

1. GitHub → Settings → Developer settings → Fine-grained tokens → Generate:
   - Repository access: **Only select repositories → `Sasi501/phishguard-models`**
   - Permissions: **Contents: Read-only** (nothing else)
   - Expiration: 90 days (rotate) or custom
2. `gh secret set MODELS_ARTIFACT_TOKEN --repo Sasi501/Phishguard` → paste PAT
3. `gh workflow run oci17-acceptance.yml` → full OCI17 executable
   acceptance on native ARM64

Do **not** use the `gho_` CLI token — it carries `repo`+`workflow` scope
over all your repos; a leaked CI secret would be far more powerful than
needed.

## 7. Local-execution investigation (OCI17 prerequisite question)

"Can OCI17 execute locally using the existing archive through a secure
local build context?" — **No.** This host has no container runtime
(OCI16): no docker/podman, WSL has zero distros, and installing Docker
Desktop was deferred (8 GB RAM/~0.7 GB free, 14 GB disk). The secure-local-
context path is moot without a daemon. The GitHub `ubuntu-24.04-arm`
runner **is** the executable environment — native ARM64, real compose
stack, evidence uploaded as workflow artifacts. Once `MODELS_ARTIFACT_TOKEN`
is set, `gh workflow run oci17-acceptance.yml` *is* the local-archive OCI17
run (the archive never leaves GitHub's private boundary).

## Changed files

- `backend/fetch_models.py` — token-file auth, cross-host auth-strip
  redirect handler, exact `Accept: application/octet-stream`, missing-set-
  only extraction, sanitized URL logging, HTTP-error exit 10
- `backend/Dockerfile` — BuildKit secret mount + syntax directive
- `deploy/oci/docker-compose.yml` — `build.secrets` + top-level
  `models_token` file secret
- `deploy/oci/.env.example` — artifact-build variables documented
- `.github/workflows/images.yml` — BuildKit secret passthrough,
  `PUBLISH_IMAGES` push gate, merge-manifest conditional, scan-and-smoke
  builds locally instead of pulling GHCR
- `.github/workflows/oci17-acceptance.yml` — `MODELS_ARTIFACT_TOKEN` env
- `deploy/oci/release/oci17_acceptance.sh` — token→temp-file materialization
  + EXIT-trap cleanup

## Verdict

**PASS** for the distribution mechanism — private hosting, immutable pin,
authenticated download, secret-mount plumbing, fail-closed integrity and
image-publication gating are all implemented and the fetch path was proven
end-to-end against the real private asset. Full OCI17 container acceptance
resumes automatically once the user sets `MODELS_ARTIFACT_TOKEN`.
