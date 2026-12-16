# OCI16 — Local Docker Environment Recovery and Build Infrastructure

**Date:** 2026-12-16 · **Verdict:** **CONDITIONAL PASS** — no local container
runtime exists or was installed; the executable verification environment is
GitHub Actions (native ARM64 + amd64 runners), now codified as a permanent CI
job. Local Docker Desktop remains an optional, disk-constrained path.

---

## 1. Environment inspection (this host)

| Resource | Finding |
|---|---|
| OS | Windows 11 Home SL, build 26300, x64 |
| CPU | Intel i3-1215U — x86_64, 6C/8T. **No ARM silicon** |
| RAM | 8 GB total, ~739 MB free at inspection — critically low |
| Disk | C: ~14 GB free (94% used) |
| Virtualization | Hypervisor present (VBS running) → WSL2-capable |
| WSL | Installed (v2 default), **zero distros** |
| Containers | `docker`, `podman`, `rancher` — none on PATH or in Program Files |
| Tooling | `gh` CLI authenticated (repo + workflow scopes); no adb/gradle on PATH |
| Repo | `Sasi501/Phishguard`, `main` @ `72bed9e` |

## 2. Path evaluation

| Option | Assessment |
|---|---|
| **A. Recover existing Docker** | Nothing to recover — no runtime ever installed. |
| **B. Docker Desktop + WSL2** | Installable without a Windows-feature reboot (VBS already on), but needs ~4 GB for the installer/WSL distro plus multi-GB image cache against **14 GB free disk and ~0.7 GB free RAM**. The backend image (~3–4 GB: torch+catboost+opencv) plus build cache would consume most remaining disk. Feasible but fragile; high risk of destabilizing the dev machine. |
| **C. Existing Linux dev env** | None — WSL has no distro; no dual-boot/VM evidence. |
| **D. Native ARM64 GitHub Actions** | **Chosen.** Already in use (`images.yml` on `ubuntu-24.04-arm`), zero local resource cost, produces exactly the ARM64 images OCI needs, and the runners ship Docker + Buildx preinstalled. Public-repo eligibility confirmed (runs already execute). |
| **E. Direct build on OCI VM** | Remains the final runtime gate (OCI05 still blocked — no tenancy access). A1 2 OCPU/12 GB can build but slowly; acceptable as fallback. |

**Decision:** Option D primary, E as deployment-time fallback. Option B
documented below as manual steps but **not installed** — installing system
software was gated on approval and the resource math makes it a poor trade
off versus free CI capacity.

## 3. Verification implemented

New CI job `docker-env` in `.github/workflows/ci.yml` (commit `72bed9e`),
matrix `[ubuntu-latest, ubuntu-24.04-arm]`:

- `docker version` + `docker info` (server version, storage driver,
  architecture, OSType, CPUs, memory) — **daemon connectivity**
- `docker compose version` + `docker buildx version`
- `docker run --rm alpine:3.20 uname -m` — real test-container execution;
  prints `aarch64` on the ARM runner / `x86_64` on amd64, distinguishing
  **native vs emulated** execution (no QEMU on `ubuntu-24.04-arm` → output
  is genuine native ARM64)
- `docker run --rm hello-world` — end-to-end pull/run sanity

The `images.yml` workflow already exercises the full build path on
`ubuntu-24.04-arm` (Dockerfile build → push → Trivy → boot smoke test), so
container *build* verification is covered there once `MODELS_ARTIFACT_URL`
is configured.

## 4. Manual path — local Docker Desktop (not executed, approval-gated)

If local container work is later required:

1. Install Docker Desktop for Windows (includes WSL2 backend).
2. `wsl --install -d Ubuntu` (downloads ~500 MB; no reboot expected since
   VBS/Hyper-V are already active — verify with `systeminfo` Hyper-V line).
3. Free disk first: target ≥25 GB free on C: (current 14 GB is insufficient
   for image builds).
4. Post-install verification commands:
   `docker version`, `docker info`, `docker compose version`,
   `docker run --rm hello-world`, `docker buildx version`.
5. Resource limits: cap Docker Desktop WSL VM to ≤4 GB RAM / 4 CPUs in
   Settings → Resources (host has only 8 GB).

**Do not proceed until disk ≥25 GB free and user approves the install.**

## 5. Build gate status

Per OCI16 instructions, the full PhishGuard image build was **not started**.
It remains blocked on `MODELS_ARTIFACT_URL`/`MODELS_ARTIFACT_SHA256` repo
secrets — the 287 MB OCI13 tarball (`sha256 bb2fb19e…f451`) must be uploaded
to a private URL by the user. Once set, `images.yml` builds natively on ARM
runners — no local Docker needed at any point.

## 6. Findings / notes

- The OCI15 compose runtime checks (mongo auth, healthcheck, volumes) are
  still unverified in a live daemon — they will first execute on the OCI VM
  or can be smoke-tested in CI with a compose-based job if desired.
- `docker-env` job doubles as a canary: runner image regressions (Docker
  version bumps) will surface as CI failures before they break image builds.
- No system software was installed; no Windows settings, firewall, or
  antivirus changes were made; nothing was rebooted.

## Changed files

- `.github/workflows/ci.yml` — added `docker-env` matrix job (+24 lines)
- `phishguard/backend/tests/test_network_intel.py` — time-bomb fixture fix
  (dynamic `not_before`; unrelated CI failure found while verifying)

## Verdict

**CONDITIONAL PASS** — an executable, verified container environment now
exists (GitHub-hosted, native ARM64 + amd64) with permanent CI coverage.
Local Docker Desktop is documented but deliberately not installed given
host constraints. Full image build remains gated on the model-artifact
secret, not on Docker availability.
