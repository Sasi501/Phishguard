# G02 ADDENDUM — Local Windows Workspace Cleanup

Scope: `D:\Works\phishguard` (git root) / `D:\Works\phishguard\phishguard`
(project dir). All deletions targeted ignored/regenerable items only;
no tracked file touched.

## 1. Local inventory

### Git-tracked
811 files / 74.5 MB (post-G02 commit `b84451a`).

### Untracked (left in place — unclear ownership or release artifacts)
- `phishguard/extension/phishguard-extension.zip`
- `phishguard/reports/PhishGuard-extension-v2.0.0.zip`
- `prefs.xml`, `ui.py`, `ui_dump.xml` (repo root — stray UI dumps)

### Git-ignored — sizes measured
| Path | Size | Disposition |
|---|---|---|
| `backend/venv_win` | ~2,050 MB | **PRESERVED** — canonical venv (all scripts/tests) |
| `backend/venv` | ~1,992 MB | **PRESERVED — approval candidate** (see below) |
| `frontend/node_modules` | 92 MB | PRESERVED — required for builds |
| `android/release-delivery` | 76 MB | PRESERVED — v1.0.0 release APKs (deliverables) |
| `android/app/build` | 390 MB | **DELETED** — regenerable Gradle output |
| `android/.gradle` | 8.5 MB | **DELETED** — regenerable cache |
| `frontend/dist` | 1 MB | **DELETED** — `npm run build` regenerates |
| `scratch/simulated_cloud_bucket` | <1 MB | **PRESERVED — functional**: mock S3 registry storage referenced by `backend/registry/storage.py:17` |
| `brain/` | ~8.5 MB | **QUARANTINED** → `_local_quarantine/brain/` (contains `secret_audit_report.md`) |
| `__pycache__` ×36 + `.pytest_cache` ×2 + root caches | <50 MB | **DELETED** — bytecode regenerates |
| `backend/nul`, root `nul` | 54 B each | **DELETED** — Windows redirect junk ("INFO: Could not find files") |

## 2. Deletion manifest (executed)

| Path | Size | Reason |
|---|---|---|
| 36× `__pycache__/` (outside venvs/node_modules) | ~30 MB | Python bytecode cache, auto-regenerated |
| `phishguard/.pytest_cache`, `backend/.pytest_cache` | <1 MB | pytest cache |
| `frontend/dist/` | 1 MB | Vite build output, reproducible |
| `android/.gradle/` | 8.5 MB | Gradle cache, reproducible |
| `android/app/build/` | 390 MB | Gradle build output, reproducible |
| `backend/nul`, `nul`, root `__pycache__/` | <1 KB | shell-redirect artifacts |
| **Total reclaimed** | **~430 MB** | |

## 3. Quarantine (NOT deleted — awaiting approval)

- `D:\Works\phishguard\_local_quarantine\brain\` — moved from repo
  root; contains `d652a248-…/secret_audit_report.md`. Git-ignored via
  the `brain/` pattern. Delete permanently only on approval.

## 4. Preserved — needs explicit approval to remove

- **`backend/venv/` (~2 GB)** — second Python env (3.13.7) referenced
  as Unix-fallback interpreter in `run.py:22`. `venv_win` is canonical
  for all scripts; `venv` is likely stale but functional. Recommend
  user confirm before removal — potential ~2 GB reclaim.
- `prefs.xml`, `ui.py`, `ui_dump.xml` — unclear ownership.
- `phishguard/tests/` e2e/unit dirs — tracked, small, kept.

## 5. Post-cleanup verification

- `pytest test_forensics + test_m56_contracts`: **25 passed**
- `venv_win` + `venv` interpreters intact; `node_modules` intact
- `git status`: only the 5 known untracked strays/zips; no secrets
  tracked; `.gitignore` correctly ignores `_local_quarantine/brain`
- `origin/main` == local `main` at `b84451a`

## 6. Outside-repository

Repo root `D:\Works\phishguard` contains only project dirs
(`phishguard/`, `docs/`, `report_assets/`, `_local_quarantine/`) and
the stray files listed above — **no duplicate project folders or
obsolete archives found**. Nothing outside the workspace touched.
