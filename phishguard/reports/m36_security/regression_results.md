# M36 — Regression Results (Task 7)

Baseline: M35 — backend 952 passed / 3 skipped; frontend tsc+vite clean; extension 13 tests.

| Check | Command | Result | vs M35 |
|---|---|---|---|
| Backend full suite | `venv_win python -m pytest tests -x -q` | **952 passed, 3 skipped, 0 failed** (471 s) | identical |
| Backend risky-suite spot check (document/email/advanced/security) | pytest subset post-upgrade | 214 passed | new evidence |
| Frontend TS + build | `npm run build` (tsc -b && vite build) | clean, built in 515 ms | identical |
| Frontend audit | `npm audit` | **0 vulnerabilities** | was already clean |
| Extension tests | `node --test tests/` | **23/23 pass** (was 13; +10 authStore tests) | improved |
| Extension syntax | `node --check` on all src/*.js | clean | identical |
| Python audit | `pip-audit` on venv_win | **0 vulns, 162 deps** (was 102 vulns / 11 pkgs) | resolved |
| SBOM | cyclonedx-py environment | `sbom.json` valid CycloneDX | new |
| Document/OCR/email tests | included in full suite | pass under pillow 13.0.0 | verified post-upgrade |
| API backward compat | full suite incl. guardian/investigation/enterprise/SOC tests | pass | verified |
| Android | — | **NOT TESTED** — no Gradle toolchain | unchanged gap |
| MongoDB live | — | **NOT TESTED** — memory backend only | unchanged gap |

## Regressions found and fixed

None. Zero test failures across the full suite after all dependency upgrades and extension changes. One deprecation warning surfaced (Pillow `Image.getdata` deprecated, removal in Pillow 14 / 2027-10-15) — non-blocking, logged for future migration.

## New tests added this milestone

- `extension/tests/authstore.test.mjs` — 10 tests covering session storage, local→session migration, logout clearing, 401/403 handling, offline fallback.
