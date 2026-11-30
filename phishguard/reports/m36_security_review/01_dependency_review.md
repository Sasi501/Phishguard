# PC-ONLY AUDIT 1 — M36 Dependency & Supply-Chain Verification

Read-only audit. No dependencies modified, no environments deleted, nothing staged/committed.

## Environment & commands used

| Item | Value |
|---|---|
| Canonical Python env | `venv_win/Scripts/python.exe` (repo root), pip-audit 2.10.1 |
| Stale env | `backend/venv/Scripts/python.exe` (Linux-style venv, pre-M36 packages) |
| pip-audit (installed env) | `venv_win python -m pip_audit` → run from `backend/` |
| pip-audit (lockfile) | `venv_win python -m pip_audit -r requirements-lock.txt` |
| npm audit | `frontend/` and `extension/` separately |
| Lockfile check | `pip freeze --all` vs `requirements-lock.txt`, name+version compared programmatically |
| SBOM check | JSON parse of `sbom.json`: bomFormat/specVersion/components/purl/version/hashes |
| Django check | `grep -rIn "import django\|from django\|rest_framework\|django_mongodb"` over `backend/` excluding both venvs |

## Before/after advisory comparison

| Source | Deps scanned | Advisories | Packages with vulns |
|---|---|---|---|
| `dependency_audit_before.json` (M36) | 166 | **102** | 11 |
| `dependency_audit_after.json` (M36) | 162 | **0** | 0 |
| **This audit — re-run, installed env** | env (178 frozen) | **0** ("No known vulnerabilities found") | 0 |
| **This audit — re-run, lockfile** | 161 pinned | **0** | 0 |

M35's 102-advisory baseline is reproduced by the before-JSON (102 vulns / 11 pkgs — matches M35 report). After-state independently re-verified: **0 known advisories** on both the installed environment and the lockfile. Claim CONFIRMED within scanner coverage.

## Actual installed versions (venv_win, spot-checked + full diff)

- pillow **13.0.0**, aiohttp **3.14.5**, dnspython **2.9.2**, pymongo **4.20.2**, motor 3.7.1, catboost 1.2.10, torch 2.14.0, fastapi 0.141.1, uvicorn 0.53.0
- django / djangorestframework / django-cors-headers / django-mongodb-backend: **NOT INSTALLED**

## Lockfile consistency — PASS

- `requirements-lock.txt`: 161 entries. Programmatic name+version comparison against `pip freeze --all`: **161/161 exact match, 0 mismatches, 0 missing**.
- 17 packages exist in the env but not the lockfile — all explainable: `cyclonedx-bom` + its dependency tree (jsonschema, isoduration, rfc3339-validator, uri-template, webcolors, fqdn, arrow, lark, etc.) installed *after* lockfile generation for SBOM work, plus `pip` itself (excluded from plain `pip freeze`). None are runtime deps; none have advisories (env audit = 0).
- Frontend `package-lock.json` v3 present; `npm audit` → 0 vulnerabilities.
- Extension `package-lock.json` v3 present but **trivially empty** — `extension/package.json` declares zero dependencies (all vendored). `npm audit` → 0 is true but covers nothing.
- Android: version-catalog pinned (`libs.versions.toml`: AGP 8.13.0, Kotlin 2.1.21, OkHttp 4.12.0, Room 2.7.2, etc.). Reasonable versions; **no Gradle toolchain on this machine → dependency audit NOT TESTED**.

## SBOM validation — PASS (with notes)

- `sbom.json`: valid CycloneDX **1.6**, `bomFormat: CycloneDX`, **178 components**, all `type: library`, **all 178 have `purl` + `version`** (purl lives in the spec `purl` field — an earlier check of `externalReferences` was a false alarm).
- Key packages present: pillow, aiohttp, dnspython, pymongo, torch, fastapi. Django correctly absent.
- **0 components carry `hashes`** — environment SBOMs from cyclonedx-py don't include file hashes; acceptable for env SBOM but weaker for integrity verification.
- Component count 178 ≠ lockfile 161 because the SBOM was generated from the full installed env (includes post-lock dev tooling). Internally consistent.

## Pillow 13 / document-OCR-image compatibility — PASS

Full backend suite ran green post-upgrade during M36 (952 passed / 3 skipped, incl. document, email, OCR, screenshot tests). Pillow 13.0.0 confirmed installed. One non-blocking deprecation: `Image.getdata` removal planned for Pillow 14 (2027-10-15).

## Django removal safety — PASS

Zero `import django`/`rest_framework`/`django_mongodb` hits outside venvs. Remaining "django" strings are benign: `DJANGO_SECRET_KEY` env alias for `APP_SECRET_KEY` (documented in PRODUCTION.md), comments in requirements.txt/PRODUCTION.md, and a `djangoproject.com` URL inside training CSV data.

## Remaining risks & false-positive possibilities

1. **Stale `backend/venv` still contains vulnerable versions** — pillow 12.3.0, Django 6.0.8, djangorestframework 3.18.0, pymongo 4.17.0, dnspython 2.8.0, aiohttp 3.14.3 (pip-audit not installed there so not re-scanned, but versions match the before-audit vulnerable set). Risk: anyone activating the wrong venv runs vulnerable code. Documented in PRODUCTION.md; not deleted per task rules.
2. **`requirements.txt` is not reproducible** — 8 deps have no version spec at all (`torch`, `transformers`, `datasets`, `torchvision`, `requests`, `python-whois`, `selenium`, `webdriver-manager`) and most others are `>=` with no upper bound. Only `requirements-lock.txt` reproduces the audited env. PARTIAL on "reproducible pinning" if requirements.txt alone is used.
3. **Scanner coverage limits** — "0 vulnerabilities" means no *known PyPI advisories* in pip-audit's DB at audit time (2026-11-29). Not covered: Android/Gradle deps, vendored ONNX wasm binaries, OS packages, npm (frontend covered; extension has no npm deps), future advisories.
4. **SBOM has no file hashes** and was generated pre-remediation-completeness check; regenerate after any env change for strict reproducibility.
5. **chardet 7.7.0** present in env but absent from lockfile — likely a newer transitive pulled post-lock; harmless but shows env drift since lock generation.

## Per-check verdicts

| Check | Verdict |
|---|---|
| Re-run pip-audit (venv_win env) | **PASS** — 0 vulns |
| Re-run pip-audit (lockfile) | **PASS** — 0 vulns |
| npm audit frontend | **PASS** — 0 vulns |
| npm audit extension | **PASS (trivial)** — 0 deps to audit |
| Installed versions match lockfile | **PASS** — 161/161 exact |
| Vulnerable pkgs in stale envs/artifacts | **FAIL (documented)** — backend/venv retains pillow 12.3.0 + Django stack |
| SBOM validity | **PASS** — CycloneDX 1.6, 178 comps, purls+versions; no hashes |
| Direct+transitive coverage | **PARTIAL** — Python covered; Android NOT TESTED; wasm binaries uncovered |
| Pillow 13 compat | **PASS** — full suite green (M36 regression) |
| Django removal safety | **PASS** — zero imports, benign remnants only |
| Unpinned deps / reproducibility | **PARTIAL** — lockfile exact; requirements.txt alone not reproducible |
| M35 102-advisory baseline comparison | **PASS** — before/after JSONs parse, counts match claims |

## Bottom line

M36's core claim is **verified**: the canonical `venv_win` environment and its lockfile audit clean, lockfile↔env consistency is exact, the SBOM is valid CycloneDX, and Django removal is provably safe. The honest caveats: a stale vulnerable `backend/venv` remains on disk, `requirements.txt` alone can't reproduce the audited env, and Android/wasm supply chains were never in scanner scope.
