# M36 — Security Findings

## Dependency vulnerabilities (re-audit of M35 finding)

M35 reported 102 vulnerabilities across 11 Python packages. `pip-audit` run against `venv_win` reproduced this exactly (`dependency_audit_before.json`).

### Before remediation (venv_win, pip-audit)

| Package | Old version | Advisories | Reachability |
|---|---|---|---|
| pillow | 12.3.0 | 42 | reachable (document/image pipeline via pymupdf, rapidocr, torchvision) |
| aiohttp | 3.10.x | ~20 | dev extra (datasets), plus transport paths |
| certifi | old | CVE | TLS root bundle — universal reachability |
| dnspython | old | several | DNS resolution paths |
| filelock, multidict, pyasn1 | old | several | transitive |
| pymongo | old | several | Mongo backend (untested in prod, used in M24+) |
| setuptools, pip | old | several | build/toolchain |
| django, djangorestframework, django-cors-headers, django-mongodb-backend | various | several | **dead code** — zero imports anywhere in repo |

### After remediation (`dependency_audit_after.json`)

`pip-audit` on venv_win: **0 vulnerabilities, 162 installed packages**. Upgrades: pillow 13.0.0, aiohttp 3.14.5, certifi 2026.11.20, dnspython 2.9.2, filelock 4.3.2, multidict 7.2.1, pyasn1 0.6.5, pymongo 4.20.2, setuptools 84.2.1, pip 26.3. Dead Django stack removed (import-verified). `npm audit` frontend: **0 vulnerabilities** (was clean; `npm audit fix` applied patch-level updates). Extension: previously no lockfile — `package-lock.json` now generated; vendored ONNX runtime not npm-managed.

### Python requirements hygiene

- `backend/requirements.txt` rewritten: Django stack removed; secure minimum bounds added for reachable deps.
- `backend/requirements-lock.txt` generated (full `pip freeze` of venv_win) for reproducible installs.

## Chrome extension credential exposure (M35 finding)

- **Before:** analyst token stored plaintext in `chrome.storage.local` (persistent).
- **After:** `extension/src/authStore.js` — token now in `chrome.storage.session` (cleared on browser close / extension restart), with one-time migration from `chrome.storage.local` on first read. `popup.js`/`background.js` updated; `extension/tests/authstore.test.mjs` added (10 new tests; 23/23 total pass). Content scripts never had token access and still don't; no token logging added.
- **Residual (honest):** `chrome.storage.session` is still unencrypted at rest — MV3 offers no encrypted-storage API. Reduced exposure window (session scope) + no persistent plaintext copy. Documented, not claimed as encryption.

## Backend security controls (Task 4 re-audit)

Verified intact after dependency changes — no auth code touched:

- Analyst Bearer validation, SOC lead gating (`SOC_LEAD_USERS`), org-scoped API keys with scopes + revocation (`backend/enterprise_module/`)
- Tenant isolation via server-side `resolve_principal` (never client input); cross-org access → 404 (no IDOR oracle)
- Webhook SSRF validation at subscribe AND per delivery; redirect policy prevents redirect-following SSRF; bounded retries; HMAC signatures
- CORS restricted to localhost + chrome-extension origins; credentials allowed only within that allowlist
- `TrustedHostMiddleware` gated on `TRUSTED_HOSTS` env (off by default → no regression for direct-IP deployments)
- Redis/in-memory per-IP rate limiter on public endpoints
- Evidence redaction (`sanitize_evidence_text`) extended in M34 to strip `password=`/`token=` credential params
- File upload size caps + signature verification (document module); MIME/parse boundaries unchanged

## Supply chain (Task 5)

- Vendored: `extension/vendor/onnx/ort-wasm-simd-threaded.{js,wasm}` + `ort.min.js` — **ONNX Runtime Web v1.19.2** (version stamped in file header), MIT-licensed, Microsoft artifact. No remote executable code loaded — all extension imports are local (`import` statements verified; no CDN/unpkg/jsdelivr references in `extension/src`).
- Model artifact: `extension/model/phishguard_url_classifier.onnx` + `model_meta.json` — 14-feature CatBoost-derived model, documented thresholds (0.7 phishing / 0.4 suspicious).
- Secrets scan of source dirs (`backend` non-venv, `extension/src`, `frontend/src`, `android/app/src/main`): **no secrets found**. `backend/.env` exists but is gitignored (M35-verified). All grep hits were third-party library source inside venvs.
- No debug credentials or dev-only config found in release-relevant files.
- **Caveat:** vendored binary hashes are not pinned against an upstream checksum manifest — provenance relies on the version stamp. No independently computed ONNX wasm hash comparison was performed (documented as residual risk).

## SBOM

`sbom.json` — CycloneDX generated via `cyclonedx-py environment` against venv_win (162 components with purl + hashes where available).
