# M36 — Security Remediation & Dependency Modernization: Final Report

## Verdict: PASS (with carried residual risks — see below)

All dependency vulnerabilities resolved, extension credential exposure reduced, supply-chain artifacts generated, full regression identical to baseline. Two M35 blockers remain unresolved by environment, not by choice (Android compile, MongoDB live).

## 1. Repository findings

- Django/DRF stack was installed but **dead code** — zero imports repo-wide (verified by grep). Removed.
- `venv_win` was the vulnerable env; `backend/venv` is a stale duplicate — flagged in PRODUCTION.md.
- No secrets in source; `.env` gitignored. Vendored ONNX Runtime Web v1.19.2 + documented 14-feature model.

## 2. Vulnerabilities before

`dependency_audit_before.json`: **102 advisories across 11 packages** (pillow 12.3.0 = 42; aiohttp ~20; dnspython, pymongo, certifi, filelock, multidict, pyasn1, setuptools, pip, + dead Django stack).

## 3. Vulnerabilities after

`dependency_audit_after.json`: **0 advisories, 162 packages** (pip-audit, venv_win). `npm audit` frontend: 0. Extension has no npm-managed deps (vendored binaries only).

## 4. Dependency upgrade matrix

| Package | Before | After | Why |
|---|---|---|---|
| pillow | 12.3.0 | 13.0.0 | 42 advisories; required security fix |
| aiohttp | 3.10.x | 3.14.5 | ~20 advisories |
| dnspython | old | 2.9.2 | DNS path advisories |
| pymongo | old | 4.20.2 | DB path advisories |
| certifi/filelock/multidict/pyasn1/setuptools/pip | old | latest safe | transitive advisories |
| django stack (4 pkgs) | installed | **removed** | dead code, zero imports |

## 5. Extension credential protection

`chrome.storage.local` → `chrome.storage.session` via new `authStore.js`; one-time migration; popup/background refactored; logout/401 clears; content scripts never had access (verified). Residual: session store is unencrypted at rest (MV3 limitation) — exposure window reduced, not eliminated.

## 6. Backend security audit

All M24/M32/M33 controls verified intact (Task 4): analyst/SOC/API-key auth, tenant isolation via server-side principal resolution, webhook SSRF + signature + bounded retry, CORS allowlist, TrustedHost gating, rate limits, evidence redaction, upload caps. No auth code changed; public scan endpoints unregressed.

## 7. Supply chain

No remote executable code; vendored ONNX binaries version-stamped (v1.19.2); secrets scan clean; CycloneDX SBOM generated (`sbom.json`, 162 components). Caveat: no checksum pinning of vendored wasm.

## 8. Test results by platform

Backend 952/3skip PASS · Frontend build PASS · Frontend audit 0 · Extension 23/23 PASS · Python audit 0 · SBOM PASS · **Android NOT TESTED** · **MongoDB live NOT TESTED**

## 9. Regressions and fixes

None. Zero failures post-upgrade.

## 10. Remaining risks

See `residual_risks.md`: Android uncompiled, Mongo untested, SIEM connectors untested, unencrypted session storage, stale `backend/venv`, Pillow 14 deprecation horizon (2027).

## 11. Production readiness impact

Dependency blocker from M35 **cleared**. Still not production-ready overall: Android compile + Mongo + SIEM live tests remain outstanding (environment-bound, not code-bound).

## 12. Changed/added files

- `backend/requirements.txt` (rewritten), `backend/requirements-lock.txt` (new), `backend/PRODUCTION.md` (M36 section)
- `extension/src/authStore.js` (new), `extension/src/popup.js`, `extension/src/background.js`, `extension/tests/authstore.test.mjs` (new), `extension/package-lock.json` (new)
- `frontend/package-lock.json` (updated), `frontend/package.json` (audit fixes)
- `reports/m36_security/`: dependency_audit_before.json, dependency_audit_after.json, security_findings.md, remediation_matrix.md, sbom.json, regression_results.md, residual_risks.md, M36_FINAL_REPORT.md
- venv_win package set changed (pillow 13, aiohttp 3.14.5, etc.; Django stack uninstalled)

Nothing staged or committed; all prior uncommitted work preserved.
