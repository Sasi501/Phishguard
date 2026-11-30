# M36 — Remediation Matrix

| # | Finding (M35) | Severity | Action taken | Verified by | Status |
|---|---|---|---|---|---|
| 1 | pillow 12.3.0 — 42 advisories | Critical | Upgraded to 13.0.0 in venv_win; secure floor in requirements.txt; requirements-lock.txt pins | pip-audit after: 0 vulns; document/OCR/email tests pass | PASS |
| 2 | aiohttp <3.14 — ~20 advisories | High | Upgraded to 3.14.5 (dev extra + transport) | pip-audit after: 0 vulns | PASS |
| 3 | certifi/filelock/multidict/pyasn1/setuptools/pip — transitive advisories | Medium | Upgraded: certifi 2026.11.20, filelock 4.3.2, multidict 7.2.1, pyasn1 0.6.5, setuptools 84.2.1, pip 26.3 | pip-audit after: 0 vulns | PASS |
| 4 | dnspython advisories | High | Upgraded to 2.9.2 | pip-audit after: 0 vulns; DNS tests pass | PASS |
| 5 | pymongo advisories | High | Upgraded to 4.20.2 | pip-audit after: 0 vulns | PASS |
| 6 | django/djangorestframework/django-cors-headers/django-mongodb-backend | Medium | **Removed** — zero imports in repo (dead deps) | `grep -r "import django\|rest_framework\|django-mongodb"` → 0 hits outside venvs; full suite green | PASS |
| 7 | No Python lockfile | Medium | `requirements-lock.txt` generated (162 pinned) | file exists, 161+ lines | PASS |
| 8 | No frontend/extension lockfile | Medium | `frontend/package-lock.json` + `extension/package-lock.json` generated | files exist | PASS |
| 9 | Extension token in `chrome.storage.local` (plaintext, persistent) | High | `authStore.js` → `chrome.storage.session` + one-time migration; popup/background updated; 10 new tests | `authstore.test.mjs`; 23/23 extension tests pass | PASS (residual: storage.session unencrypted at rest — MV3 limit) |
| 10 | Content-script token access | — | Never had access; verified no `pg_token`/`chrome.storage` reads in content.js paths | grep audit; authStore only imported by popup/background | PASS |
| 11 | 102-dep-vuln finding | — | All advisories resolved or removed | `dependency_audit_after.json`: 0 vulns | PASS |
| 12 | Android uncompiled | High | **Unresolved** — no Gradle toolchain on machine | NOT TESTED — carried as residual risk | FAIL→carried |
| 13 | MongoDB untested | Medium | **Unresolved** — memory backend only in tests | carried from M35 | NOT TESTED |
| 14 | SIEM Sentinel/Splunk `tested:false` | Medium | **Unresolved** — honest `tested:false` preserved; generic connector only tested | carried from M35 | NOT TESTED |
| 15 | No SBOM | Medium | CycloneDX `sbom.json` (162 components) | file exists, valid JSON | PASS |
| 16 | "Email OCR" scope ambiguity | Low | Documented — email attachments remain metadata-only by design | M35 report; no code change this milestone | DOCUMENTED |

## Items explicitly NOT changed (rule compliance)

- No modules deleted or disabled to pass tests (Django stack was dead code with zero imports, verified before removal).
- No unrelated features touched; all 115+ uncommitted M34/M35 changes preserved.
- No blind major upgrades: pillow 12→13 was the required security fix; other upgrades were within advisory-fixed ranges.
