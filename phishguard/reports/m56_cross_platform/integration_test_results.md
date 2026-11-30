# M56 — Integration Test Results

## Backend contract tests — `tests/test_m56_contracts.py` (13 tests, all pass)

| Required integration | Coverage | Result |
|---|---|---|
| Web → backend | `POST /api/investigations/` via TestClient (kind inference contract), health contract, error shapes | ✅ |
| Chrome → backend | contract pinned: `/api/scan/`, `/api/phase2/campaign/match/`, `/api/investigations/` shapes + client identity `extension` accepted | ✅ (backend side; JS unit tests 23/23 pass) |
| Android → backend | contract pinned: `/api/scan/` multipart, `/api/phase2/scan/`, `/api/investigations/` + client identity `android`; Kotlin sources updated for `client_request_id` | ✅ backend contract; ⬜ physical device pending |
| Email → investigation | `record_investigation(kind="email")` → normalized `kind=email`, risk 0.9→score ~90 | ✅ |
| Document → investigation | `kind="document"` → normalized record | ✅ |
| QR → investigation | `kind="qr"` accepted → document/image pipeline (no duplicate engine) | ✅ |
| Investigation → SOC | `link_incident` → incident created, `soc_incident_id` back-link, evidence ref added, idempotent re-link | ✅ |
| SOC → forensic report | `generate_report` → `report_id` + `incident_id` linkage verified | ✅ |
| Idempotent submission | `client_request_id` dedup + tenant-scoped key isolation | ✅ |
| Cross-tenant isolation | org-b cannot link org-a's investigation (LookupError) | ✅ |

## Client-side test status

| Client | Tests | Status |
|---|---|---|
| Extension | `node --test tests/*.test.mjs` — authStore/config/http | **23/23 pass**; `node --check popup.js` clean |
| Android unit | `app/src/test/` (JUnit, FakeGateway) | exists; not executed here (no Gradle/JDK toolchain run in this env) — source-level change is additive (`client_request_id` part) |
| Android instrumented | `androidTest/` AppLaunch/Navigation/QrDecode | **PENDING physical device** — not claimed |
| Web | `tsc --noEmit` clean (prior milestone); panel fetch paths unchanged | ✅ |

## Defects found & fixed during audit

1. Extension popup investigation URL double-`/api` prefix → 404 on
   every "Report" click. Fixed.
2. Extension + Android investigation submissions lacked
   `client_request_id` → no dedup protection. Fixed both.

## Regression

Full backend suite result recorded in M56_FINAL_REPORT.md.
