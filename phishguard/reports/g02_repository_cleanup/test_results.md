# G02 — Test Results

## Pre-cleanup baseline

- M43 full regression: **1273 passed / 12 skipped / 0 failed**
- M42–M46 targeted suites: all green at commit time

## Post-cleanup verification

| Suite | Result |
|---|---|
| Frontend `tsc -b && vite build` | **PASS** (3.0s, post-removal) |
| Targeted backend (M42–M46 + M56 contracts + dashboard) | **95 passed / 0 failed** |
| `test_phase2_modules` + `test_phase2_integration_fixes` + `test_forensics` | **34 passed** (after forensic merge fix) |
| Full backend regression (`pytest tests`) | **1312 passed / 12 skipped / 0 failed** (3102s) |

## Regression found & fixed during G02

Full-suite collection exposed a **pre-existing M46 defect** (not caused
by cleanup): the M46 rewrite of `forensic_module/service.py` had dropped
the Phase-II forensics API (`generate_report`, `store_report`,
`get_report`) used by `main.py:919`, `/api/phase2/forensics/`, and two
test modules. Fixed by merging both APIs into one module:

- Phase-II names restored verbatim (`generate_report`, `store_report`,
  `get_report(report_id)` keyed on `_id`)
- M46 `get_report(ctx, …)` renamed to `fetch_report` (endpoint + tests
  updated); M46 `forensic_report`/`verify_report`/`build_timeline`/
  `reconstruct_campaign` unchanged
- `__init__.py` exports both APIs
- Both report kinds share `forensic_reports` collection with distinct
  key spaces (`_id` vs `report_id`) — compatible

This is exactly the class of defect the full regression exists to
catch; the M46 milestone's targeted-only verification missed it.
