# M37 — Regression Results

Environment: `venv_win` canonical env (`backend/` cwd),
`../venv_win/Scripts/python.exe -m pytest tests/ -x -q`.

## Full backend regression

| Metric | M35/M36 baseline | M37 actual | Delta |
|---|---|---|---|
| Passed | 952 | **1011** | +59 |
| Skipped | 3 | 3 | 0 |
| Failed | 0 | 0 | 0 |
| Duration | ~471 s | 487.7 s | +17 s |

The +59 is exactly the new `tests/test_ssrf_pinning.py` adversarial suite —
no other test count changed. All pre-existing tests pass unmodified except
two seam updates (see below).

## Targeted suites (pre-full-run verification)

`test_redirect_unwrapper`, `test_enterprise_module`, `test_ti_integration`,
`test_advanced_module`, `test_infra_module`, `test_screenshot_pipeline`,
`test_intelligence_module`, `test_audit_redirect_chain_leakage`,
`test_main_redirect_response`, `test_ssrf_pinning`:
**235 passed** (95.97 s).

## Test modifications required

| Test | Reason |
|---|---|
| `test_enterprise_module.py::TestSiem::test_export_success_and_failure_recorded` | SIEM export moved from `httpx.post` to `_post_ndjson` seam; test now patches `enterprise_module.siem._post_ndjson`. Assertions unchanged — same URL/body/auth/failure-path checks. |
| `test_screenshot_pipeline.py::test_enabled_capture_validates_destination_before_network_request` | Fetch moved from `requests.get` to `pinned_requests_session`; negative assertion retargeted to the new seam (`pinned_requests_session` never constructed when validation fails). |

No production behavior was weakened to satisfy tests; both changes track the
new (strictly safer) implementation seams.

## New warnings observed

None new. Pre-existing warnings unchanged (Starlette deprecation, sklearn
version warnings, Pillow `getdata` deprecation).

## Functional preservation evidence

- Redirect unwrapping: full `test_redirect_unwrapper` suite green, including
  loop detection, meta-refresh, redirect limits, HTML capture.
- Webhooks: subscribe/deliver/redeliver/HMAC/idempotency tests green.
- TI feeds: fetcher tests green (feed parsing unchanged; transport only).
- JS analyzer, infra collectors, screenshot pipeline, domain intelligence:
  all suites green.
