# M47 — Regression Results

## Full backend suite

```
cd backend && ../venv_win/Scripts/python.exe -m pytest tests/ -x -q
```

**Result: 1080 passed, 12 skipped, 0 failed** (651 s)

Baseline before M47: 1053 passed / 12 skipped. Delta = **+27** — exactly
the new `test_browser_intel.py` suite. No regressions.

## Targeted suites

| Suite | Result |
|---|---|
| `tests/test_browser_intel.py` (new) | 27/27 pass |
| `tests/test_advanced_module.py` | pass (2 assertions updated for 6-detector roll-up: `detectors_total` 5→6, `browser_intel` added to unavailable-detector list) |
| `tests/test_phase2_modules.py` + `test_phase2_integration_fixes.py` | pass |

## Changes to existing tests — justification

- `test_service_overall_counts`: `detectors_total` 5→6 (new detector is
  intentionally registered in the orchestrator).
- `test_service_no_html_all_unavailable`: `browser_intel` added to the
  expected-unavailable detector set.

No assertions were weakened; both changes reflect the additive detector.

## Skips

All 12 skips are pre-existing environment-gated tests (live MongoDB,
optional toolchains) — unchanged from prior milestones.

## API/scoring compatibility

- `run_advanced_detection` gains one detector key (`browser_intel`) and an
  optional `context` kwarg — additive only.
- Phase II response shape unchanged; `advanced_detection.detectors` gains
  a key. Consumers iterating detectors see one more entry; consumers
  reading specific detector ids are unaffected.
- No fusion weights, thresholds, or engine scores modified.
