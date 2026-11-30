# M48 — Regression Results

## Targeted suites (run during development)

| Suite | Result |
|---|---|
| `test_network_intel.py` (new) | **22/22 passed** |
| `test_infra_module.py` + `test_network_intel.py` + `test_phase2_modules.py` | **96 passed** |

## Full backend regression

`pytest tests/ -q` from `backend/` — **1102 passed / 12 skipped / 0 failed**
(1579 s). Includes the OCR-budget fix verified above; no failures
attributable to M48 changes.

## Regression found & fixed during M48

`document_module/image_pipeline.py::run_ocr` had a latent bug exposed by
the full suite: the upright OCR pass itself can exceed the 20 s time
budget on slow hosts (~27 s observed), after which the rotation loop's
budget check fired *before* recording the already-computed upright
result — returning `completed_empty` despite successful OCR. Fix: the
budget check now gates only the *additional* rotation passes
(`if rot and elapsed > budget`); the upright result is always evaluated.
This is strictly a bug fix — bounding behaviour for extra passes is
unchanged, and slow hosts now degrade to upright-only OCR rather than
silently dropping valid text.

Verified: `test_image_ocr_text_and_confidence` +
`test_document_module.py` → **36 passed**.

## Compatibility

- `collect_and_record()` return gains `network_analysis` + `timeline`
  keys — additive; existing callers unaffected.
- `/api/infra/analyze/` gains `report["network_analysis"]` — additive.
- Phase II `ctx["network_analysis"]` added alongside `ctx["infrastructure"]`.
- Campaign/graph/threat APIs untouched.
- No scoring/fusion changes; findings are evidence-only.
