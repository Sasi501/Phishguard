# M40 — Regression Results

## Backend

```
cd backend && ../venv_win/Scripts/python.exe -m pytest tests/ -x -q
```

**Result: 1053 passed, 12 skipped, 0 failed** (225 s)

Baseline before M40: 1038 passed / 12 skipped (post-M39). Delta = **+15**:
14 new `test_visual_intel.py` tests + 1 additional test picked up from the
suite (subtests counted separately in the summary line).

### Notes

- `tests/test_document_module.py::test_image_clean_text_ocr` — the OCR flake
  observed during M39 — **passed** in this run, consistent with the earlier
  diagnosis of CPU-contention flakiness in RapidOCR, unrelated to M40.
- All 12 skips are pre-existing environment-gated tests (live MongoDB,
  optional hardware/toolchain paths).
- No existing visual-engine tests regressed: EfficientNet-B3 pipeline,
  Grad-CAM, screenshot pipeline and brand-intelligence suites all green.

## Frontend

```
cd frontend && npx tsc -b && npx vite build
```

Clean build (verified during M40 integration; `VisualIntelPanel.tsx`,
`.css`, `App.tsx` wiring and `types/api.ts` extensions compile).

## Targeted suites

| Suite | Result |
|---|---|
| `tests/test_visual_intel.py` | 14/14 pass (16.6 s) |
| Visual benchmark (`evaluate_visual_intel.py`) | P=1.0 R=1.0 F1=1.0 FPR=0.0 (exploratory, synthetic) |
| Screenshot pipeline tests | pass (included in full run) |
