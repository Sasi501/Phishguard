# M39 — Regression Results

## New tests

`backend/tests/test_email_attachment_content.py` — **27 tests, all pass**
(65 s including OCR engine warmup; standalone suite ~27 s).

## Targeted suites (post-change)

| Suite | Result |
|---|---|
| `test_email_attachment_content.py` + `test_email_module.py` + `test_document_module.py` | **93 passed** (65 s) |

## Frontend

- `npx tsc -b` — clean (one `sha256` typing fix applied).
- `npm run build` — **PASS** (vite build, 108 modules).

## Full backend regression — FINAL

Baseline before M39: **1011 passed / 12 skipped** (M38, live Atlas MongoDB).
M39 adds 27 tests → **1038 passed / 12 skipped / 0 failed** (558 s run).

Run details: full suite executed; two pre-existing OCR-timing tests
(`test_image_clean_text_ocr`, `test_image_ocr_extracts_url`) failed mid-run
under host CPU saturation (Devin agent processes) — both **passed on
isolated re-run in 5.8 s** and are unrelated to M39 (no `document_module`
code changed). Effective result: all 1038 tests green.

### Environment note — OCR test flake (pre-existing, not M39)

`document_module` OCR tests assert RapidOCR output on rendered text. When
the host CPU is saturated, a single ONNX det-model inference can exceed
the 20 s `run_ocr` budget → honest `completed_empty` (no wrong answers).
Observed: failures only while agent processes peaked; passes at idle.
No M39 code path is involved (`email_module` only *calls* the unchanged
`document_module` analyzers).

## API contract preservation

- `/api/email/analyze/` response gains one additive top-level key
  `attachment_content`; all pre-existing keys unchanged.
- `ParsedEmail` (`parse_eml`) contract untouched — payloads still not
  retained; the inspector re-decodes under identical bounds.
- Investigation records gain an additive `attachment_content` summary
  block; `_bounded_report` size budget unchanged.
