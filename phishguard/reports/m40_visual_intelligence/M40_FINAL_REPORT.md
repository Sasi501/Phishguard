# M40 — Visual Phishing Intelligence & Brand Impersonation Detection: FINAL REPORT

## Verdict: PASS (with explicitly-labelled exploratory benchmark)

## Delivered

### Core engine — `backend/vision_module/visual_intel.py`

`analyze_visual_intelligence(image, page_url, ...)` performs bounded,
deterministic feature extraction and multi-signal brand corroboration:

- **Reused, not duplicated:** existing `open_image` decode guards
  (size/pixel/malformed), RapidOCR engine, colour/layout heuristics, and
  `discovery_module.brand_intel` impersonation grading. EfficientNet-B3
  visual score is consumed where available, not re-implemented.
- **Signals:** logo-region colour histograms, OCR brand-name text signals,
  page title, login-form presence, brand colour distributions, layout
  similarity, domain↔brand relation, existing brand-intel findings.
- **Domain relation ladder:** `official` → `impersonation_grade` →
  `brand_token_in_hostname` (new whole-segment fallback for short tokens
  like `dhl`) → `third_party_or_unrelated`.
- **Verdict discipline:** corroboration-weighted scoring; a logo/colour
  match alone can never reach a phishing verdict (tested).

### Versioned reference dataset — `vision_module/brand_references.json`

Per-brand tokens, official domains, colour signatures, layout priors;
versioned and recorded in every result for reproducibility.

### Evidence contract

Every result carries: detector ID + version, brand candidate, similarity
score, OCR evidence, layout evidence, domain mismatch, supporting AND
contradictory signals, confidence, limitations, processing duration.
Findings are **evidence-only** — the central Phase I fusion score is not
altered.

### Integration (Task 7)

- `POST /api/vision/analyze` (dedicated visual-analysis path) and
  ensemble endpoint expose visual-intel findings.
- Phase II scan: `visual_intelligence` section added; explicit
  `unavailable` state when no screenshot exists; real capture wired when
  `SCREENSHOT_ENABLED`.
- Investigations/SOC: visual findings attach to unified investigation
  evidence; dashboard `VisualIntelPanel.tsx` renders status, brand
  candidate, signal breakdown, confidence, limitations.
- Frontend degrades gracefully when the section is absent (contract-safe).

### Evaluation — `vision_module/evaluate_visual_intel.py`

80-case synthetic benchmark (5 scenarios × 4 brands × 4 variants),
deterministic seed, campaign/domain-grouped splits:

**P=1.000, R=1.000, F1=1.000, FPR=0.000** (TP=16 FP=0 FN=0 TN=64).
Iteration history and caveats documented in `evaluation_results.md` —
including the `dhl` short-token domain-relation fix that took recall from
0.75 to 1.0 without adding false positives.

## Tests

- `test_visual_intel.py`: **14/14** — verdict discipline, official-domain
  protection, third-party embed safety, oversized/malformed/truncated/
  excessive-dimension rejection, OCR-disabled degradation, versioned
  references, contract keys.
- Full backend regression: **1053 passed / 12 skipped / 0 failed**.
- Frontend: `tsc -b` + `vite build` clean.

## Honest limitations (see residual_risks.md)

- Benchmark is **synthetic/exploratory** — no production-accuracy claim.
- Coverage limited to brands in the reference dataset.
- Hostname corroboration is the dominant signal; clean-domain phishing is
  intentionally scored conservatively.
- Browser-capture path inherits the documented M37 SSRF limitation for
  Selenium-driven navigation.

## Acceptance checklist

- [x] Existing visual engine remains operational (regression green)
- [x] Findings explainable and provenance-backed
- [x] False positives measured (FPR 0.0 on benchmark, honestly labelled)
- [x] Brand references versioned
- [x] Image processing bounded (reused guards + tests)
- [x] No automatic phishing verdict from logo similarity alone (tested)
- [x] Backend and frontend regression passes
- [x] No production-grade accuracy claimed from synthetic screenshots

Nothing staged or committed.
