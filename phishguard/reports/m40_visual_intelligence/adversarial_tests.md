# M40 — Adversarial & Safety Tests

Suite: `backend/tests/test_visual_intel.py` — **14 tests, all passing**
(16.6 s). Focus is on fail-safe behaviour and verdict discipline rather than
attack payloads (visual intel never executes content).

## Verdict-discipline tests

| Test | Proves |
|---|---|
| `test_paypal_clone_detected_with_provenance` | Clone reaches `phishing` only with multi-signal corroboration; result carries detector ID/version, brand candidate, per-signal evidence, confidence, limitations, duration |
| `test_official_domain_is_protective_not_phishing` | Brand page on the brand's own domain yields a contradictory/protective signal, never a phishing verdict |
| `test_third_party_embed_not_auto_phishing` | Brand logo/colour on an unrelated host does not auto-label phishing — corroboration required |
| `test_logo_colour_only_never_reaches_verdict` | Logo/colour match alone is insufficient for a verdict (explicit acceptance criterion) |
| `test_no_brand_page_reports_none` | Generic page → no brand candidate, no fabricated findings |

## Robustness / fail-safe tests

| Test | Proves |
|---|---|
| `test_empty_and_none_inputs` | `None`/empty inputs handled without exceptions |
| `test_oversize_image_rejected` | File-size limit enforced; safe error, not crash |
| `test_malformed_image_fails_safely` | Garbage bytes rejected cleanly |
| `test_truncated_png_fails_safely` | Truncated PNG rejected cleanly |
| `test_excessive_dimensions_rejected` | Pixel-limit guard rejects decompression-bomb-scale images |
| `test_ocr_disabled_still_completes` | Pipeline degrades gracefully when OCR unavailable |
| `test_logo_hash_feature_reports_unavailable` | Unsupported feature reports `unavailable` rather than guessing |
| `test_reference_dataset_versioned` | Brand references carry a dataset version (reproducibility) |
| `test_contract_keys_present` | Evidence contract keys stable for downstream consumers |

## Safety properties verified by construction

- No script execution, no remote rendering: analysis consumes an already
  captured image buffer only.
- Decode bounded by existing `open_image` size/pixel guards (reused, not
  duplicated).
- Findings are evidence-only — visual intel does **not** alter the central
  Phase I fusion score (Task 4 requirement); integration surfaces it as an
  additive evidence section.
