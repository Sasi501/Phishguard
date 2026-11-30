# M40 — Existing Visual Engine Audit

## Inventory (verified in source)

| Component | Location | State |
|---|---|---|
| EfficientNet-B3 classifier | `vision_module/vision_service.py` + `models/efficientnet_b3_phishguard.pth` (43 MB, exists) | 2-class safe/phishing score; singleton; CPU inference |
| Grad-CAM | `vision_service._extract_gradcam_features` | **Stub** — returns two hard-coded conceptual strings when activation is high; `pytorch_grad_cam` optional import; no real region→UI mapping |
| Screenshot capture | `vision_module/screenshot_pipeline.py` | Placeholder JPEG unless `SCREENSHOT_ENABLED=1`; real path = thum.io API via M37 pinned session + `validate_url_for_fetch`; aHash + thumbnail produced |
| Image ingestion limits | `main._validate_image` | content-type allowlist + 10 MB cap; pixel/dimension guards live in `document_module.image_pipeline.open_image` |
| OCR | `document_module/image_pipeline.run_ocr` (RapidOCR, local ONNX) | Reused as-is by M40 — no duplicate engine |
| Brand intelligence (hostname) | `discovery_module/brand_intel.py` | 21 brands, homoglyph/typosquat/subdomain/TLD signals, official-domain protection |
| Brand page-content signals | `advanced_module/brand_signals.py` | title/og:site_name tokens + credential corroboration (M28) |
| DOM/credential detectors | `advanced_module/dom_analyzer.py`, `credential_behavior.py`, `credential_module` | HTML-based; no pixel input |
| Ensemble vision score | `ensemble_module/fusion_engine.py` ~L946 | `vision_score` feeds Phase I ensemble when image bytes exist |
| Phase II context | `phase2_context.py` | HTML-only; no image channel before M40 |

## Gaps found (what M40 adds)

1. **No brand-visual similarity engine** — vision model outputs a single
   phishing probability; nothing compares the page against brand references.
2. **Grad-CAM is a stub** — not real evidence; M40 does not depend on it.
3. **No versioned visual reference dataset** — created
   `vision_module/brand_references.json` (v1.0.0).
4. **No visual evidence contract** — M40 defines detector_id/version,
   provenance, supporting/contradictory signals.
5. **Phase II had no image path** — added explicit unavailable/completed
   `visual_intelligence` block.
6. **The trained model is a demo artifact** — `train_vision.py` trains 1
   epoch on 2 dummy images; `vision_score` is included as a *weak* signal
   only and can be disabled (`do_vision=False`). Documented, not hidden.

## Reuse decisions

- Decode/OCR/limits → `document_module.image_pipeline` (single engine).
- Brand tokens/domains → `discovery_module.brand_intel.BRANDS`.
- Vision score → existing `analyze_image_with_vision` (optional).
- aHash → same algorithm as `screenshot_pipeline._compute_ahash`
  (reimplemented locally to avoid import weight; identical math).
