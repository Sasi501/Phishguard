# M40 — Visual Feature Extraction

All extraction is deterministic (fixed algorithms, no randomness) and
bounded by `document_module` image guards plus M40 caps.

## Extracted features (`features` block)

| Feature | Method | Confidence/provenance |
|---|---|---|
| `image_info` | Pillow via `open_image` (format, w×h, mode, frames) | decode warnings recorded |
| `palette` | 64×64 downscale, 4-bit/channel quantisation, top-5 colours + coverage | deterministic; achromatic colours excluded from brand matching |
| `layout` | aspect ratio, mean luminance, dark/light fractions, edge density (horizontal gradient proxy) | deterministic pixel stats |
| `top_band_color` | dominant colour of top 12% band (logo/header zone) | deterministic |
| `ahash` | 8×8 average hash (same algorithm as screenshot pipeline) | reserved for logo-hash comparison |
| `ocr` | RapidOCR via `run_ocr` (15 s budget) — text, mean_score, rotation | `mean_score` recorded; low-confidence flagged upstream |
| `ocr_urls` | regex over OCR text (≤20) | never fetched |
| `brand_token_hits` | folded brand tokens in OCR text + HTML `<title>` | word-boundary match on confusable-folded text |
| `html_cues` | `<title>` + password-input count via bounded regex (≤512 KB) | optional corroboration only |
| `vision` | EfficientNet-B3 `vision_score` when model available | optional; `do_vision=False` disables |

## Per-candidate evidence blocks

Each brand candidate carries: `ocr_evidence` (tokens + OCR confidence),
`color_evidence` (matched page↔brand colours with similarity),
`domain_evidence` (official / impersonation_grade / third_party / unknown),
`layout_evidence` (aspect, top-band colour, edge density),
`login_evidence` (OCR login vocabulary + HTML password fields),
`vision_score_contribution`, `logo_similarity` status.

## Deliberately NOT extracted

- No logo detection/segmentation model exists — `logo_ahash` references are
  reserved in the dataset; feature reports `unavailable_no_reference`.
- No DOM/runtime signals from pixels (HTML path covers those separately).
- No screenshot of remote pages is taken by this module — callers supply
  already-captured bytes.
