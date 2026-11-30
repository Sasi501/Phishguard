# M40 — Brand Similarity Design

## Multi-signal scoring (documented heuristic weights)

| Signal | Weight | Source |
|---|---|---|
| OCR brand-token match | 0.30 | RapidOCR text / HTML title |
| Brand colour-palette similarity | 0.20 | quantised palette vs `brand_references.json` (chromatic colours only) |
| Login/credential vocabulary | 0.15 | OCR text regex + HTML password fields |
| Domain-brand relation | 0.20 | `brand_intel.analyze_brand_impersonation` (impersonation_grade=1.0, official=0) |
| Vision model score | 0.15 | EfficientNet-B3 phishing probability (optional) |
| Logo aHash (reserved) | +0.15 bonus | only when verified reference hashes exist — none shipped |

Similarity score ∈ [0,1] labelled **heuristic, not a probability**.

## Corroboration rules (false-positive guards)

- **Official domains are protective**: `domain_evidence.relation ==
  "official"` zeroes the domain signal and adds a protective note — a real
  paypal.com login page scores lower than a clone.
- **Third-party embeds**: brand visuals on a non-brand domain WITHOUT
  impersonation-grade hostname indicators get an explicit contradictory
  signal ("legitimate third-party embed — corroboration required").
- **Appearance alone is weak**: colour contributes ≤0.20 and achromatic
  colours are excluded from matching.
- **Confidence bands**: high ≥3 supporting signals & score ≥0.55; medium
  ≥0.45; else low. Never "certain"/"proven" language.
- **No verdict**: output is `brand_reference_detected` /
  `no_brand_reference` assessment metadata + evidence lists. Nothing feeds
  ensemble fusion (per spec: evidence-only until independent evaluation).

## Versioning

`brand_references.json` carries `dataset_version: "1.0.0"`; the version is
copied into `provenance.reference_dataset_version` and
`metrics.reference_dataset_version` of every report.

## Candidate generation

Brands are evaluated when ANY weak evidence exists: OCR/title token hit,
chromatic colour match ≥0.62, or hostname impersonation match. Output capped
at 5 candidates, sorted by score; report threshold 0.30.
