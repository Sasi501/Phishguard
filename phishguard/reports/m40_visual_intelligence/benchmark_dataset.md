# M40 — Benchmark Dataset

## Status: EXPLORATORY (synthetic only)

The benchmark is **entirely synthetic** — PIL-rendered login-style pages with
controlled brand colours, text and layouts. It is **not** a corpus of real
phishing screenshots and results MUST NOT be generalised to production
accuracy. It measures pipeline behaviour on controlled inputs.

## Generator

`backend/vision_module/evaluate_visual_intel.py`

- Deterministic: fixed `SEED = 40`, seeded `random.Random`.
- 80 cases = 5 scenario classes × 4 brands × 4 variants.
- Brands: `paypal`, `microsoft`, `netflix`, `dhl` (from
  `vision_module/brand_references.json`, dataset versioned).
- Each case renders a desktop-style page (logo band, headline, form fields,
  footer) with PIL `ImageDraw`; brand identity injected via scenario.

## Scenario classes

| Scenario | n | Description | Expected |
|---|---|---|---|
| `phishing_clone` | 16 | Brand-coloured page, brand name in OCR text, brand token in impersonating hostname (`paypal-secure-login.<bad-tld>` etc.) | predicted phishing |
| `official_legit` | 16 | Same visual styling on the brand's own domain | predicted not-phishing |
| `third_party_embed` | 16 | Brand logo/colour on an unrelated third-party host (legitimate embed) | predicted not-phishing |
| `lookalike` | 16 | Similar palette/layout, different brand text | predicted not-phishing |
| `generic` | 16 | No brand signals | predicted not-phishing |

## Splitting

Grouping is by `(brand, scenario)` "campaign" — i.e. split by brand/domain
family rather than random images, so near-duplicate renders of one campaign
do not leak across train/eval boundaries. Metrics are reported both overall
and per scenario class.

## Limitations

- No real-world phishing screenshots, mobile captures, or obfuscated imagery.
- OCR is deterministic text rendering — no noise, blur, compression artefacts,
  or adversarial perturbations.
- Hostname/domain signals are the strongest discriminator in this dataset;
  real phishing often uses official-looking or compromised domains.
- Dataset is small (80) and single-seed; treat all metrics as indicative only.
