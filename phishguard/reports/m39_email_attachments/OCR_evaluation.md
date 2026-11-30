# M39 — OCR & Extraction Evaluation

## Engine

RapidOCR (bundled ONNX models, fully local — no network), shared singleton
with `document_module.image_pipeline`. No duplicate OCR engine was created.

## Coverage by format

| Source | Method | OCR? | Confidence recorded |
|---|---|---|---|
| PDF with text layer | `page.get_text` per page (≤50) | No — text layer used | n/a (`text_layer`) |
| PDF scanned (≤40 chars/page avg) | page rasterisation ≤10 pages @150 DPI → `run_ocr` | Yes | `ocr.mean_score` → `provenance.ocr_confidence` |
| PNG/JPEG/GIF/BMP/WebP | `analyze_image` → `run_ocr` (upright, then 90°/180°/270° fallback only if first pass empty) | Yes | `ocr.mean_score` per attachment |
| HTML | stdlib `html.parser` | No | n/a |
| DOCX | `python-docx` paragraphs+tables (≤5000 paras, ≤100 tables) | No | n/a |
| TXT | bounded decode + regex | No | n/a |

## Quality handling (inherited, verified)

- `OCR_MIN_MEAN_SCORE = 0.30` → below → `ocr_low_confidence` signal.
- Empty OCR → `completed_empty` + explicit limitation, never fabricated text.
- Engine unavailable → `status: unavailable` + reason, reported honestly.
- Live verification: 44 pt rendered text → mean score **0.9885**, URL text
  recovered (see test run logs).

## Extraction targets met

- Visible URLs — regex over text layer, OCR text, HTML links+form actions,
  DOCX body+external rels, QR `url`-classified payloads.
- Obfuscated URLs — partially: HTML entities decoded by parser; no
  deobfuscation engine (documented residual).
- QR payloads — decoded, scheme-classified (`dangerous_scheme` → high).
- Credential-harvesting language — `_CRED_RE` (verify/confirm/enter
  password|OTP|credentials, suspend/lock account, password reset/expiry).
- Payment-redirection language — `_PAYMENT_RE` (invoice, wire transfer,
  routing/account/card number, CVV, IBAN, crypto, overdue/final notice).
- Brand impersonation — `_BRANDS` list (25 brands); signal only when the
  brand does not appear in the sender domain.
- Suspicious metadata — inherited from `attachment_analysis` (extensions,
  double extensions, macro/archive/executable MIME, oversize) plus new
  declared-vs-detected mismatch.

## Honesty constraints

- OCR text is stored as a bounded (≤4000 char), sanitised, secret-redacted
  `text_excerpt` — labelled as recognition output, not ground truth.
- Per-page URL provenance inside PDFs is **not** tracked (aggregated per
  attachment) — stated in `limitations`.
