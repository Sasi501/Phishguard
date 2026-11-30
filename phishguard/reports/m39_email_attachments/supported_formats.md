# M39 — Supported Formats

Inspection is chosen by **signature-detected kind**, never by filename or
declared MIME type.

| Detected kind | Declared types accepted for "match" | Inspection | Status on success |
|---|---|---|---|
| `pdf` | `application/pdf` | `pdf_analysis.analyze_pdf` — page cap 50, text layer, links, active-content markers (`/JavaScript`, `/Launch`, `/OpenAction`, `/XFA`, embedded files, credential form fields), scanned→bounded OCR (≤10 pages @150 DPI) | `completed`/`partial` |
| `png`,`jpeg`,`gif`,`bmp`,`webp` | matching `image/*` | `image_pipeline.analyze_image` — Pillow decode (≤6000px/side, ≤40 MP, first frame only), QR decode (cv2→pyzbar), RapidOCR with rotation fallback and confidence | `completed`/`partial` |
| `html` | `text/html` | `html_attachment.analyze_html` — links, forms, scripts, iframes, password fields, dangerous form actions; no rendering/fetch | `completed` |
| `docx` | OOXML wordprocessingml | `docx_analysis.analyze_docx` via `safe_zip_open` (member/size/ratio/traversal/encryption guards) — text, tables, external rels, VBA/ActiveX/OLE inventory | `completed`/`partial` |
| `text` | `text/plain`,`text/csv`,`text/tab-separated-values` | bounded decode + URL regex + credential/payment/brand language scan | `completed` |
| `docm`,`xlsm` | macroEnabled types | **rejected** — signature-level, contents never opened | `rejected` + high signal |
| `zip` (non-OOXML), `legacy_office` (OLE .doc/.xls/.ppt) | — | **unsupported** — archives never extracted; legacy formats not parsed | `unsupported` |
| `unknown` / executables | anything | **unsupported** — metadata-only analysis applies | `unsupported` |

## Explicit non-supports (by design)

- `.msg`, RTF, XLSX inspection inside email (XLSX detected → `unsupported`;
  the standalone document endpoint still analyses it), PPTX, archives of any
  kind, executables, scripts, macros — all reported, never opened.
- Embedded attachments *inside* PDFs/DOCX are inventoried (names) but their
  bytes are never extracted or recursively inspected.
- Password-protected PDFs → `unavailable`/`partial` with explicit reason.

## Per-attachment bounds

- ≤ `MAX_ATTACHMENTS_CONTENT` = **4** deep inspections per message.
- ≤ `MAX_ATTACHMENT_CONTENT_BYTES` = **8 MiB** per payload.
- ≤ `MAX_ATTACHMENT_CONTENT_TOTAL` = **20 MiB** aggregate.
- ≤ `CONTENT_BUDGET_SECONDS` = **60 s** wall-clock (checked between files;
  per-analyzer internal caps still apply).
- Exceeding any bound → `skipped_limit` / `skipped_oversize` /
  `skipped_budget` — explicitly reported, never silently dropped.
