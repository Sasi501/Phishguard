# M39 — Attachment Inspection Architecture Review

## Reused infrastructure (no duplication created)

| Capability | Existing module | Reused by M39 as |
|---|---|---|
| File signature / magic bytes | `document_module/signatures.py` (`sniff`, `extension_agrees`, ZIP→DOCX/XLSX classification) | Content-type verification for every inspected attachment |
| PDF forensics | `document_module/pdf_analysis.py` (`analyze_pdf`: pages, text layer, links, active-content markers, embedded files, credential form fields, scanned→OCR fallback) | `application/pdf` attachments |
| Image decode + OCR + QR | `document_module/image_pipeline.py` (`open_image` decompression-bomb/dimension guards, `analyze_image` = QR + RapidOCR) | PNG/JPEG/GIF/BMP/WebP attachments |
| QR decode + scheme classification | `document_module/qr.py` (`extract_qr`, dangerous-scheme detection, `qr_urls`) | Via `analyze_image` |
| HTML static parse | `document_module/html_attachment.py` (stdlib `html.parser`; scripts/forms/iframes/password fields as evidence, nothing executed) | `text/html` attachments |
| DOCX static analysis | `document_module/docx_analysis.py` + `archive_guard.py` (ZIP bomb/traversal/ratio guards; VBA/ActiveX/embeddings inventory; external rels never fetched) | `docx` kind only — `docm`/`xlsm` rejected at signature level |
| Resource limits | `document_module/limits.py` (pixels, pages, ZIP ratios, OCR page cap, process seconds) | Inherited unchanged |
| Text sanitisation | `intelligence_module.evidence.sanitize_evidence_text` (URL credential redaction) | All retained text/details |
| MIME walk | `email_module/mime_parser.py` internals (`_decode_part`, `_part_filename`, `_BODY_TYPES`, depth/part caps) | `attachment_content._iter_attachment_payloads` mirrors the same bounded walk so payload indices align 1:1 with `parsed["attachments"]` |

## New code

- `backend/email_module/attachment_content.py` (~640 lines) — payload
  re-extraction under bounds, signature dispatch, URL/QR/language-signal
  harvesting, provenance stamping, aggregate reporting.
- `service.py` — orchestration hook, signal merge into the
  `attachment_risk` fusion category, correlation host collection,
  evidence-summary extension, narrative update.
- `investigation_module/service.py` — `_summary_for("email")` now carries a
  compact `attachment_content` block.
- `frontend/src/components/EmailPanel.tsx` — inspection status, detected
  vs declared type, extracted URLs, QR payloads, OCR confidence, signals.

## Design decisions

1. **Payloads are re-decoded, not stored.** `mime_parser` intentionally keeps
   only SHA-256; the inspector re-walks the same MIME tree with identical
   caps so indices align. Message bytes are already ≤ `MAX_EML_BYTES` (10 MB).
2. **Signature wins over declaration.** `signatures.sniff` decides the real
   format; declared `Content-Type` is compared and mismatch is a signal —
   never trusted for dispatch.
3. **Never-open list.** `docm`, `xlsm`, `legacy_office` (OLE), generic `zip`,
   `unknown` → `unsupported`/`rejected`; archive contents are never
   extracted (ZIP guard exists for DOCX internals only).
4. **Fusion-safe signal merge.** Content signals are appended to
   `att_res["signals"]` (deduplicated, capped) so they score under the
   existing `attachment_risk` category weight (0.10 cap). They cannot open
   a new fusion category or bypass corroboration rules.
5. **Env kill-switch.** `PHISHGUARD_EMAIL_ATTACHMENT_CONTENT=0` disables the
   pass; `analyze_email(do_attachment_content=False)` disables per request.
6. **Correlation.** Hosts of attachment-extracted URLs (incl. QR payload
   URLs) are merged (deduped, capped) into `correlate_email` — threat-graph
   linkage now covers attachment infrastructure.
