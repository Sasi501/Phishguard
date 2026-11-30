# M39 — Residual Risks & Honest Limitations

1. **OCR is best-effort, not ground truth.** Small/low-contrast/stylised
   text may be missed or misread; low mean confidence is flagged but a
   missed URL inside an image is possible. Mitigation: provenance records
   `extraction_method` + `ocr_confidence`; consumers must treat OCR text
   as indicative only.

2. **Page-level provenance inside PDFs is aggregated.** URLs/text are
   attributed to the attachment, not the exact page (PyMuPDF text is
   collected per page internally but not mapped per URL). Recorded in
   `limitations`.

3. **First-N inspection cap = 4 attachments / 8 MiB each / 20 MiB total /
   60 s.** A phishing PDF placed after 4 benign attachments is reported as
   `skipped_limit` — visible in the report but not content-inspected.
   Metadata analysis still covers all ≤50 attachments.

4. **No archive recursion.** ZIP/RAR/7z contents are never extracted —
   correct for safety, but a malicious file hidden inside an attached ZIP
   is only flagged as `archive_container` metadata.

5. **DOCX/XLSX inside email:** DOCX inspected; **XLSX is `unsupported`**
   in the email path (the standalone `/api/documents/analyze/` endpoint
   still handles it). PPTX/RTF/legacy OLE unsupported.

6. **No malware verdict.** Findings are evidence signals, not AV
   detection; "no signals" ≠ "safe file".

7. **Fusion semantics inherited.** A single high-severity content signal
   (e.g., PDF `/Launch`, QR `javascript:` scheme) can reach `phishing`
   through the existing `high_factors` rule — same behaviour as pre-M39
   metadata signals (`.exe` attachment). Documented; a future milestone
   could require cross-category corroboration for attachment-only verdicts.

8. **Environment flake (unrelated):** `test_image_clean_text_ocr` is
   timing-sensitive to host CPU load (ONNX inference vs 20 s OCR budget);
   observed failing under agent CPU saturation, passing when idle. No M39
   code involved.

9. **Secrets redaction is pattern-based.** `password=`/`api_key=` style
   assignments are redacted; free-text credentials inside OCR output may
   partially survive (bounded to 4000-char excerpt, sanitised URLs).

10. **Selenium/browser paths untouched** — none used by this module.
