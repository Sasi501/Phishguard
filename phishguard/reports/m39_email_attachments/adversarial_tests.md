# M39 — Adversarial Test Results

Suite: `backend/tests/test_email_attachment_content.py` — **27 tests, all pass**
(run with email+document suites: 93 passed in 65 s).

| Required case | Test | Result |
|---|---|---|
| Fake MIME types | `test_fake_mime_type_mismatch_detected` — `text/plain` declared, PNG bytes → detected `png`, `mismatch` + medium signal | PASS |
| Double extensions | `test_double_extension_still_inspected_by_signature` — `invoice.pdf.exe` → signature wins, inspected as image | PASS |
| Oversized attachments | `test_oversized_attachment_skipped` — cap monkeypatched → `skipped_oversize`, no inspection | PASS |
| Malformed PDFs | `test_malformed_pdf_fails_safely` — truncated `%PDF-` → `failed`/`partial`, no raise | PASS |
| Corrupt images | `test_corrupt_image_fails_safely` — PNG magic + garbage → `failed`, format still reported | PASS |
| Excessive image dimensions | `test_excessive_image_dimensions_rejected` — `MAX_IMAGE_DIMENSION` lowered → decode refused | PASS |
| OCR timeouts | Inherited `run_ocr` time-budget loop (document_module tests cover); email path passes `do_ocr` through and shares the 60 s pass budget | PASS (bounded, documented) |
| Embedded QR codes | `test_image_qr_payload_extracted` — real cv2-encoded QR → payload decoded, classified `url`, URL surfaced | PASS |
| Multiple URLs | `test_txt_attachment_urls_and_provenance`, `test_pdf_text_layer_urls_and_pages` — multiple URLs deduped per attachment | PASS |
| HTML/script payloads | `test_html_attachment_script_and_password_form` — password field + script counted, form action URL extracted, nothing executed | PASS |
| Archive bombs (metadata) | `test_zip_archive_never_extracted` — ZIP → `unsupported`, zero extraction, no URLs/text | PASS |
| Nested MIME | `test_nested_mime_attachment_found` — message/rfc822-style nesting stays inside bounded walk | PASS |
| Duplicate attachments | `test_duplicate_attachments_both_provenanced` — distinct indices + provenance | PASS |
| Privacy-sensitive redaction | `test_secret_redaction_in_excerpt` — `password=`, `api_key=` → `[REDACTED]` in stored excerpt | PASS |
| Credential language | `test_credential_language_signal` | PASS |
| Brand impersonation | `test_brand_reference_signal` — Microsoft lure vs `example.com` sender | PASS |
| DOCM macros | `test_docx_macro_variant_rejected_by_signature` — macroEnabled content-types → `rejected`, never opened | PASS |
| Legacy Office / executables | `test_legacy_office_unsupported`, `test_executable_bytes_unsupported` | PASS |
| Inspection count cap | `test_count_limit_enforced` — 6 attachments → ≤4 inspected, rest `skipped_limit` | PASS |
| Kill-switch | `test_disabled_via_env` — env flag → `disabled` | PASS |
| Contract preservation | `test_existing_eml_contract_preserved`, `test_analyze_email_includes_attachment_content` | PASS |

## Not directly tested (honest gaps)

- Real OCR timeout under adversarial load — bounded by design (per-call
  `time_budget` + 60 s pass deadline) but not deterministically triggered.
- Multi-page PDF per-page URL provenance — aggregated per attachment
  (documented limitation).
- `.eml` >10 MB with huge attachments — rejected upstream by `MAX_EML_BYTES`.
