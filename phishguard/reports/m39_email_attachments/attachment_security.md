# M39 — Attachment Security Model

## Threat model

Email attachments are fully attacker-controlled bytes arriving via an
untrusted channel. Historic attachment malware relies on: auto-execution
(macros, ActiveX, JS actions), parser exploitation (image/PDF/ZIP bombs),
archive traversal, credential phishing content, and QR-code redirect lures.

## Controls implemented

| Threat | Control | Evidence |
|---|---|---|
| Macro / script execution | No execution path exists — dispatch is a static-analysis call table; `docm`/`xlsm` rejected at signature sniff before any parser sees them | `test_docx_macro_variant_rejected_by_signature` |
| Embedded OLE / ActiveX / VBA | Inventoried as names/counts only (`docx_analysis`, `pdf_analysis`) | docx/pdf detectors |
| PDF active content | Raw-marker scan (`/JavaScript`, `/Launch`, `/OpenAction`, `/SubmitForm`, `/XFA`, `/EmbeddedFiles`) → signals; content never executed | `test_pdf_javascript_marker_signal` |
| Archive bombs | Generic archives never opened; DOCX path goes through `safe_zip_open` (member count, per-member/aggregate uncompressed caps, compression-ratio cap, path-traversal rejection, encrypted-member reporting) | `test_zip_archive_never_extracted` |
| Image bombs | Pillow `MAX_IMAGE_PIXELS`, dimension caps, first-frame-only for animated formats | `test_excessive_image_dimensions_rejected`, `test_corrupt_image_fails_safely` |
| Parser crashes | Every analyzer call wrapped; failure → `failed`/`partial` status + limitation, never an exception to the caller | `test_malformed_pdf_fails_safely` |
| Resource exhaustion | 4-file count cap, 8 MiB/file, 20 MiB aggregate, 60 s budget, MIME depth/part caps inherited | `test_count_limit_enforced`, `test_oversized_attachment_skipped` |
| Type confusion | Signature sniff decides format; declared-vs-detected mismatch is a `medium` signal; extension-vs-detected mismatch is `low` | `test_fake_mime_type_mismatch_detected`, `test_double_extension_still_inspected_by_signature` |
| Secret leakage | `sanitize_evidence_text` (URL credential redaction) + `_SECRET_ASSIGN_RE` redaction of `password=/token=/api_key=` assignments in retained excerpts and signal details | `test_secret_redaction_in_excerpt` |
| QR lure | Payloads decoded and *classified* (dangerous schemes flagged high) — never fetched or opened | `test_image_qr_payload_extracted` |
| HTML/script payloads | stdlib parser counts scripts/forms/password fields; nothing rendered; dangerous form actions flagged | `test_html_attachment_script_and_password_form` |
| Nested MIME | Same bounded walk as `mime_parser` (depth ≤10, parts ≤200); nested message payloads treated as opaque attachments | `test_nested_mime_attachment_found` |
| Duplicate attachments | Each gets its own index/provenance; signals deduplicated on merge | `test_duplicate_attachments_both_provenanced` |

## What is deliberately NOT done

- No antivirus/malware verdict — metadata + content signals only; the report
  states this in `limitations`.
- No fetching of extracted URLs, QR payloads, or external relationships.
- No recursive inspection of attachments embedded inside PDFs/DOCX.
- No decompression of archives under any circumstances.
