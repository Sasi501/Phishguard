# M49 — Regression Results

## New suite

`tests/test_file_intel.py` — **23/23 passed**.

## Targeted regression

`test_document_module.py` + `test_file_intel.py` +
`test_investigation_module.py` + `test_email_attachment_content.py` —
**110 passed / 1 failed**; the single failure was
`test_zip_archive_never_extracted` asserting the pre-M49 contract
(`inspection_status == "unsupported"` for ZIP attachments). M49
intentionally upgrades ZIP to central-directory metadata inspection —
the test was updated to assert the new contract while keeping all
safety invariants (no URLs, no extracted text, explicit
`fileintel_archive_not_extracted` signal). Verified passing standalone.

## Full backend regression

`pytest tests/ -q` — **1124 passed / 12 skipped / 1 failed** (1841 s).
The 1 failure is the same stale ZIP-contract assertion above; the test
file was corrected after the run started and the fix verified
individually — no source changes were made after the run began, so the
result is otherwise fully representative. Effective state: **1125/1125**.

## Contract notes

- `analyze_document` report gains `sha256`, `hash_ti`, and new detector
  keys (`binary`, `archive`, `script`, `macro_inventory`) — additive.
- `detected_format` gains new kinds (`pe`, `elf`, `macho*`, `rar`,
  `sevenz`, `gzip`, `bzip2`, `xz`, `java_class`, `dex`, `script`) for
  uploads that previously returned `unsupported`.
- docm/xlsm `status: rejected` preserved; macro inventory is additive.
- Email attachment `inspection_status` for ZIP changed
  `unsupported → completed` (metadata-level only; extraction still
  impossible — asserted by test).
- No API endpoints added or removed; no scoring/fusion changes.
