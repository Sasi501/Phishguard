# M49 — Security Limits

## Inherited hard limits (document_module/limits.py)

| Limit | Value |
|---|---|
| `MAX_DOC_BYTES` | 10 MB raw file |
| `MAX_PROCESS_SECONDS` | 30 s total analysis budget |
| `MAX_PDF_PAGES` / `MAX_OCR_PDF_PAGES` | 50 / 10 |
| `MAX_PDF_TEXT_CHARS` | 200 000 |
| `MAX_PDF_LINKS` / `MAX_URLS_REPORTED` | 200 / 50 |
| `MAX_DOCX_PARAS` / `MAX_DOCX_TABLES` | 5 000 / 100 |
| `MAX_XLSX_CELLS` / `MAX_XLSX_SHEETS` | 50 000 / 50 |
| `MAX_ZIP_MEMBERS` / member / total | 5 000 / 200 MB / 500 MB |
| `MAX_ZIP_COMPRESSION_RATIO` | 200 |
| `MAX_IMAGE_DIMENSION` / `MAX_IMAGE_PIXELS` / frames | 6000 px / 40 MP / 1 |

## file_intel-internal bounds

| Bound | Value | Purpose |
|---|---|---|
| `SCAN_SAMPLE_BYTES` | 4 MB (2 MB head + 2 MB tail) | keyword/URL/string scan never reads whole large files |
| `ENTROPY_SAMPLE_BYTES` | 1 MB | per-section & overall entropy |
| `MAX_SECTIONS` | 96 | PE section table cap |
| `MAX_IMPORTS` | 512 | reserved for future import-name parsing |
| `MAX_STRINGS` / `STRING_MIN_LEN` | 200 / 6 chars | bounded string extraction |
| `HIGH_ENTROPY` | 7.2 bits/byte | packing heuristic threshold |
| signals per detector | ≤60 | report-size control |
| urls extracted | ≤50 (`MAX_URLS_REPORTED`) | entity-pipeline cap |

## Email-path bounds (attachment_content.py)

- 4 attachments/request, 8 MiB/file, 20 MiB total, 60 s budget
  (M39 limits — unchanged).
- Per-attachment signals ≤20, URLs ≤`MAX_CONTENT_URLS`, text excerpt
  redacted via `_clean`/`sanitize_evidence_text`.

## Safety invariants (tested)

- **Never executed:** no subprocess/os.system/sockets in file_intel
  (asserted by `test_never_executes_or_networks`); PE "imports" are
  directory metadata only — no DLL names resolved, no code run.
- **Never extracted:** non-ZIP archives get signature-level reports;
  ZIP goes through `archive_guard` (traversal/ratio/size/member caps)
  and only member *names* are inventoried.
- **Macros never opened:** docm/xlsm stay `rejected`; vbaProject.bin is
  never read — only its presence in the member list.
- **No third-party upload by default:** `check_hash_ti` returns
  `unavailable` unless `PHISHGUARD_MALWAREBAZAAR_KEY` is configured;
  only the SHA-256 digest (not content) is transmitted, via the
  SSRF-pinned session.
- **YARA opt-in:** requires both `yara-python` and
  `PHISHGUARD_YARA_RULES`; rule compilation is bounded to `.yar`/`.yara`
  files in that directory; match data ≤ sample bytes.
- **Fail-safe:** `analyze_file()` wraps everything — any internal error
  returns `status: failed`, never propagates.
