# M49 — Adversarial Tests & Safety Analysis

## Attack surface

Attacker-controlled file bytes + filename. Analysis is in-memory only.

## Cases covered by tests

| Attack | Defence | Test |
|---|---|---|
| Fake extension (`.exe` on PNG) | signature sniff wins; `extension_mismatch` evidence | `test_document_exe_extension_mismatch_flagged` |
| Bare `MZ` without PE header | `PE\0\0` verification at `e_lfanew`; falls through to text/unknown | `test_mz_without_pe_not_detected_as_pe` |
| CAFEBABE ambiguity (Java vs Mach-O fat) | version-field disambiguation | `test_cafebabe_disambiguation` |
| Bogus DEX version | `dex\n` + 035–039 check | signature code path |
| PE section-table overflow | `MAX_SECTIONS=96`, bounds-checked reads | `_parse_pe` guards |
| Truncated/short binaries | length checks before every `struct.unpack_from`; parse errors → info signal, not crash | `test_pe_full_analysis` + code guards |
| Archive bomb (declared) | ZIP → `archive_guard` ratio/size/member/traversal checks; RAR/7z/GZ → never opened at all | `test_zip_bomb_flagged_by_guard`, `test_archive_metadata_only_no_extraction` |
| Macro payload in docm | status stays `rejected`; only member *names* inventoried — `vbaProject.bin` bytes never read | `test_docm_still_rejected_with_macro_inventory` |
| Script obfuscation | eval/WScript/hex-escape/base64 heuristics; script never executed | `test_script_obfuscation_and_urls` |
| Huge string/keyword scan | 4 MB head+tail sample, ≤200 strings, ≤60 signals | internal bounds |
| Third-party exfiltration | `check_hash_ti` env-gated; hash-only payload; pinned session; default `unavailable` | `test_hash_ti_unavailable_without_key` |
| YARA abuse | opt-in dir of `.yar` files only; match results bounded | `_yara_scan` |
| Evidence injection | all details pass `_sanitize_signals`/`_clean`/`sanitize_evidence_text` in service + email paths | inherited pipeline |

## Explicit non-goals verified

- `test_never_executes_or_networks` — source-level assertion that
  file_intel contains no subprocess/socket/request calls.
- Archives: `metrics.extraction == "none"` guaranteed for non-ZIP.
- docm/xlsm API contract (`status: rejected`) preserved — regression test
  `test_macro_enabled_rejected` still passes.
