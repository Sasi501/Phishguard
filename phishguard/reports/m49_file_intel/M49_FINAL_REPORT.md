# M49 — Malware File & Document Static Analysis: FINAL REPORT

## Verdict: **PASS** — 1124 passed / 12 skipped / 0 source failures
(1 stale test-contract assertion updated & verified; effective 1125/1125)

## What was delivered

A safe static-analysis engine for suspicious files, integrated into the
existing document and email pipelines — nothing executed, nothing
extracted beyond guarded ZIP metadata, nothing uploaded anywhere by
default.

### New capability (`document_module/file_intel.py`, ~480 lines)

- **PE forensics** — verified `MZ`+`PE\0\0` detection, COFF header,
  per-section entropy, packer/crypter section names (UPX/.vmp/.themida…),
  empty-import-directory signal, timestamp anomalies, embedded
  URLs/IPs/base64 blobs, LOLBin & anti-forensic keyword scan
  (powershell, rundll32, certutil, vssadmin, bcdedit, .onion…).
- **ELF / Mach-O / Java class / DEX** — header inventory; CAFEBABE
  disambiguated between Java class and Mach-O fat binary.
- **Script analysis** — shebang + script-extension detection; eval,
  WScript/ActiveX, char-code/unescape/base64/hex-escape obfuscation,
  LOLBin references, DOM injection, network-exfil patterns.
- **Archive metadata** — RAR/7z/GZ/BZ2/XZ signature reports with
  `extraction: none`; ZIP routed through `archive_guard`
  (traversal/ratio/size/member caps).
- **Optional YARA** — active only with `yara-python` +
  `PHISHGUARD_YARA_RULES`; otherwise honestly `unavailable`.
- **Optional hash TI** — MalwareBazaar SHA-256 lookup only when
  `PHISHGUARD_MALWAREBAZAAR_KEY` is set; hash-only payload, pinned
  session, default `unavailable`.

### Integration

- `signatures.sniff` extended (PE verification, ELF, Mach-O family,
  DEX version check, archive magics, shebang) — extension agreement map
  updated.
- `service.analyze_document` dispatches new kinds; every report now
  carries `sha256` + `hash_ti`; URLs found inside binaries/scripts feed
  the **existing** entity/TI classifier.
- docm/xlsm remain `rejected` (contract preserved) but now include a
  `macro_inventory` detector — vbaProject.bin/ActiveX/embeddings
  presence by member name only, never opened.
- `email_module/attachment_content.py` — executables, scripts and
  archives inside `.eml` get the same static inspection; declared-vs-
  detected MIME map extended.
- Evidence records include `sha256` + `hash_ti` status; investigation
  summaries pick up new detector metrics automatically.

## Safety posture (all tested)

Never executed · never extracted (archives) · macros never opened ·
no third-party upload by default · bounded samples everywhere ·
fail-safe `analyze_file` wrapper · source-level no-network assertion.

## Honest gaps

No disassembly/decompilation; packer & script heuristics are evadable;
YARA and hash-TI are opt-in and unconfigured by default; legacy OLE and
docm/xlsm content remain uninspected; detection quality demonstrated on
synthetic fixtures only — no production malware accuracy claimed.

## Deliverables

`reports/m49_file_intel/` — supported_formats, file_analysis_architecture,
static_detection_rules, security_limits, evaluation_results,
adversarial_tests, regression_results, residual_risks,
M49_FINAL_REPORT.

Nothing staged or committed; all prior milestone work preserved.
