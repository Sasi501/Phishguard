# M49 — Evaluation Results

## New test suite

`backend/tests/test_file_intel.py` — **23 tests, all passing** (~5 s,
fully synthetic fixtures, zero network):

| Area | Tests |
|---|---|
| Signature verification | PE requires real `PE\0\0` (bare MZ rejected); ELF/Mach-O/archives/shebang; CAFEBABE Java-vs-fat-Mach-O disambiguation |
| PE forensics | header/section metrics, packer-section name → high, empty import dir → medium, embedded URL extraction, PowerShell keyword |
| Script analysis | eval/WScript/LOLBin detection, URL extraction, clean-script zero-FP |
| Archives | metadata-only guarantee, ZIP guard member inventory, bomb safety |
| Service integration | PE end-to-end via `analyze_document`, script-extension text, extension-mismatch evidence, docm still `rejected` + macro inventory, hash_ti unavailable-by-default |
| Safety invariant | source scan asserts no subprocess/socket/requests in file_intel |

## Targeted regression

`test_document_module.py` + `test_file_intel.py` +
`test_investigation_module.py` + `test_email_attachment_content.py` —
results in `regression_results.md`.

## Behavioural verification (manual smoke)

- Synthetic PE → `detected_format: pe`, `detectors.binary` populated,
  `sha256` + `hash_ti.status: unavailable` in report.
- `#!/bin/bash` dropper → `script_eval` + URL extracted → flows to
  `urls_classified` (TI pipeline).
- RAR/GZ → `fileintel_archive`, `extraction: none`.
- `.exe`-named PNG → `extension_mismatch: true` (signature wins).
- docm with `vbaProject.bin` → `status: rejected` +
  `macro_inventory` reports `docm_vba_project` high.

## Honest evaluation notes

- PE parsing covers headers/sections/import-directory *presence* — no
  import-name resolution, no disassembly, no sandbox. Packed binaries
  are flagged by heuristics (section names, entropy, empty imports),
  which real-world packers evade; this is evidence for analysts, not a
  malware verdict.
- Script rules are regex heuristics — high recall on obvious droppers,
  easily evaded by determined obfuscation. YARA (when configured) is the
  intended precision layer.
- No ground-truth malware corpus was evaluated — detection quality is
  demonstrated on synthetic fixtures only; production accuracy is NOT
  claimed.
- Hash TI correlation is opt-in (MalwareBazaar API key) and returns
  `unavailable` by default; no hash feed is bundled.
