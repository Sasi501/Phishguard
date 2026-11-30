# M49 — Static Detection Rules

All rules are heuristic evidence (`severity` + `detail` + `evidence`),
never verdicts. Detector: `fileintel_binary` / `fileintel_script` /
`fileintel_archive` / `macro_inventory`, version 1.0.0.

## Executable/binary rules

| Rule ID | Trigger | Severity |
|---|---|---|
| `fileintel_pe_malformed` | MZ present but `PE\0\0` missing/invalid at `e_lfanew` | medium |
| `fileintel_packer_section` | Section name matches UPX/.vmp/.themida/.enigma/.aspack/.packed etc. | high |
| `fileintel_high_entropy_section` | Section entropy ≥ 7.2 and raw size > 4 KB | low |
| `fileintel_high_entropy_file` | Whole-file entropy ≥ 7.2 | low |
| `fileintel_no_imports` | PE import directory size = 0 | medium |
| `fileintel_pe_timestamp_anomaly` | PE timestamp < 2000 or > 2030 | low |
| `fileintel_android_dex` | Valid DEX magic+version | info |
| `fileintel_java_class` | CAFEBABE disambiguated as class file | info |
| `fileintel_base64_blob` | ≥200-char base64-like run in sample | low |
| `fileintel_embedded_ips` | Embedded IPv4 addresses (validated octets) | info |

## Keyword rules (binary + script string sample)

| Rule ID | Marker | Severity |
|---|---|---|
| `fileintel_powershell_ref` | `powershell` | medium |
| `fileintel_cmd_ref` | `cmd.exe` | low |
| `fileintel_rundll32_ref` | `rundll32` | medium |
| `fileintel_regsvr32_ref` | `regsvr32` | medium |
| `fileintel_certutil_ref` | `certutil` | medium |
| `fileintel_bitsadmin_ref` | `bitsadmin` | medium |
| `fileintel_schtasks_ref` | `schtasks` | medium |
| `fileintel_shadow_delete_ref` | `vssadmin` | high |
| `fileintel_bcdedit_ref` | `bcdedit` | medium |
| `fileintel_onion_ref` | `.onion` | low |

## Script rules (`fileintel_script`)

| Rule ID | Pattern | Severity |
|---|---|---|
| `script_eval` | `eval(` | high |
| `script_wsh` | `WScript.Shell`/`ActiveXObject`/`WScript.Network` | high |
| `script_charcode` | `fromCharCode`/`String.fromCharCode` | medium |
| `script_unescape` | `unescape(`/`decodeURIComponent` | medium |
| `script_base64` | `atob(`/`base64` | medium |
| `script_hex_escapes` | ≥3 consecutive `\xNN` escapes | medium |
| `script_lolbin` | powershell/cmd.exe/certutil/bitsadmin | medium |
| `script_dom_inject` | `document.write`/`innerHTML=`/`createElement('script')` | medium |
| `script_net_exfil` | `sendBeacon`/`fetch(`/`XMLHttpRequest` | low |

## Archive / container rules

| Rule ID | Trigger | Severity |
|---|---|---|
| `fileintel_archive_not_extracted` | Any RAR/7z/GZ/BZ2/XZ/ZIP — contents never extracted | info |
| `fileintel_zip_guard` | archive_guard errors: traversal, oversize member, compression ratio, too many members | medium |

## Office macro rules (`macro_inventory`, docm/xlsm — still `rejected`)

| Rule ID | Trigger | Severity |
|---|---|---|
| `docm_vba_project` / `xlsm_vba_project` | `*/vbaProject.bin` member present (name only) | high |
| `docm_activex` / `xlsm_activex` | `*/activeX/` members | high |
| `docm_embedded_object` | `word/embeddings/` members | medium |

## Inherited rules (unchanged)

- PDF active-content markers (`/JavaScript`, `/Launch`, `/OpenAction`, …)
- DOCX/XLSX external rels, dangerous formulas, credential language
- Email attachment metadata risks (dangerous ext, double ext, MIME mismatch)
- URL classification of all extracted indicators via `classify_url` → TI feeds

## YARA (optional)

`yara:{rule}` → high, one signal per match (≤20). Active only when
`yara-python` is installed AND `PHISHGUARD_YARA_RULES` points at a
directory of `.yar`/`.yara` files. Otherwise `metrics.yara` reports
`unavailable:*` honestly.
