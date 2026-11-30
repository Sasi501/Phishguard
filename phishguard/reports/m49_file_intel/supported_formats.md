# M49 — Supported Formats

## Content-inspected (static analysis, bounded)

| Format | Detection | Analysis |
|---|---|---|
| PNG/JPEG/GIF/BMP/WebP | magic bytes | decode-guarded OCR + QR (M30, unchanged) |
| PDF | `%PDF-` | structure forensics: active-content markers, links, embedded files, AcroForm/XFA, credential fields, scanned→OCR (M30) |
| DOCX | ZIP + `[Content_Types].xml` | text, hyperlinks, external rels, ActiveX/embeddings inventory (M30) |
| XLSX | ZIP + content types | streaming cells, dangerous formulas (HYPERLINK/WEBSERVICE/DDE), external links, VBA/ActiveX inventory (M30) |
| HTML | `<html`/doctype | static parse, password forms, scripts inventory (M30) |
| TXT/CSV | printable heuristic | URL + language scan (M30) |
| **PE executables** (M49) | `MZ` + `PE\0\0` at `e_lfanew` (verified — bare MZ rejected) | COFF header, section table + per-section entropy, import-directory presence, timestamp sanity, packer-section names, LOLBin/shadow-delete keyword scan, embedded URLs/IPs, base64 blobs, optional YARA |
| **ELF** (M49) | `\x7fELF` | class/endianness/type/machine/entry-point inventory |
| **Mach-O** (M49) | `feedface`/`feedfacf` + LE variants, `macho_fat` | magic + basic header only |
| **Java class** (M49) | `CAFEBABE` + version disambiguation vs Mach-O fat | detected, reported — never decompiled |
| **DEX/APK-bytecode** (M49) | `dex\n` + version 035–039 | version reported — never decompiled/executed |
| **Scripts** (M49) | `#!` shebang, or script extension on text-kind files | obfuscation heuristics (eval/fromCharCode/unescape/base64/hex-escapes/WScript/LOLBin/DOM-inject/network), URL extraction — never executed |
| **Archives** (M49) | RAR/7z/GZ/BZ2/XZ signatures; ZIP via `archive_guard` | **metadata only — contents never extracted**; ZIP gets member-count/ratio/traversal/encryption guard inspection |

## Detected but NOT content-inspected (explicit statuses)

| Format | Status | Reason |
|---|---|---|
| DOCM/XLSM (macro-enabled OOXML) | `rejected` | API contract preserved; M49 adds name-level `macro_inventory` (vbaProject.bin/ActiveX/embeddings) — VBA never opened |
| Legacy OLE (DOC/XLS/PPT) | `unsupported` | no safe parser; never opened |
| Encrypted/password PDFs | `unavailable` | `password_protected` — not decrypted |
| Unknown binary | `unsupported` | signature not recognised |

## Explicitly out of scope (safety)

- Macro execution, script execution, embedded-executable extraction.
- Archive extraction beyond ZIP central-directory metadata.
- Third-party file upload (hash-only TI lookup is opt-in via env).
- Disassembly, sandboxing, dynamic analysis.
