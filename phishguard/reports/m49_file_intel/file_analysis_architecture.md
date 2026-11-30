# M49 — File Analysis Architecture

## Pipeline

```
upload bytes + filename
  └─ document_module/service.analyze_document()
       ├─ size gate (MAX_DOC_BYTES = 10 MB)
       ├─ signatures.sniff()          ← magic-byte verification, ext never trusted
       ├─ sha256 + check_hash_ti()     ← hash evidence; TI lookup opt-in only
       ├─ dispatch by detected kind:
       │    image/pdf/docx/xlsx/html/text  → existing M30 detectors (unchanged)
       │    docm/xlsm                     → status=rejected + macro_inventory
       │    pe/elf/macho*/java/dex        → file_intel.analyze_binary()
       │    script (shebang or script-ext text) → file_intel.analyze_script()
       │    rar/sevenz/gzip/bzip2/xz/zip  → file_intel.analyze_archive()
       ├─ entities.extract_entities() + correlate_entities()
       │    ← URLs found in binary strings/scripts join TI classification
       ├─ fuse_document_risk()           ← existing fusion, unchanged
       └─ record_document_evidence()     ← sha256 + hash_ti status added
```

Email path (`email_module/attachment_content.py`, M39) reuses the same
`file_intel.analyze_file()` dispatch per bounded attachment payload —
executables/scripts/archives inside `.eml` now get static inspection
instead of metadata-only `unsupported`.

## New/changed components

- **`document_module/signatures.py`** — added PE (with `PE\0\0`
  verification at `e_lfanew`), ELF, Mach-O (incl. fat-binary
  disambiguation vs Java `CAFEBABE`), DEX (version-checked), RAR, 7z,
  GZ, BZ2, XZ, shebang-script detection; extension-agreement map extended.
- **`document_module/file_intel.py`** (new, ~480 lines) — the static
  engine: entropy, bounded string/keyword/URL/IP/base64 scan, PE header/
  section/import forensics, ELF/Mach-O/DEX/Java inventory, script
  heuristics, archive metadata, optional YARA, optional MalwareBazaar
  hash lookup.
- **`document_module/service.py`** — dispatch for new kinds,
  `_inventory_macros()` for rejected docm/xlsm, `sha256`/`hash_ti`
  report fields, script-extension handling for text files.
- **`email_module/attachment_content.py`** — binary/archive/script
  attachment branch + script-extension text analysis + declared-vs-
  detected MIME map extended.

## Design constraints honoured

- All analysis is in-memory on bounded samples (`SCAN_SAMPLE_BYTES` =
  4 MB head+tail; entropy sample 1 MB; strings ≤200; sections ≤96).
- `analyze_file()` never raises — failures return `status: failed`.
- Findings are detector-style dicts (id/version/status/signals/metrics/
  limitations) identical in shape to existing detectors, so fusion,
  sanitisation and reporting need no changes.
- URLs extracted from binaries/scripts flow into the **existing** entity
  classifier (`classify_url`) — TI correlation is inherited, not forked.
