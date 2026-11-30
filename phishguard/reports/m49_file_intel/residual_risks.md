# M49 — Residual Risks & Limitations

## Detection-depth gaps

1. **No disassembly/decompilation** — PE analysis stops at headers,
   sections, import-directory presence and strings. Import *names*,
   relocations, resources, .NET metadata and packed payloads are not
   resolved. Sophisticated malware will score low on these heuristics.
2. **Packer heuristics are signature-based** — UPX/.vmp/.themida name
   lists and entropy thresholds miss custom/unknown packers and produce
   low-severity noise on legitimately packed software ( installers,
   protectors).
3. **Script rules are regex-only** — trivially evaded by string
   concatenation, encoding layers or non-JS/VB languages; no AST or
   behavioural analysis.
4. **YARA optional** — `yara-python` is not installed in this
   environment and no rules ship; `metrics.yara` reports
   `unavailable:no_yara_python`. Real signature coverage requires
   operator-supplied rules via `PHISHGUARD_YARA_RULES`.
5. **Hash TI opt-in only** — no bundled hash feed; MalwareBazaar lookup
   requires `PHISHGUARD_MALWAREBAZAAR_KEY`. Internal hash correlation
   (seen-before tracking across investigations) is not implemented.
6. **Non-ZIP archives opaque** — RAR/7z/GZ contents are never inspected
   (by design); a malicious payload inside an archive is invisible until
   the archive itself is the threat.
7. **Legacy OLE formats unsupported** — DOC/XLS/PPT binaries get
   `unsupported`; macro-bearing legacy docs rely on email-metadata
   signals only.
8. **DOCM/XLSM remain rejected** — macro *presence* is inventoried but
   document content (including non-macro text) is not extracted; this
   preserves the M30 safety contract at the cost of coverage.
9. **String scan is a bounded sample** — head+tail 4 MB of up to 10 MB
   files; indicators in the unscanned middle are missed.
10. **No sandbox/dynamic analysis** — intentionally out of scope;
    static-only means time-delayed and environment-aware malware is
    invisible.

## Operational notes

- `check_hash_ti` performs a network call ONLY when the API key env var
  is set — verify deployment policy before enabling.
- New signature kinds change `detected_format` values for previously
  `unsupported` uploads — downstream consumers should treat new kinds
  (`pe`, `elf`, `rar`, …) as first-class, not errors.
- Entropy/keyword signals are low-confidence evidence; fusion weights
  unchanged — binary signals enter through the existing detector-signal
  path like any other.
