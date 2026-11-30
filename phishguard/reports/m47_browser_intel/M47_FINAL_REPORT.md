# M47 — Browser Runtime & Malicious JavaScript Intelligence: FINAL REPORT

## Verdict: PASS

## Delivered

**`advanced_module/browser_intel.py`** — new evidence-only detector
(`browser_intel` v1.0.0, signature set `browser-intel-sig-1.0.0`) providing
deep lexical analysis of page JavaScript across all ten required
technique classes:

- Credential harvesting (DOM password refs, submit interception,
  form serialisation, **exfil proximity correlation** — password refs
  within ±2000 chars of network APIs)
- Form hijacking (action/formaction overwrite, form cloning)
- Event listeners (clipboard, visibility/lifecycle, contextmenu)
- Obfuscation (eval+decoder packing, JSFuck density, `_0x` string arrays,
  charcode chains, base64→executor)
- Dynamic injection (script element, innerHTML/outerHTML, document.write,
  dynamic src, `import()`, iframe injection)
- Clipboard abuse (read = high-confidence theft pattern; write = hijack)
- Storage access (credential-keyed storage, large cookie writes, IndexedDB)
- Redirect manipulation (location sets, top/parent frame escape, history
  spoofing, meta-refresh injection)
- Browser fingerprinting (canvas, WebGL vendor, audio, battery, fonts,
  device props, permissions)
- Anti-analysis (`debugger` statements, devtools-dimension heuristics,
  console probing)

Plus **endpoint intelligence**: absolute URLs embedded in JS are extracted
and classified same-origin / third-party / external-script hosts, with
optional TI-feed context correlation.

## Integration

- Registered as the **6th detector** in `run_advanced_detection`
  (detectors_total 5→6); isolated failure domain preserved.
- `phase2_context` passes `ti_details`, `domain_signals`,
  `registrable_domain` as correlation context.
- Phase II scan responses and forensic reports pick up
  `detectors.browser_intel` automatically — additive, no API/scoring
  changes; absent HTML → explicit `unavailable`.

## Evidence quality

Every signal carries severity, **confidence** (high/medium/low by pattern
specificity), signature id + signature-set version, category, match
count, source and page host. Detector-level `limitations` state plainly
what static analysis cannot see.

## Verification

- **27/27 new adversarial tests pass** — every required technique, plus
  contract/provenance, signal cap, oversized/malformed input, ReDoS-safe
  long input, never-executes guarantee, endpoint classification, TI
  correlation, orchestrator wiring.
- **82 targeted tests pass** (advanced_module + phase2 suites; two
  assertions updated for the 6-detector roll-up).
- Full backend regression: see `regression_results.md`.

## Security constraints — all honoured

No JS execution · no external fetches added · no credential collection ·
no browser interaction · no untrusted code execution. External `src`
hosts are recorded as evidence only; the pre-existing env-gated fetch in
`js_static` remains unchanged.

## Honest limits (residual_risks.md)

Lexical signatures are evadable by dynamic string construction; external
script *contents* are not analysed by default; proximity correlation is
heuristic; fingerprinting/storage signals indicate capability not intent.
