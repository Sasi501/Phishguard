# M47 — Architecture Review

## Existing infrastructure audited (reused, not duplicated)

| Component | File | Role |
|---|---|---|
| Evidence contract | `advanced_module/contract.py` | detector_id/version/status/signals/metrics/limitations envelope; sanitised details; 25-signal cap; severity ordering |
| M28 JS scanner | `advanced_module/js_analyzer.py` | ~18 lexical patterns, bounded inline JS (512 KiB), env-gated external fetch (SSRF-validated via M37 pinning) |
| DOM analyser | `advanced_module/dom_analyzer.py` | forms, password fields, hidden inputs, iframes, base-tag hijack, javascript: URIs, DOM size |
| Credential behaviour | `advanced_module/credential_behavior.py` | cross-detector correlation (Guardian × DOM × JS) |
| Brand signals | `advanced_module/brand_signals.py` | brand-impersonation signals over HTML |
| Redirect intel | `advanced_module/redirect_intel.py` | redirect-chain analysis |
| Orchestrator | `advanced_module/service.py` | `run_advanced_detection` — isolated detectors, roll-up counts |
| Safe HTML parser | `credential_module/html_parser.py` | lxml `no_network`, entity-expansion + size limits |
| Phase II context | `phase2_context.py` | builds ctx (guardian, ti_details, domain_signals…) once, feeds `run_advanced_detection` |

## What was missing (gap analysis)

The M28 `js_static` detector covers *generic* risky-API patterns but did
not cover several browser-runtime attack classes required by M47:

- No **dynamic injection** signatures (`createElement('script')`,
  `innerHTML`, `import()`, iframe injection)
- No **clipboard** abuse detection
- No **fingerprinting** API detection (canvas/WebGL/audio/battery/fonts)
- No **anti-analysis** detection (`debugger`, devtools heuristics)
- No **proximity correlation** between password references and network
  APIs (credential exfil heuristic)
- No extraction/classification of **absolute endpoint URLs embedded in JS**
- No correlation of JS evidence with TI feed context
- Event-listener coverage limited to input/keydown family

## What M47 added

**`advanced_module/browser_intel.py`** — new detector
(`detector_id="browser_intel"`, `detector_version="1.0.0"`,
`signature_set_version="1.0.0"`) with **37 versioned lexical signatures**
across 10 categories. It reuses `_extract_scripts` from `js_analyzer`
(same 512 KiB inline cap, same external-src census — no double fetching),
the shared evidence contract, and the safe HTML parser.

**`advanced_module/service.py`** — `browser_intel` registered as a 6th
detector; new optional `context` param carries TI/domain-signal metadata
for correlation.

**`phase2_context.py`** — passes `ti_details`, `domain_signals` and
`registrable_domain` into `run_advanced_detection`.

## Data flow

```
Phase I HTML capture (transient)
  → parse_html_safely (no_network, size caps)
  → run_advanced_detection
       ├─ dom_behavior, js_static, brand_similarity   (M28, unchanged)
       ├─ browser_intel  ← NEW: signature scan + exfil proximity
       │                  + endpoint-host extraction + TI correlation
       └─ credential_behavior (unchanged)
  → ctx["advanced_detection"] → Phase II response / forensic reports
```

Correlation with **Campaign DNA / Brand Intelligence / Threat Graph**
happens at two levels: (1) in-detector — JS endpoint hosts are classified
against the page registrable domain and TI-hit context is attached as
correlation evidence; (2) downstream — endpoint hosts flow into the same
evidence store that campaign/graph correlation already consumes
(investigation module unchanged; additive fields only).

## Safety invariants preserved

- JS never executed; no external fetch added by this detector.
- No credential values read — references counted only.
- No scoring — signals are qualitative evidence with confidence labels.
- Detector isolation — a browser_intel exception cannot break siblings.
- All existing APIs/scoring untouched (additive detector only).
