# M47 — Detector Results

## Test evidence

`backend/tests/test_browser_intel.py` — **27 tests, all passing** (1.1 s).
Coverage per M47 task list:

| Required technique | Test(s) | Result |
|---|---|---|
| Credential harvesting | `test_credential_harvesting_detected`, `test_credential_exfil_proximity_high` | PASS — DOM refs, submit handler, serialise, exfil proximity (high) |
| Form hijacking | `test_form_hijacking_detected` | PASS — action overwrite |
| Suspicious event listeners | `test_event_listeners_detected` | PASS — clipboard/visibility/contextmenu |
| Obfuscated JavaScript | `test_obfuscation_detected`, `test_jsfuck_density_detected` | PASS — eval+atob, `_0x` arrays, charcode chains, JSFuck density |
| Dynamic script injection | `test_dynamic_injection_detected` | PASS — script element, innerHTML, import() |
| Clipboard abuse | `test_clipboard_abuse_detected` | PASS — read+write |
| Suspicious storage access | `test_storage_access_detected` | PASS — cred keys, cookie write, IndexedDB |
| Redirect manipulation | `test_redirect_manipulation_detected` | PASS — top.location, history, location.set |
| Browser fingerprinting | `test_fingerprinting_detected` | PASS — canvas, WebGL, battery, audio, device props |
| Anti-analysis | `test_anti_analysis_detected` | PASS — debugger stmt, devtools heuristic |

## Contract & robustness tests

- `test_no_html_unavailable` / `test_non_string_html_unavailable` /
  `test_oversize_html_unavailable` (>5 MiB → unavailable)
- `test_malformed_html_fails_or_completes_safely`
- `test_no_scripts_completes_empty` — explicit empty result, not silent
- `test_contract_keys_and_provenance` — every signal carries severity,
  confidence, signature_set_version, page_host
- `test_signal_cap_respected` — ≤25 signals under signature storm
- `test_reDoS_safe_long_input` — 400 KiB repetitive input handled
- `test_never_executes_javascript` — throwing payload only scanned
- `test_third_party_endpoints_extracted` /
  `test_same_origin_endpoints_not_flagged_third_party`
- `test_ti_context_correlation_signal` — TI-hit context attached
- `test_external_script_hosts_recorded_not_fetched` — hosts recorded,
  zero fetches
- `test_integration_via_run_advanced_detection` /
  `test_no_html_integration_unavailable` — orchestrator wiring

## Live-path verification

`run_advanced_detection` now emits 6 detectors; `phase2_context` passes
`ti_details`/`domain_signals`/`registrable_domain` as correlation context.
Phase II scan responses include `advanced_detection.detectors.browser_intel`
automatically — additive, contract-compatible (existing consumers see a
new detector key; absent-detection degrades to `unavailable` explicitly).

## Detector metrics produced

`inline_script_bytes`, `inline_script_truncated`,
`external_script_count`, `signatures_matched`, `signature_hit_counts`,
`category_match_counts`, `exfil_correlations`, `js_endpoint_hosts`,
`third_party_endpoint_hosts`, `same_origin_endpoint_hosts`,
`external_script_hosts`, `context_ti_hits`,
`context_domain_signal_count`, `page_registrable_domain`.
