# M47 — Adversarial & Safety Test Results

## Attack-surface analysis

The detector's input is **untrusted page HTML + inline JS text**. Threats
considered and mitigations verified by test:

| Threat | Mitigation | Verified by |
|---|---|---|
| JS execution during analysis | None possible — pure `re` over strings; no eval/exec/Function | `test_never_executes_javascript` |
| Credential theft by the analyzer | Password refs counted; input values never read (parser strips them upstream) | `test_credential_harvesting_detected` (counts only) |
| Unrestricted external fetch | Detector fetches **nothing**; external `src` hosts recorded as evidence only. The separate `js_static` fetch path is env-gated (`PHISHGUARD_ADVANCED_FETCH_JS=0` default) and SSRF-pinned (M37) | `test_external_script_hosts_recorded_not_fetched` |
| ReDoS / catastrophic regex | Bounded patterns (no nested quantifiers over unbounded input); inline JS capped at 512 KiB by shared extractor; HTML capped at 5 MiB | `test_reDoS_safe_long_input` |
| Signal flooding | `MAX_SIGNALS_PER_DETECTOR=25`, signatures pre-sorted by severity | `test_signal_cap_respected` |
| Evidence injection | `sanitize_detail` redacts URLs/credentials in all signal details | contract (inherited) |
| Detector crash cascade | `run_advanced_detection._run` isolates exceptions per detector | `test_service_detector_isolation` (M28 suite) |
| Obfuscation evasion | Acknowledged limitation — lexical signatures are evadable by dynamic string construction; documented, not hidden | residual_risks.md |
| Huge DOM/script blocks | 500-script census cap, 512 KiB inline cap, `inline_script_truncated` metric | metrics + extractor |

## Explicit non-goals verified

- No arbitrary JavaScript execution — by construction (regex only).
- No unrestricted external script downloads — zero network calls in
  `browser_intel.py` (grep-verifiable: no `requests`/`session` imports).
- No credential collection — no `.value` reads, no form submission.
- No automatic browser interaction — input is the already-captured
  transient HTML only.
- No untrusted code execution in the analysis environment — nothing is
  imported beyond `re`, contract helpers and the shared extractor.

## Test suite status

- `test_browser_intel.py`: **27/27 pass**
- `test_advanced_module.py` + `test_phase2_*`: **82 pass** (updated for
  6-detector roll-up; two assertions extended, none weakened)
