# M47 — Residual Risks & Limitations

## Detection-coverage limits (inherent to static analysis)

1. **Lexical evasion.** Regex signatures are defeated by dynamically
   constructed strings (`eval(String.fromCharCode(...).split('').join(''))`,
   remote payloads, `Function` constructor with encoded bodies). The
   `obf_*` family raises the bar but cannot guarantee coverage. Documented
   per-detector in `limitations`.
2. **External scripts are not analysed.** `browser_intel` records external
   `src` hosts but never fetches them. The bounded fetch path in
   `js_static` is OFF by default (`PHISHGUARD_ADVANCED_FETCH_JS=0`) — so on
   default deployments, malicious logic hiding in external bundles is
   invisible to both detectors. This is a deliberate SSRF-surface trade-off.
3. **Proximity ≠ data flow.** `cred_exfil_proximity` fires when password
   references and network calls appear within 2000 chars — benign pages
   (analytics + login forms) can trigger it. Confidence is labelled
   "medium" and detail text says "possible". It is correlation evidence,
   not proof.
4. **Fingerprinting/storage false-positive surface.** These APIs are
   legitimate on many sites (analytics, feature detection). Severities are
   kept low/medium and confidence labelled; they indicate *capability*,
   not intent.
5. **No runtime behaviour.** DOM clobbering, prototype pollution, service
   workers, WASM, and post-load network behaviour are invisible to static
   analysis. The `javascript_dependent` limitation is inherited and
   surfaced.

## Integration limits

6. **Correlation is shallow.** TI context contributes `ti_hits` count and
   source names to metrics; endpoint hosts are emitted for downstream
   correlation (campaign DNA / threat graph consume the same evidence
   store) but no automated host-to-campaign join was added in this
   milestone — analysts/tools must correlate.
7. **Signature-set drift.** `signature_set_version=1.0.0` is stamped per
   signal; upgrading signatures changes detector output for identical
   inputs — expected, but forensic comparisons across versions must check
   the version fields.

## What is NOT claimed

- No claim of catching all malicious JS — static lexical analysis has
  known evasion classes.
- No claim that any single signal indicates phishing — signals are
  evidence; verdicts remain the fusion layer's job.
- No runtime/browser-based detection — no headless execution was added
  (deliberately, per security constraints).
