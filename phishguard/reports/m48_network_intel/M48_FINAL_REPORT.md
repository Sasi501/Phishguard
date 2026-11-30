# M48 — DNS, TLS & Network Threat Intelligence: FINAL REPORT

## Verdict: **PASS** — 1102 passed / 12 skipped / 0 failed

## What was delivered

Deepened the existing M31 `infra_module` into a network-level threat
intelligence layer — additive only; collectors, caching, rate-limiting,
diffing and persistence are unchanged.

### New components

- **`infra_module/network_intel.py`** (~600 lines) — analysis engine over
  the collected DNS/TLS/ASN report + `infra_observations` history:
  - **Nameserver intelligence:** churn across observation window,
    free-DNS provider use (feature-only), unusually many/absent NS.
  - **Certificate intelligence:** newly issued, short/excessive lifetime,
    large SAN, wildcard, self-signed-like, not-yet-valid, and
    **cross-domain certificate reuse** (same fingerprint on 3+ other
    domains in our history, with explicit CDN caveat).
  - **IP intelligence:** fast-flux candidates (≥4 simultaneous IPs),
    historical IP churn (≥6 IPs, ≥3 churned), and domain-to-IP reuse
    (IP on 4+ unrelated domains — capped at **low** with "NOT malicious"
    language, per mission constraint).
  - **ASN/hosting:** versioned provider classification
    (`hosting-asns-1.0.0`) — feature only, never a verdict.
  - **MX/SPF:** absent MX, ESP provider, missing SPF with MX, `+all`
    (medium — misconfiguration signal), `?all`, `ptr` mechanism, many
    includes.
  - **Infrastructure timeline:** chronological first/last-seen +
    per-field change events across observation history.
  - **Correlation:** TI-feed context finding + `shared_infra_with_campaigns`
    (IP/ASN/cert overlap vs campaign DNA).
- **`infra_module/passive_dns.py`** — `internal` provider (our own
  observation history: first/last seen, distinct IPs, domains sharing an
  IP) + optional `external` provider via `PHISHGUARD_PASSIVE_DNS_URL`
  (SSRF-pinned fetch, 5 s timeout, 8 KB cap; `unavailable` when unset).
- **`infra_module/hosting.py` + `hosting_asns.json`** — versioned
  hosting-provider ASN dataset.

### Integration

- `service.py::collect_and_record` → `network_analysis` + `timeline`
- `POST /api/infra/analyze/` → `report["network_analysis"]`
- Phase II → `ctx["network_analysis"]` for investigations/forensics
- Every finding: severity, confidence, detail, evidence,
  `heuristic: true`, provenance (`observed_at`, source).

## Regression found & fixed (bonus)

`image_pipeline.run_ocr` silently discarded successful upright OCR when
the first pass alone exceeded the 20 s budget (slow hosts). Fix records
the upright result unconditionally; rotations remain budget-gated.
Verified: previously failing test now passes; full suite green.

## Constraints honoured

- Shared hosting/CDN/free DNS/common CA → features at info/low, never
  auto-malicious (tested explicitly).
- No port scanning, no intrusive probing — DNS + one SSRF-guarded TLS
  handshake (pre-existing) + opt-in passive-DNS HTTP query only.
- Confirmed observations vs unavailable data distinguished throughout
  (`*_data_unavailable` info findings; honest empty timeline).
- Campaign and graph APIs preserved; scoring/fusion untouched.

## Test evidence

- 22 new controlled-fixture tests (`test_network_intel.py`) — zero live
  network.
- 96 targeted infra/phase2 tests pass.
- Full regression: **1102 passed / 12 skipped / 0 failed**.

## Honest gaps (residual_risks.md)

No external IP-reputation provider (reported unavailable, not
approximated); passive-DNS external unconfigured by default; no
CAA/TLSA/WHOIS/BGP/JA3 data; DNS TTLs not captured; history windows
bounded; SPF analysis syntactic only.

## Deliverables

`reports/m48_network_intel/` — collector_inventory, detection_design,
infrastructure_timeline, evaluation_results, adversarial_tests,
regression_results, residual_risks, M48_FINAL_REPORT.

Nothing staged or committed; all prior uncommitted milestone work
preserved.
