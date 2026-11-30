# M48 — Evaluation Results

## Test suite

`backend/tests/test_network_intel.py` — **22 tests, all passing** (~5 s),
zero live network (all fixtures synthetic).

| Area | Tests | Coverage |
|---|---|---|
| Contract/provenance | `test_analysis_shape_and_provenance`, `test_unavailable_data_reported_not_fabricated` | finding shape, severity/confidence enums, heuristic flag, unavailable→info not guess |
| Nameservers | `test_free_dns_is_feature_not_verdict`, `test_ns_churn_detected` | free DNS = info-only; churn across ≥2 changes |
| Certificates | `test_newly_issued_cert_flagged_low`, `test_self_signed_like_flagged`, `test_cert_reuse_across_domains`, `test_cert_reuse_ignores_same_domain` | new-cert low sev; self-signed; reuse needs 3+ OTHER domains; CDN caveat in detail |
| IPs/fast-flux | `test_fast_flux_many_ips`, `test_ip_churn_detected`, `test_ip_shared_across_domains_is_low_info` | ≥4 IPs; ≥6 hist IPs + churn; shared IP = low + "NOT malicious" text |
| ASN/hosting | `test_hosting_provider_is_feature_only`, `test_hosting_dataset_versioned` | provider = info severity; dataset version pinned |
| MX/SPF | `test_spf_permissive_all_flagged`, `test_spf_missing_with_mx`, `test_spf_ptr_mechanism` | +all→medium; MX-without-SPF→low; ptr→low |
| Timeline | `test_timeline_built_from_history`, `test_timeline_empty_without_history` | chronological events, field-change types, empty-state honesty |
| Correlation | `test_ti_context_finding`, `test_campaign_shared_infra` | TI hits as context; campaign IP/ASN/cert overlap → medium |
| Passive DNS | `test_passive_dns_internal_unavailable_without_store`, `test_passive_dns_status` | provider states honest; external unavailable when unconfigured |

## Targeted regression

`test_infra_module.py` + `test_network_intel.py` + `test_phase2_modules.py`:
**96 passed** — all pre-existing infra tests (SSRF rejection, caching,
rate-limit, diff, provenance, API) unaffected.

## Full regression

See `regression_results.md` (run at milestone close).

## Live smoke (manual verification path)

`POST /api/infra/analyze/ {"url": "https://example.com", "record": true}`
now returns `report.network_analysis` with findings + timeline when the
store is reachable; `record:false` returns collection only (no analysis —
analysis requires history and is tied to the record path by design).
Phase II scans surface `ctx["network_analysis"]` alongside
`ctx["infrastructure"]`.

## Honest evaluation notes

- No ground-truth phishing-infra dataset exists for these heuristics —
  "evaluation" here means detector correctness on controlled fixtures,
  not measured accuracy. Findings are heuristic evidence by design.
- The CDN/shared-hosting false-positive risk is mitigated structurally:
  hosting/IP-reuse findings are capped at info/low with explicit
  "not malicious" language; only configuration anomalies (SPF +all,
  self-signed certs) reach medium.
- IP reputation is a documented gap (no provider) rather than an
  approximated signal.
