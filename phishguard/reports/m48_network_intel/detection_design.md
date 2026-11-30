# M48 — Detection Design

## Architecture

```
collect_infrastructure(url)          [M31 — unchanged collectors]
        │  report {dns, tls, asn, rdns, states, provenance}
        ▼
record_infrastructure(report, sig)    [M31 — persist + diff vs previous]
        │  infra_observations history
        ▼
analyze_network_intelligence(report, history, ti_details, campaign_matches)
        │  → findings[] + timeline + passive_dns summary
        ▼
collect_and_record() → {report, diff, stored, network_analysis, timeline}
        │
        ├─→ POST /api/infra/analyze/  (report["network_analysis"])
        └─→ phase2_context → ctx["network_analysis"] (+ ctx["infrastructure"])
```

Analysis is **additive**: collection, caching, rate-limiting, diffing and
persistence are untouched. `network_analysis` failures degrade to an
explicit `{"status":"unavailable"}` block.

## Design principles

1. **Evidence, not verdicts.** Every finding is `heuristic: true` with
   severity + confidence + detail + evidence + provenance. Shared
   hosting/CDN/free-DNS/common-CA are explicitly *context features*.
2. **Honest absence.** Missing DNS/TLS/history yields `*_data_unavailable`
   info findings — never fabricated conclusions.
3. **Our-history-first.** Reuse/churn/first-seen analysis runs on
   `infra_observations` (our own passive record). External passive DNS is
   an optional provider, off by default.
4. **Bounded.** History scans capped (300 docs analysis / 500 passive),
   IP lists capped (20 analysed / 50 stored), findings capped by list
   size, all lookups already timeout-bounded.

## Finding taxonomy

| Category | Findings | Severity range |
|---|---|---|
| nameserver | ns_churn, ns_free_dns_provider, ns_unusually_many, ns_absent, ns_data_unavailable | info–low |
| certificate | cert_newly_issued, cert_short_lifetime, cert_excessive_lifetime, cert_large_san, cert_wildcard, cert_self_signed_like, cert_not_yet_valid, cert_reused_across_domains, cert_data_unavailable | info–medium |
| ip | fast_flux_candidate, ip_churn_fast_flux, ip_shared_across_domains, ip_data_unavailable | info–medium |
| asn | hosting_provider_identified, asn_diversity_high, asn_data_unavailable | info–low |
| mx_spf | mx_absent, mx_esp_provider, spf_missing_with_mx, spf_permissive_all, spf_neutral_all, spf_ptr_mechanism, spf_many_includes | info–medium |
| passive_dns | passive_dns_history | info |
| correlation | ti_feed_context, shared_infra_with_campaigns | info–medium |

## Threshold rationale (heuristic, documented)

- `FAST_FLUX_MIN_IPS=4` simultaneous answers — above typical single-homed
  sites, below large CDN anycast sets ambiguity → confidence "low".
- `FAST_FLUX_CHURN_IPS=6` historical distinct IPs with ≥3 churned —
  rotation signal; CDNs also churn → confidence "low".
- `IP_REUSE_MIN_DOMAINS=4` — shared hosting routinely shares IPs across
  unrelated domains → severity capped at "low", detail says NOT malicious.
- `CERT_REUSE_MIN_DOMAINS=3` — public-CA certs are per-customer; reuse
  across unrelated domains is a real infra-reuse signal → "medium" with
  explicit CDN caveat.
- `NEW_CERT_DAYS=14`, `SHORT_CERT_DAYS=45` — DV norms ~90d; shorter is
  unusual but not damning → "low".
- `spf_permissive_all` (+all) → "medium"/"high" confidence — this is a
  *misconfiguration* signal, not a phishing signal.

## Correlation design

- **TI feeds:** `ti_feed_context` attaches hit count/sources as context —
  infra findings are *not* promoted by TI hits (fusion layer owns verdicts).
- **Campaign DNA:** `shared_infra_with_campaigns` compares current IPs,
  ASNs and cert fingerprint against campaign `resolved_ips`/`asn`/
  `certificate_fingerprint` — overlap → "medium" evidence of possible
  infrastructure reuse. Campaign matching itself is the caller's job
  (`find_similar`); the analyzer accepts matches, doesn't fetch them.
- **Threat graph:** infra_observations docs carry registrable_domain +
  signature — the graph module can link domains sharing IPs/certs from
  the same store (no schema change needed).

## Passive DNS design

- `internal` provider = our own `infra_observations` scan (bounded 500
  docs): yields first/last seen, distinct IPs, domains sharing an IP.
  This IS passive DNS evidence — historically observed resolutions with
  provenance.
- `external` provider = `PHISHGUARD_PASSIVE_DNS_URL` template
  (`{q}` placeholder), fetched via `validate_url_for_fetch` +
  `pinned_requests_session` (M37), 5 s timeout, 8 KB cap. Unset →
  explicit `unavailable`.
