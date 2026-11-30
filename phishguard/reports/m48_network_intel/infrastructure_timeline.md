# M48 — Infrastructure Relationship Timeline

## Design

`analyze_network_intelligence(...)["timeline"]` builds a chronological
event list from `infra_observations` history for the registrable domain:

```json
{
  "observation_count": 3,
  "first_seen": <ts>, "last_seen": <ts>,
  "events": [
    {"ts": ..., "type": "first_observed", "detail": "..."},
    {"ts": ..., "type": "ips_changed", "heuristic": true, ...},
    {"ts": ..., "type": "nameservers_changed", ...},
    {"ts": ..., "type": "cert_fingerprint_changed", ...},
    {"ts": ..., "type": "last_observed", ...}
  ]
}

Compared fields: `ips`, `nameservers`, `mx`, `asns`,
`cert_fingerprint`, `tls_issuer` — same signature fields as the M31
diff engine, aggregated chronologically rather than only vs previous.

## Cross-entity relationships (available in the same store)

The `infra_observations` collection already supports relationship queries
used by the detectors:

- **Domain → IPs:** every observation's `signature.ips` (used for
  fast-flux churn + `ip_shared_across_domains`).
- **Domain → cert:** `signature.cert_fingerprint` (used for
  `cert_reused_across_domains`).
- **Domain → ASN:** `signature.asns` (hosting classification + campaign
  ASN overlap).
- **IP → domains / cert → domains:** reverse lookups scan recent
  observations (bounded 300–500 docs) — powers `ip_shared_across_domains`,
  `cert_reused_across_domains`, and passive-DNS `domains_sharing_ip`.

## Freshness semantics

- `first_seen`/`last_seen` are *our observation* timestamps — they mean
  "first/last time WE collected this", which lower-bounds true infra age.
  Passive-DNS external providers (when configured) can extend this.
- Timeline `*_changed` events are `heuristic: true` — observed fact of
  change, not attribution.
- Coverage gaps are honest: if history is empty, timeline reports
  `observation_count: 0` rather than fabricating a baseline.

## Example (synthetic, from test fixture)

Domain `evil.example` observed 3× with IPs `1.1.1.1 → 2.2.2.2 → 3.3.3.3`
and NS `a.ns → b.ns → c.ns` produces events: `first_observed`,
`ips_changed` ×2, `nameservers_changed` ×2, `last_observed` —
`observation_count: 3`. (Verified by `test_timeline_built_from_history`.)
