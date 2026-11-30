# M44 — Data Sources

| Source | Type | Used for | Freshness |
|---|---|---|---|
| `infra_observations` | first-party passive | DNS/ASN/TLS signatures, lifecycle first/last-seen, relations | on collection |
| `campaign_observations` | first-party | domain↔campaign linkage | on scan |
| `intel_indicators` (M42) | normalized fusion | feed/observation indicator matches | per-ingestion |
| `as_watchlists` | tenant config | authorized brand domains/tokens | user-managed |
| `as_candidates` | derived | similarity candidates | per-discovery |
| `as_jobs` | tenant config | bounded monitoring schedules | user-managed |

## Explicitly NOT sources (this milestone)

- WHOIS/RDAP — not fetched; registration/expiry reported as `null`
- Active DNS brute-force / zone transfers — prohibited
- Port scans, crawling, credential attempts — prohibited
- Third-party passive-DNS — optional via existing
  `PHISHGUARD_PASSIVE_DNS_URL` (M48), not required

## Observed vs estimated time

`first_observed`/`last_observed` come from stored `observed_at`/
`recorded_at` timestamps only. There is no registration-time
estimation anywhere in the module.
