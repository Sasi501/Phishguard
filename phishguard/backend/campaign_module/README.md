# Campaign DNA Fingerprinting (Phase II — Module 2)

Correlates scanned websites into candidate phishing campaigns using
multi-dimensional evidence. Associations are **heuristic similarity, never
attribution** — the API and UI label results accordingly.

## Architecture

```
scan context (phase2_context.build_scan_context)
        │
        ▼
campaign_module.dna.build_dna(ctx)          → fingerprint v2
        │
        ▼
campaign_module.service
   ├── compare_fingerprints(new, old)        → explainable comparison
   ├── record_observation(dna)               → persist + correlate
   ├── find_similar(dna)                     → read-only lookup
   ├── get_campaign(id) / list_campaigns()
        │
        ▼
phase2_store (MongoDB `phishguard` DB, in-memory fallback)
        │
        ▼
/api/phase2/campaign/*  +  /api/phase2/campaigns/*
```

## Fingerprint schema (version 2)

Built only from evidence already collected by Phase I engines, the domain
service and the Credential Guardian. No JavaScript is executed and no
third-party resources are fetched.

| Group | Fields |
|---|---|
| Identity | `url`, `final_url`, `hostname`, `registrable_domain`, `subdomain_labels` |
| Infrastructure | `resolved_ips`, `rdns`, `ssl_issuer`, `mx_records`, `age_days`, `nameservers`, `asn` |
| TLS | `ssl_issuer`, `certificate_fingerprint` |
| URL/redirect | `redirect_hosts`, `path_tokens` |
| Destination | `form_hosts` (credential form-action hosts) |
| Brand | `brand_tokens` (impersonated-brand tokens) |
| Page | `page` (form/field structure), `page_hash` |
| Intelligence | `domain_score`, `domain_signals`, `ti_hits`, `ti_sources` |

Features not currently collected (`nameservers`, `asn`,
`certificate_fingerprint`) are present but `null` and listed in
`unavailable_features` — missing evidence never counts as a mismatch.

## Similarity calculation

`compare_fingerprints()` evaluates independent signals, each with a bounded
weight, grouped into capped dimensions so one dimension cannot dominate:

| Dimension (cap) | Signals |
|---|---|
| infrastructure (0.40) | shared IP, shared registrable infra, MX/rDNS, TLS issuer, nameserver |
| url_redirect (0.20) | redirect-host Jaccard ≥ 0.5, path-token Jaccard ≥ 0.5 |
| destination (0.20) | form-action host overlap |
| brand (0.15) | shared impersonated-brand tokens |
| page (0.15) | identical page-structure hash / field categories |
| threat_intel (0.15) | overlapping TI sources |

A signal only contributes when **both** fingerprints present the value and it
matches. Classification:

- `strong_candidate` — score ≥ 0.60 **and** ≥ 3 dimension groups
- `possible` — score ≥ 0.45 **and** ≥ 2 dimension groups
- `weak` — score ≥ 0.20 with some shared evidence
- `insufficient` — otherwise

Only `strong_candidate`/`possible` (`LINKABLE`) justify campaign membership.
A single shared IP or CDN edge cannot reach `possible` by design.

Every comparison returns `reasons_for`, `reasons_against`,
`group_contributions`, `contributions[]`, `dimensions_matched` and
`dimension_groups` for full explainability.

## Campaign grouping

- `record_observation()` re-observing the same URL updates the existing
  observation (`updated_existing=true`) instead of duplicating it.
- An observation joins the campaign of its best linkable match; otherwise a
  new `camp-<hex>` ID is created. Other matched campaigns are stored as
  `related_campaign_ids` — weak links never merge campaigns.
- Campaigns are never merged on a single weak similarity signal.

## Persistence

`phase2_store` abstracts MongoDB (Motor, `phishguard` DB) and an in-memory
fallback; the module behaves identically in both modes and degrades
gracefully when Mongo is unreachable. Indexes (`campaign_id`, `domain`,
`url`, `last_seen`) are created once per process when Mongo is available.

## API

| Endpoint | Purpose |
|---|---|
| `POST /api/phase2/campaign/fingerprint/` | Build fingerprint, persist nothing |
| `POST /api/phase2/campaign/observe/` | `{url, record}` — correlate + optionally persist |
| `POST /api/phase2/campaign/match/` | Read-only similarity lookup |
| `GET /api/phase2/campaigns/` | List campaigns (limit ≤ 200) |
| `GET /api/phase2/campaigns/{id}` | Campaign detail + member observations |
| `POST /api/phase2/scan/` | Full Phase II analysis (includes campaign) |

## Consumers

- **Dashboard**: `frontend/src/components/CampaignPanel.tsx` — campaign list,
  member evidence, correlation badges, URL check box.
- **Extension**: `extension/src/background.js` calls `/match/` after
  suspicious/phishing scans and `popup.js` renders the association.

## Limitations

- Static evidence only; nameserver/ASN/cert-fingerprint features are
  placeholders until collectors exist.
- Similarity is heuristic — shared infrastructure lowers but does not prove
  campaign membership; popular CDN/shared-hosting overlap is down-weighted.
- Candidate scan is bounded (`MAX_CANDIDATES = 200`); very large observation
  stores need pagination.
- Tests use synthetic fingerprints; no real-world campaign attribution is
  claimed.
