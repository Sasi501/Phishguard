# M55 — Data Provenance

Every displayed number traces to a stored collection. The overview
payload embeds a `provenance` block declaring exactly which collections
feed which sections and which are tenant-scoped.

## Section → source mapping

| Section | Collection(s) | Fields used | Scope |
|---|---|---|---|
| detections | `investigations` | `kind`, `risk.score`, `risk.level`, `created_at`, `org_id` | org |
| incidents | `soc_incidents` | `state`, `severity`, `created_at`, `org_id`, `title` | org |
| campaigns | `campaign_observations` | `campaign_id`, `domain`, `dna.registrable_domain`, `recorded_at` | global |
| emerging | `earlywarn_candidates` | `score`, `label`, `member_domains`, `growth.trajectory` | global |
| infrastructure | `infra_observations`, `platform_events` | `collection_status`, `observed_at`, `signature.asn_countries`, `type=infra.changed`, `ts` | global |
| feeds | TI feed status (in-memory telemetry + status) | freshness classes, index totals | global |

## Derived vs observed — explicit distinctions

| Metric | Nature |
|---|---|
| All counts/totals/bars | **Observed** — direct document counts at request time |
| `risk_distribution` bands | **Derived** — bucketed from stored `risk.score` (or `risk.level` when present); bands: <40 low, 40–69 medium, 70–89 high, ≥90 critical. `scored_count`/`avg_risk_score` expose how much data was actually scored (unscored docs are not silently banded). |
| `volume_series` | **Derived** — bucketed counts of `created_at` over the selected range |
| `open_backlog` | **Derived** — count of incidents whose `state` is non-terminal, all-time |
| `change_events` | **Observed events** — `infra.changed` records in `platform_events` (diffs computed at record time by infra_module) |
| Geography `by_country` | **Inferred** — ASN *registration* country codes (Team Cymru DNS), surfaced via `signature.asn_countries`. `observed_location_available: false` is always emitted; UI labels it "ASN registration country (inferred)". |
| `top_campaigns` / `emerging.top` | **Observed** — top-N by stored counts/scores |

## Freshness & caveats surfaced to the user

- `generated_at` timestamp on every payload.
- Feeds section carries the feed_manager caveat verbatim: "absence of
  a feed match is never evidence of safety."
- Emerging section carries "Emerging suspicion only — not verified
  threats."
- `provenance.note`: "Counts are computed from stored documents at
  request time… never mocked."

## New field added for M55

`infra_signature()` now persists `asn_countries` (sorted uppercase CC
codes from ASN lookups). Additive — older observations simply lack the
field and contribute nothing to geography; `diff_infrastructure`
compares only its known fields, so change detection is unaffected.
