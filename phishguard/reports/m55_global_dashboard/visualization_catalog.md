# M55 — Visualization Catalog

All visualizations render **real backend counts** — no mock values,
no client-side fabrication. Charting is dependency-free (divs/CSS).

| Widget | Data | Encoding |
|---|---|---|
| Detection totals card | `detections.total`, `avg_risk_score`, `email_high_risk` | Numeric + emphasis |
| By-modality bars | `detections.by_kind` | Horizontal bar rows, sorted desc |
| Risk distribution bars | `detections.risk_distribution` (low/medium/high/critical bands derived from stored `risk.score`, falling back to `risk.level`) | Horizontal bar rows |
| Investigation volume | `detections.volume_series.counts` (per-bucket, ≤~31 cols) | Vertical column chart (divs), `title` tooltips |
| Incident state/severity | `incidents.by_state`, `by_severity` | Bar rows |
| Open backlog | `incidents.open_backlog` | Numeric (all-time, labelled) |
| Recent incidents | `incidents.recent[5]` | List with state/severity text |
| Campaign activity | `campaigns.observations/distinct_domains/distinct_campaigns` + `top_campaigns[5]` | Numeric + list |
| Emerging threats | `emerging.by_label`, `top[5]` with score/domains/trajectory + disclaimer | Bar rows + list |
| Infra status | `infrastructure.by_collection_status`, `change_events` | Bar rows + numeric |
| Geography | `infrastructure.geography.by_country` | Bar rows, **labelled "ASN registration country (inferred)"** with explanatory note |
| Feed health | `feeds.summary` freshness classes + `index` totals + `caveat` | Bar rows + text |

## Explicitly NOT visualized

- **Observed geographic location** — no observed-location data exists
  in the platform. The geography block reports `observed_location_
  available: false` and labels every country as inferred ASN
  registration data (Team Cymru). No map is rendered because country-
  level inferred data would mislead at map granularity.
- **Real-time updating charts** — data refreshes on range change /
  reload only; no live polling (SSE exists via M53 for those who need
  it — out of scope here).
- **Predictive/trend lines** — volume series is raw bucketed counts;
  no trend fitting or forecasting is drawn (consistent with the
  no-invented-predictions rule).

## States handled

- **Loading**: "Loading…" while fetch in flight; buttons disabled.
- **Empty**: per-section "No data in range." / "No geographic data in
  range." — distinct from unavailable.
- **Unavailable**: per-section "Unavailable — {reason}" (e.g. feed
  health failure).
- **Error**: top-level `soc-error` banner; previous data cleared.
- **Auth**: 401 → token cleared → login gate re-shown.
