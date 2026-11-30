# M42 — Source Reliability Methodology

`GET /api/intelligence/sources/` → `source_reliability()`.

## Metrics computed (all from `intel_ingestions` records)

| Metric | Definition |
|---|---|
| runs | number of ingestion runs for the source |
| received / accepted | raw vs validated record counts |
| invalid_ratio | invalid ÷ received |
| duplicates | re-observed records ÷ received |
| duplicate_ratio | duplicates ÷ received |
| last_run | timestamp of most recent ingestion |
| feed_status / freshness | merged from `feed_manager.feed_health()` for feed sources |
| entries_indexed / last_success | feed telemetry where available |

## Explicit non-claims

- **Popularity ≠ accuracy.** No metric counts "how many feeds agree".
- **No score inflation.** The number of correlated sources never
  increases any threat score anywhere; `conflict` flags disagreement
  instead of resolving it.
- **`analyst_confirmed_outcomes: "insufficient_data"`** is returned
  verbatim until labelled analyst outcomes are linked to indicators —
  confidence calibration is reported as unavailable, not estimated.
- Feed `freshness` (fresh/aging/stale/empty/unavailable) is surfaced
  from M19 telemetry unchanged; an unavailable feed is never reported
  healthy.

## Why this is explainable

Every number traces to `intel_ingestions.stats` or
`feed_manager._TELEMETRY` — both inspectable collections. No hidden
weights, no learned reliability model.
