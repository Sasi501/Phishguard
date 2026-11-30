# M55 — API Inventory

## New endpoints (analyst auth via `_ent_actor`)

| Endpoint | Purpose |
|---|---|
| `GET /api/dashboard/overview/?range=24h\|7d\|30d` | Unified tenant-scoped overview |
| `GET /api/dashboard/export/?range=` | Same payload + `sha256` integrity hash, `export: phishguard-global-dashboard` |

## Response schema (overview)

```
{ generated_at, range, range_seconds, org_id,
  detections:    { available, total, by_kind, risk_distribution,
                   avg_risk_score, scored_count, email_high_risk,
                   volume_series{bucket_days,counts} },
  incidents:     { available, in_range, by_state, by_severity,
                   open_backlog, recent[5] },
  campaigns:     { available, observations, distinct_domains,
                   distinct_campaigns, top_campaigns[5] },
  emerging:      { available, total, by_label, top[5], disclaimer },
  infrastructure:{ available, observations, distinct_domains,
                   by_collection_status, change_events,
                   geography{available,inferred,basis,note,by_country[10]} },
  feeds:         { available, sources, summary, index, caveat },
  provenance:    { collections, org_scoped, shared_global, note } }
```

## Pre-existing APIs audited (reused, not duplicated)

| API | Used by dashboard? |
|---|---|
| `/api/soc/overview/` | Conceptually superseded for the unified view; SOC panel keeps its own detail view |
| `/api/intel/feeds/` + `/reliability/` | Feed health via `feed_manager.feed_health()` directly |
| `/api/earlywarn/dashboard/` | Emerging section reads the same `earlywarn_candidates` store |
| `/api/hunt/*`, `/api/compliance/*`, `/api/realtime/*` | Drill-down targets from the UI |
| `/api/phase2/campaigns/`, `/api/graph/*` | Campaign detail reachable via IDs surfaced |

## Index recommendations

| Collection | Query pattern | Suggested index |
|---|---|---|
| `investigations` | `{org_id, created_at:{$gte}}` | `(org_id, created_at)` |
| `soc_incidents` | `{org_id, created_at:{$gte}}`, `{org_id}` | `(org_id, created_at)` |
| `campaign_observations` | `{recorded_at:{$gte}}` | `(recorded_at)` |
| `infra_observations` | `{observed_at:{$gte}}` | `(observed_at)` |
| `platform_events` | `{type, ts:{$gte}}` | `(type, ts)` |
| `earlywarn_candidates` | `{}` (≤100 docs) | none needed |

All queries bounded (`limit ≤ 2000`); no unbounded scans, no regex,
no user-controlled operators — `range` is whitelisted.
