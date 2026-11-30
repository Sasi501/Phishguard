# M55 — Dashboard Architecture

## Design

```
GlobalDashboard.tsx ──GET /api/dashboard/overview/?range=──► dashboard_module/overview.py
        │                                                          │
        │                                                    phase2_store.find_many
        ▼                                                          ▼
  cards / bars / volume          investigations · soc_incidents · campaign_observations
  (CSS/SVG only, no chart lib)   earlywarn_candidates · infra_observations · platform_events
                                                        intelligence_module.feed_manager
```

Single aggregation endpoint — the frontend makes **one** API call per
range change (plus one for export). No N+1 fan-out from the client.

## Backend — `dashboard_module/overview.py`

`overview(actor, range)` returns a fixed-schema payload:

| Section | Source collections | Scope |
|---|---|---|
| `detections` | `investigations` | org (`org_id` filter) |
| `incidents` | `soc_incidents` | org + all-time open backlog |
| `campaigns` | `campaign_observations` | shared/global |
| `emerging` | `earlywarn_candidates` | shared/global |
| `infrastructure` | `infra_observations` + `platform_events` (`infra.changed`) | shared/global |
| `feeds` | `feed_manager.feed_health()` | global TI state |

Every section carries `available: bool`; failures degrade to
`available: false` + `reason` — never a fabricated zero.

`export_report()` wraps the same payload with a SHA-256 over canonical
JSON (sorted keys) — tamper-evident export consistent with M52 exports.

## Range filtering

`range ∈ {24h, 7d, 30d}` (default `7d`, invalid → `7d`). One `cutoff =
now − range_seconds` applied uniformly to `created_at` /
`recorded_at` / `observed_at` / `ts` so all sections are comparable.
SOC `open_backlog` is intentionally all-time (backlog ≠ range metric).

## Tenant model

- `investigations`, `soc_incidents` → filtered by caller `org_id`
  (same convention as hunt legs and SOC service).
- Campaign/infra/earlywarn/platform data → shared global surface,
  matching M51/M53/M54 semantics (verified in tests: orgB sees its own
  investigations/incidents but the same global campaign counts).

## Frontend — `GlobalDashboard.tsx` + `GlobalDashboard.css`

- Sections render as `glass-card` grid (`auto-fit minmax(320px,1fr)`)
  — responsive desktop/mobile via CSS grid + `@media (max-width:640px)`.
- Visualizations are dependency-free: bar rows (divs), volume column
  chart (divs), count maps — real data only.
- States: login gate → loading → error banner → data; each section
  independently shows `Unavailable — <reason>` or `No data in range.`
- Drill-down: sections surface IDs (incident_id, candidate_id,
  campaign_id) that analysts can pivot into via Hunt/SOC/Early Warn
  panels; no dead-end metrics.
- Export button downloads the signed JSON report.

## Performance

- Backend: 6 bounded `find_many` calls (≤2000 docs each) run via
  `asyncio.gather`; measured ~5 ms for ~2,450 in-memory docs.
- Mongo path: queries are simple equality + `$gte` range scans;
  recommended indexes listed in API inventory.
- Frontend: single fetch per range change; bars render ≤ ~15 rows per
  map; volume series ≤ ~31 columns.
