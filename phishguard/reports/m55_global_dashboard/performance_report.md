# M55 — Performance Report

## Backend aggregation (`dashboard_module/overview.py`)

Measured on in-memory store seeded with **2,450 documents**
(600 investigations, 400 incidents, 800 campaign observations,
500 infra observations, 100 platform events, 50 candidates):

| Operation | Latency |
|---|---|
| `overview(actor, "7d")` | **4.6 – 6.9 ms** (5 runs, median ~5.0 ms) |
| `export_report(actor, "30d")` | **5.2 ms** |

Work per request: 6 store queries (investigations, incidents ×2,
observations, infra, events, candidates) + feed_health() (in-memory
telemetry — no network). All run concurrently via `asyncio.gather`.

## Bounds

- Every `find_many` capped at `MAX_DOCS = 2000`; candidates ≤100;
  top-N lists ≤5; geography ≤10 countries.
- Range filter is a single `$gte` cutoff — O(range docs), not O(store).
- Python-side aggregation is linear in returned docs; at the 2000-doc
  cap worst case ≈ tens of ms in memory, dominated by Mongo fetch on
  real deployments.

## Mongo considerations

- Queries are equality + range predicates only — index-friendly.
- Recommended indexes documented in API_inventory.md; without them
  Mongo falls back to collection scans bounded by `limit`.
- `platform_events` grows unboundedly (append-only); the `{type, ts}`
  index keeps the infra-change count cheap. A TTL index on
  `platform_events` is advisable at scale (already noted in M53).

## Frontend

- One fetch per range change; no polling, no chart library bundle
  cost (zero new dependencies).
- Render cost trivial: ≤6 sections, ≤~30 bar rows each, ≤31 volume
  columns. `React` re-renders only on range/data change.
- `auto-fit minmax(320px,1fr)` grid avoids layout thrash; volume bars
  use percentage heights (no measurement passes).

## Scaling notes

- At very large stores the 2000-doc cap means dashboard counts become
  *windowed samples*, not exact totals — acceptable for an overview;
  exact counts could later use `count_documents` aggregations.
- `open_backlog` and feed health are the only all-time/global reads;
  both bounded.
