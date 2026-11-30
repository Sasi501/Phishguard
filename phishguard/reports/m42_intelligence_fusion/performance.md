# M42 — Performance Report

Measured on the **in-memory `phase2_store` fallback** (no MongoDB
running locally). Mongo deployments will differ; memory numbers are a
lower bound for correctness, not a production forecast.

## Measured (this machine, CPython, memory backend)

| Operation | Input | Time | Notes |
|---|---|---|---|
| `ingest` new records | 2,000 domains, 1 source | 4.5 s | ~440 rec/s |
| `ingest` same records, 2nd source | 2,000 domains | 20.6 s | upsert path slower — O(n) `find_one` scan per record on 2k docs |
| `lookup` browse | 200 docs | 8.8 ms | bounded LIST_LIMIT=200 |
| `source_reliability` | 2 ingestion runs | ~2.0 s | dominated by `find_many` scans |
| `run_ingestion` | empty stores | ~0 s | adapters read empty indexes |

## Bottleneck (honest)

The memory backend performs a linear scan per `find_one`/`find_many`,
so ingest is **O(batch × existing_docs)** — quadratic growth on the
fallback store. On MongoDB the `indicator_id` lookups hit an index and
this collapses to ~O(batch). Recommendations (not yet implemented):

- Ensure a unique index on `intel_indicators.indicator_id` in Mongo.
- Optional bulk-write path (`bulk_write` upserts) for large feed dumps.
- `LIST_LIMIT`/`MAX_BATCH` caps already bound every public path.

## API bounds

- `MAX_BATCH = 5000` records per ingest call.
- `LIST_LIMIT = 200` on all browse/list endpoints.
- `relationships()` scans ≤200 indicators — bounded.
- Value length ≤2048 chars; evidence_refs ≤10.
