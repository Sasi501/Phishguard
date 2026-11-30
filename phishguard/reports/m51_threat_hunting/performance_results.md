# M51 — Performance Results

Measured on the in-memory store (no Mongo latency), 600 seeded docs
(300 investigations + 300 incidents, orgA):

| Spec | Hits | Latency |
|---|---|---|
| `entity=any, q=site7` (5 legs) | 6 | ~4 ms |
| `entity=incident, severity=high, limit=200` | 100 | ~2 ms |
| `entity=domain, q=example` (5 legs) | 100 (fetch-capped) | ~2 ms |

## Bounds enforced

- Per-leg fetch: `min(500, offset + limit + 50)` — a leg can never return
  more than 500 docs to the merge step.
- Response page: ≤200 results; `total` is the merged pre-pagination count.
- `timeout_ms`: 200–10 000 per leg (default 3 000); timed-out legs report
  `status=timeout` and set `partial=true` on the response.
- OR branches: ≤4, depth ≤1.
- Saved searches: ≤200 active per org.
- Pivot: ≤100 related items, ≤40 graph nodes, ≤20 evidence rows.

## Scaling notes

- Case-insensitive `contains`/`q` use `$regex` — collection scans on
  large stores. Mitigations documented in `index_requirements.md`
  (text index or normalised search field if collections grow).
- Leg queries run concurrently via `asyncio.gather`; worst-case wall time
  ≈ slowest leg, bounded by `timeout_ms`.
