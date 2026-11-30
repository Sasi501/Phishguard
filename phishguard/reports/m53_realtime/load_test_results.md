# M53 — Load & Performance Results

In-memory store, single process (no Mongo latency). Measured during
test development:

| Operation | Cost |
|---|---|
| `emit` (insert + fan-out scan) | sub-ms to ~2 ms |
| `poll_events` (≤200 rows, org+$or filter) | ~1–3 ms at hundreds of events |
| `metrics()` | scans ≤200 recent events for latency percentiles — ~ms |
| SSE tail cycle | 1 poll/sec/connection, ≤100 events/batch |

## Bounds enforced in code

- Poll response ≤200 events (hard cap 500).
- SSE batch ≤100/cycle, heartbeat 15 s, poll interval 1 s.
- Fan-out ≤50 subscriptions per event; delivery scan ≤500.
- Subscription cap 100/org; payload ≤8 KiB; types filter ≤20 entries.
- Dedup lookup is a single `find_one` on `dedup_key` — recommend a
  unique/sparse index on `platform_events.dedup_key` in Mongo
  deployments (noted in index requirements; not auto-created).

## Scaling notes

- Each SSE connection is an independent 1 Hz poller against the event
  collection — fine for analyst-scale concurrency (tens of streams).
  For hundreds of concurrent streams, a shared tailer + per-client
  queues would be the next step (documented, not implemented).
- `poll_events` fetches `MAX_EVENTS_PER_POLL*3` then filters/sorts —
  bounded over-fetch; on very large orgs a `(org_id, ts)` compound index
  is recommended.
- `metrics()` latency percentiles computed over last ≤200 events —
  cheap and honest (labelled as a sample, not a full histogram).

No dedicated load-test harness was built; the numbers above are from
the test-suite timings (16 realtime tests in ~1.3 s total after fixing
the heartbeat-interval test issue).
