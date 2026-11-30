# M53 — Delivery Guarantees (honest)

## What is guaranteed

- **Durable production**: every accepted event is appended to
  `platform_events` before any fan-out. Store failure propagates to the
  producer's `emit_safe` wrapper (logged, never silent in the sense that
  the host operation still completes — eventing is explicitly
  best-effort and documented as such).
- **Deduplication**: same (org, type, subject, time-bucket) within the
  window collapses to one event — verified by test. Concurrent duplicate
  inserts collapse via `DuplicateKeyError`.
- **At-least-once consumption**: `poll_events`/`stream_events` replay the
  durable log from a `(ts, event_id)` cursor. A client that disconnects
  and reconnects with its last cursor receives every missed event —
  verified by `test_cursor_recovery_missed_events`.
- **Idempotent delivery records**: `delivery_id` is a deterministic hash
  of (event, subscription); fan-out cannot double-record.
- **Dead-letter visibility**: deliveries that can't reach a live
  subscriber for 5 dispatch cycles or >1 h are marked `dead` and remain
  queryable via `/api/realtime/deliveries/` — loss is observable, and
  the payload is always recoverable from `platform_events`.

## What is NOT guaranteed

- **NOT exactly-once.** Live SSE delivery is best-effort; a client may
  receive an event, crash before processing, and see it again on replay.
  Consumers must dedupe by `event_id` (documented; `dedup_key` is also
  present for window-level collapsing).
- **NOT synchronous.** Producers are best-effort (`emit_safe`); a hard
  store outage means events are dropped at emit time — there is no
  producer-side spool. This is a deliberate trade-off to keep detection
  paths fast; the failure mode is observable via missing events, not
  corruption.
- **No ordering guarantee across producers** beyond `(ts, event_id)`
  sort; clock skew between producers can interleave.
- **Push fan-out to webhooks is unchanged** (M33) — it already has its
  own idempotent delivery + bounded retry; platform events do not alter
  webhook semantics.

## Backpressure

- Per-connection SSE tail polls ≤100 events/cycle; clients slower than
  the tail still receive everything via cursor (the durable log is the
  queue — there is no in-memory buffer to overflow).
- Fan-out is bounded: ≤50 subscriptions per event, ≤500 delivery rows
  scanned per dispatch, ≤200 rows per poll response.
- Subscription cap: 100 active per org.
