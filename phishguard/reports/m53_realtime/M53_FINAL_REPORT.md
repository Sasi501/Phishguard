# M53 — Real-Time Threat Monitoring & Alert Correlation: Final Report

## Verdict: PASS — 1204 passed / 12 skipped / 0 failed

A durable, deduplicated, tenant-scoped event fabric now carries signals
from every major intelligence surface into a replayable log consumed via
poll and Server-Sent Events.

## Delivered

**`realtime_module/bus.py`** (~430 lines)

- **`platform_events`** — durable append-only log; every event has a
  deterministic `dedup_key` (org|type|subject|time-bucket, default 300 s,
  per-producer tuned) so retries/replays collapse; payload bounded to 8 KiB.
- **`rt_subscriptions`** — org-scoped, ≤100/org, exact-type or `*`
  filters, liveness tracking.
- **`rt_deliveries`** — per-(event × subscription) records:
  `pending → delivered | dead`; deterministic `delivery_id` makes
  fan-out idempotent; dead-letter after 5 attempts or 1 h TTL —
  observable via `/api/realtime/deliveries/`.
- **`rt_metrics`** — emitted/deduped/delivered/dead counters + emit
  latency percentiles (avg/p50/p95/max over last ≤200 events).
- **`poll_events`** — `(ts, event_id)` cursor replay = missed-event
  recovery; **`stream_events`** — SSE replay-then-tail with 15 s
  heartbeats and `Last-Event-ID` resume.

**Producer wiring** (all via `emit_safe`, best-effort, never breaks the
host operation): SOC lifecycle (`soc.*` via `_audit`), investigations
(`investigation.created` + `investigation.high_risk` at level
high/critical or score ≥80 — covers new phishing detections), campaign
observations, infra observations/changes, feed syncs, hunt searches.
Shared-infrastructure events (infra/campaign/feed) emit on the `*`
broadcast org — visible to all tenants by design.

**API** — 7 endpoints: `/api/realtime/events/` (poll), `/stream/` (SSE),
subscriptions CRUD, `/deliveries/`, `/metrics/` — all `_ent_actor`.

## Evidence

- **16 new tests** — dedup, payload bounds, org isolation + broadcast,
  cursor recovery, type filters, subscription lifecycle, delivery
  fan-out/dispatch/dead-letter, broadcast fan-out, metrics, SSE
  replay+tail+reconnect, and live producer integration (SOC incident,
  high/low-risk investigations).
- Targeted: 229 passed; full regression: **1204/12skip/0fail** (216 s).
- Fixed during dev: walrus-operator syntax error; heartbeat-interval
  test slowdown (test-only, patched intervals).

## Honest guarantees (in `delivery_guarantees.md`)

- **At-least-once via durable log + cursor replay — NOT exactly-once.**
  Consumers dedupe by `event_id`.
- Live SSE fan-out is best-effort; store outage at emit time can drop
  events (no producer spool) — deliberate trade-off, documented.
- Dead-letter = observable `dead` status; payload always recoverable
  from `platform_events` — notification gap ≠ data loss.
- No destructive actions ride the bus — events are notifications only.

## Gaps

- Per-connection 1 Hz pollers don't scale to hundreds of streams
  (shared-tailer noted as next step).
- Recommend Mongo indexes: `platform_events(org_id, ts)`,
  `dedup_key` unique/sparse — not auto-created.
- `detection.high_risk` reserved in the registry; currently surfaced as
  `investigation.high_risk` (single normalized risk path).

All 7 reports in `reports/m53_realtime/`. Nothing staged or committed;
existing SOC APIs and webhook delivery semantics unchanged.
