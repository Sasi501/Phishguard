# M53 — Event Architecture

## Audit of pre-existing surfaces

| Surface | Before M53 | M53 role |
|---|---|---|
| `soc_events` | append-only per-incident timeline (`soc_module._audit`) | mirrored onto platform bus as `soc.*` events |
| `webhook_subscriptions`/`webhook_deliveries` | HMAC-signed push fan-out, idempotent, SSRF-safe, bounded retries | unchanged — remains the push channel; platform bus is the durable feed |
| `monitoring_snapshots` | on-demand cycle reports (admin endpoint) | unchanged; feed sync now emits `feed.synced` |
| `campaign_observations`, `infra_observations` | persisted signatures/diffs | emit `campaign.observation`, `infra.observation`/`infra.changed` |
| `platform_events` (new) | — | durable, deduplicated event log — source of truth |

## Components (`realtime_module/bus.py`)

```
producers ──emit()──▶ platform_events (durable, dedup_key)
                          │
                          ├─▶ rt_deliveries (per subscription, pending)
                          │
        consumers ◀── poll_events()  (cursor replay = recovery)
                  ◀── stream_events() (SSE tail + heartbeat)
                          │
        rt_subscriptions (org+actor+types)   rt_metrics (counters/latency)
```

- **Emit** is synchronous-awaited but cheap: one insert + bounded
  subscription fan-out (≤50 subs/event). Producers call `emit_safe`
  (never raises) so eventing can never break the host operation.
- **Deduplication**: `dedup_key = sha256(org|type|subject|time_bucket)`;
  default 300 s window, producers may tune (infra 60 s, campaign 120 s,
  feed 30 s, hunt 60 s; `0` disables). `DuplicateKeyError` on concurrent
  emit also collapses to dedup.
- **Tenant model**: events carry `org_id`; `"*"` = broadcast to all orgs
  (shared infrastructure: infra, campaign, feed). Org events never leak —
  `poll_events`/`stream_events` filter `{org_id} OR {"*"}`.
- **Subscriptions**: per-org, ≤100 active, type filters (`*` allowed),
  `last_seen_at` liveness for delivery dispatch.
- **Deliveries**: `rt_deliveries` records per (event × subscription):
  `pending → delivered | dead`. `dispatch_pending` runs on the live
  path; stale pendings accrue `attempts`; ≥5 attempts or >1 h TTL →
  `dead` (dead-letter). Dead records remain queryable — the event
  payload itself is always recoverable from `platform_events`.
- **SSE**: `GET /api/realtime/stream/` — replay-then-tail; heartbeat
  every 15 s; `Last-Event-ID`/`since`/`since_id` resume.

## Producer wiring (all best-effort)

| Producer | Event(s) | Scope |
|---|---|---|
| `soc_module._audit` | `soc.<action>` (created, transition, note_added, assigned…) | org |
| `investigation_module.record_investigation` | `investigation.created`, `investigation.high_risk` (level high/critical or score ≥80) | org |
| `infra_module.record_infrastructure` | `infra.observation`, `infra.changed` | `*` broadcast |
| feed sync endpoint | `feed.synced` | `*` broadcast |
| `campaign_module.record_observation` | `campaign.observation` | `*` broadcast |
| `hunt_module.engine.search` | `hunt.search_executed` | org |

Detection coverage: high-risk *detections* surface as
`investigation.high_risk` because every modality scan records an
investigation — the event fires exactly where risk is already
normalized, avoiding a second scoring path.
