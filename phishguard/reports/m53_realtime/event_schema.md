# M53 — Event Schema

## `platform_events` (durable log)

```json
{
  "_id": "evt-<16hex>", "event_id": "evt-<16hex>",
  "dedup_key": "<sha256-32hex | null>",
  "org_id": "orgA | '*' (broadcast)",
  "type": "soc.state_changed | investigation.high_risk | ...",
  "subject_id": "incident/investigation/campaign/domain id",
  "ts": 1735000000.123,
  "payload": { "...": "bounded to 8 KiB, _truncated flag on overflow" },
  "source": "soc_module | investigation_module | ...",
  "emit_ms": 0.42
}
```

Cursor = `(ts, event_id)` — replay returns events with `ts > since_ts`
or `ts == since_ts and event_id > since_id`, sorted ascending.

## `rt_subscriptions`

```json
{"sub_id", "org_id", "username", "name",
 "types": ["soc.*"? no — exact types or "*"],
 "created_at", "last_seen_at", "disabled", "disabled_at"}
```

Type matching is exact-string or `"*"` (no glob patterns — keeps the
matcher trivially auditable).

## `rt_deliveries`

```json
{"delivery_id": "dlv-<sha256(event_id|sub_id)[:16]>",
 "event_id", "sub_id", "org_id",
 "status": "pending | delivered | dead",
 "attempts": 0, "created_at", "last_attempt_at",
 "delivered_at", "dead_at"}
```

`delivery_id` is deterministic → re-dispatch is idempotent (same
(event, subscription) never produces two delivery records).

## `rt_metrics` (`_id="global"`)

`emitted`, `deduplicated`, `deliveries_created`, `delivered`, `dead`,
`overflow`, `started_at` — plus computed `latency` (avg/p50/p95/max of
`emit_ms` over last ≤200 events) and live `deliveries_pending`/
`deliveries_dead` counts in the metrics response.

## Emitted event types (registry in `bus.EVENT_TYPES`)

`detection.high_risk` (reserved), `investigation.created`,
`investigation.high_risk`, `campaign.observation`, `campaign.created`,
`infra.observation`, `infra.changed`, `feed.synced`,
`soc.incident_created`/`soc.<action>` family, `hunt.search_executed`.
