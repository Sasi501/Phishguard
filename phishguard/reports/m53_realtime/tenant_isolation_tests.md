# M53 — Tenant Isolation Tests

Covered by `tests/test_realtime.py` (16 tests, all pass).

| Test | Proves |
|---|---|
| `test_org_isolation_and_broadcast` | orgA poll sees own + `*` events, never orgB; orgB symmetric |
| `test_subscribe_list_unsubscribe` | subscriptions org-scoped; cross-tenant list empty, unsubscribe → `LookupError` |
| `test_delivery_fanout_and_dispatch` | orgA event creates delivery only for orgA sub (orgB `*` sub NOT matched — org events don't broadcast) |
| `test_broadcast_reaches_all_orgs` | `*` events fan out to subscriptions in every org |
| `test_soc_incident_emits_platform_events` | SOC-produced events carry the incident's org_id only |
| `test_cursor_recovery_missed_events` | cursor replay cannot cross orgs (query is org-scoped) |

## Mechanism

- `poll_events`/`stream_events` query `{org_id == actor.org} OR
  {org_id == "*"}` — broadcast is opt-in by producer, never accidental.
- Subscription fan-out matches `sub.org_id == event.org_id` **or**
  `sub.org_id == "*"` **or** event is broadcast — org events cannot leak
  to other tenants even if a `*` subscription exists elsewhere.
- `org_id` on every endpoint comes from `_ent_actor` →
  `resolve_principal` (membership record), never client input.
- `unsubscribe`/`delivery_status` verify `doc.org_id == ctx.org_id`.

## Note on `*` subscriptions

An org may create a subscription with `org_id="*"` only if its resolved
org_id literally is `*` — impossible via `resolve_principal` (orgs are
real ids). Broadcast matching is producer-side (`event.org_id="*"`),
which is the intended shared-infrastructure channel.
