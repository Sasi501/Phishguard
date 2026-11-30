# M53 — Recovery Tests

## Service restart

The durable log is the recovery mechanism: events live in
`platform_events` (Mongo in production, memory fallback in dev/tests).
A restarted process sees all prior events — proven implicitly by every
test that emits then polls in a fresh read path, and explicitly by:

- `test_cursor_recovery_missed_events` — events emitted "while
  disconnected" are returned on reconnect with the last cursor.
- `test_stream_replay_then_tail` — SSE generator replays backlog then
  tails; reconnect from `Last-Event-ID` yields no duplicates.

## Database interruption

- Memory backend: `reset_memory()` simulates a cold store — new reads
  return empty (no phantom events). Tests rely on this isolation.
- Mongo backend: `insert_doc`/`find_many` degrade per `phase2_store`
  policy — strict mode raises `PersistenceUnavailable`; non-strict
  falls back to memory (existing platform behaviour, unchanged by M53).
- Emit path: store failure inside `emit` propagates to `emit_safe`,
  which swallows it — the *host operation* (incident transition,
  investigation record) still completes. Documented trade-off: event
  loss on store outage is possible at emit time; there is no
  producer-side spool (see delivery_guarantees.md).

## Missed-event recovery (the key scenario)

1. Client connects with cursor C → receives events E1..En.
2. Client disconnects; producers emit Em..Ep.
3. Client reconnects passing C (or `Last-Event-ID`) → `poll_events`
   returns exactly Em..Ep (verified: count=2, correct subjects, then
   empty on third poll).

## Dead-letter recovery

Deliveries stuck `pending` with a dead subscriber accrue attempts and
transition to `dead` after 5 cycles or 1 h — queryable via
`/api/realtime/deliveries/`. The event payload remains in
`platform_events` regardless, so dead-lettered deliveries are a
notification gap, never data loss.
