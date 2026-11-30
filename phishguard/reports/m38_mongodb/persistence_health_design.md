# M38 — Persistence Health Design

## States

`db.persistence_state()` → one of:

| State | Meaning |
|---|---|
| `connected` | Mongo handle exists AND `ping` succeeds |
| `degraded` | handle exists but ping fails (server unreachable mid-run) |
| `recovering` | last client creation failed; bounded retry (`DB_RETRY_INTERVAL_SECONDS`, default 30 s) pending |
| `unavailable` | no client handle at all |

Exposed via `GET /api/health/` → `persistence` block:
`{state, mode, reachable, store_backend, memory_writes, memory_reads,
memory_fallback_active}`. No URI/credentials/host details are exposed.

## Modes — `PHASE2_PERSISTENCE_MODE`

| Mode | Write behavior on Mongo failure | Read behavior |
|---|---|---|
| `auto` (default, dev/test) | memory fallback, counted, `durable:false` | memory fallback, counted |
| `strict` (production) | **`PersistenceUnavailable` → HTTP 503** | same — fail closed |

`strict` accepts aliases `required`, `production`.

## Honesty mechanisms

1. **WriteResult returns**: `insert_doc`/`update_one` return
   `{"backend": "mongodb"|"memory", "durable": bool, "matched"?}` — callers
   can distinguish durable vs temporary. (Return values are additive;
   existing callers that ignore them are unaffected.)
2. **`X-PhishGuard-Persistence` response header** on every API response:
   `mongodb` | `memory` | `unknown`. Clients can detect degraded mode
   per-response.
3. **Fallback counters**: `memory_writes`/`memory_reads` in health —
   unflushed memory volume since process start.
4. **`memory_fallback_active`** flag: true while fallback traffic occurred —
   memory state is process-local and NEVER merged into Mongo on recovery
   (no silent stale-state merge; recovery = restart or explicit migration).
5. **DuplicateKeyError passthrough**: uniqueness violations propagate in
   all modes — never disguised as memory writes.
6. **`PersistenceUnavailable` → 503** via exception handler (strict mode),
   honest error body `{"detail": "Persistence backend unavailable"}`.

## HITL fix

`hitl_service` now uses `_require_db()` — `get_db() is None` raises
`PersistenceUnavailable` (→503) instead of `AttributeError` (→500).

## Recovery semantics

- Auto mode: Mongo returns → `_mongo_collection` resolves again → ops go to
  Mongo. Memory docs written during outage remain memory-only (invisible to
  Mongo queries) — **documented split-brain window**, surfaced via
  `memory_fallback_active` until restart. No automatic merge (by design —
  merging stale memory into authoritative Mongo could resurrect deleted or
  superseded records).
- Strict mode: outage = immediate 503s; recovery automatic via bounded
  reconnect backoff; no data written during outage is lost because none was
  accepted.
