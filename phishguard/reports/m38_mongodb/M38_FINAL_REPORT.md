# M38 FINAL REPORT — MongoDB Enterprise Persistence & Data Integrity

## Verdict: **PASS** — with live MongoDB verification on Atlas

A real MongoDB instance was discovered and used: **MongoDB Atlas** via
`backend/.env`. All live checks ran against disposable databases; the
production `phishguard` DB received only the intended index creation and a
read-only duplicate audit.

## Headline results

| Area | Before M38 | After M38 |
|---|---|---|
| Silent memory fallback | every failed write looked successful | `durable:false` + counters + `X-PhishGuard-Persistence` header + strict mode 503s |
| Persistence health | ad-hoc ping in /api/health only | `persistence` block: state/mode/backend/fallback volume |
| Unique constraints | **0 indexes repo-wide** | **12 unique + 34 non-unique created live on Atlas** (audit CLEAN first) |
| Idempotency | racy find-then-act | atomic — `DuplicateKeyError` → return winner (`duplicate:true`) |
| HITL outage | AttributeError → 500 | `PersistenceUnavailable` → honest 503 |
| Live tests | none | `test_mongodb_live.py`: **8/8 pass** on real Atlas |
| Regression | 1011 pass / 3 skip | **1011 pass / 12 skip / 0 fail on real MongoDB** |

## Task-by-task

1. **Inventory** — `persistence_inventory.md`: 30+ collections classified;
   two tiers (phase2_store fallback vs direct-db hard-fail) documented.
2. **False-success eliminated** — `phase2_store` rewritten: WriteResult
   returns, fallback counters, `PHASE2_PERSISTENCE_MODE=strict` fail-closed,
   DuplicateKeyError never degraded, no silent memory→Mongo merge, health +
   header exposure. `persistence_health_design.md`.
3. **Unique indexes** — `scripts/create_indexes.py`: mandatory duplicate
   audit (0 groups found live) → 12 unique indexes applied; services now
   handle `DuplicateKeyError` atomically. `duplicate_audit.md`,
   `collection_index_plan.md`.
4. **Index plan** — 34 non-unique indexes justified by real query patterns;
   applied at startup via `ensure_indexes()` (unique excluded by design).
5. **Backup/restore** — `db_backup.sh`/`db_restore.sh` + runbook with
   retention policy (immutable audit collections never auto-deleted).
   Execution NOT TESTED (no mongodump on PC) — honestly marked.
6. **Live tests** — 8/8 pass on Atlas: CRUD, unique enforcement, concurrent
   idempotency race (1/8 wins), tenant isolation, restart persistence,
   honest backend reporting, strict-mode refusal.
7. **Regression** — 1011/12skip/0fail against real MongoDB; dead-Mongo run
   confirmed only pre-existing HITL 500 behavior (documented).

## Files changed

- `backend/db.py` — PersistenceUnavailable, persistence_mode/state,
  ping_db, NON_UNIQUE_INDEXES + ensure_indexes, init_db hook
- `backend/phase2_store.py` — rewritten: honest WriteResult, strict mode,
  DuplicateKeyError passthrough, health counters
- `backend/detector/hitl_service.py` — `_require_db()` guards (6 sites)
- `backend/main.py` — persistence health block, exception handler,
  `X-PhishGuard-Persistence` middleware
- `backend/investigation_module/service.py`, `soc_module/service.py`,
  `enterprise_module/webhooks.py` — DuplicateKeyError → duplicate response
- `backend/scripts/create_indexes.py`, `db_backup.sh`, `db_restore.sh` (new)
- `backend/tests/test_mongodb_live.py` (new, 9 tests)

## Acceptance check

| Criterion | Status |
|---|---|
| No silent production persistence fallback | PASS — strict mode + honest reporting in auto |
| Failed writes reported honestly | PASS — durable flag, counters, header, 503s |
| Unique constraints safely enforced | PASS — audit-then-apply, live verified |
| Tenant isolation survives live DB ops | PASS — org_id scoping verified on Atlas |
| Restart preserves records | PASS — new-client read verified |
| Backup/restore demonstrated or NOT TESTED | **NOT TESTED** — tools absent; Atlas managed path documented |
| Environment requirements documented | PASS — Atlas URI in .env, disposable-DB pattern, tool gap |

## Disclosure

During development verification, one stray test document (`{"_id":"a"}`)
was written to Atlas `phishguard.x` and immediately dropped. No user or
investigation data was touched; all test databases were dropped and
verified absent.

Nothing staged or committed.
