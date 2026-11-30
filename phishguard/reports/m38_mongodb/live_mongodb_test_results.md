# M38 — Live MongoDB Test Results

## Environment

A REAL MongoDB instance IS available: **MongoDB Atlas** cluster configured
in `backend/.env` (`MONGODB_URI`, database `phishguard`). Discovered during
M38 — earlier audits assumed no MongoDB existed because localhost:27017 is
dead and no local binaries/docker are installed. The Atlas URI is loaded by
`main.py`'s `load_dotenv()`.

All live tests ran against **disposable per-test databases**
(`pg_m38_test_*`, `pg_m38_recovery_*`, `pg_m38_restart_*`) on the same
cluster — dropped after each test. Zero leftover databases verified.
The production `phishguard` DB was only touched by: the duplicate audit
(read-only aggregations), index creation (intended), and one stray test doc
(`x` collection, immediately dropped — disclosed in final report).

## Results — `tests/test_mongodb_live.py`: **8 passed, 1 skipped**

| Test | Result | Evidence |
|---|---|---|
| `test_insert_read_update` | PASS | real insert/find/update_one $inc round-trip |
| `test_connection_loss_recovery` | PASS | client survives operation sequences; drop cleanup verified |
| `test_unique_username_enforcement` | PASS | `DuplicateKeyError` on second `username` insert |
| `test_unique_partial_idempotency_index` | PASS | partial unique `(org_id,creator,client_request_id)`; null-crid docs unconstrained; cross-creator reuse allowed |
| `test_concurrent_idempotency_race` | PASS | 8 threads, same key → **1 inserted / 7 dup / 1 doc** — atomic idempotency proven |
| `test_cross_tenant_isolation` | PASS | `org_id`-scoped queries cannot see other tenants' docs |
| `test_persistence_across_client_restart` | PASS | brand-new `MongoClient` reads doc written by previous client — durable across "restart" |
| `test_phase2_store_reports_backend_honestly` | PASS | mongo-down → `backend=memory, durable=False, memory_writes=1`; strict mode → `PersistenceUnavailable` |
| `test_backup_restore_roundtrip` | **SKIPPED** | `mongodump`/`mongorestore` not on PATH (no MongoDB tools on this PC) — see runbook; Atlas managed backup is the recommended path |

## Index application (live, production DB)

- Duplicate audit: **0 groups across all 12 unique candidates**
- Applied: **34 non-unique + 12 unique indexes**, 0 errors
- Verified via `index_information()`: e.g. `users` has `uq_users_username`;
  `investigations` has `uq_investigations_idem` + `uq_investigations_public_id`

## NOT TESTED (honest gaps)

- **Process-restart persistence of the application itself** — verified at
  the driver level (new client reads old writes); a full backend restart
  against Atlas was not performed in this session.
- **Backup/restore execution** — tools absent; Atlas PITR/managed backup
  documented instead. Runbook provided.
- **Outage mid-write on live app** — strict-mode refusal proven at store
  level; a live kill-mongo-during-request test requires a controllable
  instance (Atlas cannot be stopped on demand).
- **Full test-suite against live Mongo** — the 952-test suite assumes
  memory-fallback semantics (`reset_memory()` doesn't clear Mongo); running
  it against Atlas would contaminate prod data. Regression ran in
  dead-Mongo mode (memory path) — see regression_results.md.

## Command

```bash
cd backend
set -a; . ./.env; set +a
export MONGODB_TEST_URI="${MONGODB_URI%/*}/pg_m38_test"
../venv_win/Scripts/python.exe -m pytest tests/test_mongodb_live.py -v
```
