# M38 — Residual Risks

## Accepted / documented

1. **Backup/restore execution NOT TESTED** — `mongodump`/`mongorestore`
   absent on this PC. Atlas managed backup/PITR recommended; scripts +
   runbook provided; live round-trip test exists but skips without tools.
   Action: install MongoDB Database Tools or rely on Atlas snapshots;
   run `test_backup_restore_roundtrip` once tools exist.

2. **Full-suite-on-prod-Mongo caveat** — the test suite assumes
   `reset_memory()` semantics; it does NOT clear Mongo collections. Running
   the suite against the production `phishguard` DB writes test documents.
   M38 regression used a disposable DB — keep it that way. Future work:
   per-test database fixture or collection-drop autouse fixture.

3. **Split-brain window (auto mode)** — during a Mongo outage, memory
   fallback writes are process-local and are never merged back (by design).
   `memory_fallback_active` + `memory_writes` surface the risk in
   `/api/health/`; data written during outage is lost on restart. Strict
   mode eliminates this entirely — **recommended for production**.

4. **HITL outage → HTTP 500** (pre-existing, not introduced): direct-db
   tier has no fallback; pymongo errors propagate as 500 rather than 503.
   Cosmetic honesty gap — the failure IS surfaced, just with wrong status.

5. **Retention policy not enforced** — runbook proposes TTL/manual cleanup;
   immutable collections (`admin_audit`, `intel_evidence`, `hitl_audit`,
   `soc_events`) are protected by policy only, not by a technical control.
   Consider a MongoDB role without delete privileges for the app user.

6. **`get_db()` laziness** — the handle doesn't verify connectivity; health
   state is only as fresh as the last ping/op. `persistence_state()` pings
   on demand (0.5 s timeout) so `/api/health/` is accurate at call time.

7. **Unique indexes on prod were applied from this PC** — audit was clean
   and creation verified, but index builds on large future datasets should
   use `background` builds (Atlas handles this automatically).

8. **API key `key_prefix` collisions** — prefix is 12 chars of a random
   token; `resolve_key` fetches ≤10 candidates by prefix then hash-verifies.
   Unique `key_hash` index guarantees integrity; prefix is indexed
   non-uniquely for lookup speed.

## Environment notes

- MongoDB Atlas credentials live in `backend/.env` (gitignored — verified).
- No local mongod/docker — all live verification went through Atlas.
- `pg_m38_*` test databases fully dropped after use (verified empty list).
