# M38 — Backup, Restore & Retention Runbook

> Status: **procedures documented; mongodump/mongorestore NOT installed on
> this PC — backup/restore execution is NOT TESTED live.** Scripts provided
> at `backend/scripts/db_backup.sh` and `db_restore.sh`.

## Environment

- Production DB: MongoDB Atlas (`phishguard` database) per `backend/.env`.
- Atlas provides continuous backups + point-in-time restore (24 h oplog
  window on M10+ tiers) — **verify the cluster tier in Atlas UI**; if PITR
  is unavailable, rely on scheduled `mongodump` below.

## Backup

### Option A — Atlas managed (preferred)
Atlas → Backup → takes continuous snapshots; restore to a new cluster or
point-in-time. No local tooling needed. Verify restore quarterly.

### Option B — mongodump (self-managed / extra safety)

```bash
cd backend
set -a; . ./.env; set +a
./scripts/db_backup.sh
# → ./backups/phishguard_<UTC-timestamp>/ + BACKUP_MANIFEST.txt
```

Schedule daily via cron/Task Scheduler; retain 30 daily + 12 monthly.
Store off-host (S3/GCS) — Atlas credentials in `.env` must never be
committed (already gitignored — verified M36).

## Restore

```bash
./scripts/db_restore.sh ./backups/phishguard_<stamp> --dry-run   # verify first
./scripts/db_restore.sh ./backups/phishguard_<stamp>             # typed confirm
```

Post-restore checklist:
1. `python scripts/create_indexes.py --apply` — rebuild all indexes
   (idempotent; unique indexes re-audited first).
2. Restart backend; verify `GET /api/health/` → `persistence.state=connected`.
3. Spot-check: login, one investigation detail, one SOC incident,
   `/api/hitl/audit-logs/` record count vs pre-incident.
4. **Immutable collections** (`admin_audit`, `intel_evidence`,
   `hitl_audit`, `soc_events`): verify counts match backup exactly —
   these are audit evidence and must never be partially restored.

## Point-in-time recovery

- Atlas: restore-to-time-in-place or clone-to-new (cluster tier dependent).
- Self-managed replica set: `mongorestore --oplogReplay` against an
  oplog window; requires oplog retention ≥ desired RPO.

## Retention policy (proposed — requires owner sign-off)

| Collection | Policy | Mechanism |
|---|---|---|
| `admin_audit`, `hitl_audit`, `intel_evidence`, `soc_events` | **IMMUTABLE — never auto-delete** | none; export/archive externally |
| `webhook_deliveries` | 90 days | manual `delete_many` job or TTL index `{created_at:1}` expireAfterSeconds — NOT yet enabled (decision pending) |
| `monitoring_snapshots` | bounded in-app (MAX_SNAPSHOTS) | already enforced by monitoring.py |
| `siem_exports`, `playbook_executions` | 180 days | same as deliveries |
| `investigations`, `soc_incidents`, `soc_notes`, `soc_reports` | tenant lifecycle — no auto-delete | manual/admin only |
| `users`, `orgs`, `org_members`, `api_keys` | account lifecycle | revoke/rotate flows exist; deletion is admin procedure |

**Rule: never automatically delete immutable audit evidence.** Any TTL or
cleanup job must exclude the four immutable collections above.

## Index recreation

`python scripts/create_indexes.py --apply` is idempotent and re-runs the
duplicate audit before any unique index — safe after every restore.

## Recovery verification

`tests/test_mongodb_live.py::test_backup_restore_roundtrip` performs a
mongodump→mongorestore round-trip into a scratch DB (skipped when the
MongoDB tools are not on PATH — they are NOT on this PC).
