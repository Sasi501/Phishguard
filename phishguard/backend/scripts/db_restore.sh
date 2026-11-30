#!/usr/bin/env bash
# M38 — MongoDB restore procedure (NOT YET TESTED — requires mongorestore on
# PATH and a reachable MongoDB; see reports/m38_mongodb/backup_restore_runbook.md).
#
# SAFETY: restores into the target DB only after explicit confirmation.
# Point-in-time recovery requires a replica set + oplog — see runbook.
set -euo pipefail

MONGO_URI="${MONGODB_URI:-mongodb://localhost:27017}"
DB_NAME="${DB_NAME:-phishguard}"
BACKUP_DIR="${1:?usage: db_restore.sh <backup_dir> [--dry-run]}"
DRY_RUN="${2:-}"

if [ ! -d "$BACKUP_DIR/phishguard" ]; then
  echo "ERROR: $BACKUP_DIR/phishguard not found — is this a mongodump dir?" >&2
  exit 2
fi

echo "[restore] source=$BACKUP_DIR target_db=$DB_NAME uri=${MONGO_URI%%@*}@***"
if [ "$DRY_RUN" = "--dry-run" ]; then
  mongorestore --uri="$MONGO_URI" --nsFrom="phishguard.*" \
    --nsTo="${DB_NAME}_restore_check.*" --dryRun "$BACKUP_DIR/phishguard"
  echo "[restore] dry-run complete (no data written)"
  exit 0
fi

read -r -p "Type the database name '$DB_NAME' to confirm restore: " confirm
[ "$confirm" = "$DB_NAME" ] || { echo "aborted"; exit 1; }

mongorestore --uri="$MONGO_URI" --db="$DB_NAME" --gzip "$BACKUP_DIR/phishguard"
echo "[restore] done — run scripts/create_indexes.py --apply to rebuild indexes"
echo "[restore] then restart the backend and verify /api/health/ persistence block"
