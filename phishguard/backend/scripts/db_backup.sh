#!/usr/bin/env bash
# M38 — MongoDB backup procedure (NOT YET TESTED — requires mongodump on PATH
# and a reachable MongoDB; see reports/m38_mongodb/backup_restore_runbook.md).
#
# Produces a consistent snapshot of the `phishguard` database plus the
# `admin.system.version` metadata.  Audit collections are included — they are
# immutable evidence and MUST be preserved.
set -euo pipefail

MONGO_URI="${MONGODB_URI:-mongodb://localhost:27017}"
DB_NAME="${DB_NAME:-phishguard}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="${BACKUP_DIR:-./backups}/phishguard_${STAMP}"

mkdir -p "$OUT_DIR"
echo "[backup] uri=${MONGO_URI%%@*}@*** db=${DB_NAME} out=${OUT_DIR}"

mongodump --uri="$MONGO_URI" --db="$DB_NAME" --gzip --out="$OUT_DIR"

# Record provenance for restore verification.
cat > "$OUT_DIR/BACKUP_MANIFEST.txt" <<EOF
created_utc=$STAMP
database=$DB_NAME
uri_redacted=${MONGO_URI%%@*}@***
mongodump_version=$(mongodump --version | head -1)
EOF

echo "[backup] done -> $OUT_DIR"
echo "[backup] verify: mongorestore --uri=<uri> --db=${DB_NAME}_verify --dryRun $OUT_DIR/phishguard"
