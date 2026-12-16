#!/usr/bin/env bash
# Pre-deployment MongoDB backup. Runs ON the OCI VM inside the compose dir.
# Usage: ./pre_deploy_backup.sh [keep_count]
# Requires: docker compose stack up, MONGO_ROOT_USER/PASSWORD in .env.
set -euo pipefail
cd "$(dirname "$0")/.."
KEEP="${1:-14}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
BACKUP_DIR="${BACKUP_DIR:-/opt/phishguard-backups}"
mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"

set -a; . ./.env; set +a
OUT="$BACKUP_DIR/mongo-$STAMP.archive.gz"

docker compose exec -T mongo mongodump --archive --gzip \
  -u "$MONGO_ROOT_USER" -p "$MONGO_ROOT_PASSWORD" \
  --authenticationDatabase admin "${MONGO_DB:-phishguard}" > "$OUT"

# Integrity: gzip must decompress and archive must be non-trivial
gzip -t "$OUT"
SIZE=$(stat -c%s "$OUT")
if [ "$SIZE" -lt 1024 ]; then
  echo "backup suspiciously small (${SIZE}B) — aborting deploy" >&2
  exit 1
fi

# Rotate: keep newest $KEEP dumps
ls -1t "$BACKUP_DIR"/mongo-*.archive.gz | tail -n +$((KEEP + 1)) | xargs -r rm -f
echo "backup ok: $OUT (${SIZE} bytes)"
