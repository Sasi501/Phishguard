#!/usr/bin/env bash
# Roll back to previously deployed images. Runs ON the OCI VM.
# Usage: ./rollback.sh            — uses /opt/phishguard-backups/last-known-good.env
#        LAST_BACKEND=... LAST_FRONTEND=... ./rollback.sh
# The deploy pipeline writes last-known-good.env after every verified release.
set -euo pipefail
cd "$(dirname "$0")/.."

LKG=/opt/phishguard-backups/last-known-good.env
# Explicit LAST_BACKEND/LAST_FRONTEND env wins per-variable; the rest falls
# back to last-known-good.
EXPLICIT_B="${LAST_BACKEND:-}"; EXPLICIT_F="${LAST_FRONTEND:-}"
[ -f "$LKG" ] && . "$LKG"
LAST_BACKEND="${EXPLICIT_B:-${LAST_BACKEND:-}}"
LAST_FRONTEND="${EXPLICIT_F:-${LAST_FRONTEND:-}}"

BACKEND_IMAGE="${LAST_BACKEND:?no last-known-good backend image (set LAST_BACKEND or run after a verified deploy)}"
FRONTEND_IMAGE="${LAST_FRONTEND:?no last-known-good frontend image}"
export BACKEND_IMAGE FRONTEND_IMAGE

echo "== rolling back to =="
echo "  backend:  $BACKEND_IMAGE"
echo "  frontend: $FRONTEND_IMAGE"

docker compose pull backend frontend
docker compose up -d --no-build --remove-orphans backend frontend

# wait for health (same logic as deploy.sh)
for i in $(seq 1 72); do
  if docker compose exec -T backend python -c \
      "import urllib.request,sys;sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/health/',timeout=8).status==200 else 1)" \
      >/dev/null 2>&1; then
    echo "rollback complete — backend healthy"
    exit 0
  fi
  [ "$i" -eq 72 ] && { echo "rollback FAILED: backend unhealthy" >&2; exit 1; }
  sleep 5
done
