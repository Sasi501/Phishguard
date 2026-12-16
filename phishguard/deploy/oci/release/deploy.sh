#!/usr/bin/env bash
# Deploy a pre-built, digest-pinned release on the OCI VM.
# Usage: BACKEND_IMAGE=ghcr.io/.../backend@sha256:... \
#        FRONTEND_IMAGE=ghcr.io/.../frontend@sha256:... \
#        ./deploy.sh
# Never builds on the VM — images come from the registry by digest.
# backend has no host port; health is checked inside the container.
set -euo pipefail
cd "$(dirname "$0")/.."

: "${BACKEND_IMAGE:?set BACKEND_IMAGE (prefer @sha256: digest)}"
: "${FRONTEND_IMAGE:?set FRONTEND_IMAGE (prefer @sha256: digest)}"
export BACKEND_IMAGE FRONTEND_IMAGE

echo "== pulling images =="
docker compose pull backend frontend

echo "== graceful replacement (90s drain, health-gated deps) =="
docker compose up -d --no-build --remove-orphans backend frontend

echo "== waiting for backend health (max 6 min) =="
for i in $(seq 1 72); do
  if docker compose exec -T backend python -c \
      "import urllib.request,sys;sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/health/',timeout=8).status==200 else 1)" \
      >/dev/null 2>&1; then
    echo "backend healthy after ~$((i*5))s"
    exit 0
  fi
  [ "$i" -eq 72 ] && { echo "backend did not become healthy" >&2; exit 1; }
  sleep 5
done
