#!/usr/bin/env bash
# Deploy a pre-built, digest-pinned release on the OCI VM.
# Usage: BACKEND_IMAGE=ghcr.io/.../backend@sha256:... \
#        FRONTEND_IMAGE=ghcr.io/.../frontend@sha256:... \
#        [TLS=1] [DOMAIN=phishguard.example.com] ./deploy.sh
# Never builds on the VM — images come from the registry by digest.
# backend has no host port; health is checked inside the container.
#
# OCI29 — TLS/mongo reconciliation (OCI11 P1 finding):
#   * mongo is always pulled/kept (persistence must not be skipped).
#   * TLS=1 (or a configured DOMAIN + tls compose profile) brings up the
#     caddy edge and then VERIFIES external HTTPS before declaring success.
#   * Without TLS=1 the deploy stays on the loopback-only dev profile and
#     says so explicitly — no silent "deployed but unreachable" state.
set -euo pipefail
cd "$(dirname "$0")/.."

: "${BACKEND_IMAGE:?set BACKEND_IMAGE (prefer @sha256: digest)}"
: "${FRONTEND_IMAGE:?set FRONTEND_IMAGE (prefer @sha256: digest)}"
export BACKEND_IMAGE FRONTEND_IMAGE
TLS="${TLS:-0}"

# TLS is implied when the operator exports DOMAIN (matches compose profile).
if [ -n "${DOMAIN:-}" ] && [ "$TLS" != "1" ]; then TLS=1; fi

SERVICES="mongo backend frontend"
if [ "$TLS" = "1" ]; then SERVICES="$SERVICES caddy"; fi

echo "== pulling images ($SERVICES) =="
# --profile tls is required for compose to see the caddy service at all.
if [ "$TLS" = "1" ]; then
  docker compose --profile tls pull $SERVICES
else
  docker compose pull $SERVICES
fi

echo "== graceful replacement (90s drain, health-gated deps) =="
if [ "$TLS" = "1" ]; then
  docker compose --profile tls up -d --no-build --remove-orphans $SERVICES
else
  docker compose up -d --no-build --remove-orphans $SERVICES
fi

echo "== waiting for backend health (max 6 min) =="
for i in $(seq 1 72); do
  if docker compose exec -T backend python -c \
      "import urllib.request,sys;sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/health/',timeout=8).status==200 else 1)" \
      >/dev/null 2>&1; then
    echo "backend healthy after ~$((i*5))s"
    break
  fi
  if [ "$i" -eq 72 ]; then echo "backend did not become healthy" >&2; exit 1; fi
  sleep 5
done

if [ "$TLS" = "1" ]; then
  : "${DOMAIN:?set DOMAIN in .env when TLS=1}"
  echo "== verifying external HTTPS for $DOMAIN (max 3 min for LE issuance) =="
  ok=0
  for i in $(seq 1 36); do
    code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 10 \
      "https://$DOMAIN/api/health/" 2>/dev/null || true)
    if [ "$code" = "200" ]; then ok=1; break; fi
    sleep 5
  done
  if [ "$ok" != "1" ]; then
    echo "external HTTPS check failed for https://$DOMAIN (last code: ${code:-none})" >&2
    echo "check: caddy logs, DNS A record, and Let's Encrypt reachability" >&2
    exit 1
  fi
  echo "external HTTPS verified: https://$DOMAIN/api/health/ -> 200"
else
  echo "== TLS not enabled (TLS=0, no DOMAIN) — loopback-only dev profile =="
  echo "   access via SSH tunnel: ssh -L 8080:127.0.0.1:8080 <vm>"
  echo "   for public HTTPS rerun with TLS=1 DOMAIN=<domain>"
fi
