#!/usr/bin/env bash
# OCI17 — executable production container acceptance.
#
# Runs the REAL compose stack (mongo + backend + frontend) on a Docker host
# (GitHub ubuntu-24.04-arm runner = native ARM64, or the OCI VM), executes
# build/runtime/security/reliability/performance checks and writes evidence
# to ./oci17-evidence/.
#
# Usage:  ./oci17_acceptance.sh [--keep]
# Env:    MODELS_ARTIFACT_URL / MODELS_ARTIFACT_SHA256 must be in environment
#         (CI secrets) or already baked — build args are passed through.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OCI_DIR="$(cd "$HERE/.." && pwd)"
EVID="$OCI_DIR/oci17-evidence"
KEEP=0
[ "${1:-}" = "--keep" ] && KEEP=1
mkdir -p "$EVID"

step() { echo; echo "=== OCI17 :: $* ==="; }
fail() { echo "FATAL: $*" >&2; exit 1; }

for cmd in docker curl python3 openssl; do
  command -v "$cmd" >/dev/null || fail "missing required tool: $cmd"
done
docker compose version >/dev/null 2>&1 || fail "docker compose plugin missing"

cd "$OCI_DIR"

# ── 1. Environment ────────────────────────────────────────────────────
step "1. Compose environment"
if [ ! -f .env ]; then
  echo "generating ephemeral .env (CI/test only — never commit)"
  cat > .env <<EOF
APP_SECRET_KEY=$(openssl rand -hex 32)
ADMIN_API_KEY=$(openssl rand -hex 24)
MONGO_ROOT_USER=phishguard
MONGO_ROOT_PASSWORD=$(openssl rand -hex 24)
MONGO_DB=phishguard
DOMAIN=localhost
CORS_ORIGINS=http://localhost:8080
TRUSTED_HOSTS=localhost,127.0.0.1
SCREENSHOT_ENABLED=0
PHASE2_PERSISTENCE_MODE=auto
HTTP_PORT=8080
EOF
fi
chmod 600 .env
# shellcheck disable=SC1091
set -a; . ./.env; set +a

# OCI17.1 — private artifact token: materialize the CI secret into a
# chmod-600 temp file for the BuildKit secret mount. The token is never
# written to .env, image config, logs or GITHUB_ENV.
TOKEN_FILE=""
cleanup() {
  [ -n "$TOKEN_FILE" ] && rm -f "$TOKEN_FILE"
  [ "$KEEP" != "1" ] && docker compose down -v >/dev/null 2>&1
}
trap cleanup EXIT
if [ -n "${MODELS_ARTIFACT_TOKEN:-}" ]; then
  TOKEN_FILE=$(mktemp)
  chmod 600 "$TOKEN_FILE"
  printf '%s' "$MODELS_ARTIFACT_TOKEN" > "$TOKEN_FILE"
  export MODELS_TOKEN_FILE="$TOKEN_FILE"
  echo "models_token secret file prepared (content not logged)"
fi

# ── 2. Compose config validation ──────────────────────────────────────
step "2. docker compose config validation"
docker compose config -q && echo "compose config OK" | tee "$EVID/compose-config.txt"
docker compose config --services | tee "$EVID/compose-services.txt"

# ── 3. Build (timed, native arch) ─────────────────────────────────────
step "3. Image build ($(uname -m))"
ARCH="$(uname -m)"
{
  echo "build_start=$(date -Is) arch=$ARCH"
  time docker compose build
  echo "build_end=$(date -Is)"
} > "$EVID/build.log" 2>&1 || { tail -50 "$EVID/build.log"; fail "compose build failed"; }
tail -15 "$EVID/build.log"
docker images --format '{{.Repository}}:{{.Tag}} {{.Size}}' | tee "$EVID/image-sizes.txt"

# ── 4. Stack up + readiness ───────────────────────────────────────────
step "4. Stack startup"
UP_START=$(date +%s)
docker compose up -d | tee "$EVID/compose-up.log"

wait_http() { # url, timeout_s, label
  local url="$1" limit="$2" label="$3" i
  for i in $(seq 1 "$limit"); do
    if curl -fsS --max-time 5 "$url" >/dev/null 2>&1; then
      local now_s waited
      now_s=$(date +%s); waited=$(( now_s - READY_T0 ))
      echo "$label ready after ${i}x5s polls (${waited}s)"
      return 0
    fi
    sleep 5
  done
  echo "$label NOT ready within ${limit} polls" >&2
  return 1
}
READY_T0=$(date +%s)
wait_http "http://127.0.0.1:8080/api/health/" 180 "backend" \
  || { docker compose logs --tail=100 backend | tee "$EVID/backend-boot-fail.log"; fail "backend never became healthy"; }
NOW_S=$(date +%s); UP_SECS=$(( NOW_S - UP_START ))
echo "stack_up_seconds=$UP_SECS" | tee "$EVID/startup-time.txt"
wait_http "http://127.0.0.1:8080/" 24 "frontend" || fail "frontend not serving"
docker compose ps | tee "$EVID/compose-ps.txt"

# ── 5. Functional acceptance ──────────────────────────────────────────
step "5. Functional checks (oci17_checks.py)"
python3 "$HERE/oci17_checks.py" "http://127.0.0.1:8080" \
  "$EVID/checks-phase1.json" | tee "$EVID/checks-phase1.log"
PHASE1_RC=${PIPESTATUS[0]}

# ── 6. Image inspection ───────────────────────────────────────────────
step "6. Image inspection"
BACKEND_IMG=$(docker compose images backend --format '{{.Repository}}:{{.Tag}}' | head -1)
FRONTEND_IMG=$(docker compose images frontend --format '{{.Repository}}:{{.Tag}}' | head -1)
{
  echo "backend_image=$BACKEND_IMG"
  docker image inspect "$BACKEND_IMG" --format \
    'user={{.Config.User}} exposed={{.Config.ExposedPorts}} size={{.Size}}'
  docker image inspect "$FRONTEND_IMG" --format \
    'user={{.Config.User}} size={{.Size}}'
  echo "--- no .env baked into backend ---"
  docker run --rm --entrypoint python "$BACKEND_IMG" -c \
    "import os;print('.env present:', os.path.exists('/app/.env'))"
  echo "--- model manifest spot-check inside image ---"
  docker run --rm --entrypoint python "$BACKEND_IMG" -c "
import hashlib, json, os
man = json.load(open('/app/MODEL_MANIFEST.json'))
ok, bad, missing = 0, [], []
for m in man['models']:
    p = m['path']
    # manifest paths are repo-relative (backend/..., extension/...);
    # image WORKDIR=/app holds the backend context, so strip 'backend/'.
    cands = ['/app/'+p, '/app/'+p.removeprefix('backend/'),
             '/app/backend/'+p]
    hit = next((c for c in cands if os.path.exists(c)), None)
    if hit is None:
        missing.append(p); continue
    if hashlib.sha256(open(hit,'rb').read()).hexdigest() == m['sha256']:
        ok += 1
    else:
        bad.append(p)
print(f'models verified in-image: {ok}, mismatched: {bad}, absent: {missing}')
"
} | tee "$EVID/image-inspect.txt"

# ── 7. Reliability ────────────────────────────────────────────────────
step "7a. Backend restart"
docker compose restart backend >/dev/null
READY_T0=$(date +%s)
wait_http "http://127.0.0.1:8080/api/health/" 60 "backend-after-restart" \
  || fail "backend did not recover after restart"

step "7b. Mongo restart + persistence"
# Seed a known user BEFORE the mongo restart — login succeeding after the
# restart proves the named volume survived container recreation.
PUSER="oci17_persist_$(date +%s)"
PUSER_PW="pw-$(openssl rand -hex 12)"
curl -fsS --max-time 30 -X POST http://127.0.0.1:8080/api/register/ \
  -H 'Content-Type: application/json' \
  -d "{\"username\":\"$PUSER\",\"password\":\"$PUSER_PW\"}" \
  > "$EVID/persist-user-seed.json" || fail "could not seed persistence user"
docker compose restart mongo >/dev/null
READY_T0=$(date +%s)
i=0
until docker exec "$(docker compose ps -q mongo)" mongosh --quiet \
    -u "$MONGO_ROOT_USER" -p "$MONGO_ROOT_PASSWORD" \
    --authenticationDatabase admin --eval 'db.adminCommand({ping:1}).ok' \
    >/dev/null 2>&1; do
  i=$((i+1)); [ $i -gt 60 ] && fail "mongo did not recover"; sleep 5
done
echo "mongo recovered after ~$((i*5))s"
sleep 15  # let Motor reconnect (bounded retry backoff)
ST=$(curl -s -o "$EVID/persist-login.json" -w '%{http_code}' --max-time 30 \
  -X POST http://127.0.0.1:8080/api/login/ \
  -H 'Content-Type: application/json' \
  -d "{\"username\":\"$PUSER\",\"password\":\"$PUSER_PW\"}")
if [ "$ST" = "200" ] && grep -q '"token"' "$EVID/persist-login.json"; then
  echo "PASS: user persisted across mongo restart (volume intact)" \
    | tee "$EVID/persistence.txt"
else
  echo "FAIL: login after mongo restart returned $ST" \
    | tee "$EVID/persistence.txt"
fi

step "7c. Graceful shutdown"
docker compose stop backend >/dev/null
EXIT_CODE=$(docker inspect -f '{{.State.ExitCode}}' \
  "$(docker compose ps -aq backend | head -1)" 2>/dev/null || echo "?")
echo "backend_exit_code=$EXIT_CODE" | tee "$EVID/graceful-shutdown.txt"
docker compose up -d backend >/dev/null
READY_T0=$(date +%s)
wait_http "http://127.0.0.1:8080/api/health/" 120 "backend-after-stop" \
  || fail "backend did not come back after stop/start"

step "7d. Backup + isolated restore"
# mongodump inside mongo container → gzip archive on host
mkdir -p "$EVID/backups"
docker exec "$(docker compose ps -q mongo)" mongodump \
  --archive --gzip -u "$MONGO_ROOT_USER" -p "$MONGO_ROOT_PASSWORD" \
  --authenticationDatabase admin > "$EVID/backups/oci17-$(date +%Y%m%d-%H%M%S).archive.gz"
BK=$(ls -t "$EVID/backups/"*.gz | head -1)
gzip -t "$BK" && echo "backup gzip integrity OK: $BK ($(du -h "$BK"|cut -f1))"
# restore into isolated DB (never touches phishguard data)
docker exec -i "$(docker compose ps -q mongo)" mongorestore \
  --archive --gzip -u "$MONGO_ROOT_USER" -p "$MONGO_ROOT_PASSWORD" \
  --authenticationDatabase admin \
  --nsFrom "$MONGO_DB.*" --nsTo "oci17_restore.*" < "$BK" \
  && echo "isolated restore OK (ns→oci17_restore.*)" \
  || echo "isolated restore FAILED (see above)" | tee "$EVID/restore.txt"

# ── 8. Performance / resource snapshot ────────────────────────────────
step "8. Resource snapshot"
docker stats --no-stream --format \
  'table {{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.MemPerc}}' \
  | tee "$EVID/docker-stats.txt"
docker system df | tee "$EVID/docker-df.txt"
docker images --format '{{.Repository}}:{{.Tag}} {{.Size}}' \
  >> "$EVID/image-sizes.txt"

# ── Verdict ───────────────────────────────────────────────────────────
step "OCI17 evidence summary"
echo "phase1_checks_rc=$PHASE1_RC" | tee "$EVID/verdict.txt"
echo "stack_up_seconds=$UP_SECS arch=$ARCH" | tee -a "$EVID/verdict.txt"
ls -la "$EVID" | tee -a "$EVID/verdict.txt"

echo "evidence dir: $EVID"
# teardown + token-file cleanup handled by EXIT trap
exit "$PHASE1_RC"
