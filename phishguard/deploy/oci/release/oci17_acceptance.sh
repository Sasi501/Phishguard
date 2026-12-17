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
{
  docker version --format 'server={{.Server.Version}}' 2>/dev/null || docker version
  docker compose version
  docker buildx version 2>/dev/null || true
} | tee "$EVID/tool-versions.txt"
if [ ! -f .env ]; then
  echo "generating ephemeral .env (CI/test only — never commit)"
  cat > .env <<EOF
APP_SECRET_KEY=$(openssl rand -hex 32)
ADMIN_API_KEY=$(openssl rand -hex 24)
MONGO_ROOT_USER=phishguard
MONGO_ROOT_PASSWORD=$(openssl rand -hex 24)
MONGO_APP_USER=phishguard_app
MONGO_APP_PASSWORD=$(openssl rand -hex 24)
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

# OCI17.2 — buildx >=0.37.2 enforces bake filesystem entitlements
# (GHSA-gwr2-q96m-6682): compose delegates `build`/`up` image builds to
# `docker buildx bake --progress=rawjson`, which now requires an explicit
# fs.read grant for every local file outside the build context — including
# the chmod-600 MODELS_TOKEN_FILE that compose generates under $TMPDIR.
# Result on the ARM64 runner: "additional privileges requested:
# --allow=fs.read=/tmp/tmp.XXXX" and a vacuous 0.3s "successful" build.
#
# Fix, scoped to this script's environment only:
#   COMPOSE_BAKE=false                  — opt out of bake delegation where
#                                         the compose version honours it
#                                         (v2.37+); legacy builder path
#                                         passes secrets via the buildkit
#                                         session and needs no fs grant.
#   BUILDX_BAKE_ENTITLEMENTS_FS=0       — where bake is still used, disable
#                                         ONLY the fs.read/fs.write consent
#                                         check (the upstream-documented
#                                         workaround, docker/compose#14285).
# Neither weakens secret isolation: the token is still delivered through
# the BuildKit `secrets:` mount, never into args/env/layers/logs, and SHA-256
# verification still happens inside fetch_models.py at build time.
export COMPOSE_BAKE=false
export BUILDX_BAKE_ENTITLEMENTS_FS=0

# Redact known secret values from anything we print or store as evidence.
sanitize_stream() {
  local out
  out=$(cat)
  local v
  for v in "${MODELS_ARTIFACT_TOKEN:-}" "${MONGO_ROOT_PASSWORD:-}" \
           "${MONGO_APP_PASSWORD:-}" "${APP_SECRET_KEY:-}" \
           "${ADMIN_API_KEY:-}"; do
    [ -n "$v" ] && out=${out//"$v"/"***REDACTED***"}
  done
  printf '%s\n' "$out"
}

# Capture build/container/health state + sanitized logs on failure so a
# broken run produces actionable evidence instead of a bare health timeout.
diagnose() {
  # NB: bash expands ALL words of a `local a=.. b=..$a..` statement before
  # assigning — split declarations or ${label} is unbound under set -u.
  local label="$1"
  local out="$EVID/diagnostics-${label// /_}.log"
  {
    echo "=== $(date -Is) OCI17 diagnostics: $label ==="
    echo "--- tool versions ---"; cat "$EVID/tool-versions.txt" 2>/dev/null || true
    echo "--- compose ps -a ---"; docker compose ps -a || true
    echo "--- compose images ---"; docker compose images || true
    echo "--- backend container state ---"
    local cid; cid=$(docker compose ps -aq backend 2>/dev/null | head -1)
    [ -n "$cid" ] && docker inspect "$cid" \
      --format 'status={{.State.Status}} exit={{.State.ExitCode}} health={{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}} started={{.State.StartedAt}} finished={{.State.FinishedAt}}' || true
    echo "--- host probes (distinguish port-map vs upstream failure) ---"
    for u in "http://127.0.0.1:8080/" "http://127.0.0.1:8080/api/health/"; do
      curl -sS -o /dev/null -w "probe $u -> http_code=%{http_code} err=%{errormsg}\n" \
        --max-time 8 "$u" || true
    done
    echo "--- published ports ---"
    docker ps --filter name=phishguard --format '{{.Names}} | {{.Status}} | {{.Ports}}' || true
    for svc in mongo backend frontend; do
      echo "--- logs: $svc (tail 200, sanitized) ---"
      docker compose logs --tail=200 "$svc" 2>&1 | sanitize_stream || true
    done
  } > "$out" 2>&1
  echo "diagnostics written: $out" >&2
  tail -40 "$out" >&2 || true
}

# ── 2. Compose config validation ──────────────────────────────────────
step "2. docker compose config validation"
docker compose config -q || fail "docker compose config invalid"
echo "compose config OK" | tee "$EVID/compose-config.txt"
docker compose config --services | tee "$EVID/compose-services.txt"

# ── 3. Build (timed, native arch) ─────────────────────────────────────
step "3. Image build ($(uname -m))"
ARCH="$(uname -m)"
BUILD_LOG="$EVID/build.log"
echo "build_start=$(date -Is) arch=$ARCH compose_bake=${COMPOSE_BAKE:-unset} bake_fs_entitlements=${BUILDX_BAKE_ENTITLEMENTS_FS:-unset}" > "$BUILD_LOG"
# OCI17.2 — the build command must be the LAST command whose status the
# group returns. Previously a trailing `echo build_end` masked a failed
# build (group exit = echo's 0) and the script polled health for 15 min.
{ time docker compose build; } >>"$BUILD_LOG" 2>&1
BUILD_RC=$?
echo "build_end=$(date -Is) rc=$BUILD_RC" >> "$BUILD_LOG"
if [ "$BUILD_RC" -ne 0 ]; then
  tail -60 "$BUILD_LOG"
  diagnose "build-failure"
  fail "compose build failed (rc=$BUILD_RC) — see $BUILD_LOG and diagnostics-build-failure.log"
fi
tail -15 "$BUILD_LOG"
docker images --format '{{.Repository}}:{{.Tag}} {{.Size}}' | tee "$EVID/image-sizes.txt"

# ── 4. Stack up + readiness ───────────────────────────────────────────
step "4. Stack startup"
UP_START=$(date +%s)
# pipefail is set: a failed `up` propagates through tee — abort immediately
# instead of polling a stack that was never created.
if ! docker compose up -d 2>&1 | tee "$EVID/compose-up.log"; then
  diagnose "up-failure"
  fail "docker compose up -d failed — see diagnostics-up-failure.log"
fi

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
  # One verbose probe distinguishes connection-refused (nothing listening /
  # port mapping broken) from an HTTP error status (proxy/upstream issue).
  curl -sS -o /dev/null -w "final_probe url=$url http_code=%{http_code} err=%{errormsg}\n" \
    --max-time 5 "$url" >&2 || true
  return 1
}
READY_T0=$(date +%s)
wait_http "http://127.0.0.1:8080/api/health/" 180 "backend" \
  || { diagnose "backend-not-ready"; fail "backend never became healthy — see diagnostics-backend-not-ready.log"; }
NOW_S=$(date +%s); UP_SECS=$(( NOW_S - UP_START ))
echo "stack_up_seconds=$UP_SECS" | tee "$EVID/startup-time.txt"
wait_http "http://127.0.0.1:8080/" 24 "frontend" \
  || { diagnose "frontend-not-ready"; fail "frontend not serving — see diagnostics-frontend-not-ready.log"; }
docker compose ps | tee "$EVID/compose-ps.txt"

# ── 4b. Mongo app-user auth probe ─────────────────────────────────────
# OCI17.2 — run 49964108073: backend reported persistence reachable:false
# and every auth-dependent check 500/502'd. Probe the least-privilege app
# user directly so a broken init script fails fast with evidence instead
# of surfacing as scattered functional failures 15 minutes later.
step "4b. Mongo app-user authentication probe"
APPPW="$(grep '^MONGO_APP_PASSWORD=' .env | cut -d= -f2-)"
APPUSER="${MONGO_APP_USER:-phishguard_app}"
APPDB="${MONGO_DB:-phishguard}"
if docker exec "$(docker compose ps -q mongo)" mongosh --quiet \
    "mongodb://${APPUSER}:${APPPW}@localhost:27017/${APPDB}?authSource=${APPDB}" \
    --eval 'db.runCommand({ping:1}).ok' 2>/dev/null | grep -q '^1$'; then
  echo "app-user auth OK (${APPUSER}@${APPDB})" | tee "$EVID/mongo-app-auth.txt"
else
  diagnose "mongo-app-auth-failure"
  fail "app user cannot authenticate against mongo — check mongo/init/01-app-user.sh executed on the fresh volume (see diagnostics-mongo-app-auth-failure.log)"
fi

# ── 5. Functional acceptance ──────────────────────────────────────────
step "5. Functional checks (oci17_checks.py)"
python3 "$HERE/oci17_checks.py" "http://127.0.0.1:8080" \
  "$EVID/checks-phase1.json" | tee "$EVID/checks-phase1.log"
PHASE1_RC=${PIPESTATUS[0]}

# ── 6. Image inspection ───────────────────────────────────────────────
step "6. Image inspection"
# OCI17.2 — `docker compose images --format` template fields differ across
# compose versions ({{.Repository}}:{{.Tag}} was rejected by v2.38.2).
# The image names are deterministic from the compose `image:` fields.
BACKEND_IMG="${BACKEND_IMAGE:-phishguard-backend:oci03}"
FRONTEND_IMG="${FRONTEND_IMAGE:-phishguard-frontend:oci03}"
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
docker compose restart backend >/dev/null || { diagnose "restart-backend-failure"; fail "backend restart failed"; }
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
  > "$EVID/persist-user-seed.json" || { diagnose "seed-user-failure"; fail "could not seed persistence user — see diagnostics-seed-user-failure.log"; }
docker compose restart mongo >/dev/null || { diagnose "restart-mongo-failure"; fail "mongo restart failed"; }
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
PERSIST_RC=0
if [ "$ST" = "200" ] && grep -q '"token"' "$EVID/persist-login.json"; then
  echo "PASS: user persisted across mongo restart (volume intact)" \
    | tee "$EVID/persistence.txt"
else
  # OCI17.2 — a failed acceptance check must fail the run, not just the log.
  PERSIST_RC=1
  echo "FAIL: login after mongo restart returned $ST" \
    | tee "$EVID/persistence.txt"
fi

step "7c. Graceful shutdown"
docker compose stop backend >/dev/null
EXIT_CODE=$(docker inspect -f '{{.State.ExitCode}}' \
  "$(docker compose ps -aq backend | head -1)" 2>/dev/null || echo "?")
echo "backend_exit_code=$EXIT_CODE" | tee "$EVID/graceful-shutdown.txt"
docker compose up -d backend >/dev/null || { diagnose "up-backend-failure"; fail "backend up -d failed after stop"; }
READY_T0=$(date +%s)
wait_http "http://127.0.0.1:8080/api/health/" 120 "backend-after-stop" \
  || { diagnose "backend-not-ready-after-stop"; fail "backend did not come back after stop/start"; }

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
echo "persistence_check_rc=$PERSIST_RC" | tee -a "$EVID/verdict.txt"
echo "stack_up_seconds=$UP_SECS arch=$ARCH" | tee -a "$EVID/verdict.txt"
ls -la "$EVID" | tee -a "$EVID/verdict.txt"

echo "evidence dir: $EVID"
# teardown + token-file cleanup handled by EXIT trap
# OCI17.2 — exit nonzero if EITHER the functional checks or the mongo
# persistence check failed (previously a persistence FAIL still exited 0).
FINAL_RC=$(( PHASE1_RC > 0 ? PHASE1_RC : PERSIST_RC ))
exit "$FINAL_RC"
