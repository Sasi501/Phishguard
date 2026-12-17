#!/bin/sh
# OCI29 — least-privilege application user for PhishGuard.
# Runs once on first mongo init (empty volume) via /docker-entrypoint-initdb.d.
# Creates MONGO_APP_USER with readWrite on the application database ONLY —
# the backend must not authenticate as root. Root credentials remain
# available to operators/healthchecks via MONGO_INITDB_* env.
#
# NOTE: initdb scripts only run on an EMPTY data volume. On an existing
# volume, create the user manually (see deploy/oci/README.md) or recreate
# the volume after a verified backup.
set -eu

APP_DB="${MONGO_INITDB_DATABASE:-phishguard}"
APP_USER="${MONGO_APP_USER:-phishguard_app}"
: "${MONGO_APP_PASSWORD:?set MONGO_APP_PASSWORD in .env}"

EVAL='
  const db = db.getSiblingDB("'"$APP_DB"'");
  try { db.createUser({
    user: "'"$APP_USER"'",
    pwd: "'"$MONGO_APP_PASSWORD"'",
    roles: [{ role: "readWrite", db: "'"$APP_DB"'" }]
  }); print("created app user '"$APP_USER"'"); }
  catch (e) { print("app user step: " + e); }
'

# OCI17.2 — mongo image init phases differ across versions: some run
# initdb.d scripts against a temporary mongod WITHOUT auth (credentials
# make mongosh fail), others WITH auth as root. Try authenticated first,
# then fall back to the pre-auth phase so the app user is created either way.
if ! mongosh --quiet \
  -u "$MONGO_INITDB_ROOT_USERNAME" \
  -p "$MONGO_INITDB_ROOT_PASSWORD" \
  --authenticationDatabase admin \
  --eval "$EVAL"; then
  echo "authenticated init failed — retrying without credentials"
  mongosh --quiet --eval "$EVAL"
fi
