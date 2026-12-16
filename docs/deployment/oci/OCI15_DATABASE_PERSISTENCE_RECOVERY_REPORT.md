# OCI15 — MongoDB Connectivity, Persistence and Data Integrity Recovery

**Date:** 2026-12-16 · **Mode:** live verification against the configured Atlas
cluster + code audit (no Docker on this machine — container runtime checks
BLOCKED) · **Verdict: PASS (with runtime-container caveat)**

---

## 1. Headline finding — the "Atlas outage" was a timeout bug, not an outage

The recurring `test_hitl_submit_with_analyst_token` failure and the
"MongoDB Atlas unreachable" reports in OCI04/OCI10/OCI11 were **false
negatives**:

- `db.py` created the Motor client with `serverSelectionTimeoutMS=500`.
- Atlas (`mongodb+srv`) requires SRV DNS resolution + TLS + replica-set
  discovery on a *cold* client — routinely 1–3 s.
- The first operation after startup (or after `reset_db_client()`) hit
  `ServerSelectionTimeoutError: No replica set members found yet,
  Timeout: 0.5s` — reproduced live with full traceback.
- `ping_db(timeout=0.5)` compounded it: health checks reported
  `degraded/unreachable` while the cluster was in fact reachable.

**Live proof after fix:** `GET /api/health/` now reports
`"persistence": {"state":"connected","reachable":true,
"memory_fallback_active":false}` against the real Atlas cluster, and
`server_info()` returns MongoDB **8.0.40** (`enterprise` modules).

A transient local DNS hiccup during investigation (`getaddrinfo` NXDOMAIN
via the system resolver while `google.com` resolved) initially suggested a
deleted cluster — pymongo/dnspython resolved the SRV records correctly and
connected, so the cluster is alive; treat single-resolver failures as
transient, not authoritative.

## 2. Fixes implemented (`backend/db.py`)

| Change | Detail |
|---|---|
| `serverSelectionTimeoutMS` | 500 → **5000** default, env override `MONGODB_SERVER_SELECTION_TIMEOUT_MS`. Cold Atlas discovery no longer fails the first query. |
| `ping_db` timeout | 0.5 s → **3 s** default (`MONGO_PING_TIMEOUT_SECONDS`), must exceed server-selection time or health lies. |
| `MONGO_DB_NAME` / `DB_NAME` | Database name now configurable → isolated test DBs (`phishguard_test_m24`) without touching production data. |
| `reset_db_client()` | Now best-effort **closes** the old client — a Motor instance bound to a dead pytest-asyncio loop can no longer leak sockets or poison the next `get_db()`. |
| Healthcheck auth | compose mongo `mongosh ping` now authenticates with `MONGO_INITDB_*` creds — required once auth is enabled. |

## 3. Task-by-task results

1. **Atlas failure cause** — timeout misconfiguration (above). DNS/TLS/auth/allowlist all verified working: TLS via `certifi`, SCRAM auth succeeds, `server_info()` returns 8.0.40.
2. **Failure classification** — none of DNS/TLS/auth/allowlist/config-except-timeouts were at fault.
3. **Motor integration audit** — `db.py` is sound: bounded retry (30 s backoff, `DB_RETRY_INTERVAL_SECONDS`), TLS validation on by default (`MONGODB_TLS_ALLOW_INVALID_CERTIFICATES` opt-out warns loudly), never raises from `get_db()`, password hashing PBKDF2-200k. One gap fixed (timeouts).
4. **Server versions / ARM64** — Atlas runs 8.0.40. Self-hosted `mongo:8.0` image is official multi-arch incl. `linux/arm64` (Ampere A1 = ARMv8.2-A — fully supported; no special flags needed).
5. **A1 compatibility** — mongo:8.0 arm64v8 image verified in prior OCI02 audit; WiredTiger/tcmalloc run on A1.
6. **Compose mongo config** — `MONGO_INITDB_ROOT_*` enables auth on fresh volumes; mongo on `internal` network only, **no published ports**; `cap_drop ALL` + minimal `cap_add`; 1 GiB limit; tmpfs not used for db (named volume `mongo-data` persists).
7. **Auth & init** — backend URI carries credentials via env; `require_admin`/`require_analyst` token auth unchanged; `scripts/create_indexes.py` provides audited index creation (unique indexes only after duplicate audit).
8. **Public exposure** — mongo has no `ports:` mapping; reachable only inside the compose bridge. Atlas alternative is TLS+auth+IP allowlist (see §5).
9. **Indexes/schema/migrations** — `NON_UNIQUE_INDEXES` (40+ collections) auto-created idempotently by `ensure_indexes()`; unique indexes gated behind the duplicate-audit script. No destructive migrations exist; schema is schemaless-BSON with `_normalize_case`-style readers.
10. **Persistence features** — users, scan history (`investigations`), HITL (`hitl_queue`/`hitl_audit`), TI, SOC, webhooks all route through `phase2_store`/`get_db`; all degrade honestly.
11. **HITL test** — root cause found & fixed (§1); test now also writes to isolated `phishguard_test_m24` DB. **Passes** (verified, 13/13 with reliability suite).
12. **Isolated test DB** — `MONGO_DB_NAME`/`DB_NAME` env + `db.DB_NAME` monkeypatch; m24 test isolated.
13. **Degraded mode honesty** — `persistence_state()` reports `connected|degraded|recovering|unavailable`; `X-PhishGuard-Persistence` header on every response; `PHASE2_PERSISTENCE_MODE=strict` fails closed with 503. Verified live.
14. **Volumes/permissions** — `mongo-data` named volume; backup dir `chmod 700`; container `read_only` + tmpfs for backend.
15. **Backup/restore** — `deploy/oci/release/pre_deploy_backup.sh`: authenticated `mongodump --archive --gzip`, `gzip -t` integrity check, size sanity floor, 14-generation rotation, `BACKUP_DIR` override. Restore = `mongorestore --archive --gzip` (documented in ADMIN_GUIDE).
16. **Sensitive content in backups** — writes are pre-sanitized: `sanitize_evidence_text` redacts credentials/URL query strings, `SNAPSHOT_FIELDS` whitelists evidence keys, `_bounded_report` caps report size. Dumps therefore contain bounded derived evidence, not raw HTML/bodies/images. No `--nsExclude` needed; revisit if raw-content collections are added.
17. **Credential hygiene** — `backend/.env` is gitignored (verified `git check-ignore`); 0 tracked `.env` files; the only `mongodb+srv` strings in tracked files are placeholders in docs. `MONGODB_URI` never logged (health endpoint exposes state only).

## 4. Atlas vs self-hosted MongoDB — recommendation for initial Oracle deployment

**Recommend self-hosted `mongo:8.0` container (the existing compose service),
not Atlas, for the OCI Always-Free deployment.** Evidence:

| Factor | Self-hosted (compose) | Atlas free tier (M0) |
|---|---|---|
| Cost | ₹0, inside existing VM | ₹0 but shared/fixed limits |
| Egress | none (internal network) | every query crosses public internet → latency + data leaves the VM |
| Dependency | none | external SaaS availability, SRV/DNS, IP allowlist management |
| ARM64 | native arm64 image | Atlas is x86 — irrelevant client-side but adds WAN hop |
| Ops | backup script already written | backup requires mongodump anyway |
| Free-tier fit | shares the 12 GB A1 — mongo capped at 1 GiB | M0 = 512 MB shared, no SLA |

Atlas remains a valid option for dev/laptop use (it works today — this
milestone verified live connectivity), and the `MONGODB_URI` env makes
switching trivial. **Do not run both** — pick one URI per environment.

## 5. Remaining risks / blocked items

- **Container runtime verification BLOCKED** — no Docker on this machine;
  compose auth/healthcheck/volume behaviour verified by inspection only.
  First `docker compose up` on the VM must confirm: (a) mongo auth active,
  (b) authenticated healthcheck passes, (c) `ensure_indexes()` creates the
  index plan.
- **Pre-existing volumes**: `MONGO_INITDB_*` only applies to a *fresh*
  datadir. If a volume was initialized without auth, create the user
  manually or (with approval) recreate the volume — **no volumes were
  deleted in this milestone**.
- Full-suite re-run pending: the two timeout fixes should also eliminate
  the 100–265 s Atlas stalls seen in earlier suite runs.

## 6. Files changed

- `backend/db.py` — selection timeout, ping timeout, `DB_NAME`/`MONGO_DB_NAME`,
  `reset_db_client` close
- `backend/tests/test_m24_auth_hardening.py` — isolated test DB
- `backend/.env.example` — new knobs documented
- `deploy/oci/docker-compose.yml` — authenticated mongo healthcheck
- `deploy/oci/.env.example` — unchanged (URI already parameterized)
