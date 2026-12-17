"""
PhishGuard — Database layer (MongoDB via Motor).

Retry / reconnection behaviour
--------------------------------
``get_db()`` uses a *bounded* reconnection strategy: on first call it creates the
client; if that fails it records the failure timestamp and retries on the next
call only after a configurable back-off period (default 30 s, override via
``DB_RETRY_INTERVAL_SECONDS``).  This means:

* A transient network blip at startup does not permanently disable the database.
* Retries are capped — no infinite loop, no request-blocking spin.
* URL scanning never requires MongoDB; a ``None`` return is handled gracefully by
  every caller.

TLS configuration
-----------------
Certificate validation is **enabled by default**.  Set the environment variable
``MONGODB_TLS_ALLOW_INVALID_CERTIFICATES=true`` only for local development when
your MongoDB instance uses a self-signed certificate.  Production deployments
must leave this unset (or set it to ``false``).
"""
import hashlib
import hmac
import logging
import os
import time

import certifi
from motor.motor_asyncio import AsyncIOMotorClient

logger = logging.getLogger("phishguard.db")


class PersistenceUnavailable(RuntimeError):
    """Raised when a durable write/read is required but MongoDB is unavailable.

    Only raised in ``PHASE2_PERSISTENCE_MODE=strict`` (production fail-closed
    mode).  In the default ``auto`` mode the phase2_store falls back to
    process-local memory and reports the degraded backend honestly.
    """

# ── Client state ──────────────────────────────────────────────────────────────
_db_client: AsyncIOMotorClient | None = None
_last_connect_attempt: float = 0.0          # epoch seconds
_connect_failed: bool = False               # True after a failed attempt

# Back-off before retrying a failed connection (seconds)
_RETRY_INTERVAL = float(os.environ.get("DB_RETRY_INTERVAL_SECONDS", "30"))

# ── TLS ───────────────────────────────────────────────────────────────────────
# Secure default: validate certificates.
# Override only for local dev with self-signed certs.
_ALLOW_INVALID_CERTS_RAW = os.environ.get(
    "MONGODB_TLS_ALLOW_INVALID_CERTIFICATES", "false"
).strip().lower()
_ALLOW_INVALID_CERTS: bool = _ALLOW_INVALID_CERTS_RAW in ("1", "true", "yes")

if _ALLOW_INVALID_CERTS:
    logger.warning(
        "MONGODB_TLS_ALLOW_INVALID_CERTIFICATES is enabled. "
        "Certificate validation is disabled — do NOT use this in production."
    )

# ── Password hashing ──────────────────────────────────────────────────────────
_PBKDF2_ITERATIONS = 200_000


def hash_password(password: str) -> str:
    """Hash a plain-text password with PBKDF2-HMAC-SHA256."""
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, _PBKDF2_ITERATIONS
    )
    return f"pbkdf2_sha256${_PBKDF2_ITERATIONS}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password against a PBKDF2-HMAC-SHA256 hash."""
    try:
        if not stored_hash or not isinstance(stored_hash, str):
            return False
        if not stored_hash.startswith("pbkdf2_sha256$"):
            return False
        _, iterations, salt_hex, expected_hex = stored_hash.split("$", 3)
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(expected_hex)
        actual = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            int(iterations),
        )
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


# ── Connection ─────────────────────────────────────────────────────────────────

# OCI15 — database name is configurable so tests can use an isolated
# database (e.g. MONGO_DB_NAME=phishguard_test) without touching the
# production dataset. Defaults preserve existing behaviour.
DB_NAME = (os.environ.get("MONGO_DB_NAME")
           or os.environ.get("DB_NAME") or "phishguard")


def _db_handle(client: AsyncIOMotorClient):
    return client[DB_NAME]


def _try_create_client() -> AsyncIOMotorClient | None:
    """Attempt to create a new Motor client. Returns the client or None."""
    mongo_uri = os.environ.get("MONGODB_URI", "mongodb://localhost:27017")
    try:
        # OCI16 — TLS kwargs must only apply to TLS URIs. Passing tlsCAFile
        # unconditionally forces TLS on plain mongodb:// connections (CI's
        # ephemeral mongo, local dev), producing SSL handshake failures.
        use_tls = (mongo_uri.startswith("mongodb+srv://")
                   or "tls=true" in mongo_uri.lower())
        kwargs = {}
        if use_tls:
            kwargs["tlsCAFile"] = certifi.where()
            kwargs["tlsAllowInvalidCertificates"] = _ALLOW_INVALID_CERTS
        client = AsyncIOMotorClient(
            mongo_uri,
            # OCI15 — 500 ms was too short for Atlas: SRV DNS + TLS + replica
            # set discovery routinely needs 1–3 s on a cold client, which made
            # the first query after startup (and every reset_db_client) fail
            # with ServerSelectionTimeoutError. 5 s default; override via env.
            serverSelectionTimeoutMS=int(os.environ.get(
                "MONGODB_SERVER_SELECTION_TIMEOUT_MS", "5000")),
            **kwargs,
        )
        logger.info("MongoDB client created (TLS: %s, cert validation: %s).",
                    use_tls, not _ALLOW_INVALID_CERTS if use_tls else "n/a")
        return client
    except Exception as exc:
        logger.warning("Failed to create MongoDB client: %s", exc)
        return None


def get_db():
    """Return the Motor database handle, or ``None`` if unavailable.

    Reconnection policy
    -------------------
    * First call: always attempts to create the client.
    * Subsequent calls after a failure: retried only once ``_RETRY_INTERVAL``
      seconds have elapsed since the last failed attempt.
    * Never blocks; never raises.
    """
    global _db_client, _last_connect_attempt, _connect_failed

    if _db_client is not None:
        try:
            return _db_handle(_db_client)
        except Exception:
            # Client became unusable (e.g. process fork); reset and try below.
            _db_client = None
            _connect_failed = True

    now = time.monotonic()
    if _connect_failed and (now - _last_connect_attempt) < _RETRY_INTERVAL:
        # Still within back-off window — skip this attempt.
        return None

    _last_connect_attempt = now
    client = _try_create_client()
    if client is None:
        _connect_failed = True
        return None

    _db_client = client
    _connect_failed = False
    try:
        return _db_handle(_db_client)
    except Exception:
        return None


def reset_db_client() -> None:
    """Force-reset the cached client (used in tests and after critical errors).

    OCI15 — also best-effort closes the old client so a Motor instance bound
    to a dead event loop (e.g. a finished pytest-asyncio loop) cannot leak
    sockets or poison the next ``get_db()`` call.
    """
    global _db_client, _connect_failed, _last_connect_attempt
    old = _db_client
    _db_client = None
    _connect_failed = False
    _last_connect_attempt = 0.0
    if old is not None:
        try:
            delegate = getattr(old, "delegate", old)
            close = getattr(delegate, "close", None)
            if callable(close):
                close()
        except Exception:
            pass


# ── Persistence mode & health (M38) ───────────────────────────────────────────
#
# PHASE2_PERSISTENCE_MODE
#   "auto"   (default) — memory fallback allowed for dev/test; every fallback
#             is counted and reported via the store health + response header.
#   "strict" — fail closed: persistence operations raise PersistenceUnavailable
#             instead of silently writing to memory.  Required for production
#             SOC/audit workloads.

def persistence_mode() -> str:
    mode = os.environ.get("PHASE2_PERSISTENCE_MODE", "auto").strip().lower()
    return "strict" if mode in ("strict", "required", "production") else "auto"


async def ping_db(timeout: float = None) -> bool:
    """True when MongoDB answers a ping within *timeout* seconds.

    OCI15 — the default must exceed cold server-selection time (Atlas SRV +
    TLS discovery); 0.5 s produced false 'degraded' health reports while the
    cluster was actually reachable.
    """
    import asyncio
    if timeout is None:
        timeout = float(os.environ.get("MONGO_PING_TIMEOUT_SECONDS", "3"))
    db = get_db()
    if db is None:
        return False
    try:
        await asyncio.wait_for(db.command("ping"), timeout=timeout)
        return True
    except Exception as exc:
        logger.debug("MongoDB ping failed: %s", exc)
        return False


async def persistence_state() -> dict:
    """Safe persistence status for health endpoints — never exposes the URI,
    credentials, or host details."""
    db = get_db()
    reachable = await ping_db()
    if db is None:
        state = "unavailable"
    elif reachable:
        state = "connected"
    elif _connect_failed:
        # Last connect attempt failed; bounded retry is pending.
        state = "recovering"
    else:
        state = "degraded"
    return {
        "state": state,
        "mode": persistence_mode(),
        "reachable": reachable,
    }


# ── Index management (M38) ────────────────────────────────────────────────────
#
# Non-unique indexes are always safe to create (duplicates do not matter).
# Unique indexes are ONLY created by ``scripts/create_indexes.py`` after a
# duplicate audit — never automatically at startup.

# (collection, keys, options) — non-unique, justified by real query patterns.
NON_UNIQUE_INDEXES: list[tuple[str, list, dict]] = [
    # users.username is covered by uq_users_username (unique); do not
    # recreate a redundant non-unique twin at startup.
    # hitl_queue: pending-queue scans filter on status; claim/resolve by url
    ("hitl_queue", [("status", 1), ("created_at", -1)], {}),
    ("hitl_queue", [("url", 1), ("status", 1)], {}),
    ("hitl_audit", [("timestamp", -1)], {}),
    # orgs / memberships
    ("orgs", [("org_id", 1)], {}),
    ("org_members", [("org_id", 1)], {}),
    # api_keys: prefix lookup on resolve_key; org-scoped listing
    ("api_keys", [("key_prefix", 1)], {}),
    ("api_keys", [("org_id", 1)], {}),
    # investigations: tenant history + idempotency lookup
    ("investigations", [("org_id", 1), ("created_at", -1)], {}),
    ("investigations", [("org_id", 1), ("creator", 1),
                        ("client_request_id", 1)], {}),
    # soc_incidents: queue filters (org+state, org+assignee, severity)
    ("soc_incidents", [("org_id", 1), ("state", 1), ("created_at", -1)], {}),
    ("soc_incidents", [("org_id", 1), ("assignee", 1)], {}),
    ("soc_incidents", [("org_id", 1), ("severity", 1)], {}),
    # soc_events: per-incident timeline (events use ts, not created_at)
    ("soc_events", [("incident_id", 1), ("ts", 1)], {}),
    # soc notes/reports: per-incident children + public-id lookups
    ("soc_notes", [("note_id", 1)], {}),
    ("soc_notes", [("incident_id", 1), ("created_at", 1)], {}),
    ("soc_reports", [("report_id", 1)], {}),
    ("soc_reports", [("incident_id", 1), ("generated_at", -1)], {}),
    # intel_evidence: scan_id lookups + org timelines
    ("intel_evidence", [("scan_id", 1)], {}),
    ("intel_evidence", [("org_id", 1), ("timestamp", -1)], {}),
    # analyst_feedback: scan/analyst dedup lookups (org_id is not populated)
    ("analyst_feedback", [("scan_id", 1)], {}),
    ("analyst_feedback", [("scan_id", 1), ("analyst", 1)], {}),
    # webhooks: subscription fan-out + delivery records
    ("webhook_subscriptions", [("org_id", 1)], {}),
    ("webhook_subscriptions", [("hook_id", 1)], {}),
    ("webhook_deliveries", [("org_id", 1), ("created_at", -1)], {}),
    ("webhook_deliveries", [("hook_id", 1), ("status", 1)], {}),
    # realtime bus: dedup/delivery-id lookups are unique-indexed separately
    # (partial), so plain equality lookups still need non-unique plans.
    ("platform_events", [("dedup_key", 1)], {}),
    ("platform_events", [("org_id", 1), ("ts", 1), ("event_id", 1)], {}),
    ("platform_events", [("ts", -1)], {}),
    ("rt_subscriptions", [("sub_id", 1)], {}),
    ("rt_subscriptions", [("org_id", 1)], {}),
    ("rt_deliveries", [("delivery_id", 1)], {}),
    ("rt_deliveries", [("sub_id", 1), ("status", 1)], {}),
    ("rt_deliveries", [("status", 1), ("created_at", -1)], {}),
    ("rt_deliveries", [("org_id", 1), ("created_at", -1)], {}),
    # siem / audit / playbooks / monitoring
    ("siem_configs", [("org_id", 1)], {}),
    ("siem_exports", [("org_id", 1), ("ts", -1)], {}),
    ("admin_audit", [("org_id", 1), ("ts", -1)], {}),
    ("response_playbooks", [("org_id", 1)], {}),
    ("response_playbooks", [("playbook_id", 1)], {}),
    ("playbook_executions", [("playbook_id", 1)], {}),
    ("copilot_responses", [("response_id", 1)], {}),
    ("copilot_responses", [("incident_id", 1)], {}),
    ("monitoring_snapshots", [("org_id", 1), ("started_at", -1)], {}),
    ("monitoring_snapshots", [("started_at", -1)], {}),
    # hunt / compliance / forensic
    ("hunt_searches", [("search_id", 1)], {}),
    ("hunt_searches", [("org_id", 1), ("updated_at", -1)], {}),
    ("compliance_exports", [("export_id", 1)], {}),
    ("compliance_exports", [("org_id", 1), ("generated_at", -1)], {}),
    ("forensic_reports", [("report_id", 1)], {}),
    # campaign / graph / behavior / infra modules
    ("campaigns", [("org_id", 1)], {}),
    ("campaign_observations", [("campaign_id", 1)], {}),
    ("campaign_observations", [("domain", 1), ("recorded_at", -1)], {}),
    ("graph_entities", [("org_id", 1)], {}),
    ("graph_edges", [("org_id", 1)], {}),
    ("site_snapshots", [("registrable_domain", 1), ("observed_at", -1)], {}),
    ("site_snapshots", [("org_id", 1)], {}),
    ("infra_observations", [("registrable_domain", 1), ("observed_at", -1)], {}),
    ("infra_observations", [("org_id", 1)], {}),
]


async def ensure_indexes() -> dict:
    """Create the safe (non-unique) index plan.  Idempotent; never raises —
    index failures are logged, not fatal.  Unique indexes are intentionally
    excluded: they require the duplicate audit in scripts/create_indexes.py.
    """
    created, skipped, failed = [], [], []
    db = get_db()
    if db is None:
        return {"created": 0, "skipped": 0, "failed": 0,
                "reason": "mongodb_unavailable"}
    for coll_name, keys, opts in NON_UNIQUE_INDEXES:
        try:
            coll = getattr(db, coll_name)
            existing = await coll.index_information()
            # index_information keys are index names; a matching key spec
            # means the index already exists under some name.
            key_spec = list(keys)
            already = any(
                list(idx.get("key", [])) == key_spec
                for idx in existing.values()
            )
            if already:
                skipped.append(coll_name)
                continue
            await coll.create_index(keys, **opts)
            created.append(coll_name)
        except Exception as exc:
            failed.append({"collection": coll_name, "error": str(exc)})
            logger.warning("create_index %s failed: %s", coll_name, exc)
    if created or failed:
        logger.info("ensure_indexes: created=%d skipped=%d failed=%d",
                    len(created), len(skipped), len(failed))
    return {"created": len(created), "skipped": len(skipped),
            "failed": failed}


# ── Initialisation ─────────────────────────────────────────────────────────────

async def init_db() -> None:
    """Initialise database defaults.  Safe to call even when MongoDB is down."""
    try:
        db = get_db()
        if db is None:
            logger.warning("Database unavailable at startup — skipping init_db.")
            return

        # Remove any lingering insecure demo credentials.
        await db.users.delete_many({"username": "demo"})

        # Seed global stats document if missing.
        global_stats = await db.stats.find_one({"_id": "global"})
        if not global_stats:
            await db.stats.insert_one(
                {"_id": "global", "total_scans": 0, "threats_blocked": 0}
            )

        # Safe (non-unique) indexes only — unique constraints require the
        # duplicate audit performed by scripts/create_indexes.py.
        await ensure_indexes()
    except Exception as exc:
        logger.warning(
            "Database initialisation error (proceeding without DB): %s", exc
        )
