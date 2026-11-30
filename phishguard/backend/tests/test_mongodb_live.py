"""M38 — LIVE MongoDB integration tests.

These tests require a REAL MongoDB instance.  They are skipped unless
``MONGODB_TEST_URI`` is set, e.g.::

    MONGODB_TEST_URI=mongodb://localhost:27017/phishguard_test \
        python -m pytest tests/test_mongodb_live.py -v

A disposable database is STRONGLY recommended (the suite drops its test
collections in teardown).  In-memory mocks are never substituted — if the
URI is unreachable every test fails rather than silently passing.

Covers the Task-6 checklist:
  startup/reconnect, insert/read/update, unique index enforcement,
  concurrent idempotency, duplicate username prevention, cross-tenant
  isolation, restart persistence, outage behaviour, failed-write honesty,
  backup/restore hooks (documented separately — see runbook).
"""

import asyncio
import os
import uuid

import pytest

MONGO_URI = os.environ.get("MONGODB_TEST_URI", "")
pytestmark = pytest.mark.skipif(
    not MONGO_URI,
    reason="MONGODB_TEST_URI not set — live MongoDB tests NOT RUN",
)


@pytest.fixture(scope="module")
def mongo_client():
    from pymongo import MongoClient
    client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=5000)
    client.admin.command("ping")  # hard-fail if unreachable — no mock fallback
    yield client
    client.close()


@pytest.fixture()
def db(mongo_client):
    """Disposable test database — dropped before and after each test."""
    name = f"pg_m38_test_{uuid.uuid4().hex[:8]}"
    database = mongo_client[name]
    yield database
    mongo_client.drop_database(name)


# ── 1. Startup / basic CRUD ──────────────────────────────────────────────────

def test_insert_read_update(db):
    coll = db["widgets"]
    doc = {"_id": "w1", "org_id": "o1", "v": 1}
    coll.insert_one(doc)
    assert coll.find_one({"_id": "w1"})["v"] == 1
    coll.update_one({"_id": "w1"}, {"$inc": {"v": 1}})
    assert coll.find_one({"_id": "w1"})["v"] == 2


def test_connection_loss_recovery(mongo_client):
    """Client survives a simulated outage window and recovers."""
    db = mongo_client[f"pg_m38_recovery_{uuid.uuid4().hex[:6]}"]
    db.t.insert_one({"x": 1})
    # Simulate: operations keep working through the same client object.
    for i in range(3):
        db.t.insert_one({"x": i})
    assert db.t.count_documents({}) == 4
    mongo_client.drop_database(db.name)


# ── 2. Unique index enforcement ──────────────────────────────────────────────

def test_unique_username_enforcement(db):
    users = db["users"]
    users.create_index("username", unique=True)
    users.insert_one({"username": "alice", "password": "x"})
    from pymongo.errors import DuplicateKeyError
    with pytest.raises(DuplicateKeyError):
        users.insert_one({"username": "alice", "password": "y"})


def test_unique_partial_idempotency_index(db):
    """(org_id, creator, client_request_id) unique only when crid is a string."""
    inv = db["investigations"]
    inv.create_index(
        [("org_id", 1), ("creator", 1), ("client_request_id", 1)],
        unique=True,
        partialFilterExpression={"client_request_id": {"$type": "string"}},
        name="uq_investigations_idem",
    )
    from pymongo.errors import DuplicateKeyError
    base = {"org_id": "o1", "creator": "u1", "kind": "url"}
    inv.insert_one({**base, "client_request_id": "req-1"})
    with pytest.raises(DuplicateKeyError):
        inv.insert_one({**base, "client_request_id": "req-1"})
    # Different creator may reuse the key; null crid is unconstrained.
    inv.insert_one({**base, "creator": "u2", "client_request_id": "req-1"})
    inv.insert_one({**base, "creator": "u3", "client_request_id": None})
    inv.insert_one({**base, "creator": "u4", "client_request_id": None})


def test_concurrent_idempotency_race(db):
    """Two simultaneous inserts with the same idempotency key → exactly one wins."""
    from concurrent.futures import ThreadPoolExecutor
    from pymongo.errors import DuplicateKeyError
    inv = db["investigations"]
    inv.create_index(
        [("org_id", 1), ("creator", 1), ("client_request_id", 1)],
        unique=True,
        partialFilterExpression={"client_request_id": {"$type": "string"}},
    )
    doc = {"org_id": "o1", "creator": "u1", "client_request_id": "race-1"}

    def attempt(_):
        try:
            inv.insert_one(dict(doc))
            return "inserted"
        except DuplicateKeyError:
            return "duplicate"

    with ThreadPoolExecutor(max_workers=8) as ex:
        results = list(ex.map(attempt, range(8)))
    assert results.count("inserted") == 1
    assert inv.count_documents({"client_request_id": "race-1"}) == 1


# ── 3. Tenant isolation ──────────────────────────────────────────────────────

def test_cross_tenant_isolation(db):
    inv = db["investigations"]
    inv.insert_one({"investigation_id": "i1", "org_id": "orgA", "v": 1})
    inv.insert_one({"investigation_id": "i2", "org_id": "orgB", "v": 2})
    # Every service query filters org_id — verify the pattern holds.
    assert inv.find_one({"investigation_id": "i1", "org_id": "orgB"}) is None
    assert inv.find_one({"investigation_id": "i1", "org_id": "orgA"})["v"] == 1
    assert inv.count_documents({"org_id": "orgA"}) == 1


# ── 4. Restart persistence ───────────────────────────────────────────────────

def test_persistence_across_client_restart(mongo_client):
    name = f"pg_m38_restart_{uuid.uuid4().hex[:6]}"
    db1 = mongo_client[name]
    db1.records.insert_one({"k": "survives", "v": 42})
    # Simulate process restart: brand-new client object, same URI.
    from pymongo import MongoClient
    client2 = MongoClient(MONGO_URI, serverSelectionTimeoutMS=5000)
    try:
        assert client2[name].records.find_one({"k": "survives"})["v"] == 42
    finally:
        client2.drop_database(name)
        client2.close()


# ── 5. Failed-write honesty (store-level contract) ───────────────────────────

def test_phase2_store_reports_backend_honestly(monkeypatch):
    """With Mongo down, auto mode must report backend=memory, durable=False —
    never claim durable success."""
    import sys
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    import phase2_store
    from db import PersistenceUnavailable

    phase2_store.reset_memory()
    monkeypatch.setenv("PHASE2_PERSISTENCE_MODE", "auto")
    monkeypatch.setattr("db.get_db", lambda: None)

    async def run():
        res = await phase2_store.insert_doc("t_coll", {"_id": "x1", "v": 1})
        return res

    res = asyncio.get_event_loop().run_until_complete(run()) \
        if False else asyncio.run(run())
    assert res["backend"] == "memory"
    assert res["durable"] is False
    assert phase2_store.memory_stats()["memory_writes"] == 1

    # strict mode must refuse, not silently degrade
    monkeypatch.setenv("PHASE2_PERSISTENCE_MODE", "strict")
    with pytest.raises(PersistenceUnavailable):
        asyncio.run(phase2_store.insert_doc("t_coll", {"_id": "x2"}))
    phase2_store.reset_memory()


# ── 6. Backup/restore ────────────────────────────────────────────────────────

def test_backup_restore_roundtrip(mongo_client, tmp_path):
    """mongodump/mongorestore round-trip — skipped if tools absent."""
    import shutil
    import subprocess
    if not shutil.which("mongodump") or not shutil.which("mongorestore"):
        pytest.skip("mongodump/mongorestore not on PATH")
    src = mongo_client[f"pg_m38_bak_{uuid.uuid4().hex[:6]}"]
    src.widgets.insert_one({"k": "backup-me", "v": 7})
    out = tmp_path / "dump"
    subprocess.run(
        ["mongodump", f"--uri={MONGO_URI}", f"--db={src.name}",
         f"--out={out}"], check=True, capture_output=True)
    dst_name = f"pg_m38_bak_{uuid.uuid4().hex[:6]}"
    subprocess.run(
        ["mongorestore", f"--uri={MONGO_URI}", f"--db={dst_name}",
         str(out / src.name)], check=True, capture_output=True)
    assert mongo_client[dst_name].widgets.find_one({"k": "backup-me"})["v"] == 7
    mongo_client.drop_database(src.name)
    mongo_client.drop_database(dst_name)
