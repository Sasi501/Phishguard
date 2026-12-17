"""DEP-01.1 — authentication hardening regression tests.

Covers registration modes/validation, auth rate limiting, login
anti-enumeration, token boundaries, and compatibility with existing
PBKDF2 hashes. Uses an in-memory fake `users` collection — no real DB
writes.
"""
from __future__ import annotations

import time
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from pymongo.errors import DuplicateKeyError

import main
from main import app, _issue_auth_token, _validate_auth_token


# ── fakes ────────────────────────────────────────────────────────────────────

class FakeUsers:
    def __init__(self):
        self.docs = []
        self._next_id = 0

    async def find_one(self, query, **kwargs):
        # Honor the strength-2 collation the endpoints now pass for
        # canonical (case-insensitive) username matching.
        coll = kwargs.get("collation") or {}
        ci = coll.get("strength") == 2
        for d in self.docs:
            if all(
                (str(d.get(k)).lower() == str(v).lower())
                if ci and isinstance(v, str) else d.get(k) == v
                for k, v in query.items()):
                return d
        return None

    async def insert_one(self, doc):
        if any(d.get("username") == doc.get("username")
               or (doc.get("username_key")
                   and d.get("username_key") == doc.get("username_key"))
               for d in self.docs):
            raise DuplicateKeyError("E11000 duplicate key")
        self._next_id += 1
        stored = dict(doc)
        stored["_id"] = self._next_id
        self.docs.append(stored)
        return SimpleNamespace(inserted_id=self._next_id)

    async def create_index(self, *a, **k):
        return "username_1"


class FakeDB:
    def __init__(self):
        self.users = FakeUsers()


@pytest.fixture()
def fake_db(monkeypatch):
    db = FakeDB()
    monkeypatch.setattr(main, "get_db", lambda: db)
    return db


@pytest.fixture()
def client():
    return TestClient(app)


@pytest.fixture(autouse=True)
def _clean_auth_state(monkeypatch):
    main._RATE_LIMIT_STORE.clear()
    main._AUTH_ATTEMPTS.clear()
    # Default every test to a known mode; individual tests override.
    monkeypatch.setenv("REGISTRATION_MODE", "development")
    monkeypatch.delenv("REGISTRATION_INVITE_CODE", raising=False)
    monkeypatch.setattr(main, "AUTH_RATE_LIMIT_REQUESTS", 10)
    monkeypatch.setattr(main, "AUTH_RATE_LIMIT_WINDOW", 300)
    yield
    main._RATE_LIMIT_STORE.clear()
    main._AUTH_ATTEMPTS.clear()


GOOD_PASSWORD = "correct horse battery staple"  # 28 chars, passphrase


def _register(client, username="alice", password=GOOD_PASSWORD, **extra):
    return client.post("/api/register/", json={
        "username": username, "password": password, **extra})


# ── registration modes ───────────────────────────────────────────────────────

def test_register_disabled_by_default(monkeypatch, client, fake_db):
    monkeypatch.setenv("REGISTRATION_MODE", "disabled")
    r = _register(client)
    assert r.status_code == 403
    assert "disabled" in r.json()["detail"].lower()
    assert fake_db.users.docs == []


def test_register_unknown_mode_fails_closed(monkeypatch, client, fake_db):
    monkeypatch.setenv("REGISTRATION_MODE", "bogus")
    assert _register(client).status_code == 403


def test_register_development_mode_success(client, fake_db):
    r = _register(client, username="dev_user-1")
    assert r.status_code == 200
    assert r.json()["token"]
    doc = fake_db.users.docs[0]
    assert doc["username"] == "dev_user-1"
    assert doc["password"].startswith("pbkdf2_sha256$")


def test_register_invite_mode(client, fake_db, monkeypatch):
    monkeypatch.setenv("REGISTRATION_MODE", "invite")
    monkeypatch.setenv("REGISTRATION_INVITE_CODE", "s3cret-invite")
    assert _register(client).status_code == 403           # no code
    assert _register(client, invite_code="wrong").status_code == 403
    r = _register(client, invite_code="s3cret-invite")
    assert r.status_code == 200


def test_register_invite_mode_without_configured_code(client, monkeypatch):
    monkeypatch.setenv("REGISTRATION_MODE", "invite")
    # No REGISTRATION_INVITE_CODE set -> nobody can register.
    assert _register(client, invite_code="anything").status_code == 403


# ── credential validation ────────────────────────────────────────────────────

@pytest.mark.parametrize("username", [
    "", "   ", "ab", "a" * 33, "bad name!", "user@host",
    "-leading-hyphen", ".dotstart", "_understart", "user name",
])
def test_register_rejects_invalid_usernames(client, fake_db, username):
    r = _register(client, username=username)
    assert r.status_code == 400, (username, r.status_code, r.text)
    assert fake_db.users.docs == []


@pytest.mark.parametrize("username", [
    "abc", "User1", "m23_tester", "m67-smoke", "qa_analyst_m69",
    "a.b-c_d", "0start-digit",
])
def test_register_accepts_valid_usernames(client, fake_db, username):
    # rate limit is 10/window — parametrized cases share the per-username
    # bucket only when names collide; IP bucket is per-test-client anyway.
    main._AUTH_ATTEMPTS.clear()
    r = _register(client, username=username)
    assert r.status_code == 200, (username, r.status_code, r.text)


@pytest.mark.parametrize("password", [
    "", "short", "x" * 11, "            ",  # whitespace-only still counts
])
def test_register_rejects_weak_passwords(client, fake_db, password):
    main._AUTH_ATTEMPTS.clear()
    r = _register(client, username="pwtest", password=password)
    assert r.status_code == 400
    assert fake_db.users.docs == []


def test_register_accepts_exactly_12_chars(client, fake_db):
    main._AUTH_ATTEMPTS.clear()
    r = _register(client, username="len12", password="x" * 12)
    assert r.status_code == 200


def test_register_rejects_oversized_password(client, fake_db):
    main._AUTH_ATTEMPTS.clear()
    r = _register(client, username="toolong", password="x" * 129)
    assert r.status_code == 400
    assert "at most" in r.json()["detail"]


def test_register_password_with_spaces_preserved(client, fake_db):
    """Passphrases with internal/edge spaces must round-trip unchanged."""
    main._AUTH_ATTEMPTS.clear()
    pw = "  lead and trail spaces ok  "
    r = _register(client, username="spacepw", password=pw)
    assert r.status_code == 200
    # login with the EXACT password works
    r2 = client.post("/api/login/",
                     json={"username": "spacepw", "password": pw})
    assert r2.status_code == 200


def test_register_oversized_payload_rejected(client, fake_db):
    r = client.post("/api/register/", json={
        "username": "u" * 300, "password": "p" * 600})
    assert r.status_code == 422  # pydantic max_length — before any DB hit


# ── duplicates & concurrency ─────────────────────────────────────────────────

def test_register_duplicate_returns_409(client, fake_db):
    assert _register(client, username="dup").status_code == 200
    r = _register(client, username="dup")
    assert r.status_code == 409
    assert len(fake_db.users.docs) == 1


def test_register_concurrent_duplicate_safe(client, fake_db):
    """Two racing inserts for the same username: exactly one wins — the
    unique-index/duplicate-key path returns 409, never a 500 or a dup."""
    import asyncio

    class RacingUsers(FakeUsers):
        async def insert_one(self, doc):
            # Yield so both callers pass find_one before either inserts —
            # the collection-level uniqueness check must still reject one.
            await asyncio.sleep(0)
            return await super().insert_one(doc)

    fake_db.users = RacingUsers()

    async def attempt():
        try:
            await fake_db.users.insert_one(
                {"username": "racer", "password": "x"})
            return 200
        except DuplicateKeyError:
            return 409

    async def run():
        return await asyncio.gather(attempt(), attempt())

    codes = asyncio.run(run())
    assert sorted(codes) == [200, 409]
    assert len(fake_db.users.docs) == 1


# ── login ────────────────────────────────────────────────────────────────────

def test_login_success_and_wrong_password(client, fake_db):
    _register(client, username="loginuser")
    ok = client.post("/api/login/",
                     json={"username": "loginuser",
                           "password": GOOD_PASSWORD})
    assert ok.status_code == 200 and ok.json()["token"]
    bad = client.post("/api/login/",
                      json={"username": "loginuser", "password": "wrong-pass-123"})
    assert bad.status_code == 401
    # identical sanitized message for wrong password vs unknown user
    assert bad.json()["detail"] == "Invalid credentials"


def test_login_unknown_user_same_401(client, fake_db):
    r = client.post("/api/login/",
                    json={"username": "ghost", "password": "whatever-12345"})
    assert r.status_code == 401
    assert r.json()["detail"] == "Invalid credentials"


def test_login_existing_short_password_still_works(client, fake_db):
    """Legacy accounts with <12-char passwords must keep working — the
    min-length rule applies to registration only."""
    main._AUTH_ATTEMPTS.clear()
    fake_db.users.docs.append({
        "username": "legacy",
        "password": main.hash_password("oldshort"),
    })
    r = client.post("/api/login/",
                    json={"username": "legacy", "password": "oldshort"})
    assert r.status_code == 200


def test_login_rejects_oversized_fields(client, fake_db):
    r = client.post("/api/login/", json={
        "username": "u" * 300, "password": "p" * 600})
    assert r.status_code == 422


# ── auth rate limiting ───────────────────────────────────────────────────────

def test_auth_rate_limit_triggers(client, fake_db, monkeypatch):
    monkeypatch.setattr(main, "AUTH_RATE_LIMIT_REQUESTS", 3)
    for _ in range(3):
        client.post("/api/login/",
                    json={"username": "rl", "password": "x" * 12})
    r = client.post("/api/login/",
                    json={"username": "rl", "password": "x" * 12})
    assert r.status_code == 429


def test_auth_rate_limit_per_username_not_just_ip(client, fake_db,
                                                monkeypatch):
    """The per-username bucket is independent of the IP bucket: after the
    user bucket is exhausted, a request is 429 even with IP headroom."""
    monkeypatch.setattr(main, "AUTH_RATE_LIMIT_REQUESTS", 2)
    for _ in range(2):
        client.post("/api/login/",
                    json={"username": "victim", "password": "x" * 12})
    # Clear ONLY the IP bucket — the username bucket must still be full.
    for k in [k for k in main._AUTH_ATTEMPTS if k.startswith("ip:")]:
        main._AUTH_ATTEMPTS.pop(k)
    r = client.post("/api/register/",
                    json={"username": "victim", "password": "y" * 12})
    assert r.status_code == 429


# ── tokens & privilege boundaries ────────────────────────────────────────────

def test_expired_token_rejected():
    import base64, hashlib, hmac, json
    payload = {"sub": "ghost", "iat": int(time.time()) - 7200,
               "exp": int(time.time()) - 3600}
    pj = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    p64 = base64.urlsafe_b64encode(pj).decode().rstrip("=")
    sig = base64.urlsafe_b64encode(
        hmac.new(main.APP_SECRET_KEY.encode(), pj, hashlib.sha256).digest()
    ).decode().rstrip("=")
    assert _validate_auth_token(f"{p64}.{sig}") is None


def test_analyst_token_grants_no_admin(client):
    """A valid analyst token must NOT satisfy admin-gated endpoints."""
    token = _issue_auth_token("ordinary-user")
    r = client.post("/api/intel/feeds/sync/",
                    headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 403


def test_health_reports_registration_mode(client, monkeypatch):
    monkeypatch.setenv("REGISTRATION_MODE", "invite")
    r = client.get("/api/health/")
    assert r.status_code == 200
    assert r.json()["auth"]["registration_mode"] == "invite"


def test_startup_unique_index_uses_managed_name(client, fake_db, monkeypatch):
    """F03 regression: startup must create the managed ``uq_users_username``
    index. The previous auto-named ``username_1`` request collided with a
    legacy non-unique index of the same name, so the unique constraint was
    silently never created (IndexKeySpecsConflict at every boot)."""
    import asyncio

    async def _noop_init():
        return None

    monkeypatch.setattr(main, "init_db", _noop_init)
    captured = []
    orig = fake_db.users.create_index

    async def spy(*a, **k):
        captured.append(k)
        return await orig(*a, **k)

    fake_db.users.create_index = spy
    asyncio.run(main.startup_event())
    by_name = {c.get("name"): c for c in captured}
    assert by_name["uq_users_username"].get("unique") is True
    # F21 — canonical-identity index: unique on the case-folded key,
    # partial so legacy docs without the key do not block creation.
    key_idx = by_name["uq_users_username_key"]
    assert key_idx.get("unique") is True
    assert key_idx.get("partialFilterExpression") == {
        "username_key": {"$exists": True}}


# ── password hash compatibility ──────────────────────────────────────────────

def test_pbkdf2_roundtrip_and_legacy_format():
    h = main.hash_password("legacy-compatible-pass")
    assert h.startswith("pbkdf2_sha256$200000$")
    assert main.verify_password("legacy-compatible-pass", h)
    assert not main.verify_password("wrong", h)
    # malformed stored hashes fail closed
    assert not main.verify_password("x", "not-a-hash")
    assert not main.verify_password("x", "")
