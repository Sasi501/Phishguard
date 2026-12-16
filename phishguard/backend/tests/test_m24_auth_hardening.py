"""
M24 — Authentication & authorization hardening regression tests.

Verifies the endpoint auth matrix: admin-gated operations reject missing/
wrong keys, analyst-gated operations reject missing/invalid/expired tokens,
public scanning endpoints remain usable, and analyst identity always comes
from the signed token — never client-supplied fields.
"""

import time

import pytest
from fastapi.testclient import TestClient

from main import app, _issue_auth_token, _validate_auth_token


@pytest.fixture(scope="module")
def client():
    return TestClient(app)


@pytest.fixture(autouse=True)
def _reset_rate_limit():
    """The in-memory rate limiter is shared per-IP across the whole test
    session; clear it so auth-matrix assertions aren't masked by 429s."""
    import main
    main._RATE_LIMIT_STORE.clear()
    yield
    main._RATE_LIMIT_STORE.clear()


def _analyst_headers(user: str = "m24-analyst") -> dict:
    return {"Authorization": f"Bearer {_issue_auth_token(user)}"}


# ── Admin-gated endpoints ───────────────────────────────────────────────────

@pytest.mark.parametrize("method,path", [
    ("post", "/api/ti/refresh/"),
    ("post", "/api/intel/feeds/sync/"),
    ("get", "/api/hitl/pending/"),
    ("post", "/api/hitl/claim/"),
    ("post", "/api/hitl/resolve/"),
    ("get", "/api/hitl/audit-logs/"),
])
def test_admin_endpoints_reject_anonymous(client, method, path):
    r = client.request(method.upper(), path)
    assert r.status_code == 403


def test_admin_endpoints_reject_wrong_key(client):
    r = client.post("/api/intel/feeds/sync/", headers={"X-ADMIN-KEY": "wrong"})
    assert r.status_code == 403


def test_admin_key_unset_denies_by_default(client, monkeypatch):
    monkeypatch.delenv("ADMIN_API_KEY", raising=False)
    # require_admin reads env at call time
    r = client.post("/api/intel/feeds/sync/", headers={"X-ADMIN-KEY": "anything"})
    assert r.status_code == 403


# ── Analyst-gated endpoints ─────────────────────────────────────────────────

def test_hitl_submit_requires_analyst(client):
    r = client.post("/api/hitl/submit/",
                    data={"url": "https://example.com", "user_label": "safe"})
    assert r.status_code == 401


def test_hitl_submit_with_analyst_token(client, monkeypatch):
    # The shared motor client may be bound to a dead event loop from an
    # earlier test file; reset so it rebinds to this client's live loop.
    # OCI15 — isolate writes to a dedicated test database so analyst-case
    # fixtures never touch the production `phishguard` dataset.
    import db
    monkeypatch.setattr(db, "DB_NAME", "phishguard_test_m24")
    db.reset_db_client()
    r = client.post("/api/hitl/submit/",
                    data={"url": "https://m24-test.example.com",
                          "user_label": "safe"},
                    headers=_analyst_headers())
    assert r.status_code == 200


def test_hitl_submit_rejects_bad_label(client):
    r = client.post("/api/hitl/submit/",
                    data={"url": "https://example.com", "user_label": "bogus"},
                    headers=_analyst_headers())
    assert r.status_code == 400


def test_intel_evidence_get_requires_analyst(client):
    assert client.get("/api/intel/evidence/").status_code == 401
    assert client.get("/api/intel/evidence/",
                      headers=_analyst_headers()).status_code == 200


def test_intel_feedback_get_requires_analyst(client):
    assert client.get("/api/intel/feedback/").status_code == 401
    assert client.get("/api/intel/feedback/",
                      headers=_analyst_headers()).status_code == 200


def test_analyst_identity_comes_from_token(client):
    """Client-supplied analyst fields must never override the token identity."""
    token = _issue_auth_token("real-analyst")
    r = client.post("/api/intel/feedback/", json={
        "scan_id": "m24-scan", "verdict": "uncertain",
        "analyst": "impostor"},
        headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
    assert r.json()["feedback"]["analyst"] == "real-analyst"


# ── Token validation ────────────────────────────────────────────────────────

def test_expired_token_rejected():
    # Forge an expired-but-properly-signed token.
    import base64, hashlib, hmac, json
    from main import APP_SECRET_KEY
    payload = {"sub": "ghost", "iat": int(time.time()) - 7200,
               "exp": int(time.time()) - 3600}
    pj = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    p64 = base64.urlsafe_b64encode(pj).decode().rstrip("=")
    sig = base64.urlsafe_b64encode(
        hmac.new(APP_SECRET_KEY.encode(), pj, hashlib.sha256).digest()
    ).decode().rstrip("=")
    assert _validate_auth_token(f"{p64}.{sig}") is None


def test_tampered_token_rejected():
    token = _issue_auth_token("user")
    p64, sig = token.split(".", 1)
    forged = f"{p64}x.{sig}"
    assert _validate_auth_token(forged) is None
    # flip payload to a different user
    import base64, hashlib, hmac, json
    from main import APP_SECRET_KEY
    pj = json.dumps({"sub": "admin", "iat": int(time.time()),
                     "exp": int(time.time()) + 3600},
                    separators=(",", ":"), sort_keys=True).encode()
    p64b = base64.urlsafe_b64encode(pj).decode().rstrip("=")
    assert _validate_auth_token(f"{p64b}.{sig}") is None  # sig no longer matches


def test_garbage_token_rejected():
    for bad in ("", "x", "a.b", "!!!.???", None):
        assert _validate_auth_token(bad) is None


# ── Public endpoints remain usable ──────────────────────────────────────────

def test_public_scan_endpoints_open(client):
    r = client.get("/api/health/")
    assert r.status_code == 200
    # Scan endpoints intentionally public (rate-limited, not auth-gated).
    r = client.post("/api/scan/", data={"url": "https://example.com"})
    assert r.status_code in (200, 422)  # 422 = validation, not auth
    r = client.post("/api/analyze-ensemble/", data={"url": "https://example.com"})
    assert r.status_code in (200, 422)


def test_public_read_endpoints_open(client):
    """Operational read endpoints that expose no analyst data stay public."""
    for path in ("/api/ti/status/", "/api/intel/feeds/", "/api/graph/",
                 "/api/phase2/campaigns/"):
        r = client.get(path)
        assert r.status_code == 200, f"{path} -> {r.status_code}"


def test_error_responses_do_not_leak_internals(client):
    r = client.post("/api/scan/", json={"url": "not a url"})
    body = r.text.lower()
    for leak in ("traceback", "exception", "sql", "mongo", "password"):
        assert leak not in body
