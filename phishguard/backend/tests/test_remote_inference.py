"""OCI-DEPLOY — remote inference adapter + inference-service tests.

Covers:
  * RemoteInferenceClient: auth header, timeout/HTTP-error mapping,
    payload validation, bounded concurrency, circuit breaker.
  * engine_call dispatch: unconfigured->untouched local, remote success
    tagged, prefer-mode labelled fallback, remote_only propagation.
  * Engine wiring: ml_service.predict honours PG_REMOTE_URL_ML_*.
  * Service parity: the FastAPI inference app (real weights for url_ml and
    meta) returns the same scores as the in-process engines.
"""
from __future__ import annotations

import importlib
import json
import os
import sys
import threading
import time
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parents[1]
APP_ROOT = BACKEND.parent
for _p in (str(BACKEND), str(APP_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import httpx  # noqa: E402

from infra_module import remote_inference as ri  # noqa: E402
from infra_module.remote_inference import (  # noqa: E402
    RemoteInferenceClient, RemoteInferenceError, RemoteUnavailable,
    engine_call, reset_clients)


# ── helpers ──────────────────────────────────────────────────────────────────

def _client(handler, **kw):
    return RemoteInferenceClient(
        name="test", base_url="http://svc.test",
        transport=httpx.MockTransport(handler), **kw)


def _ok_score(score=0.42):
    return lambda req: httpx.Response(
        200, json={"ml_score": score, "note": "ok"})


@pytest.fixture(autouse=True)
def _clean_remote_env(monkeypatch):
    for k in list(os.environ):
        if k.startswith("PG_REMOTE_"):
            monkeypatch.delenv(k, raising=False)
    reset_clients()
    yield
    reset_clients()


# ── client unit tests ────────────────────────────────────────────────────────

def test_client_sends_bearer_and_returns_body():
    seen = {}

    def handler(req):
        seen["auth"] = req.headers.get("authorization")
        seen["path"] = req.url.path
        return httpx.Response(200, json={"ml_score": 0.5})

    c = _client(handler, token="sekrit")
    body = c.predict({"url": "https://x.test"})
    assert body["ml_score"] == 0.5
    assert seen["auth"] == "Bearer sekrit"
    assert seen["path"] == "/predict"


def test_client_rejects_out_of_range_score():
    c = _client(lambda r: httpx.Response(200, json={"ml_score": 1.7}))
    with pytest.raises(RemoteInferenceError):
        c.predict({})


def test_client_rejects_missing_score():
    c = _client(lambda r: httpx.Response(200, json={"hello": "world"}))
    with pytest.raises(RemoteInferenceError):
        c.predict({})


def test_client_http_error_and_breaker():
    calls = {"n": 0}

    def handler(req):
        calls["n"] += 1
        return httpx.Response(503)

    c = _client(handler, cb_failures=2, cb_cooldown_s=60)
    for _ in range(2):
        with pytest.raises(RemoteInferenceError):
            c.predict({})
    assert c.circuit_state == "open"
    with pytest.raises(RemoteUnavailable):
        c.predict({})
    assert calls["n"] == 2  # breaker stopped further calls


def test_client_concurrency_cap():
    gate = threading.Event()

    def handler(req):
        gate.wait(2)
        return httpx.Response(200, json={"ml_score": 0.1})

    c = _client(handler, max_concurrency=1)
    results = []
    t = threading.Thread(target=lambda: results.append(c.predict({})))
    t.start()
    time.sleep(0.2)  # let the first call take the only slot
    with pytest.raises(RemoteUnavailable):
        c.predict({})
    gate.set()
    t.join(5)
    assert results and results[0]["ml_score"] == 0.1


def test_client_transport_error_counts_failure():
    def handler(req):
        raise httpx.ConnectError("refused")

    c = _client(handler, cb_failures=1)
    with pytest.raises(RemoteInferenceError):
        c.predict({})
    assert c.circuit_state == "open"


# ── engine_call dispatch ─────────────────────────────────────────────────────

def _mock_client(score=0.33, **kw):
    return _client(_ok_score(score), **kw)


def test_engine_call_unconfigured_is_plain_local():
    out = engine_call("URL_ML", {}, lambda: {"ml_score": 0.9})
    assert out == {"ml_score": 0.9}
    assert "inference_backend" not in out


def test_engine_call_remote_success_tagged(monkeypatch):
    monkeypatch.setattr(ri, "get_client",
                        lambda e: _mock_client(0.33) if e == "URL_ML" else None)
    out = engine_call("URL_ML", {"url": "u"}, lambda: {"ml_score": 0.9})
    assert out["ml_score"] == 0.33
    assert out["inference_backend"] == "remote:url_ml"


def test_engine_call_prefer_falls_back_labelled(monkeypatch):
    monkeypatch.setattr(
        ri, "get_client",
        lambda e: _client(lambda r: httpx.Response(500)))
    monkeypatch.setenv("PG_REMOTE_MODE", "prefer")
    out = engine_call("VISION", {}, lambda: {"vision_score": 0.2})
    assert out["vision_score"] == 0.2
    assert out["inference_backend"] == "local:vision"
    assert "remote_error" in out


def test_engine_call_remote_only_raises(monkeypatch):
    monkeypatch.setattr(
        ri, "get_client",
        lambda e: _client(lambda r: httpx.Response(500)))
    monkeypatch.setenv("PG_REMOTE_MODE", "remote_only")
    with pytest.raises(RemoteInferenceError):
        engine_call("META", {}, lambda: {"meta_score": 0.1})


def test_engine_call_local_mode_disables_remote(monkeypatch):
    monkeypatch.setenv("PG_REMOTE_MODE", "local")
    monkeypatch.setenv("PG_REMOTE_URL_ML_URL", "http://x.test")
    assert ri.get_client("URL_ML") is None


# ── env-driven client construction ───────────────────────────────────────────

def test_get_client_rejects_insecure_remote_url(monkeypatch):
    monkeypatch.setenv("PG_REMOTE_URL_ML_URL", "http://ml.example.com")
    with pytest.raises(RemoteInferenceError):
        ri.get_client("URL_ML")
    # loopback http stays allowed for development
    monkeypatch.setenv("PG_REMOTE_URL_ML_URL", "http://127.0.0.1:8000")
    reset_clients()
    assert ri.get_client("URL_ML") is not None
    # explicit override for trusted private networks
    monkeypatch.setenv("PG_REMOTE_URL_ML_URL", "http://ml.internal")
    monkeypatch.setenv("PG_REMOTE_ALLOW_INSECURE_HTTP", "1")
    reset_clients()
    assert ri.get_client("URL_ML") is not None


def test_engine_call_insecure_url_falls_back_labelled(monkeypatch):
    monkeypatch.setenv("PG_REMOTE_VISION_URL", "http://vision.example.com")
    out = engine_call("VISION", {}, lambda: {"vision_score": 0.5})
    assert out["vision_score"] == 0.5
    assert out["inference_backend"] == "local:vision"
    assert "https" in out["remote_error"]


def test_get_client_from_env(monkeypatch):
    monkeypatch.setenv("PG_REMOTE_URL_ML_URL", "https://ml.example.com/")
    monkeypatch.setenv("PG_REMOTE_URL_ML_TOKEN", "tok")
    monkeypatch.setenv("PG_REMOTE_URL_ML_MAX_CONC", "2")
    c = ri.get_client("URL_ML")
    assert c is not None and c.name == "url_ml"
    assert ri.get_client("VISION") is None  # unconfigured engine untouched


# ── engine wiring: ml_service ────────────────────────────────────────────────

def test_ml_service_uses_remote_when_configured(monkeypatch):
    from ml import ml_service
    monkeypatch.setenv("PG_REMOTE_URL_ML_URL", "http://unused.test")
    monkeypatch.setattr(
        ri, "get_client",
        lambda e: _mock_client(0.77) if e == "URL_ML" else None)
    out = ml_service.predict_url("https://example.com")
    assert out["ml_score"] == 0.77
    assert out["inference_backend"] == "remote:url_ml"


def test_ml_service_unconfigured_unchanged(monkeypatch):
    from ml import ml_service
    out = ml_service.predict_url("https://example.com/path?q=1")
    # real local CatBoost — must not gain remote bookkeeping keys
    assert "inference_backend" not in out
    assert 0.0 <= out["ml_score"] <= 1.0


# ── service-level parity (real weights) ──────────────────────────────────────

def _load_app(engine: str):
    os.environ["INFERENCE_ENGINE"] = engine
    os.environ["PHISHGUARD_BACKEND"] = str(BACKEND)
    os.environ["PG_REMOTE_MODE"] = "local"
    mod = importlib.import_module("services.inference_api.app")
    importlib.reload(mod)
    return mod.app


@pytest.fixture(scope="module")
def url_ml_service():
    from fastapi.testclient import TestClient
    app = _load_app("url_ml")
    with TestClient(app) as client:
        yield client


def test_url_ml_service_parity(url_ml_service):
    from ml.ml_service import predict_url
    url = "https://secure-login-verify.example-account.xyz/signin?session=abc"
    local = predict_url(url)
    remote = url_ml_service.post("/predict", json={"url": url}).json()
    assert remote["ml_score"] == local["ml_score"]
    assert remote["ml_risk_level"] == local["ml_risk_level"]
    assert remote["engine"] == "url_ml"


def test_url_ml_service_validation_and_health(url_ml_service):
    r = url_ml_service.post("/predict", json={})
    assert r.status_code == 422
    r = url_ml_service.post("/predict", json={"url": "https://a.b"},
                            headers={"authorization": "Bearer wrong"})
    # no token configured -> auth open; header is simply ignored
    assert r.status_code == 200
    assert url_ml_service.get("/health").json()["engine"] == "url_ml"


@pytest.fixture(scope="module")
def meta_service():
    from fastapi.testclient import TestClient
    app = _load_app("meta")
    with TestClient(app) as client:
        yield client


def test_meta_service_parity(meta_service):
    import numpy as np
    from ensemble_module.fusion_engine import _meta_learner_local
    scores = {"ml": 0.8, "nlp": 0.4, "vision": 0.3, "domain": 0.2}
    local = _meta_learner_local(scores)
    assert local is not None
    remote = meta_service.post(
        "/predict", json={"scores": scores}).json()
    assert remote["meta_score"] == pytest.approx(local["meta_score"], abs=1e-6)
    assert remote["engine"] == "meta"


def test_meta_service_rejects_bad_payload(meta_service):
    assert meta_service.post("/predict", json={}).status_code == 422
    assert meta_service.post(
        "/predict", json={"scores": {"ml": "x"}}).status_code in (422, 500)


# ── service auth + concurrency ───────────────────────────────────────────────

def test_service_bearer_auth(monkeypatch):
    monkeypatch.setenv("INFERENCE_SERVICE_TOKEN", "s3cret")
    from fastapi.testclient import TestClient
    app = _load_app("meta")
    with TestClient(app) as client:
        assert client.post("/predict", json={"scores": {}}).status_code == 401
        r = client.post(
            "/predict", json={"scores": {"ml": 0.1, "nlp": 0.1,
                                         "vision": 0.1, "domain": 0.1}},
            headers={"Authorization": "Bearer s3cret"})
        assert r.status_code == 200
        assert client.get("/health").json()["auth_required"] is True


def test_remote_inference_module_has_no_to_thread():
    """Adapter is synchronous by design (runs inside pool workers)."""
    import re
    src = (BACKEND / "infra_module" / "remote_inference.py").read_text()
    assert not re.search(r"asyncio\.to_thread\s*\(|run_in_executor\s*\(", src)
