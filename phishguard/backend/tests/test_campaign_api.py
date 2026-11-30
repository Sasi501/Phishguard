"""
API-level tests for Campaign DNA endpoints (/api/phase2/campaign/*).

Engine boundaries mocked; campaign module runs for real against the
in-memory store.
"""

import sys
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

backend_path = Path(__file__).parent.parent
sys.path.insert(0, str(backend_path))

import phase2_store
from fastapi.testclient import TestClient


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr("db.get_db", lambda: None)
    phase2_store.reset_memory()
    from main import app
    return TestClient(app)


def _domain_result(html=None, url="https://a.example.com/"):
    result = {
        "status": "available",
        "domain_score": 0.4,
        "domain_risk_level": "suspicious",
        "domain_signals": ["domain_relatively_new"],
        "metadata": {"age_days": 25, "ssl_valid": True,
                     "ssl_issuer": "Let's Encrypt",
                     "resolved_ips": ["203.0.113.10"],
                     "mx_records": ["mx.kit.example"],
                     "rdns": "mx.kit.example"},
        "ti_status": {"status": "available", "url_scope": "final_url"},
        "ti_details": {"ti_hits": 0, "ti_sources": []},
        "redirect_analysis": {"original_url": url,
                              "final_url": url,
                              "redirect_chain": [], "num_redirects": 0,
                              "resolution_state": "completed", "errors": []},
    }
    if html:
        result["html_content"] = html
        result["html_capture_status"] = "success"
    return result


def _post(client, path, url, record=True):
    html = ('<form action="https://collect.kit.example/x" method="post">'
            '<input type="password" name="p"></form>')
    with patch("detector.hitl_service.check_hitl_override", new=AsyncMock(return_value=None)), \
         patch("ml.ml_service.predict_url", return_value={"ml_score": 0.3}), \
         patch("nlp.nlp_service.analyze_text_with_nlp", return_value={"nlp_score": 0.2}), \
         patch("domain_module.domain_service.analyze_domain",
               side_effect=lambda u, **kw: _domain_result(html, url=u)):
        return client.post(path, json={"url": url, "record": record})


def test_fingerprint_endpoint(client):
    r = _post(client, "/api/phase2/campaign/fingerprint/", "https://kit1.example.com/")
    assert r.status_code == 200
    fp = r.json()["fingerprint"]
    assert fp["version"] == 2
    assert "resolved_ips" in fp and "brand_tokens" in fp


def test_observe_then_match_related(client):
    # Register kit domain A
    r1 = _post(client, "/api/phase2/campaign/observe/", "https://kit-a.example.com/")
    assert r1.status_code == 200
    camp1 = r1.json()["campaign_id"]

    # Domain B with same infra → should correlate
    r2 = _post(client, "/api/phase2/campaign/observe/", "https://kit-b.example.org/")
    assert r2.status_code == 200
    # Same mocked metadata → shared IP/MX/rDNS → linkable
    assert r2.json()["match_count"] >= 1

    # Match-only lookup for a third URL
    r3 = _post(client, "/api/phase2/campaign/match/", "https://kit-c.example.net/",
               record=False)
    assert r3.status_code == 200
    assert "similarity" in r3.json()
    assert "campaign_id" not in r3.json() or r3.json().get("campaign_id") is None


def test_campaigns_list_and_detail(client):
    _post(client, "/api/phase2/campaign/observe/", "https://kit.example.com/")
    r = client.get("/api/phase2/campaigns/")
    assert r.status_code == 200
    campaigns = r.json()["campaigns"]
    assert len(campaigns) >= 1
    cid = campaigns[0]["_id"]
    detail = client.get(f"/api/phase2/campaigns/{cid}")
    assert detail.status_code == 200
    body = detail.json()
    assert "observations" in body and "member_urls" in body
    obs = body["observations"][0]
    assert "match_evidence" in obs and "brand_tokens" in obs


def test_campaign_detail_404(client):
    r = client.get("/api/phase2/campaigns/camp-nonexistent")
    assert r.status_code == 404


def test_invalid_url_rejected(client):
    r = client.post("/api/phase2/campaign/fingerprint/",
                    json={"url": "ftp://bad"})
    assert r.status_code == 400
