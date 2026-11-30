"""
Focused regression tests for Phase II module integration fixes:

* predictive_module must understand the v2 campaign-match shape emitted by
  campaign_module.service.record_observation (classification /
  dimension_groups / dimensions_matched), not only the legacy v1 shape.
* forensic_module reports must be retrievable by report_id after storage.
* forensics narrative must render dimension counts for v2 matches.
"""

import sys
from pathlib import Path

import pytest

backend_path = Path(__file__).parent.parent
sys.path.insert(0, str(backend_path))

import phase2_store
from campaign_module.dna import build_dna
from campaign_module.service import record_observation
from predictive_module.service import assess_emerging_risk
from forensic_module.service import generate_report, store_report, get_report


@pytest.fixture(autouse=True)
def clean_store(monkeypatch):
    monkeypatch.setattr("db.get_db", lambda: None)
    phase2_store.reset_memory()
    yield
    phase2_store.reset_memory()


def _ctx(url="https://secure-login-example.com/auth", **over):
    ctx = {
        "url": url,
        "final_url": url,
        "registrable_domain": "secure-login-example.com",
        "hostname": "secure-login-example.com",
        "domain_result": {},
        "redirect_analysis": {"redirect_chain": [], "resolution_state": "completed",
                              "final_url": url, "num_redirects": 0},
        "metadata": {
            "age_days": 12,
            "ssl_valid": False,
            "ssl_issuer": None,
            "resolved_ips": ["203.0.113.10"],
            "mx_records": ["mx.evil-mail.com"],
            "rdns": "host.evil-mail.com",
        },
        "ti_details": {"ti_hits": 0, "ti_sources": []},
        "domain_score": 0.7,
        "domain_signals": ["domain_very_new", "no_valid_ssl"],
        "guardian": None,
        "html_hash": "abc123",
        "errors": [],
    }
    ctx.update(over)
    return ctx


@pytest.mark.asyncio
async def test_predictive_consumes_v2_campaign_match_shape():
    """record_observation matches carry classification/dimension_groups —
    the predictor must weight them, not silently downgrade to 'low'."""
    dna1 = build_dna(_ctx("https://kit-a.evil1.com/login"))
    r1 = await record_observation(dna1)

    dna2 = build_dna(_ctx("https://totally-different.biz/signin"))
    dna2["registrable_domain"] = "totally-different.biz"
    dna2["hostname"] = "totally-different.biz"
    dna2["resolved_ips"] = ["203.0.113.10"]
    r2 = await record_observation(dna2)
    assert r2["match_count"] >= 1

    # Feed the real v2 matches into the predictor.
    result = assess_emerging_risk(_ctx(), campaign_matches=r2["matches"])
    factors = {f["signal"]: f for f in result["prediction"]["factors"]}
    assert "campaign_linkage" in factors
    # v2 'possible'/'strong_candidate' must map to >= medium weight (0.07),
    # not the legacy 'low' default (0.04).
    assert factors["campaign_linkage"]["weight"] >= 0.07
    assert "dimension" in factors["campaign_linkage"]["detail"]


def test_predictive_still_accepts_legacy_v1_match_shape():
    legacy = [{"domain": "x.com", "score": 0.9, "confidence": "high",
               "matched_dimensions": ["infrastructure", "brand"]}]
    result = assess_emerging_risk(_ctx(), campaign_matches=legacy)
    factors = {f["signal"]: f for f in result["prediction"]["factors"]}
    assert factors["campaign_linkage"]["weight"] == 0.10


@pytest.mark.asyncio
async def test_forensic_report_roundtrip_by_id():
    report = generate_report(_ctx())
    rid = await store_report(report)
    assert rid == report["report_id"]

    fetched = await get_report(rid)
    assert fetched is not None
    assert fetched["report_id"] == rid
    assert fetched["subject"]["registrable_domain"] == "secure-login-example.com"
    assert await get_report("fr-doesnotexist") is None


def test_forensic_narrative_renders_v2_match_dimensions():
    ctx = _ctx()
    campaign = {"campaign_id": "camp-x", "matches": [{
        "domain": "other.evil.com", "score": 0.7,
        "classification": "possible",
        "dimension_groups": ["infrastructure", "brand", "page"],
        "dimensions_matched": 3,
    }]}
    report = generate_report(ctx, campaign=campaign)
    assert "3 shared dimensions" in report["narrative"]
    assert "None shared dimensions" not in report["narrative"]
