"""
Tests for PhishGuard Aegis Phase II modules:
Campaign DNA Fingerprinting, Website Behaviour Change Detection,
Predictive Phishing Intelligence, and AI-Powered Phishing Forensics.

All tests run against the in-memory persistence fallback — no MongoDB or
network access required. Scan contexts are synthetic fixtures.
"""

import sys
import uuid
from pathlib import Path

import pytest

backend_path = Path(__file__).parent.parent
sys.path.insert(0, str(backend_path))

import phase2_store
from campaign_module.dna import build_dna
from campaign_module.service import compare_dna, record_observation, get_campaign
from behavior_module.service import diff_snapshots, record_snapshot, get_history
from behavior_module.snapshot import build_snapshot
from predictive_module.service import assess_emerging_risk
from forensic_module.service import generate_report, store_report


@pytest.fixture(autouse=True)
def clean_store(monkeypatch):
    # Force the in-memory persistence fallback: no MongoDB required.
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
        "guardian": {
            "analysis_status": "completed",
            "overall_risk_score": 0.8,
            "overall_confidence": 0.7,
            "total_forms": 1,
            "credential_forms": 1,
            "form_assessments": [{
                "has_credentials": True,
                "field_evidence": {"has_credentials": True,
                                   "credential_fields": {"password": [{}], "email": [{}]}},
                "url_evidence": {"origin_comparison": {"action_hostname": "collect.evil.net"}},
            }],
        },
        "html_hash": "abc123",
        "html_size": 4096,
        "errors": [],
    }
    ctx.update(over)
    return ctx


# ── Campaign DNA ─────────────────────────────────────────────────────────────

class TestCampaignDNA:
    def test_build_dna_extracts_features(self):
        dna = build_dna(_ctx())
        assert dna["registrable_domain"] == "secure-login-example.com"
        assert "203.0.113.10" in dna["resolved_ips"]
        assert "mx.evil-mail.com" in dna["mx_records"]
        assert "collect.evil.net" in dna["form_hosts"]
        assert dna["page"]["credential_forms"] == 1
        assert dna["page"]["password_fields"] == 1
        assert dna["page_hash"]

    def test_shared_infrastructure_and_brand_qualifies(self):
        a = build_dna(_ctx("https://paypal-secure.top/login"))
        b = dict(a)
        b["url"] = "https://paypal-verify.xyz/auth"
        b["hostname"] = "paypal-verify.xyz"
        b["registrable_domain"] = "paypal-verify.xyz"
        b["resolved_ips"] = ["203.0.113.10"]  # shared IP
        b["mx_records"] = ["mx.evil-mail.com"]
        b["brand_tokens"] = ["paypal"]
        cmp = compare_dna(a, b)
        assert cmp["qualifies"] is True
        assert "infrastructure" in cmp["matched_dimensions"]
        assert cmp["score"] >= 0.45

    def test_url_similarity_alone_does_not_qualify(self):
        a = build_dna(_ctx())
        b = dict(a)
        b["url"] = "https://other-example.com/auth/verify"
        b["hostname"] = "other-example.com"
        b["registrable_domain"] = "other-example.com"
        b["resolved_ips"] = []
        b["mx_records"] = []
        b["rdns"] = None
        b["ssl_issuer"] = None
        b["redirect_hosts"] = []
        b["form_hosts"] = []
        b["brand_tokens"] = []
        b["path_tokens"] = ["auth", "verify"]  # similar path only
        cmp = compare_dna(a, b)
        assert cmp["qualifies"] is False

    @pytest.mark.asyncio
    async def test_record_observation_matches_related_campaign(self):
        dna1 = build_dna(_ctx("https://kit-a.evil1.com/login"))
        r1 = await record_observation(dna1)
        assert r1["match_count"] == 0

        # Second site sharing infra + form destination but different domain/URL
        dna2 = build_dna(_ctx("https://totally-different.biz/signin"))
        dna2["registrable_domain"] = "totally-different.biz"
        dna2["hostname"] = "totally-different.biz"
        dna2["resolved_ips"] = ["203.0.113.10"]
        r2 = await record_observation(dna2)
        assert r2["match_count"] >= 1
        assert r2["matches"][0]["link_type"] == "possible_campaign_link"
        assert r2["campaign_id"] == r1["campaign_id"]

    @pytest.mark.asyncio
    async def test_same_registrable_domain_not_a_campaign_match(self):
        dna1 = build_dna(_ctx("https://a.example.com/x"))
        await record_observation(dna1)
        dna2 = build_dna(_ctx("https://b.example.com/y"))
        dna2["registrable_domain"] = "example.com"
        dna2["hostname"] = "b.example.com"
        dna2["resolved_ips"] = dna1["resolved_ips"]
        # NOTE: same registrable domain — excluded by design
        dna1["registrable_domain"] = "example.com"
        r = await record_observation(dna2)
        assert all(m["domain"] != "example.com" for m in r["matches"])

    @pytest.mark.asyncio
    async def test_get_campaign_returns_members(self):
        dna = build_dna(_ctx())
        res = await record_observation(dna)
        campaign = await get_campaign(res["campaign_id"])
        assert campaign is not None
        assert campaign["member_urls"] == [dna["url"]]
        assert len(campaign["observations"]) == 1


# ── Behaviour Change Detection ───────────────────────────────────────────────

class TestBehaviourChange:
    def _snap(self, html_hash="h1", risk=0.2, signals=None, forms=None):
        return {
            "url": "https://example.com",
            "registrable_domain": "example.com",
            "observed_at": 1000.0,
            "html_hash": html_hash,
            "forms": forms or [],
            "redirect_hosts": [],
            "form_hosts": [],
            "domain_score": 0.2,
            "domain_signals": signals or [],
            "ti_hits": 0,
            "ti_sources": [],
            "guardian_risk_score": risk,
            "guardian_credential_forms": 0,
        }

    def test_no_change(self):
        prev = self._snap()
        curr = self._snap()
        diff = diff_snapshots(prev, curr)
        assert diff["changed"] is False
        assert diff["severity"] == "none"

    def test_content_change_is_medium(self):
        diff = diff_snapshots(self._snap(), self._snap(html_hash="h2"))
        assert diff["changed"] is True
        assert diff["severity"] == "medium"
        assert any(c["type"] == "content_changed" for c in diff["changes"])

    def test_new_credential_form_is_critical(self):
        prev = self._snap(forms=[])
        curr = self._snap(forms=[{
            "action_host": "evil.example", "field_categories": ["password"],
            "has_credentials": True}])
        diff = diff_snapshots(prev, curr)
        assert diff["severity"] == "critical"
        assert any(c["type"] == "new_credential_form" for c in diff["changes"])

    def test_new_ti_hits_is_critical(self):
        prev = self._snap()
        curr = self._snap()
        curr["ti_hits"] = 2
        diff = diff_snapshots(prev, curr)
        assert diff["severity"] == "critical"

    def test_new_destination_detected(self):
        prev = self._snap(forms=[{"action_host": "a.com", "field_categories": [], "has_credentials": False}])
        curr = self._snap(forms=[{"action_host": "b.evil.com", "field_categories": [], "has_credentials": False}])
        diff = diff_snapshots(prev, curr)
        assert any(c["type"] == "new_submission_destinations" for c in diff["changes"])

    @pytest.mark.asyncio
    async def test_record_snapshot_first_then_diff(self):
        ctx1 = _ctx()
        r1 = await record_snapshot(ctx1)
        assert r1["is_first_observation"] is True
        assert r1["diff"]["severity"] == "none"

        ctx2 = _ctx()
        ctx2["html_hash"] = "different-hash"
        ctx2["guardian"]["form_assessments"][0]["url_evidence"]["origin_comparison"]["action_hostname"] = "new.evil.net"
        r2 = await record_snapshot(ctx2)
        assert r2["is_first_observation"] is False
        assert r2["diff"]["changed"] is True
        assert r2["history_depth"] == 2

        history = await get_history("secure-login-example.com")
        assert len(history) == 2

    @pytest.mark.asyncio
    async def test_record_snapshot_new_credential_form_critical(self):
        ctx1 = _ctx()
        ctx1["guardian"]["form_assessments"] = []
        ctx1["guardian"]["credential_forms"] = 0
        await record_snapshot(ctx1)

        ctx2 = _ctx()
        ctx2["html_hash"] = "h2"
        r = await record_snapshot(ctx2)
        assert r["diff"]["severity"] == "critical"


# ── Predictive Intelligence ──────────────────────────────────────────────────

class TestPredictive:
    def test_prediction_separate_from_confirmed(self):
        result = assess_emerging_risk(_ctx())
        assert result["prediction"]["is_prediction"] is True
        assert result["prediction"]["not_confirmed_threat_intelligence"] is True
        assert "confirmed_intelligence" in result
        assert result["confirmed_intelligence"]["threat_intel_hits"] == 0

    def test_high_risk_context_scores_high(self):
        result = assess_emerging_risk(_ctx(),
                                      campaign_matches=[{"domain": "x.com", "score": 0.8,
                                                         "confidence": "high",
                                                         "matched_dimensions": ["a", "b"]}],
                                      behavior_diff={"changed": True, "severity": "critical"})
        pred = result["prediction"]
        assert pred["score"] > 0.5
        assert pred["risk_level"] in ("high", "moderate")
        signals = {f["signal"] for f in pred["factors"]}
        assert "campaign_linkage" in signals
        assert "critical_behavior_change" in signals
        assert "ti_corroboration" not in signals  # no TI hits in fixture

    def test_clean_context_low_risk(self):
        ctx = _ctx()
        ctx["metadata"]["age_days"] = 900
        ctx["metadata"]["ssl_valid"] = True
        ctx["metadata"]["resolved_ips"] = ["93.184.216.34"]
        ctx["domain_score"] = 0.05
        ctx["domain_signals"] = []
        ctx["guardian"] = None
        ctx["hostname"] = "example.com"
        ctx["registrable_domain"] = "example.com"
        ctx["final_url"] = "https://example.com/"
        result = assess_emerging_risk(ctx)
        assert result["prediction"]["risk_level"] == "low"


# ── Forensics ────────────────────────────────────────────────────────────────

class TestForensics:
    @pytest.mark.asyncio
    async def test_report_structure_and_narrative(self):
        ctx = _ctx()
        campaign = {"campaign_id": "camp-x", "matches": [{
            "domain": "other.evil.com", "score": 0.7, "confidence": "medium",
            "matched_dimensions": ["infrastructure", "brand"]}]}
        behavior = {"diff": {"changed": True, "severity": "high", "changes": [{"type": "content_changed"}]}}
        prediction = assess_emerging_risk(ctx)

        report = generate_report(ctx, campaign=campaign, behavior=behavior,
                                 prediction=prediction)
        assert report["report_id"].startswith("fr-")
        assert report["subject"]["registrable_domain"] == "secure-login-example.com"
        assert report["overall_assessment"] in ("clean", "suspicious", "high", "critical")
        assert isinstance(report["risk_factors"], list)
        assert report["narrative"]
        assert "prediction" in report["narrative"].lower() or "not confirmed" in report["narrative"].lower()
        assert report["timeline"][-1]["event"] == "analysis_completed"
        # No raw HTML anywhere in the report
        assert "html_content" not in str(report)

        rid = await store_report(report)
        assert rid == report["report_id"]

    @pytest.mark.asyncio
    async def test_report_flags_ti_and_guardian(self):
        ctx = _ctx()
        ctx["ti_details"] = {"ti_hits": 3, "ti_sources": ["openphish", "urlhaus"]}
        report = generate_report(ctx)
        assert report["overall_assessment"] == "critical"
        sources = {f["source"] for f in report["risk_factors"]}
        assert "threat_intelligence" in sources
        assert "credential_guardian" in sources
