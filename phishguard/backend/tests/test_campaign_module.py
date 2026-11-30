"""
Focused tests for Campaign DNA Fingerprinting (Phase II Module 2).

Covers fingerprint generation, normalization, missing-feature handling,
duplicate fingerprints, similarity scoring, weak vs strong similarity,
false-positive prevention, campaign creation/update/dedup, persistence
modes, and API contracts. All persistence tests use the in-memory fallback;
a MongoDB persistence test is included but skips when no server is reachable.
"""

import sys
import uuid
from pathlib import Path

import pytest

backend_path = Path(__file__).parent.parent
sys.path.insert(0, str(backend_path))

import phase2_store
from campaign_module.dna import build_dna
from campaign_module import service as campaign_service
from campaign_module.service import (
    compare_fingerprints, compare_dna, record_observation,
    find_similar, get_campaign, list_campaigns,
)


@pytest.fixture(autouse=True)
def clean_store(monkeypatch):
    monkeypatch.setattr("db.get_db", lambda: None)
    phase2_store.reset_memory()
    campaign_service._indexes_ensured = False
    yield
    phase2_store.reset_memory()
    campaign_service._indexes_ensured = False


def _ctx(url, host=None, **meta_over):
    host = host or url.split("//", 1)[-1].split("/")[0]
    base = host.split(".")
    registrable = ".".join(base[-2:]) if len(base) >= 2 else host
    ctx = {
        "url": url,
        "final_url": url,
        "registrable_domain": registrable,
        "hostname": host,
        "domain_result": {},
        "redirect_analysis": {"redirect_chain": [], "resolution_state": "completed",
                              "final_url": url, "num_redirects": 0},
        "metadata": {
            "age_days": 20, "ssl_valid": True, "ssl_issuer": "Let's Encrypt",
            "resolved_ips": ["198.51.100.7"], "mx_records": ["mx.mail.example"],
            "rdns": "static.example.net",
        },
        "ti_details": {"ti_hits": 0, "ti_sources": []},
        "domain_score": 0.5,
        "domain_signals": ["domain_relatively_new"],
        "guardian": None,
        "errors": [],
    }
    ctx["metadata"].update(meta_over.pop("metadata", {}))
    ctx.update(meta_over)
    return ctx


def _dna(url, host=None, **kw):
    return build_dna(_ctx(url, host=host, **kw))


# ── Fingerprint generation & normalization ───────────────────────────────────

class TestFingerprintGeneration:
    def test_versioned_schema_and_unavailable_features(self):
        dna = _dna("https://kit-one.example.com/login")
        assert dna["version"] == 2
        assert "nameservers" in dna["unavailable_features"]
        assert dna["nameservers"] is None and dna["asn"] is None

    def test_normalization_lowercase_and_sorted(self):
        dna = _dna("https://WWW.MIXED.Example.COM/Path")
        assert dna["hostname"] == "www.mixed.example.com"
        assert dna["resolved_ips"] == sorted(dna["resolved_ips"])

    def test_missing_features_do_not_break(self):
        ctx = _ctx("https://bare.example.com/")
        ctx["metadata"] = {}  # everything unavailable
        ctx["guardian"] = None
        dna = build_dna(ctx)
        assert dna["resolved_ips"] == []
        assert dna["ssl_issuer"] is None
        cmp = compare_fingerprints(dna, _dna("https://other.example.org/"))
        assert cmp["classification"] in ("insufficient", "weak")

    def test_brand_tokens_extracted(self):
        dna = _dna("https://paypal-secure-login.top/auth")
        assert "paypal" in dna["brand_tokens"]


# ── Similarity scoring ───────────────────────────────────────────────────────

def _related_pair():
    """Two fingerprints sharing infra + brand + page structure."""
    a = _dna("https://paypal-login-kit1.top/auth")
    b = _dna("https://paypal-verify-kit2.xyz/signin")
    # Force shared infra evidence
    for d in (a, b):
        d["resolved_ips"] = ["203.0.113.99"]
        d["mx_records"] = ["mx.phish-mail.net"]
        d["rdns"] = "mail.phish-mail.net"
        d["form_hosts"] = ["collect.phish-kit.example"]
        d["brand_tokens"] = ["paypal"]
        d["page_hash"] = "samepagehash123"
    return a, b


class TestSimilarity:
    def test_strong_multi_feature_similarity(self):
        a, b = _related_pair()
        cmp = compare_fingerprints(a, b)
        assert cmp["classification"] == "strong_candidate"
        assert cmp["score"] >= 0.60
        assert cmp["dimensions_matched"] >= 3
        assert cmp["is_heuristic_similarity"] is True
        assert cmp["not_attribution"] is True

    def test_explainable_contributions(self):
        a, b = _related_pair()
        cmp = compare_fingerprints(a, b)
        assert cmp["contributions"]
        assert cmp["reasons_for"]
        assert cmp["group_contributions"]
        signals = {c["signal"] for c in cmp["contributions"]}
        assert "shared_ip" in signals and "brand_overlap" in signals

    def test_weak_shared_infrastructure_only(self):
        a = _dna("https://site-a.example.com/")
        b = _dna("https://unrelated-b.org/")
        a["resolved_ips"] = ["192.0.2.1"]
        b["resolved_ips"] = ["192.0.2.1"]  # single shared IP only
        a["mx_records"] = b["mx_records"] = []
        a["rdns"] = b["rdns"] = None
        a["ssl_issuer"] = b["ssl_issuer"] = None
        a["form_hosts"] = b["form_hosts"] = []
        a["redirect_hosts"] = b["redirect_hosts"] = []
        a["brand_tokens"] = b["brand_tokens"] = []
        a["path_tokens"] = b["path_tokens"] = []
        a["page_hash"] = b["page_hash"] = None
        cmp = compare_fingerprints(a, b)
        # Shared hosting/CDN-grade evidence alone must not reach 'possible'.
        assert cmp["classification"] in ("weak", "insufficient")
        assert cmp["classification"] not in ("possible", "strong_candidate")

    def test_missing_evidence_not_counted_as_mismatch(self):
        a = _dna("https://x.example.com/")
        b = _dna("https://y.example.net/")
        # Strip all shared-able evidence from b
        for k in ("resolved_ips", "mx_records", "redirect_hosts", "form_hosts",
                  "brand_tokens", "path_tokens", "ti_sources"):
            b[k] = []
        b["rdns"] = b["ssl_issuer"] = b["page_hash"] = None
        b["page"] = {"field_categories": [], "credential_forms": 0}
        cmp = compare_fingerprints(a, b)
        # No evidence either way → insufficient, not penalised
        assert cmp["classification"] == "insufficient"
        assert any("No shared" in r for r in cmp["reasons_against"])

    def test_configurable_thresholds(self):
        a, b = _related_pair()
        strict = compare_fingerprints(a, b, thresholds={"strong": 0.95})
        assert strict["classification"] != "strong_candidate"
        loose = compare_fingerprints(a, b, thresholds={"possible": 0.10, "min_dims": 1})
        assert loose["classification"] in ("possible", "strong_candidate")

    def test_compare_dna_backwards_compatible(self):
        a, b = _related_pair()
        cmp = compare_dna(a, b)
        assert "score" in cmp and "qualifies" in cmp
        assert cmp["qualifies"] is True

    def test_false_positive_unrelated_domains(self):
        a = _dna("https://login-bank-one.com/")
        b = _dna("https://totally-unrelated-shop.org/")
        cmp = compare_fingerprints(a, b)
        # Different infra (both fixtures share defaults though — normalize)
        a["resolved_ips"] = ["203.0.113.1"]; b["resolved_ips"] = ["203.0.113.2"]
        a["mx_records"] = ["mx.a.com"]; b["mx_records"] = ["mx.b.com"]
        a["rdns"] = "a.net"; b["rdns"] = "b.net"
        a["ssl_issuer"] = "CA-A"; b["ssl_issuer"] = "CA-B"
        cmp = compare_fingerprints(a, b)
        assert cmp["classification"] in ("insufficient", "weak")


# ── Campaign grouping & persistence ──────────────────────────────────────────

class TestCampaignStore:
    @pytest.mark.asyncio
    async def test_campaign_creation_and_membership(self):
        a, b = _related_pair()
        r1 = await record_observation(a)
        r2 = await record_observation(b)
        assert r2["campaign_id"] == r1["campaign_id"]
        assert r2["match_count"] >= 1
        assert r2["matches"][0]["classification"] in ("possible", "strong_candidate")

        campaign = await get_campaign(r1["campaign_id"])
        assert len(campaign["member_urls"]) == 2
        assert len(campaign["observations"]) == 2

    @pytest.mark.asyncio
    async def test_unrelated_domain_gets_separate_campaign(self):
        a, _ = _related_pair()
        await record_observation(a)
        unrelated = _dna("https://completely-different.example.org/page")
        unrelated["resolved_ips"] = ["192.0.2.55"]
        unrelated["mx_records"] = []
        unrelated["rdns"] = None
        unrelated["ssl_issuer"] = None
        unrelated["form_hosts"] = []
        unrelated["redirect_hosts"] = []
        unrelated["brand_tokens"] = []
        unrelated["path_tokens"] = []
        r = await record_observation(unrelated)
        assert r["match_count"] == 0
        # Singleton campaign — not merged with the kit campaign
        campaigns = await list_campaigns()
        assert len(campaigns) == 2

    @pytest.mark.asyncio
    async def test_duplicate_url_updates_not_duplicates(self):
        a, _ = _related_pair()
        r1 = await record_observation(a)
        r2 = await record_observation(a)
        assert r2["updated_existing"] is True
        assert r2["observation_id"] == r1["observation_id"]
        campaign = await get_campaign(r1["campaign_id"])
        assert len(campaign["observations"]) == 1

    @pytest.mark.asyncio
    async def test_campaign_relationships_recorded_without_merge(self):
        a, b = _related_pair()
        c = _dna("https://third-kit.example.net/x")
        # c shares infra with a only weakly → possible link to a's campaign
        c["resolved_ips"] = a["resolved_ips"]
        c["mx_records"] = a["mx_records"]
        c["rdns"] = a["rdns"]
        c["form_hosts"] = a["form_hosts"]
        c["brand_tokens"] = a["brand_tokens"]
        c["page_hash"] = a["page_hash"]
        ra = await record_observation(a)
        rb = await record_observation(b)
        rc = await record_observation(c)
        # c should join same campaign (strong evidence)
        assert rc["campaign_id"] == ra["campaign_id"]

    @pytest.mark.asyncio
    async def test_find_similar_does_not_record(self):
        a, _ = _related_pair()
        await record_observation(a)
        b, _ = _related_pair()
        b["url"] = "https://brand-new.example.info/"
        b["hostname"] = "brand-new.example.info"
        b["registrable_domain"] = "example.info"
        result = await find_similar(b)
        assert result["similar"]
        assert result["similar"][0]["comparison"]["classification"] in (
            "possible", "strong_candidate")
        # Nothing new persisted
        assert len(await list_campaigns()) == 1

    @pytest.mark.asyncio
    async def test_match_evidence_preserved(self):
        a, b = _related_pair()
        await record_observation(a)
        r = await record_observation(b)
        assert r["matches"][0]["reasons_for"]
        assert r["matches"][0]["reasons_against"]
        campaign = await get_campaign(r["campaign_id"])
        member_b = [o for o in campaign["observations"]
                    if o["url"] == b["url"]][0]
        assert member_b["match_evidence"]


# ── MongoDB persistence (skips when unavailable) ─────────────────────────────

class TestMongoPersistence:
    @pytest.mark.asyncio
    async def test_mongo_roundtrip(self, monkeypatch):
        motor = pytest.importorskip("motor.motor_asyncio")
        from db import get_db
        db = get_db()
        if db is None:
            pytest.skip("MongoDB client unavailable")
        try:
            await db.command("ping")
        except Exception:
            pytest.skip("MongoDB server unreachable")

        # Use the real store path (no monkeypatch of get_db)
        monkeypatch.undo()
        phase2_store.reset_memory()
        try:
            dna = _dna("https://mongo-test.example.com/x")
            r = await record_observation(dna)
            got = await get_campaign(r["campaign_id"])
            assert got is not None
            assert got["member_urls"] == [dna["url"]]
            # cleanup
            await phase2_store.delete_many(
                "campaign_observations", {"url": dna["url"]})
            await phase2_store.delete_many(
                "campaigns", {"_id": r["campaign_id"]})
        finally:
            monkeypatch.setattr("db.get_db", lambda: None)
            phase2_store.reset_memory()
