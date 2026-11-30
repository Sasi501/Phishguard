"""M54 — Phishing campaign early-warning tests.

Covers cluster detection, candidate scoring/corroboration, emerging-vs-
confirmed labelling, analyst feedback, tenant-scoped feedback, growth
tracking, realtime emission and temporal evaluation.  In-memory store.
"""

import time

import pytest

import phase2_store
from earlywarn_module import engine


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    monkeypatch.setattr("db.get_db", lambda: None)
    phase2_stage_reset()
    yield
    phase2_stage_reset()


def phase2_stage_reset():
    phase2_store.reset_memory()


ALICE = {"username": "alice", "org_id": "orgA", "org_role": "org_admin"}
BOB = {"username": "bob", "org_id": "orgB", "org_role": "analyst"}


def _dna(dom: str, **kw):
    base = {
        "registrable_domain": dom, "hostname": f"login.{dom}",
        "url": f"https://login.{dom}/verify",
        "final_url": f"https://login.{dom}/verify",
        "nameservers": ["ns1.evil-dns.example"],
        "asn": [64496], "certificate_fingerprint": "sha256:deadbeef",
        "mx_records": ["mail.evil.example"],
        "resolved_ips": ["203.0.113.9"],
        "page_hash": "abc123def456",
        "path_tokens": ["login", "verify", "account"],
        "brand_tokens": ["paypal"],
        "page": {}, "redirect_hosts": [], "form_hosts": [],
        "domain_score": None, "domain_signals": [], "ti_hits": 0,
        "ti_sources": [],
    }
    base.update(kw)
    return base


async def _seed_cluster(n: int = 4, age_h: float = 1.0):
    now = time.time()
    for i in range(n):
        dom = f"paypal-verify-{i}.evil{i}.example"
        await phase2_store.insert_doc("campaign_observations", {
            "_id": f"obs-{i}", "url": f"https://login.{dom}/verify",
            "domain": dom, "dna": _dna(dom),
            "campaign_id": f"camp-{i % 2}",
            "recorded_at": now - age_h * 3600 - i * 60})


# ── Detection ───────────────────────────────────────────────────────────────

class TestDetect:
    @pytest.mark.asyncio
    async def test_cluster_detected_with_corroboration(self):
        await _seed_cluster(4)
        r = await engine.detect()
        assert r["clusters"] > 0
        cand = r["candidates"][0]
        assert cand["candidate_id"].startswith("ew-")
        # Multiple independent indicator types corroborate.
        types = {i["type"] for i in cand["indicators"]}
        assert len(types) >= 3
        assert cand["corroboration"] >= 3
        assert cand["score"] > 0.5
        assert cand["label"] == "emerging_suspicion"
        assert cand["prediction"]["is_verified_threat"] is False
        assert len(cand["member_domains"]) == 4

    @pytest.mark.asyncio
    async def test_below_min_cluster_no_candidate(self):
        await _seed_cluster(2)
        r = await engine.detect()
        assert r["candidates"] == []

    @pytest.mark.asyncio
    async def test_unrelated_domains_no_cluster(self):
        now = time.time()
        for i in range(4):
            dom = f"site{i}.example{i}.com"
            await phase2_store.insert_doc("campaign_observations", {
                "_id": f"o{i}", "url": f"https://{dom}/",
                "domain": dom,
                "dna": _dna(dom, nameservers=[f"ns{i}.cdn.example"],
                            asn=[64500 + i],
                            certificate_fingerprint=f"fp{i}",
                            page_hash=f"ph{i}",
                            path_tokens=["home"],
                            brand_tokens=[]),
                "campaign_id": f"c{i}", "recorded_at": now - i})
        r = await engine.detect()
        assert r["candidates"] == []

    @pytest.mark.asyncio
    async def test_idempotent_upsert(self):
        await _seed_cluster(4)
        r1 = await engine.detect()
        r2 = await engine.detect()
        assert len(r1["candidates"]) == len(r2["candidates"])
        docs = await phase2_store.find_many(engine.CANDIDATES, {}, limit=10)
        assert len(docs) == len(r1["candidates"])
        assert docs[0]["scan_count"] == 2

    @pytest.mark.asyncio
    async def test_window_excludes_old_observations(self):
        now = time.time()
        for i in range(4):
            dom = f"old-{i}.example.com"
            await phase2_store.insert_doc("campaign_observations", {
                "_id": f"old{i}", "url": f"https://{dom}/", "domain": dom,
                "dna": _dna(dom), "campaign_id": "old-camp",
                "recorded_at": now - 200 * 3600})  # >72h window
        r = await engine.detect(window_hours=72)
        assert r["candidates"] == []


# ── Candidate views & feedback ──────────────────────────────────────────────

class TestWorkflow:
    async def _make_candidate(self):
        await _seed_cluster(4)
        r = await engine.detect()
        return r["candidates"][0]["candidate_id"]

    @pytest.mark.asyncio
    async def test_list_and_get(self):
        cid = await self._make_candidate()
        lst = await engine.list_candidates(ALICE)
        assert lst["count"] >= 1
        assert lst["disclaimer"]
        det = await engine.get_candidate(cid, ALICE)
        assert det["candidate"]["candidate_id"] == cid
        assert det["candidate"]["indicators"]

    @pytest.mark.asyncio
    async def test_feedback_org_scoped_and_admin_confirm(self):
        cid = await self._make_candidate()
        # Analyst (non-admin) feedback does not change global status.
        await engine.feedback(BOB, cid, "watching", "monitoring")
        det = await engine.get_candidate(cid, BOB)
        assert det["candidate"]["status"] == "emerging"
        # Alice's view shows her own feedback separately.
        await engine.feedback(ALICE, cid, "confirmed", "verified cluster")
        det2 = await engine.get_candidate(cid, ALICE)
        assert det2["candidate"]["status"] == "confirmed"
        assert det2["candidate"]["label"] == \
            "confirmed_by_analyst_or_link"
        # Bob's feedback history contains only his own verdicts.
        det3 = await engine.get_candidate(cid, BOB)
        assert all(f["org_id"] == "orgB"
                   for f in det3["candidate"]["feedback_history"])
        # Audit record written.
        audit = await phase2_store.find_many("admin_audit",
                                             {"action": "earlywarn.confirmed"},
                                             limit=5)
        assert len(audit) == 1

    @pytest.mark.asyncio
    async def test_dismiss_and_bad_verdict(self):
        cid = await self._make_candidate()
        await engine.feedback(ALICE, cid, "dismissed", "cdn false positive")
        det = await engine.get_candidate(cid)
        assert det["candidate"]["status"] == "dismissed"
        with pytest.raises(ValueError, match="verdict"):
            await engine.feedback(ALICE, cid, "maybe")
        with pytest.raises(LookupError):
            await engine.feedback(ALICE, "ew-nope", "confirmed")

    @pytest.mark.asyncio
    async def test_growth_tracking(self):
        cid = await self._make_candidate()
        det = await engine.get_candidate(cid)
        g = det["candidate"]["growth"]
        assert g["domains_total"] == 4
        assert g["trajectory"] in ("accelerating", "steady", "dormant")
        assert det["candidate"]["horizon_hours"] == 168

    @pytest.mark.asyncio
    async def test_min_score_filter(self):
        await self._make_candidate()
        lo = await engine.list_candidates(ALICE, min_score=0.0)
        assert lo["count"] >= 1
        top_score = lo["candidates"][0]["score"]
        hi = await engine.list_candidates(
            ALICE, min_score=min(1.5, top_score + 0.001))
        assert hi["count"] == 0


# ── Dashboard & realtime ────────────────────────────────────────────────────

class TestDashboard:
    @pytest.mark.asyncio
    async def test_dashboard_summary(self):
        await _seed_cluster(4)
        await engine.detect()
        d = await engine.dashboard(ALICE)
        assert d["total_candidates"] >= 1
        assert "emerging_suspicion" in d["by_label"]
        assert d["top_candidates"]
        assert "not verified" in d["disclaimer"] or \
            "suspicion" in d["disclaimer"]


# ── Historical evaluation ───────────────────────────────────────────────────

class TestEvaluate:
    @pytest.mark.asyncio
    async def test_evaluate_temporal_replay(self):
        """Seed a campaign that grows over days; detector should alert
        before/at establishment — exploratory proxy metrics."""
        now = time.time()
        # Campaign 'evil-camp' gains domains over 5 days.
        for day in range(5):
            for i in range(2):
                idx = day * 2 + i
                dom = f"brand-login-{idx}.baddie{idx}.xyz"
                await phase2_store.insert_doc("campaign_observations", {
                    "_id": f"ev-{idx}", "url": f"https://{dom}/login",
                    "domain": dom,
                    "dna": _dna(dom, page_hash="sharedpage1",
                                nameservers=["ns.shared-bad.example"],
                                certificate_fingerprint="fp-shared",
                                brand_tokens=["netflix"]),
                    "campaign_id": "evil-camp",
                    "recorded_at": now - (5 - day) * 86400 + idx * 60})
        # Noise campaign — unrelated infra, never clusters.
        for i in range(6):
            dom = f"noise{i}.ok-example.com"
            await phase2_store.insert_doc("campaign_observations", {
                "_id": f"nz-{i}", "url": f"https://{dom}/",
                "domain": dom,
                "dna": _dna(dom, nameservers=[f"ns{i}.cdn.ok.com"],
                            asn=[65000 + i], certificate_fingerprint=f"nfp{i}",
                            page_hash=f"np{i}", path_tokens=["home"],
                            brand_tokens=[]),
                "campaign_id": "noise-camp",
                "recorded_at": now - i * 3600})
        r = await engine.evaluate(max_days=7)
        assert r["exploratory"] is True
        assert r["observations"] >= 10
        assert r["established_campaigns"] >= 1  # evil-camp (10 domains)
        assert r["alert_events"] >= 1
        # The evil campaign should be matched (recall > 0).
        assert r["recall"] is not None and r["recall"] > 0
        assert "median_lead_time_hours" in r

    @pytest.mark.asyncio
    async def test_evaluate_empty_data(self):
        r = await engine.evaluate()
        assert "error" in r or r.get("observations", 0) == 0
