"""M44 — Attack surface & digital risk tests (in-memory store)."""

import time

import pytest

import phase2_store
from attack_surface_module import service as asvc


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    monkeypatch.setattr("db.get_db", lambda: None)
    phase2_store.reset_memory()
    yield
    phase2_store.reset_memory()


ADMIN = {"username": "admin1", "org_id": "orgA", "org_role": "org_admin",
         "role": "lead"}
ANALYST = {"username": "ana1", "org_id": "orgA", "org_role": "analyst",
           "role": "analyst"}
OTHER = {"username": "bob2", "org_id": "orgB", "org_role": "org_admin",
         "role": "lead"}


async def _wl(ctx=ANALYST, brand="paypal", domains=None):
    r = await asvc.create_watchlist(
        ctx, brand, domains or ["paypal.com"], tokens=[brand])
    return r["watchlist"]


async def _infra(dom, **sig):
    base = {"_id": f"infra-{dom}-{time.time_ns()}",
            "registrable_domain": dom, "observed_at": time.time(),
            "signature": {"ips": ["203.0.113.9"], "asns": [64496],
                          "nameservers": ["ns1.bad.example"],
                          "cert_fingerprint": "sha256:abc",
                          "ips_extra": []}}
    base["signature"].update(sig)
    await phase2_store.insert_doc("infra_observations", base)


class TestWatchlists:
    @pytest.mark.asyncio
    async def test_create_and_list_tenant_scoped(self):
        await _wl()
        mine = await asvc.list_watchlists(ANALYST)
        assert mine["count"] == 1
        theirs = await asvc.list_watchlists(OTHER)
        assert theirs["count"] == 0  # tenant isolation

    @pytest.mark.asyncio
    async def test_validation(self):
        with pytest.raises(ValueError):
            await asvc.create_watchlist(ANALYST, "x", [])
        with pytest.raises(ValueError):
            await asvc.create_watchlist(ANALYST, "x", ["not a domain"])

    @pytest.mark.asyncio
    async def test_disable(self):
        wl = await _wl()
        r = await asvc.delete_watchlist(ANALYST, wl["watchlist_id"])
        assert r["active"] is False
        assert (await asvc.list_watchlists(ANALYST))["count"] == 0


class TestDiscovery:
    @pytest.mark.asyncio
    async def test_typosquat_candidate_with_evidence(self):
        await _wl()
        await _infra("paypa.com")  # edit-distance 1 typosquat
        await _infra("paypal.com")  # official — must NOT be candidate
        r = await asvc.discover(ANALYST)
        assert r["created"] >= 1
        cands = (await asvc.list_candidates(ANALYST))["candidates"]
        typos = [c for c in cands if c["domain"] == "paypa.com"]
        assert typos and typos[0]["method"] == "typosquat_edit_distance"
        assert typos[0]["brand"] == "paypal"
        assert typos[0]["is_malicious"] is False  # never auto-verdict
        assert not any(c["domain"] == "paypal.com" for c in cands)

    @pytest.mark.asyncio
    async def test_homoglyph_and_subdomain_methods(self):
        await _wl(brand="paypal", domains=["paypal.com"])
        await _infra("paypa1-secure.xyz")
        r = await asvc.discover(ANALYST)
        assert r["created"] >= 1

    @pytest.mark.asyncio
    async def test_unrelated_domain_no_candidate(self):
        await _wl()
        await _infra("totally-unrelated.example")
        r = await asvc.discover(ANALYST)
        assert r["created"] == 0

    @pytest.mark.asyncio
    async def test_dedup_across_runs(self):
        await _wl()
        await _infra("paypa1.com")
        r1 = await asvc.discover(ANALYST)
        r2 = await asvc.discover(ANALYST)
        assert r1["created"] == 1 and r2["created"] == 0
        assert r2["updated"] >= 1

    @pytest.mark.asyncio
    async def test_candidate_decision_audit(self):
        await _wl()
        await _infra("paypa1.com")
        await asvc.discover(ANALYST)
        c = (await asvc.list_candidates(ANALYST))["candidates"][0]
        r = await asvc.decide_candidate(ANALYST, c["candidate_id"],
                                        "confirm", "verified phishing")
        assert r["status"] == "confirmed"
        with pytest.raises(ValueError):
            await asvc.decide_candidate(ANALYST, c["candidate_id"], "maybe")


class TestExposure:
    @pytest.mark.asyncio
    async def test_evaluate_domain_lifecycle_honest(self):
        await _wl()
        await _infra("paypa1.com")
        r = await asvc.evaluate_domain(ANALYST, "paypa1.com")
        assert r["assessment"] == "candidate_review"
        assert r["brand_matches"]
        # registration/expiry NOT invented
        assert r["lifecycle"]["registration_time"] is None
        assert r["lifecycle"]["expiry_time"] is None
        assert "not collected" in r["lifecycle"]["note"]

    @pytest.mark.asyncio
    async def test_timeline_and_relations(self):
        await _infra("paypa1.com", ips=["198.51.100.4"], asns=[64497])
        tl = await asvc.domain_timeline(ANALYST, "paypa1.com")
        assert tl["count"] >= 1
        rel = await asvc.exposure_relations(ANALYST, "paypa1.com")
        rels = {e["rel"] for e in rel["edges"]}
        assert {"resolves_to", "announced_by", "has_cert",
                "delegated_to"} <= rels
        # shared-infra caveat present
        ip_edge = next(e for e in rel["edges"] if e["rel"] == "resolves_to")
        assert "caveat" in ip_edge

    @pytest.mark.asyncio
    async def test_cross_tenant_candidate_denied(self):
        await _wl(OTHER)
        await _infra("paypa1.com")
        await asvc.discover(OTHER)
        c = (await asvc.list_candidates(OTHER))["candidates"][0]
        assert (await asvc.list_candidates(ANALYST))["count"] == 0
        with pytest.raises(LookupError):
            await asvc.decide_candidate(ANALYST, c["candidate_id"],
                                        "confirm")


class TestJobs:
    @pytest.mark.asyncio
    async def test_job_lifecycle_and_frequency(self):
        j = (await asvc.create_job(ANALYST, "paypa1.com",
                                   interval_seconds=10))["job"]
        assert j["interval_seconds"] == asvc.MIN_JOB_INTERVAL  # floor enforced
        assert j["next_run_at"] <= time.time()
        # run due jobs once
        r = await asvc.run_due_jobs(ANALYST)
        assert r["count"] == 1
        job = (await asvc.find_job(j["job_id"])) if hasattr(
            asvc, "find_job") else None
        jobs = (await asvc.list_jobs(ANALYST))["jobs"]
        j2 = jobs[0]
        assert j2["run_count"] == 1
        assert j2["next_run_at"] > time.time()  # rescheduled, not looped
        # immediate second run → not due
        r2 = await asvc.run_due_jobs(ANALYST)
        assert r2["count"] == 0
        # cancel
        await asvc.cancel_job(ANALYST, j["job_id"])
        assert (await asvc.list_jobs(ANALYST))["jobs"][0]["status"] == \
            "cancelled"

    @pytest.mark.asyncio
    async def test_job_dedup_and_cap(self):
        await asvc.create_job(ANALYST, "a.example")
        r = await asvc.create_job(ANALYST, "a.example")
        assert r.get("duplicate") is True


class TestSummary:
    @pytest.mark.asyncio
    async def test_summary_shape(self):
        await _wl()
        await _infra("paypa1.com")
        await asvc.discover(ANALYST)
        s = await asvc.summary(ANALYST)
        assert s["watchlists"] == 1
        assert s["candidates"]["total"] >= 1
        assert s["scope"] == "tenant"
        assert "not malice" in s["note"]
