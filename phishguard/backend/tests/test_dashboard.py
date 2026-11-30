"""M55 — Global dashboard aggregation tests.

Covers tenant scoping, range filtering, real-data provenance, section
availability, geography labelling, and export integrity.  In-memory store.
"""

import hashlib
import json
import time

import pytest

import phase2_store
from dashboard_module import overview as dash


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    monkeypatch.setattr("db.get_db", lambda: None)
    phase2_store.reset_memory()
    yield
    phase2_store.reset_memory()


ALICE = {"username": "alice", "org_id": "orgA", "org_role": "org_admin"}
BOB = {"username": "bob", "org_id": "orgB", "org_role": "analyst"}
NOW = time.time()


async def _seed():
    # Investigations — orgA (2 url, 1 email high-risk) + orgB (1 doc).
    for i, (org, kind, score) in enumerate([
            ("orgA", "url", 92), ("orgA", "url", 45),
            ("orgA", "email", 75), ("orgB", "document", 30)]):
        await phase2_store.insert_doc("investigations", {
            "_id": f"inv{i}", "investigation_id": f"inv-{i}",
            "org_id": org, "creator": "tester", "kind": kind,
            "target": f"https://t{i}.example", "status": "completed",
            "risk": {"score": score, "level": None, "index": None},
            "created_at": NOW - i * 3600, "updated_at": NOW})
    # SOC incidents — orgA open high + orgA closed + orgB open.
    for i, (org, state, sev) in enumerate([
            ("orgA", "open", "high"), ("orgA", "resolved", "low"),
            ("orgB", "open", "critical")]):
        await phase2_store.insert_doc("soc_incidents", {
            "_id": f"inc{i}", "incident_id": f"inc-{i}", "org_id": org,
            "title": f"incident {i}", "state": state, "severity": sev,
            "created_at": NOW - i * 7200, "updated_at": NOW})
    # Campaign observations — shared/global.
    for i in range(4):
        await phase2_store.insert_doc("campaign_observations", {
            "_id": f"co{i}", "url": f"https://d{i}.evil.example/",
            "domain": f"d{i}.evil.example", "campaign_id": "camp-x",
            "dna": {"registrable_domain": f"d{i}.evil.example"},
            "recorded_at": NOW - i * 3600})
    # Infra observations — one recent with ASN country, one old.
    await phase2_store.insert_doc("infra_observations", {
        "_id": "inf1", "registrable_domain": "evil.example",
        "observed_at": NOW - 3600, "collection_status": "ok",
        "signature": {"asns": [64496], "asn_countries": ["PA", "NL"],
                      "ips": ["203.0.113.1"]}})
    await phase2_store.insert_doc("infra_observations", {
        "_id": "inf2", "registrable_domain": "old.example",
        "observed_at": NOW - 20 * 86400, "collection_status": "ok",
        "signature": {"asns": [1], "asn_countries": ["US"]}})
    # Earlywarn candidates — global.
    await phase2_store.insert_doc("earlywarn_candidates", {
        "_id": "ew1", "candidate_id": "ew-aaa", "score": 0.8,
        "label": "emerging_suspicion", "status": "emerging",
        "member_domains": ["a.example", "b.example", "c.example"],
        "growth": {"trajectory": "accelerating"}})
    # Platform events — infra.changed + unrelated.
    await phase2_store.insert_doc("platform_events", {
        "_id": "pe1", "org_id": "*", "type": "infra.changed",
        "subject_id": "evil.example", "ts": NOW - 1800,
        "payload": {}, "source": "test", "event_id": "e1"})
    await phase2_store.insert_doc("platform_events", {
        "_id": "pe2", "org_id": "orgA", "type": "soc.transition",
        "subject_id": "inc-0", "ts": NOW - 900,
        "payload": {}, "source": "test", "event_id": "e2"})


class TestOverview:
    @pytest.mark.asyncio
    async def test_sections_present_and_real(self):
        await _seed()
        r = await dash.overview(ALICE, "7d")
        assert r["range"] == "7d" and r["org_id"] == "orgA"
        d = r["detections"]
        assert d["available"] is True
        assert d["total"] == 3           # orgA only, not orgB's doc
        assert d["by_kind"]["email"] == 1
        assert d["email_high_risk"] == 1  # score 75 >= 70
        assert d["by_kind"]["url"] == 2
        # Risk bands derived from scores.
        assert d["risk_distribution"].get("critical") == 1   # 92
        assert d["risk_distribution"].get("medium") == 1     # 45
        assert d["risk_distribution"].get("high") == 1       # 75
        assert d["avg_risk_score"] == pytest.approx(70.7, abs=0.2)
        assert d["volume_series"]["counts"]
        inc = r["incidents"]
        assert inc["in_range"] == 2      # orgA's two incidents
        assert inc["open_backlog"] == 1  # open only; resolved excluded
        assert inc["by_severity"]["high"] == 1
        camp = r["campaigns"]
        assert camp["observations"] == 4
        assert camp["distinct_campaigns"] == 1
        assert camp["distinct_domains"] == 4
        em = r["emerging"]
        assert em["total"] == 1 and em["top"][0]["candidate_id"] == "ew-aaa"
        assert "not verified" in em["disclaimer"]

    @pytest.mark.asyncio
    async def test_tenant_isolation(self):
        await _seed()
        r = await dash.overview(BOB, "7d")
        assert r["detections"]["total"] == 1      # only orgB doc
        assert r["incidents"]["in_range"] == 1
        assert r["incidents"]["open_backlog"] == 1  # orgB's critical open
        # Shared/global sections still populated for orgB.
        assert r["campaigns"]["observations"] == 4
        assert r["emerging"]["total"] == 1

    @pytest.mark.asyncio
    async def test_range_filtering(self):
        await _seed()
        r24 = await dash.overview(ALICE, "24h")
        # All seeded docs are within ~40h; old infra obs (40d) excluded
        # everywhere, recent ones included in both ranges.
        r30 = await dash.overview(ALICE, "30d")
        assert r30["infrastructure"]["observations"] == 2
        assert r24["infrastructure"]["observations"] == 1
        # Old infra country (US) must NOT appear in 24h geo.
        countries = {c["country"] for c in
                     r24["infrastructure"]["geography"]["by_country"]}
        assert "US" not in countries
        assert countries == {"PA", "NL"}
        # Invalid range falls back to default.
        rb = await dash.overview(ALICE, "bogus")
        assert rb["range"] == "7d"

    @pytest.mark.asyncio
    async def test_infra_changes_and_geography_labelling(self):
        await _seed()
        r = await dash.overview(ALICE, "7d")
        infra = r["infrastructure"]
        assert infra["change_events"] == 1   # infra.changed only
        geo = infra["geography"]
        assert geo["inferred"] is True
        assert geo["observed_location_available"] is False
        assert geo["basis"] == "asn_registration_country"
        assert "NOT observed" in geo["note"]

    @pytest.mark.asyncio
    async def test_provenance_block(self):
        await _seed()
        r = await dash.overview(ALICE)
        p = r["provenance"]
        assert "investigations" in p["org_scoped"]
        assert "soc_incidents" in p["org_scoped"]
        assert "campaign_observations" in p["shared_global"]
        assert "never mocked" in p["note"]

    @pytest.mark.asyncio
    async def test_empty_store_graceful(self):
        r = await dash.overview(ALICE, "24h")
        assert r["detections"]["total"] == 0
        assert r["detections"]["avg_risk_score"] is None
        assert r["infrastructure"]["geography"]["available"] is False
        assert r["campaigns"]["observations"] == 0


class TestExport:
    @pytest.mark.asyncio
    async def test_export_integrity(self):
        await _seed()
        r = await dash.export_report(ALICE, "7d")
        assert r["export"] == "phishguard-global-dashboard"
        # Hash verifies over canonical payload.
        canonical = json.dumps(r["payload"], sort_keys=True,
                               default=str)
        assert hashlib.sha256(canonical.encode()).hexdigest() \
            == r["sha256"]
        assert r["payload"]["org_id"] == "orgA"

    @pytest.mark.asyncio
    async def test_export_tenant_scoped(self):
        await _seed()
        rb = await dash.export_report(BOB)
        assert rb["payload"]["detections"]["total"] == 1
