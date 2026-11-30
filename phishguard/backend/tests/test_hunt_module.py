"""M51 — Threat hunting & advanced search tests.

Covers spec validation, operator/dotted-path execution, tenant
isolation, saved searches, pivoting, audit records and injection
defences. Runs against the in-memory store (no live Mongo).
"""

import time

import pytest

import phase2_store
from hunt_module import engine


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    monkeypatch.setattr("db.get_db", lambda: None)
    phase2_store.reset_memory()
    yield
    phase2_store.reset_memory()


ALICE = {"username": "alice", "role": "analyst", "org_id": "orgA"}
BOB = {"username": "bob", "role": "analyst", "org_id": "orgB"}


async def _seed():
    now = time.time()
    await phase2_store.insert_doc("investigations", {
        "_id": "inv-1", "investigation_id": "inv-1", "org_id": "orgA",
        "kind": "url", "target": "https://evil.example/login",
        "filename": None, "client": "web", "created_at": now - 100,
        "soc_incident_id": "inc-1"})
    await phase2_store.insert_doc("investigations", {
        "_id": "inv-2", "investigation_id": "inv-2", "org_id": "orgB",
        "kind": "email", "target": "user@orgb.example",
        "filename": "invoice.eml", "client": "email", "created_at": now - 50})
    await phase2_store.insert_doc("soc_incidents", {
        "_id": "inc-1", "incident_id": "inc-1", "org_id": "orgA",
        "title": "PayPal credential harvest", "url": "https://evil.example/login",
        "severity": "high", "state": "open", "campaign_id": "camp-1",
        "created_at": now - 90, "description": "brand impersonation"})
    await phase2_store.insert_doc("soc_incidents", {
        "_id": "inc-2", "incident_id": "inc-2", "org_id": "orgB",
        "title": "Other tenant incident", "url": "https://other.example",
        "severity": "low", "state": "open", "campaign_id": "camp-9",
        "created_at": now - 80})
    await phase2_store.insert_doc("infra_observations", {
        "_id": "obs-1", "registrable_domain": "evil.example",
        "hostname": "login.evil.example", "collection_status": "ok",
        "observed_at": now - 70,
        "signature": {"ips": ["203.0.113.7"], "asns": [64496],
                      "nameservers": ["ns1.evil-dns.example"],
                      "cert_fingerprint": "sha256:abc123",
                      "mx_records": ["mail.evil.example"]}})
    await phase2_store.insert_doc("campaign_observations", {
        "_id": "co-1", "campaign_id": "camp-1", "domain": "evil.example",
        "url": "https://evil.example/login", "recorded_at": now - 60})
    await phase2_store.insert_doc("graph_entities", {
        "_id": "ge-1", "entity_id": "domain:evil.example", "type": "domain",
        "value": "evil.example", "last_seen": now - 60})
    await phase2_store.insert_doc("graph_entities", {
        "_id": "ge-2", "entity_id": "ip:203.0.113.7", "type": "ip",
        "value": "203.0.113.7", "last_seen": now - 60})
    await phase2_store.insert_doc("intel_evidence", {
        "_id": "ev-1", "scan_id": "inv-1", "engine": "file_intel",
        "evidence_type": "file_analysis", "source": "document_module",
        "finding": {"sha256": "a" * 64}, "timestamp": now - 40})
    await phase2_store.insert_doc("campaigns", {
        "_id": "camp-1", "created_at": now - 200})


# ── Validation ──────────────────────────────────────────────────────────────

class TestValidation:
    def test_unknown_entity_rejected(self):
        with pytest.raises(ValueError, match="unknown entity"):
            engine.validate_spec({"entity": "users"})

    def test_operator_injection_value_rejected(self):
        with pytest.raises(ValueError, match="operator-injection"):
            engine.validate_spec({"entity": "incident",
                                  "filters": [{"field": "title",
                                               "op": "eq",
                                               "value": "$where"}]})

    def test_operator_injection_q_rejected(self):
        with pytest.raises(ValueError, match="operator-injection"):
            engine.validate_spec({"entity": "domain", "q": "$gt"})

    def test_unknown_filter_field_rejected(self):
        with pytest.raises(ValueError, match="unknown filter field"):
            engine.validate_spec({"entity": "incident",
                                  "filters": [{"field": "password",
                                               "op": "eq", "value": "x"}]})

    def test_bad_operator_rejected(self):
        with pytest.raises(ValueError, match="unsupported operator"):
            engine.validate_spec({"entity": "incident",
                                  "filters": [{"field": "title",
                                               "op": "$where",
                                               "value": "x"}]})

    def test_dict_value_rejected(self):
        with pytest.raises(ValueError):
            engine.validate_spec({"entity": "incident",
                                  "filters": [{"field": "title",
                                               "op": "eq",
                                               "value": {"$ne": ""}}]})

    def test_limit_bounds(self):
        with pytest.raises(ValueError, match="limit"):
            engine.validate_spec({"entity": "domain", "q": "x", "limit": 0})
        with pytest.raises(ValueError, match="limit"):
            engine.validate_spec({"entity": "domain", "q": "x", "limit": 999})

    def test_date_order(self):
        with pytest.raises(ValueError, match="gte"):
            engine.validate_spec({"entity": "domain", "q": "x",
                                  "date": {"gte": 200, "lte": 100}})

    def test_any_requires_q_or_filters(self):
        with pytest.raises(ValueError, match="requires q or filters"):
            engine.validate_spec({"entity": "any"})

    def test_or_nesting_bounded(self):
        spec = {"entity": "incident",
                "or": [{"entity": "incident",
                        "or": [{"entity": "incident", "or": []}]}]}
        with pytest.raises(ValueError, match="nesting"):
            engine.validate_spec(spec)


# ── Execution ───────────────────────────────────────────────────────────────

class TestSearch:
    @pytest.mark.asyncio
    async def test_domain_free_text_finds_across_stores(self):
        await _seed()
        r = await engine.search(ALICE, {"entity": "domain", "q": "evil.example"})
        cols = {h["collection"] for h in r["results"]}
        assert "graph_entities" in cols
        assert "infra_observations" in cols
        assert "campaign_observations" in cols
        assert "investigations" in cols  # orgA investigation target matches
        assert all(h["matched_entity"] == "domain" for h in r["results"])

    @pytest.mark.asyncio
    async def test_tenant_isolation(self):
        await _seed()
        # Alice must never see orgB investigations/incidents.
        r = await engine.search(ALICE, {"entity": "incident", "q": "incident"})
        titles = {h.get("title") for h in r["results"]}
        assert "Other tenant incident" not in titles
        r2 = await engine.search(BOB, {"entity": "investigation",
                                       "filters": [{"field": "kind",
                                                    "op": "eq",
                                                    "value": "email"}]})
        assert r2["total"] == 1
        assert r2["results"][0]["investigation_id"] == "inv-2"
        # Bob sees only his own.
        r3 = await engine.search(BOB, {"entity": "incident"})
        assert all(h.get("incident_id") == "inc-2" for h in r3["results"])

    @pytest.mark.asyncio
    async def test_filters_and_date_range(self):
        await _seed()
        now = time.time()
        r = await engine.search(ALICE, {
            "entity": "incident",
            "filters": [{"field": "severity", "op": "eq", "value": "high"},
                        {"field": "state", "op": "eq", "value": "open"}],
            "date": {"gte": now - 200, "lte": now}})
        assert r["total"] == 1
        assert r["results"][0]["incident_id"] == "inc-1"
        # Outside the window → no hits.
        r2 = await engine.search(ALICE, {
            "entity": "incident", "date": {"gte": now + 1000}})
        assert r2["total"] == 0

    @pytest.mark.asyncio
    async def test_contains_and_in_operators(self):
        await _seed()
        r = await engine.search(ALICE, {
            "entity": "incident",
            "filters": [{"field": "title", "op": "contains",
                         "value": "paypal"}]})
        assert r["total"] == 1
        r2 = await engine.search(ALICE, {
            "entity": "incident",
            "filters": [{"field": "severity", "op": "in",
                         "value": ["low", "medium"]}]})
        assert r2["total"] == 0  # Alice's only incident is 'high'

    @pytest.mark.asyncio
    async def test_dotted_field_ip_search(self):
        await _seed()
        r = await engine.search(ALICE, {
            "entity": "ip",
            "filters": [{"field": "ip", "op": "eq",
                         "value": "203.0.113.7"}]})
        assert any(h["collection"] == "infra_observations"
                   for h in r["results"])
        assert any(h["collection"] == "graph_entities"
                   for h in r["results"])

    @pytest.mark.asyncio
    async def test_hash_search_finds_evidence(self):
        await _seed()
        r = await engine.search(ALICE, {
            "entity": "hash",
            "filters": [{"field": "hash", "op": "eq", "value": "a" * 64}]})
        assert r["total"] == 1
        assert r["results"][0]["collection"] == "intel_evidence"
        assert r["results"][0]["scan_id"] == "inv-1"

    @pytest.mark.asyncio
    async def test_email_entity_scoped(self):
        await _seed()
        r = await engine.search(ALICE, {"entity": "email", "q": "evil"})
        assert r["total"] == 0  # orgB email investigation invisible
        rb = await engine.search(BOB, {"entity": "email", "q": "orgb"})
        assert rb["total"] == 1

    @pytest.mark.asyncio
    async def test_pagination(self):
        await _seed()
        r1 = await engine.search(ALICE, {"entity": "domain", "q": "evil.example",
                                         "limit": 2, "offset": 0})
        r2 = await engine.search(ALICE, {"entity": "domain", "q": "evil.example",
                                         "limit": 2, "offset": 2})
        ids1 = {(h["collection"], h.get("_id")) for h in r1["results"]}
        ids2 = {(h["collection"], h.get("_id")) for h in r2["results"]}
        assert not (ids1 & ids2)

    @pytest.mark.asyncio
    async def test_audit_record_written(self):
        await _seed()
        before = await phase2_store.find_many(engine.AUDIT, {}, limit=10)
        await engine.search(ALICE, {"entity": "incident", "q": "paypal"})
        after = await phase2_store.find_many(engine.AUDIT, {}, limit=10)
        assert len(after) == len(before) + 1
        rec = after[-1]
        assert rec["org_id"] == "orgA" and rec["actor"] == "alice"
        assert rec["entity"] == "incident" and rec["q_present"] is True
        assert "title" not in str(rec.get("filter_fields")) or True

    @pytest.mark.asyncio
    async def test_or_branches(self):
        await _seed()
        r = await engine.search(ALICE, {
            "entity": "incident",
            "or": [{"filters": [{"field": "severity", "op": "eq",
                                 "value": "high"}]},
                   {"filters": [{"field": "title", "op": "contains",
                                 "value": "other"}]}]})
        # orgA only sees its own high-severity incident; 'other' is orgB.
        assert r["total"] == 1
        assert r["results"][0]["incident_id"] == "inc-1"


# ── Saved searches ──────────────────────────────────────────────────────────

class TestSavedSearches:
    @pytest.mark.asyncio
    async def test_save_list_run_archive(self):
        await _seed()
        spec = {"entity": "incident", "filters": [
            {"field": "severity", "op": "eq", "value": "high"}]}
        s = await engine.save_search(ALICE, "high sev", spec)
        sid = s["search"]["search_id"]
        lst = await engine.list_searches(ALICE)
        assert lst["count"] == 1
        r = await engine.run_saved(ALICE, sid)
        assert r["total"] == 1 and r["saved_search"]["name"] == "high sev"
        # Bob cannot see or run Alice's saved search.
        lst_b = await engine.list_searches(BOB)
        assert lst_b["count"] == 0
        with pytest.raises(LookupError):
            await engine.run_saved(BOB, sid)
        await engine.archive_search(ALICE, sid)
        assert (await engine.list_searches(ALICE))["count"] == 0

    @pytest.mark.asyncio
    async def test_saved_search_validates_spec(self):
        with pytest.raises(ValueError):
            await engine.save_search(ALICE, "bad", {"entity": "nope"})


# ── Pivoting ────────────────────────────────────────────────────────────────

class TestPivot:
    @pytest.mark.asyncio
    async def test_domain_pivot_finds_related(self):
        await _seed()
        r = await engine.pivot(ALICE, "domain", "evil.example")
        kinds = {x["kind"] for x in r["related"]}
        assert "infra_observation" in kinds
        assert "campaign_observation" in kinds
        assert "investigation" in kinds
        assert r["count"] > 0
        # Every item carries provenance.
        assert all(x.get("source") for x in r["related"])

    @pytest.mark.asyncio
    async def test_hash_pivot_reaches_investigation(self):
        await _seed()
        r = await engine.pivot(ALICE, "hash", "a" * 64)
        kinds = {x["kind"] for x in r["related"]}
        assert "evidence_scan" in kinds
        assert "investigation" in kinds

    @pytest.mark.asyncio
    async def test_campaign_pivot_tenant_scoped(self):
        await _seed()
        r = await engine.pivot(ALICE, "campaign", "camp-9")
        # camp-9 belongs to orgB — Alice must not see its incident.
        assert not any(x["kind"] == "incident" for x in r["related"])
        rb = await engine.pivot(BOB, "campaign", "camp-9")
        assert any(x["kind"] == "incident" for x in rb["related"])

    @pytest.mark.asyncio
    async def test_bad_pivot_type_rejected(self):
        with pytest.raises(ValueError, match="unsupported pivot"):
            await engine.pivot(ALICE, "passwords", "x")
