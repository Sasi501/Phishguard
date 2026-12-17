"""M52 — Enterprise compliance & audit intelligence tests.

Covers posture aggregation, audit-history views, retention policies
(archive-only, immutable blocklist), export integrity verification and
tenant isolation.  Runs against the in-memory store.
"""

import time

import pytest

import phase2_store
from compliance_module import posture as posture_mod
from compliance_module import history as history_mod
from compliance_module import retention as retention_mod
from compliance_module import exports as exports_mod
from compliance_module import controls
from enterprise_module import api_keys as keys_mod


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    monkeypatch.setattr("db.get_db", lambda: None)
    phase2_store.reset_memory()
    yield
    phase2_store.reset_memory()


ALICE = {"username": "alice", "org_id": "orgA", "org_role": "org_admin"}
BOB = {"username": "bob", "org_id": "orgB", "org_role": "org_admin"}
VIEWER = {"username": "vic", "org_id": "orgA", "org_role": "viewer"}


async def _seed():
    now = time.time()
    await phase2_store.insert_doc("org_members", {
        "_id": "m1", "member_id": "m1", "org_id": "orgA",
        "username": "alice", "role": "org_admin", "added_at": now - 100})
    await phase2_store.insert_doc("org_members", {
        "_id": "m2", "member_id": "m2", "org_id": "orgA",
        "username": "vic", "role": "viewer", "added_at": now - 90})
    await phase2_store.insert_doc("org_members", {
        "_id": "m3", "member_id": "m3", "org_id": "orgB",
        "username": "bob", "role": "org_admin", "added_at": now - 80})
    await phase2_store.insert_doc("api_keys", {
        "_id": "k1", "key_id": "k1", "org_id": "orgA", "name": "ci",
        "key_prefix": "pgk_abc", "key_hash": "x", "salt": "y",
        "scopes": ["incidents:read"], "revoked_at": None,
        "expires_at": None, "last_used_at": now - 10})
    await phase2_store.insert_doc("api_keys", {
        "_id": "k2", "key_id": "k2", "org_id": "orgA", "name": "old",
        "key_prefix": "pgk_old", "key_hash": "x", "salt": "y",
        "scopes": ["events:export"], "revoked_at": now - 5,
        "expires_at": None})
    await phase2_store.insert_doc("webhook_subscriptions", {
        "_id": "h1", "hook_id": "h1", "org_id": "orgA",
        "url": "https://hooks.example/x", "events": ["incident.created"],
        "active": True, "secret": "s"})
    await phase2_store.insert_doc("soc_incidents", {
        "_id": "i1", "incident_id": "inc-1", "org_id": "orgA",
        "title": "Test incident", "severity": "high", "state": "open",
        "created_at": now - 50})
    await phase2_store.insert_doc("soc_incidents", {
        "_id": "i2", "incident_id": "inc-2", "org_id": "orgB",
        "title": "B incident", "severity": "low", "state": "open",
        "created_at": now - 40})
    await phase2_store.insert_doc("soc_notes", {
        "_id": "n1", "incident_id": "inc-1", "org_id": "orgA",
        "body": "analyst note", "author": "alice", "created_at": now - 30})
    # Audit events across categories (target = real entity ids where relevant)
    audit_events = [
        ("member.added", "orgA", "alice", "m1"),
        ("member.role_changed", "orgA", "alice", "m2"),
        ("api_key.created", "orgA", "alice", "k1"),
        ("api_key.revoked", "orgA", "alice", "k2"),
        ("webhook.created", "orgA", "alice", "h1"),
        ("siem.configured", "orgA", "alice", "sc1"),
        ("member.removed", "orgB", "bob", "m9"),
    ]
    for i, (action, org, actor, target) in enumerate(audit_events):
        await phase2_store.insert_doc("admin_audit", {
            "_id": f"a{i}", "audit_id": f"a{i}", "org_id": org,
            "actor": actor, "action": action, "target": target,
            "detail": {}, "ts": now - i})
    # Volatile collection for retention tests
    await phase2_store.insert_doc("webhook_deliveries", {
        "_id": "d1", "delivery_id": "d1", "hook_id": "h1",
        "org_id": "orgA", "event": "incident.created",
        "status": "delivered", "created_at": now - 400 * 86400,
        "attempts": 1})
    await phase2_store.insert_doc("webhook_deliveries", {
        "_id": "d2", "delivery_id": "d2", "hook_id": "h1",
        "org_id": "orgA", "event": "incident.created",
        "status": "failed", "created_at": now - 10,
        "attempts": 3})


# ── Posture ─────────────────────────────────────────────────────────────────

class TestPosture:
    @pytest.mark.asyncio
    async def test_posture_aggregates_org_state(self):
        await _seed()
        p = await posture_mod.posture(ALICE)
        assert p["org_id"] == "orgA"
        assert p["identity"]["members"] == 2
        assert p["identity"]["admin_count"] == 1
        assert p["credentials"]["api_keys"]["active"] == 1
        assert p["credentials"]["api_keys"]["revoked"] == 1
        assert p["integrations"]["webhooks_active"] == 1
        assert p["incidents"]["open"] == 1  # orgB incident excluded
        assert p["incidents"]["open_by_severity"]["high"] == 1
        assert p["audit"]["records_total"] == 6  # orgA events only
        assert "certification" in p["disclaimer"] or \
            "not a compliance" in p["disclaimer"]

    @pytest.mark.asyncio
    async def test_posture_tenant_isolation(self):
        await _seed()
        p = await posture_mod.posture(BOB)
        assert p["identity"]["members"] == 1
        assert p["incidents"]["total"] == 1
        assert p["audit"]["records_total"] == 1


# ── History views ───────────────────────────────────────────────────────────

class TestHistory:
    @pytest.mark.asyncio
    async def test_activity_category_filter(self):
        await _seed()
        r = await history_mod.admin_activity(ALICE, category="api_key")
        assert r["count"] == 2
        assert {e["action"] for e in r["records"]} == \
            {"api_key.created", "api_key.revoked"}
        r2 = await history_mod.admin_activity(ALICE, category="member")
        assert r2["count"] == 2  # added + role_changed (orgA only)
        # orgB member.removed invisible to Alice
        assert all(e["org_id"] == "orgA" for e in r2["records"])

    @pytest.mark.asyncio
    async def test_activity_actor_and_days_filters(self):
        await _seed()
        r = await history_mod.admin_activity(ALICE, actor="bob")
        assert r["count"] == 0
        r2 = await history_mod.admin_activity(ALICE, days=3650)
        assert r2["count"] == 6

    @pytest.mark.asyncio
    async def test_role_history_chronological(self):
        await _seed()
        r = await history_mod.role_history(ALICE)
        assert r["count"] == 2
        tss = [e["ts"] for e in r["history"]]
        assert tss == sorted(tss)

    @pytest.mark.asyncio
    async def test_key_lifecycle_enrichment(self):
        await _seed()
        r = await history_mod.key_lifecycle(ALICE)
        assert r["count"] == 2
        states = {e["target"]: e["key_state"] for e in r["events"]}
        assert states["k1"]["revoked"] is False
        assert states["k2"]["revoked"] is True
        assert states["k1"]["last_used_at"] is not None

    @pytest.mark.asyncio
    async def test_webhook_audit(self):
        await _seed()
        r = await history_mod.webhook_audit(ALICE)
        assert r["config_event_count"] == 1
        assert r["config_events"][0]["action"] == "webhook.created"
        assert r["deliveries"]["total"] == 2
        assert r["deliveries"]["failed"] == 1


# ── Retention ───────────────────────────────────────────────────────────────

class TestRetention:
    @pytest.mark.asyncio
    async def test_immutable_collections_rejected(self):
        await _seed()
        for coll in ("admin_audit", "intel_evidence", "forensic_reports",
                     "soc_incidents", "investigations", "api_keys"):
            with pytest.raises(ValueError, match="immutable|not in the archivable"):
                await retention_mod.create_policy(ALICE, coll, 30)

    @pytest.mark.asyncio
    async def test_unknown_collection_rejected(self):
        await _seed()
        with pytest.raises(ValueError, match="whitelist"):
            await retention_mod.create_policy(ALICE, "user_passwords", 30)

    @pytest.mark.asyncio
    async def test_policy_lifecycle(self):
        await _seed()
        r = await retention_mod.create_policy(
            ALICE, "webhook_deliveries", retain_days=30)
        pid = r["policy"]["policy_id"]
        # duplicate rejected
        with pytest.raises(ValueError, match="already exists"):
            await retention_mod.create_policy(ALICE, "webhook_deliveries", 60)
        lst = await retention_mod.list_policies(ALICE)
        assert lst["count"] == 1
        await retention_mod.archive_policy(ALICE, pid)
        assert (await retention_mod.list_policies(ALICE))["count"] == 0

    @pytest.mark.asyncio
    async def test_evaluate_then_apply_archives_not_deletes(self):
        await _seed()
        pol = await retention_mod.create_policy(
            ALICE, "webhook_deliveries", retain_days=30)
        pid = pol["policy"]["policy_id"]
        ev = await retention_mod.evaluate(ALICE, pid)
        p = ev["policies"][0]
        assert p["eligible"] == 1  # only the 400-day-old delivery
        assert p["sample_ids"] == ["d1"]

        res = await retention_mod.apply(ALICE, pid)
        assert res["archived"] == 1 and res["deleted"] == 0
        # Original still exists, flagged — nothing deleted.
        docs = await phase2_store.find_many("webhook_deliveries", {}, limit=10)
        assert len(docs) == 2
        d1 = next(d for d in docs if d["_id"] == "d1")
        assert d1["retention_state"] == "archived"
        # Archive copy exists.
        arcs = await phase2_store.find_many("webhook_deliveries_archive", {},
                                            limit=10)
        assert len(arcs) == 1 and arcs[0]["archive_of"] == "d1"
        # Audit record written.
        audit = await phase2_store.find_many("admin_audit",
                                             {"action": "retention.applied"},
                                             limit=5)
        assert len(audit) == 1
        # Second apply archives nothing new.
        res2 = await retention_mod.apply(ALICE, pid)
        assert res2["archived"] == 0

    @pytest.mark.asyncio
    async def test_retention_apply_is_org_scoped(self):
        await _seed()
        now = time.time()
        await phase2_store.insert_doc("webhook_deliveries", {
            "_id": "d-b-old", "delivery_id": "d-b-old", "hook_id": "h9",
            "org_id": "orgB", "event": "incident.created",
            "status": "failed", "created_at": now - 400 * 86400,
            "attempts": 3})
        pol = await retention_mod.create_policy(
            ALICE, "webhook_deliveries", retain_days=30)
        pid = pol["policy"]["policy_id"]

        ev = await retention_mod.evaluate(ALICE, pid)
        assert ev["policies"][0]["eligible"] == 1
        assert ev["policies"][0]["sample_ids"] == ["d1"]

        res = await retention_mod.apply(ALICE, pid)
        assert res["archived"] == 1
        docs = await phase2_store.find_many("webhook_deliveries", {}, limit=10)
        org_b = next(d for d in docs if d["_id"] == "d-b-old")
        assert "retention_state" not in org_b
        arcs = await phase2_store.find_many("webhook_deliveries_archive", {},
                                            limit=10)
        assert all(a.get("org_id") == "orgA" for a in arcs)

    @pytest.mark.asyncio
    async def test_retention_tenant_isolation(self):
        await _seed()
        pol = await retention_mod.create_policy(
            ALICE, "webhook_deliveries", 30)
        pid = pol["policy"]["policy_id"]
        with pytest.raises(LookupError):
            await retention_mod.apply(BOB, pid)
        with pytest.raises(LookupError):
            await retention_mod.archive_policy(BOB, pid)


# ── Exports & integrity ─────────────────────────────────────────────────────

class TestExports:
    @pytest.mark.asyncio
    async def test_incident_export_with_notes_and_verify(self):
        await _seed()
        r = await exports_mod.create_export(ALICE, "incidents",
                                            incident_id="inc-1")
        exp = r["export"]
        assert exp["item_count"] == 1
        assert exp["items"][0]["incident_id"] == "inc-1"
        assert exp["items"][0]["notes"][0]["body"] == "analyst note"
        assert len(exp["sha256"]) == 64
        v = await exports_mod.verify_export(ALICE, exp["export_id"])
        assert v["intact"] is True
        assert v["recomputed_sha256"] == exp["sha256"]

    @pytest.mark.asyncio
    async def test_tamper_detected(self):
        await _seed()
        r = await exports_mod.create_export(ALICE, "audit", days=3650)
        exp = r["export"]
        # Tamper with stored items directly.
        docs = await phase2_store.find_many(exports_mod.EXPORTS, {}, limit=5)
        target = next(d for d in docs if d["export_id"] == exp["export_id"])
        target["items"][0]["action"] = "member.removed"
        # Memory store returns live objects — mutation is the tamper.
        v = await exports_mod.verify_export(ALICE, exp["export_id"])
        assert v["intact"] is False

    @pytest.mark.asyncio
    async def test_audit_export_category_filter(self):
        await _seed()
        r = await exports_mod.create_export(ALICE, "audit",
                                            category="api_key", days=3650)
        actions = {i["action"] for i in r["export"]["items"]}
        assert actions == {"api_key.created", "api_key.revoked"}

    @pytest.mark.asyncio
    async def test_export_tenant_isolation(self):
        await _seed()
        r = await exports_mod.create_export(ALICE, "audit", days=3650)
        eid = r["export"]["export_id"]
        lst_b = await exports_mod.list_exports(BOB)
        assert all(e["export_id"] != eid for e in lst_b["exports"])
        with pytest.raises(LookupError):
            await exports_mod.get_export(BOB, eid)
        with pytest.raises(LookupError):
            await exports_mod.verify_export(BOB, eid)
        # Bob's own export only contains orgB audit events.
        rb = await exports_mod.create_export(BOB, "audit", days=3650)
        assert all(i["org_id"] == "orgB" for i in rb["export"]["items"])

    @pytest.mark.asyncio
    async def test_export_audit_record(self):
        await _seed()
        await exports_mod.create_export(ALICE, "incidents",
                                        incident_id="inc-1")
        audit = await phase2_store.find_many("admin_audit",
                                             {"action": "compliance.export"},
                                             limit=5)
        assert len(audit) == 1
        assert audit[0]["detail"]["kind"] == "incidents"


# ── Controls inventory ──────────────────────────────────────────────────────

class TestControls:
    def test_inventory_complete_and_honest(self):
        inv = controls.inventory()
        assert inv["version"] == controls.CONTROLS_VERSION
        assert inv["counts"]["total"] == len(inv["controls"])
        assert inv["counts"]["implemented"] + \
            inv["counts"]["partial"] == inv["counts"]["total"]
        assert "NOT independently certified" in inv["disclaimer"]
        for c in inv["controls"]:
            assert c["status"] in ("implemented", "partial")
            assert c["soc2"] or c["iso27001"] or c["privacy"]
            assert c["evidence"]

    @pytest.mark.asyncio
    async def test_api_key_audit_integration(self):
        """Real key lifecycle produces audit records history can read."""
        await phase2_store.insert_doc("orgs", {
            "_id": "o1", "org_id": "orgA", "name": "A"})
        ctx = {"org_id": "orgA", "username": "alice"}
        r = await keys_mod.create_key(ctx, "test", ["incidents:read"])
        kid = r["key"]["key_id"]
        await keys_mod.revoke_key(ctx, kid)
        hist = await history_mod.key_lifecycle(
            {"username": "alice", "org_id": "orgA"})
        actions = [e["action"] for e in hist["events"]]
        assert "api_key.created" in actions
        assert "api_key.revoked" in actions
        # Raw key must never appear in audit detail.
        audit = await phase2_store.find_many("admin_audit", {}, limit=20)
        assert all(r["api_key"] not in str(a.get("detail"))
                   for a in audit)
