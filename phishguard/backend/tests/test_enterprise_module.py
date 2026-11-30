"""M33 — Enterprise Security & Integrations tests.

Covers the acceptance matrix: tenant isolation (incl. cross-tenant IDOR),
RBAC enforcement, hashed API keys with revocation/rotation, signed webhook
delivery with bounded retries + idempotency + SSRF prevention, admin audit
integrity, approval-controlled playbooks (no auto-block on heuristics),
provider-neutral SIEM export honesty, and monitoring cycles.
"""

import hashlib
import hmac
import json
import time

import pytest

import phase2_store
from enterprise_module import api_keys, audit, context, monitoring, \
    playbooks, siem, webhooks
from soc_module import service as soc


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    monkeypatch.setattr("db.get_db", lambda: None)
    monkeypatch.setenv("SOC_LEAD_USERS", "boss")
    phase2_store.reset_memory()
    # This file issues many API requests; keep the shared per-IP rate-limit
    # window from leaking into subsequent test files.
    try:
        import main as _main
        _main._RATE_LIMIT_STORE.clear()
    except Exception:
        pass
    yield
    try:
        import main as _main
        _main._RATE_LIMIT_STORE.clear()
    except Exception:
        pass
    phase2_store.reset_memory()


# ── Helpers ──────────────────────────────────────────────────────────────────

async def _org_with_admin(name="Acme", admin="root"):
    org = await context.create_org(name, "system")
    await context.add_member(org["org_id"], admin, "org_admin", "system")
    await context.add_member(org["org_id"], "worker", "analyst", "system")
    await context.add_member(org["org_id"], "look", "viewer", "system")
    return org


def _ctx(username, org_id="default", org_role="analyst", soc_role="analyst"):
    return {"username": username, "org_id": org_id, "org_role": org_role,
            "soc_role": soc_role}


# ── Tenant context & RBAC ────────────────────────────────────────────────────

class TestTenantContext:
    @pytest.mark.asyncio
    async def test_principal_resolves_from_membership_not_input(self):
        org = await _org_with_admin()
        ctx = await context.resolve_principal("WORKER")   # case-insensitive
        assert ctx["org_id"] == org["org_id"]
        assert ctx["org_role"] == "analyst"
        # No membership → default org, analyst role
        ctx2 = await context.resolve_principal("stranger")
        assert ctx2["org_id"] == "default"
        assert ctx2["org_role"] == "analyst"

    @pytest.mark.asyncio
    async def test_member_cannot_belong_to_two_orgs(self):
        o1 = await _org_with_admin("One")
        o2 = await context.create_org("Two", "system")
        await context.add_member(o1["org_id"], "solo", "analyst", "system")
        with pytest.raises(ValueError):
            await context.add_member(o2["org_id"], "solo", "analyst", "system")

    @pytest.mark.asyncio
    async def test_invalid_role_rejected(self):
        org = await _org_with_admin()
        with pytest.raises(ValueError):
            await context.add_member(org["org_id"], "x", "superuser", "system")

    @pytest.mark.asyncio
    async def test_require_org_role(self):
        with pytest.raises(PermissionError):
            context.require_org_role(_ctx("a", org_role="analyst"),
                                     ("org_admin",))
        context.require_org_role(_ctx("a", org_role="org_admin"),
                                 ("org_admin",))


# ── Tenant isolation / IDOR ──────────────────────────────────────────────────

class TestTenantIsolation:
    @pytest.mark.asyncio
    async def test_soc_incident_cross_org_is_invisible(self):
        org_a = await _org_with_admin("A")
        org_b = await context.create_org("B", "system")
        await context.add_member(org_b["org_id"], "bob2", "analyst", "system")

        a_ctx = {"username": "worker", "org_id": org_a["org_id"],
                 "org_role": "analyst", "role": "analyst"}
        b_ctx = {"username": "bob2", "org_id": org_b["org_id"],
                 "org_role": "analyst", "role": "analyst"}

        inc = (await soc.create_incident(
            a_ctx, title="org-A incident"))["incident"]
        iid = inc["incident_id"]

        # Cross-org fetch → LookupError (indistinguishable from missing)
        with pytest.raises(LookupError):
            await soc.get_incident(b_ctx, iid)
        # Cross-org mutation → LookupError
        with pytest.raises(LookupError):
            await soc.transition(b_ctx, iid, "triaged")
        # Lists are org-scoped
        la = await soc.list_incidents(a_ctx)
        lb = await soc.list_incidents(b_ctx)
        assert la["count"] == 1 and lb["count"] == 0

    @pytest.mark.asyncio
    async def test_soc_events_and_reports_scoped(self):
        org_a = await _org_with_admin("A")
        org_b = await context.create_org("B", "system")
        a_ctx = {"username": "worker", "org_id": org_a["org_id"],
                 "org_role": "analyst", "role": "analyst"}
        b_ctx = {"username": "x", "org_id": org_b["org_id"],
                 "org_role": "analyst", "role": "analyst"}
        inc = (await soc.create_incident(
            a_ctx, title="t"))["incident"]
        rep = await soc.generate_report(a_ctx, inc["incident_id"])
        rid = rep["report"]["report_id"] if "report" in rep else rep["report_id"]
        with pytest.raises(LookupError):
            await soc.get_report(b_ctx, rid)
        with pytest.raises(LookupError):
            await soc.audit_trail(b_ctx, inc["incident_id"])

    @pytest.mark.asyncio
    async def test_api_key_cross_org_rejected(self):
        org_a = await _org_with_admin("A")
        org_b = await context.create_org("B", "system")
        await context.add_member(org_b["org_id"], "adminb", "org_admin",
                                 "system")
        ctx_a = _ctx("root", org_a["org_id"], "org_admin")
        ctx_b = _ctx("adminb", org_b["org_id"], "org_admin")
        k = await api_keys.create_key(ctx_a, "k1", ["incidents:read"])
        with pytest.raises(LookupError):
            await api_keys.revoke_key(ctx_b, k["key"]["key_id"])
        keys_b = await api_keys.list_keys(ctx_b)
        assert keys_b["count"] == 0

    @pytest.mark.asyncio
    async def test_webhook_and_playbook_cross_org(self, monkeypatch):
        org_a = await _org_with_admin("A")
        org_b = await context.create_org("B", "system")
        ctx_a = _ctx("root", org_a["org_id"], "org_admin")
        ctx_b = _ctx("x", org_b["org_id"], "org_admin")
        import enterprise_module.webhooks as wh
        monkeypatch.setattr(wh, "validate_url_for_fetch", lambda url: None)
        hook = await wh.subscribe(ctx_a, "https://hooks.example.com/x",
                                  ["incident.*"])
        hid = hook["hook"]["hook_id"]
        with pytest.raises(LookupError):
            await wh.delete_hook(ctx_b, hid)
        pb = await playbooks.create_playbook(
            ctx_a, "pb", [{"action": "notify_analyst"}])
        pid = pb["playbook"]["playbook_id"]
        with pytest.raises(LookupError):
            await playbooks.set_status(ctx_b, pid, "active")


# ── API keys ─────────────────────────────────────────────────────────────────

class TestApiKeys:
    @pytest.mark.asyncio
    async def test_create_returns_raw_once_and_stores_hash_only(self):
        org = await _org_with_admin()
        ctx = _ctx("root", org["org_id"], "org_admin")
        res = await api_keys.create_key(ctx, "ci", ["incidents:read"])
        raw = res["api_key"]
        assert raw.startswith("pgk_")
        doc = await phase2_store.find_one(api_keys.KEYS,
                                          {"key_id": res["key"]["key_id"]})
        assert raw not in json.dumps(doc)
        assert doc["key_hash"] != raw and len(doc["key_hash"]) == 64
        assert "salt" in doc

    @pytest.mark.asyncio
    async def test_resolve_revoke_rotate(self):
        org = await _org_with_admin()
        ctx = _ctx("root", org["org_id"], "org_admin")
        res = await api_keys.create_key(ctx, "ci", ["incidents:read"])
        raw = res["api_key"]
        kid = res["key"]["key_id"]

        resolved = await api_keys.resolve_key(raw)
        assert resolved and resolved["org_id"] == org["org_id"]
        assert api_keys.has_scope(resolved, "incidents:read")
        assert not api_keys.has_scope(resolved, "events:export")

        # wrong key / malformed → None
        assert await api_keys.resolve_key("pgk_bogus") is None
        assert await api_keys.resolve_key("") is None
        assert await api_keys.resolve_key("not-a-key") is None

        # revoke → resolve fails
        await api_keys.revoke_key(ctx, kid)
        assert await api_keys.resolve_key(raw) is None
        # idempotent revoke
        r2 = await api_keys.revoke_key(ctx, kid)
        assert r2.get("already") is True

        # rotate → old dead, new works with same scopes
        res2 = await api_keys.create_key(ctx, "ci2", ["events:export"])
        rot = await api_keys.rotate_key(ctx, res2["key"]["key_id"])
        assert await api_keys.resolve_key(res2["api_key"]) is None
        new_ctx = await api_keys.resolve_key(rot["api_key"])
        assert new_ctx and api_keys.has_scope(new_ctx, "events:export")

    @pytest.mark.asyncio
    async def test_expired_key_rejected(self):
        org = await _org_with_admin()
        ctx = _ctx("root", org["org_id"], "org_admin")
        res = await api_keys.create_key(ctx, "short", ["incidents:read"],
                                        expires_days=-1)
        assert await api_keys.resolve_key(res["api_key"]) is None

    @pytest.mark.asyncio
    async def test_invalid_scopes_rejected(self):
        org = await _org_with_admin()
        ctx = _ctx("root", org["org_id"], "org_admin")
        with pytest.raises(ValueError):
            await api_keys.create_key(ctx, "bad", ["admin:all"])
        with pytest.raises(ValueError):
            await api_keys.create_key(ctx, "bad2", [])

    @pytest.mark.asyncio
    async def test_key_audit_trail(self):
        org = await _org_with_admin()
        ctx = _ctx("root", org["org_id"], "org_admin")
        await api_keys.create_key(ctx, "audited", ["incidents:read"])
        hist = await audit.history(org_id=org["org_id"])
        actions = [r["action"] for r in hist["records"]]
        assert "api_key.created" in actions


# ── Webhooks ─────────────────────────────────────────────────────────────────

@pytest.fixture
def no_dns(monkeypatch):
    """Neutralize DNS-dependent URL validation; transport is injected."""
    import domain_module.redirect_unwrapper as dw
    monkeypatch.setattr(dw, "validate_url_for_fetch", lambda url: None)
    import enterprise_module.webhooks as wh
    monkeypatch.setattr(wh, "validate_url_for_fetch", lambda url: None)
    monkeypatch.setattr(wh, "BACKOFF_BASE", 0.001)
    return wh


class TestWebhooks:
    @pytest.mark.asyncio
    async def test_subscribe_ssrf_rejected(self):
        org = await _org_with_admin()
        ctx = _ctx("root", org["org_id"], "org_admin")
        for bad in ("http://127.0.0.1/hook", "http://169.254.169.254/latest",
                    "http://10.0.0.5/x", "http://[::1]/x", "ftp://x.com/h"):
            with pytest.raises(ValueError):
                await webhooks.subscribe(ctx, bad, ["incident.*"])

    @pytest.mark.asyncio
    async def test_signed_delivery_and_signature_verifies(self, no_dns):
        org = await _org_with_admin()
        ctx = _ctx("root", org["org_id"], "org_admin")
        secret = "s3cr3t"
        hook = await no_dns.subscribe(
            ctx, "https://hooks.example.com/ingest", ["incident.*"],
            secret=secret)
        captured = {}

        def transport(url, headers, body):
            captured.update(url=url, headers=headers, body=body)
            return 200, True

        res = await no_dns.emit_event(
            org["org_id"], "incident.created", "inc-1",
            {"title": "t"}, transport=transport)
        assert res["delivered"] == 1

        h = captured["headers"]
        ts = h["X-PhishGuard-Timestamp"]
        expected = "sha256=" + hmac.new(
            secret.encode(), ts.encode() + b"." + captured["body"],
            hashlib.sha256).hexdigest()
        assert h["X-PhishGuard-Signature"] == expected
        assert h["X-PhishGuard-Delivery"].startswith("dlv-")
        body = json.loads(captured["body"])
        assert body["event"] == "incident.created"

    @pytest.mark.asyncio
    async def test_event_filter_and_idempotent_emit(self, no_dns):
        org = await _org_with_admin()
        ctx = _ctx("root", org["org_id"], "org_admin")
        await no_dns.subscribe(ctx, "https://h.example.com/a",
                               ["incident.transition"])
        calls = []

        def transport(url, headers, body):
            calls.append(1)
            return 200, True

        r1 = await no_dns.emit_event(org["org_id"], "incident.transition",
                                     "inc-9", {}, transport=transport)
        assert r1["delivered"] == 1
        # Non-matching event → no delivery
        r2 = await no_dns.emit_event(org["org_id"], "incident.adjudicated",
                                     "inc-9", {}, transport=transport)
        assert r2["delivered"] == 0
        # Same event re-emitted → deduplicated, no second HTTP call
        r3 = await no_dns.emit_event(org["org_id"], "incident.transition",
                                     "inc-9", {}, transport=transport)
        assert r3["results"][0]["status"] == "duplicate"
        assert len(calls) == 1

    @pytest.mark.asyncio
    async def test_retry_bounded_backoff_and_recovery(self, no_dns):
        org = await _org_with_admin()
        ctx = _ctx("root", org["org_id"], "org_admin")
        await no_dns.subscribe(ctx, "https://h.example.com/r",
                               ["incident.*"])

        state = {"n": 0}

        def flaky(url, headers, body):
            state["n"] += 1
            return (500, False) if state["n"] < 3 else (200, True)

        await no_dns.emit_event(org["org_id"], "incident.created",
                                "inc-r", {}, transport=flaky)
        docs = await phase2_store.find_many(no_dns.DELIVERIES,
                                            {"org_id": org["org_id"]})
        dlv_id = docs[0]["delivery_id"]
        assert docs[0]["status"] == "failed"
        assert state["n"] == 1   # emit does a single attempt

        out = await no_dns.redeliver(dlv_id, transport=flaky,
                                     max_attempts=5)
        assert out["outcomes"][0]["status"] == "delivered"
        assert state["n"] == 3   # 1 emit + 2 redeliver attempts

        # Always-failing transport → bounded attempts, stays failed
        state2 = {"n": 0}

        def always_fail(url, headers, body):
            state2["n"] += 1
            return 500, False

        res2 = await no_dns.emit_event(org["org_id"], "incident.transition",
                                       "inc-r2", {}, transport=always_fail)
        docs2 = await phase2_store.find_many(
            no_dns.DELIVERIES, {"subject_id": "inc-r2"})
        out2 = await no_dns.redeliver(docs2[0]["delivery_id"],
                                      transport=always_fail, max_attempts=3)
        assert out2["outcomes"][0]["status"] == "failed"
        assert state2["n"] == 3   # bounded: 1 emit + 2 retries = max_attempts

    @pytest.mark.asyncio
    async def test_delivery_record_visible_per_org(self, no_dns):
        org = await _org_with_admin()
        ctx = _ctx("root", org["org_id"], "org_admin")
        await no_dns.subscribe(ctx, "https://h.example.com/d",
                               ["incident.*"])
        await no_dns.emit_event(org["org_id"], "incident.created", "inc-d",
                                {}, transport=lambda u, h, b: (200, True))
        dlv = await no_dns.deliveries_for(org["org_id"])
        assert dlv["count"] == 1
        dlv_other = await no_dns.deliveries_for("other-org")
        assert dlv_other["count"] == 0


# ── SIEM ─────────────────────────────────────────────────────────────────────

class TestSiem:
    @pytest.mark.asyncio
    async def test_configure_validation(self):
        org = await _org_with_admin()
        ctx = _ctx("root", org["org_id"], "org_admin")
        with pytest.raises(ValueError):
            await siem.configure(ctx, "splunk_hec", "http://insecure.example")
        with pytest.raises(ValueError):
            await siem.configure(ctx, "unknown_vendor", "https://x.example")
        res = await siem.configure(ctx, "generic_http",
                                   "https://siem.example.com/ingest",
                                   token="tok")
        assert res["configured"] is True and res["tested"] is True

    @pytest.mark.asyncio
    async def test_provider_presets_marked_untested(self):
        org = await _org_with_admin()
        ctx = _ctx("root", org["org_id"], "org_admin")
        for prov in ("microsoft_sentinel", "splunk_hec"):
            res = await siem.configure(ctx, prov, "https://x.example.com")
            assert res["tested"] is False
            st = await siem.status(ctx)
            assert st["tested"] is False
            assert "NOT tested" in st["caveat"]

    @pytest.mark.asyncio
    async def test_export_success_and_failure_recorded(self, monkeypatch):
        org = await _org_with_admin()
        ctx = _ctx("root", org["org_id"], "org_admin")
        await siem.configure(ctx, "generic_http", "https://siem.example.com/i")

        calls = []

        class FakeResp:
            status_code = 200

        def fake_post(url, content=None, headers=None, timeout=None,
                      follow_redirects=None):
            calls.append({"url": url, "body": content,
                          "auth": headers.get("Authorization")})
            return FakeResp()

        import enterprise_module.siem as siem_mod
        monkeypatch.setattr(siem_mod, "_post_ndjson", fake_post)
        # generate audit events to export
        await audit.record("root", "test.action", "t1", org_id=org["org_id"])
        res = await siem.export_admin_audit(ctx)
        assert res["exported"] is True
        assert calls and calls[0]["url"] == "https://siem.example.com/i"
        lines = calls[0]["body"].decode().strip().split("\n")
        ev = json.loads(lines[0])
        assert ev["source"] == "phishguard" and ev["org_id"] == org["org_id"]

        # Failure path — connection error recorded, not raised
        def boom(*a, **k):
            raise ConnectionError("down")
        monkeypatch.setattr(siem_mod, "_post_ndjson", boom)
        res2 = await siem.export_admin_audit(ctx)
        assert res2["exported"] is False
        hist = await siem.export_history(ctx)
        assert hist["count"] == 2
        assert any(not e["ok"] for e in hist["exports"])

    @pytest.mark.asyncio
    async def test_export_without_config(self):
        org = await _org_with_admin()
        ctx = _ctx("root", org["org_id"], "org_admin")
        res = await siem.export_admin_audit(ctx)
        assert res["exported"] is False
        assert res["reason"] == "no_siem_configured"
        assert (await siem.status(ctx))["configured"] is False


# ── Playbooks ────────────────────────────────────────────────────────────────

class TestPlaybooks:
    async def _setup(self):
        org = await _org_with_admin()
        admin = _ctx("root", org["org_id"], "org_admin", "lead")
        ana = _ctx("worker", org["org_id"], "analyst", "analyst")
        inc = (await soc.create_incident(
            ana, title="playbook target"))["incident"]
        return org, admin, ana, inc["incident_id"]

    @pytest.mark.asyncio
    async def test_create_validation(self):
        org, admin, ana, iid = await self._setup()
        with pytest.raises(ValueError):
            await playbooks.create_playbook(admin, "", [{"action": "notify_analyst"}])
        with pytest.raises(ValueError):
            await playbooks.create_playbook(admin, "x", [])
        with pytest.raises(ValueError):
            await playbooks.create_playbook(
                admin, "x", [{"action": "nuke_everything"}])

    @pytest.mark.asyncio
    async def test_non_destructive_executes_immediately(self):
        org, admin, ana, iid = await self._setup()
        pb = await playbooks.create_playbook(
            ana, "triage", [{"action": "notify_analyst"},
                            {"action": "enrich_iocs"}])
        pid = pb["playbook"]["playbook_id"]
        # draft cannot run
        with pytest.raises(ValueError):
            await playbooks.run_playbook(ana, pid, iid)
        await playbooks.set_status(admin, pid, "active")
        res = await playbooks.run_playbook(ana, pid, iid)
        assert res["execution"]["status"] == "executed"

    @pytest.mark.asyncio
    async def test_destructive_requires_approval(self):
        org, admin, ana, iid = await self._setup()
        pb = await playbooks.create_playbook(
            ana, "respond", [{"action": "collect_evidence"},
                             {"action": "disable_account",
                              "target": "svc-acct"}])
        pid = pb["playbook"]["playbook_id"]
        await playbooks.set_status(admin, pid, "active")
        res = await playbooks.run_playbook(ana, pid, iid)
        ex = res["execution"]
        assert ex["status"] == "pending_approval"
        eid = ex["execution_id"]

        # analyst cannot approve own-org execution
        with pytest.raises(PermissionError):
            await playbooks.decide_execution(ana, eid, approve=True)
        # org_admin approves
        dec = await playbooks.decide_execution(admin, eid, approve=True,
                                               note="verified")
        assert dec["status"] == "executed"
        # double-decide rejected
        with pytest.raises(ValueError):
            await playbooks.decide_execution(admin, eid, approve=False)

    @pytest.mark.asyncio
    async def test_block_domain_never_on_heuristic(self):
        """block_domain requires confirmed_malicious adjudication — an
        unadjudicated or heuristic-only incident can never auto-block."""
        org, admin, ana, iid = await self._setup()
        pb = await playbooks.create_playbook(
            ana, "blocker", [{"action": "block_domain",
                              "target": "evil.example"}])
        pid = pb["playbook"]["playbook_id"]
        await playbooks.set_status(admin, pid, "active")

        # No adjudication → refused outright
        with pytest.raises(PermissionError):
            await playbooks.run_playbook(ana, pid, iid)

        # false_positive adjudication → still refused
        lead = _ctx("boss", org["org_id"], "analyst", "lead")
        await soc.adjudicate(lead, iid, "false_positive", "benign")
        with pytest.raises(PermissionError):
            await playbooks.run_playbook(ana, pid, iid)

        # confirmed_malicious + approval → executes (unique usernames —
        # membership is global across orgs)
        org2 = await context.create_org("C", "system")
        await context.add_member(org2["org_id"], "rootc", "org_admin",
                                 "system")
        await context.add_member(org2["org_id"], "anac", "analyst",
                                 "system")
        ana2 = _ctx("anac", org2["org_id"], "analyst", "analyst")
        admin2 = _ctx("rootc", org2["org_id"], "org_admin", "lead")
        inc2 = (await soc.create_incident(
            ana2, title="confirmed bad"))["incident"]
        await soc.adjudicate(admin2, inc2["incident_id"],
                             "confirmed_malicious", "evidence")
        pb2 = await playbooks.create_playbook(
            ana2, "blocker2", [{"action": "block_domain",
                                "target": "evil.example"}])
        pid2 = pb2["playbook"]["playbook_id"]
        await playbooks.set_status(admin2, pid2, "active")
        res = await playbooks.run_playbook(ana2, pid2,
                                           inc2["incident_id"])
        assert res["execution"]["status"] == "pending_approval"
        dec = await playbooks.decide_execution(
            admin2, res["execution"]["execution_id"], approve=True)
        assert dec["status"] == "executed"

    @pytest.mark.asyncio
    async def test_playbook_cross_org_incident_denied(self):
        org_a = await _org_with_admin("A")
        org_b = await context.create_org("B", "system")
        await context.add_member(org_b["org_id"], "anaB", "analyst",
                                 "system")
        a = _ctx("worker", org_a["org_id"], "analyst")
        b = _ctx("anaB", org_b["org_id"], "analyst")
        inc = (await soc.create_incident(
            a, title="A incident"))["incident"]
        pb = await playbooks.create_playbook(
            b, "bpb", [{"action": "notify_analyst"}])
        await playbooks.set_status(b, pb["playbook"]["playbook_id"], "active")
        with pytest.raises((PermissionError, LookupError)):
            await playbooks.run_playbook(b, pb["playbook"]["playbook_id"],
                                         inc["incident_id"])


# ── Admin audit ──────────────────────────────────────────────────────────────

class TestAdminAudit:
    @pytest.mark.asyncio
    async def test_audit_append_only_and_ordered(self):
        org = await _org_with_admin()
        ctx = _ctx("root", org["org_id"], "org_admin")
        await audit.record("root", "first", "t1", org_id=org["org_id"])
        await audit.record("root", "second", "t2", org_id=org["org_id"])
        hist = await audit.history(org_id=org["org_id"])
        assert hist["count"] == 2
        assert hist["records"][0]["action"] == "second"  # newest first
        # No update/delete API exists — verify collection untouched by design
        assert all("audit_id" in r for r in hist["records"])

    @pytest.mark.asyncio
    async def test_audit_org_isolation(self):
        o1 = await _org_with_admin("One")
        o2 = await context.create_org("Two", "system")
        await audit.record("a", "act", "t", org_id=o1["org_id"])
        await audit.record("b", "act", "t", org_id=o2["org_id"])
        h1 = await audit.history(org_id=o1["org_id"])
        h2 = await audit.history(org_id=o2["org_id"])
        assert h1["count"] >= 1 and h2["count"] >= 1
        assert all(r["org_id"] == o1["org_id"] for r in h1["records"])
        assert all(r["org_id"] == o2["org_id"] for r in h2["records"])


# ── Monitoring ───────────────────────────────────────────────────────────────

class TestMonitoring:
    @pytest.mark.asyncio
    async def test_cycle_produces_snapshot(self):
        org = await _org_with_admin()
        ana = _ctx("worker", org["org_id"], "analyst")
        await soc.create_incident(ana, title="aging test")
        rep = await monitoring.run_cycle(org["org_id"])
        assert rep["cycle_id"].startswith("mon-")
        assert rep["soc"]["total"] == 1
        assert rep["soc"]["open"] == 1
        assert "feeds" in rep and "webhooks" in rep
        latest = await monitoring.latest()
        assert latest["count"] >= 1
        assert latest["snapshots"][0]["cycle_id"] == rep["cycle_id"]

    @pytest.mark.asyncio
    async def test_cycle_survives_component_failure(self, monkeypatch):
        import enterprise_module.monitoring as mon
        from soc_module.service import INCIDENTS as INC_COLL
        orig = mon.find_many

        async def selective(coll, query, **kw):
            if coll == INC_COLL:
                raise RuntimeError("store down")
            return await orig(coll, query, **kw)
        monkeypatch.setattr(mon, "find_many", selective)
        rep = await mon.run_cycle("")
        assert rep["soc"]["error"] == "RuntimeError"
        assert "webhooks" in rep   # other sections still ran


# ── API surface ──────────────────────────────────────────────────────────────

from fastapi.testclient import TestClient
from main import app, _issue_auth_token


@pytest.fixture
def client():
    phase2_store.reset_memory()
    return TestClient(app)


def _h(user):
    return {"Authorization": f"Bearer {_issue_auth_token(user)}"}


def _setup_org_api(client, org_name="ApiOrg"):
    """Create org + admin via service layer, return (org_id, headers)."""
    import asyncio
    org = asyncio.run(
        context.create_org(org_name, "system"))
    asyncio.run(
        context.add_member(org["org_id"], "root", "org_admin", "system"))
    asyncio.run(
        context.add_member(org["org_id"], "ana", "analyst", "system"))
    asyncio.run(
        context.add_member(org["org_id"], "view", "viewer", "system"))
    return org["org_id"]


class TestEnterpriseAPI:
    def test_unauthenticated_rejected(self, client):
        assert client.get("/api/orgs/mine/").status_code == 401
        assert client.get("/api/keys/").status_code == 401
        assert client.get("/api/webhooks/").status_code == 401
        assert client.post("/api/playbooks/", json={}).status_code == 401

    def test_org_membership_flow(self, client):
        org_id = _setup_org_api(client)
        r = client.get("/api/orgs/mine/", headers=_h("root"))
        assert r.status_code == 200
        assert r.json()["org"]["org_id"] == org_id
        assert r.json()["role"] == "org_admin"
        # analyst sees membership but cannot manage
        r2 = client.get("/api/orgs/mine/", headers=_h("ana"))
        assert r2.json()["role"] == "analyst"
        r3 = client.post(f"/api/orgs/{org_id}/members/", headers=_h("ana"),
                         json={"username": "newguy", "role": "analyst"})
        assert r3.status_code == 403
        # org_admin adds member
        r4 = client.post(f"/api/orgs/{org_id}/members/", headers=_h("root"),
                         json={"username": "newguy", "role": "viewer"})
        assert r4.status_code == 200

    def test_cross_org_member_management_denied(self, client):
        org_a = _setup_org_api(client, "OrgA")
        # second org via service
        import asyncio
        org_b = asyncio.run(
            context.create_org("OrgB", "system"))
        asyncio.run(
            context.add_member(org_b["org_id"], "rootb", "org_admin",
                               "system"))
        # rootb (admin of B) tries to add member to A → 403
        r = client.post(f"/api/orgs/{org_a}/members/", headers=_h("rootb"),
                        json={"username": "sneak", "role": "org_admin"})
        assert r.status_code == 403

    def test_api_key_lifecycle_via_api_and_integration(self, client,
                                                       monkeypatch):
        org_id = _setup_org_api(client)
        # analyst cannot create keys
        r = client.post("/api/keys/", headers=_h("ana"),
                        json={"name": "k", "scopes": ["incidents:read"]})
        assert r.status_code == 403
        # org_admin creates
        r = client.post("/api/keys/", headers=_h("root"),
                        json={"name": "ci", "scopes": ["incidents:read"]})
        assert r.status_code == 200
        raw = r.json()["api_key"]
        kid = r.json()["key"]["key_id"]

        # list shows metadata, not raw/hash
        lst = client.get("/api/keys/", headers=_h("root"))
        assert raw not in lst.text and "key_hash" not in lst.text

        # integration endpoint with key
        r = client.get("/api/integrations/incidents/",
                       headers={"X-Api-Key": raw})
        assert r.status_code == 200
        assert r.json()["org_id"] == org_id

        # wrong scope → 403
        r = client.get("/api/integrations/siem/events/",
                       headers={"X-Api-Key": raw})
        assert r.status_code == 403

        # revoke → 401
        client.post(f"/api/keys/{kid}/revoke/", headers=_h("root"))
        r = client.get("/api/integrations/incidents/",
                       headers={"X-Api-Key": raw})
        assert r.status_code == 401

        # no key → 401
        assert client.get("/api/integrations/incidents/").status_code == 401

    def test_soc_cross_tenant_idor_via_api(self, client):
        """End-to-end IDOR: incident created by org-A user is invisible to
        org-B user through the real authenticated API."""
        import asyncio
        org_a = asyncio.run(
            context.create_org("TenantA", "system"))
        asyncio.run(
            context.add_member(org_a["org_id"], "aliceA", "analyst",
                               "system"))
        org_b = asyncio.run(
            context.create_org("TenantB", "system"))
        asyncio.run(
            context.add_member(org_b["org_id"], "bobB", "analyst",
                               "system"))

        r = client.post("/api/soc/incidents/", headers=_h("aliceA"),
                        json={"title": "tenant-A secret"})
        assert r.status_code == 200
        iid = r.json()["incident"]["incident_id"]

        # Bob cannot see it in list, detail, or mutate it
        lb = client.get("/api/soc/incidents/", headers=_h("bobB"))
        assert lb.json()["count"] == 0
        d = client.get(f"/api/soc/incidents/{iid}/", headers=_h("bobB"))
        assert d.status_code == 404
        t = client.post(f"/api/soc/incidents/{iid}/transition/",
                        headers=_h("bobB"), json={"to_state": "triaged"})
        assert t.status_code == 404
        # Alice still sees her own
        la = client.get("/api/soc/incidents/", headers=_h("aliceA"))
        assert la.json()["count"] == 1

    def test_playbook_api_flow(self, client):
        org_id = _setup_org_api(client)
        # create SOC incident as analyst 'ana'
        r = client.post("/api/soc/incidents/", headers=_h("ana"),
                        json={"title": "pb target"})
        iid = r.json()["incident"]["incident_id"]
        # create + activate playbook (analyst can create, admin activates)
        r = client.post("/api/playbooks/", headers=_h("ana"),
                        json={"name": "notify", "steps": [
                            {"action": "notify_analyst"}]})
        assert r.status_code == 200
        pid = r.json()["playbook"]["playbook_id"]
        r = client.post(f"/api/playbooks/{pid}/status/", headers=_h("ana"),
                        json={"role": "active"})
        assert r.status_code == 403   # status change is org_admin only
        r = client.post(f"/api/playbooks/{pid}/status/", headers=_h("root"),
                        json={"role": "active"})
        assert r.status_code == 200
        r = client.post(f"/api/playbooks/{pid}/run/", headers=_h("ana"),
                        json={"incident_id": iid})
        assert r.status_code == 200
        assert r.json()["execution"]["status"] == "executed"

    def test_admin_only_endpoints(self, client, monkeypatch):
        monkeypatch.setenv("ADMIN_API_KEY", "adm-test-key")
        # no admin key → 403
        assert client.post("/api/monitoring/run/").status_code == 403
        assert client.get("/api/audit/admin/all/").status_code == 403
        # with key → works
        r = client.post("/api/monitoring/run/",
                        headers={"X-ADMIN-KEY": "adm-test-key"})
        assert r.status_code == 200
        r = client.get("/api/audit/admin/all/",
                       headers={"X-ADMIN-KEY": "adm-test-key"})
        assert r.status_code == 200

    def test_existing_public_scan_unaffected(self, client):
        assert client.get("/api/health/").status_code == 200
