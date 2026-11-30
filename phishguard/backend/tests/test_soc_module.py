"""M32 — SOC & Incident Management tests.

Covers the acceptance matrix: complete lifecycle (create → investigate →
reassign → evidence → adjudicate → close → audit), unauthorized access,
invalid transitions, duplicate actions, audit integrity, evidence
preservation, and role-based authorization.
"""

import pytest

import phase2_store
from soc_module import service as soc
from soc_module import states


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    monkeypatch.setattr("db.get_db", lambda: None)
    monkeypatch.setenv("SOC_LEAD_USERS", "boss")
    phase2_store.reset_memory()
    yield
    phase2_store.reset_memory()


ALICE = {"username": "alice", "role": "analyst"}
BOB = {"username": "bob", "role": "analyst"}
CAROL = {"username": "carol", "role": "analyst"}
BOSS = {"username": "boss", "role": "lead"}


async def _make_incident(actor=ALICE, **kw):
    args = dict(title="Suspicious login page", description="Credential form",
                severity="high", priority="p1", url="https://evil.example",
                campaign_id="camp-1")
    args.update(kw)
    r = await soc.create_incident(actor, **args)
    return r["incident"]


# ── Lifecycle ────────────────────────────────────────────────────────────────

class TestLifecycle:
    @pytest.mark.asyncio
    async def test_full_lifecycle_to_closure(self):
        inc = await _make_incident()
        iid = inc["incident_id"]
        assert inc["state"] == "open"
        assert inc["assignee"] == "alice"

        for to in ("triaged", "investigating", "contained", "closed"):
            r = await soc.transition(ALICE, iid, to, "step")
            assert r["to"] == to
        detail = await soc.get_incident(BOSS, iid)
        assert detail["incident"]["state"] == "closed"
        assert detail["incident"]["closed_at"] is not None

    @pytest.mark.asyncio
    async def test_reopen_requires_lead(self):
        inc = await _make_incident()
        iid = inc["incident_id"]
        await soc.transition(ALICE, iid, "triaged")
        await soc.transition(ALICE, iid, "investigating")
        await soc.transition(ALICE, iid, "contained")
        await soc.transition(ALICE, iid, "closed")
        with pytest.raises(PermissionError):
            await soc.transition(ALICE, iid, "investigating")
        r = await soc.transition(BOSS, iid, "investigating", "reopened")
        assert r["to"] == "investigating"

    @pytest.mark.asyncio
    async def test_invalid_transitions_rejected(self):
        inc = await _make_incident()
        iid = inc["incident_id"]
        for bad in ("closed", "contained", "investigating"):
            with pytest.raises(ValueError):
                await soc.transition(ALICE, iid, bad)
        # false_positive is a *valid* transition but lead-only → 403-class
        with pytest.raises(PermissionError):
            await soc.transition(ALICE, iid, "false_positive")
        with pytest.raises(ValueError):
            await soc.transition(ALICE, iid, "bogus_state")
        # terminal states accept nothing
        await soc.transition(ALICE, iid, "triaged")
        await soc.transition(ALICE, iid, "investigating")
        await soc.transition(ALICE, iid, "contained")
        await soc.transition(ALICE, iid, "closed")
        with pytest.raises(ValueError):
            await soc.transition(ALICE, iid, "triaged")

    @pytest.mark.asyncio
    async def test_analyst_cannot_adjudicate_false_positive(self):
        inc = await _make_incident()
        with pytest.raises(PermissionError):
            await soc.adjudicate(ALICE, inc["incident_id"],
                                 "false_positive", "looks benign")
        with pytest.raises(PermissionError):
            await soc.transition(ALICE, inc["incident_id"], "false_positive")


# ── Idempotency / duplicates ─────────────────────────────────────────────────

class TestIdempotency:
    @pytest.mark.asyncio
    async def test_client_request_id_dedupes_create(self):
        r1 = await soc.create_incident(ALICE, "dup test", client_request_id="abc")
        r2 = await soc.create_incident(ALICE, "dup test", client_request_id="abc")
        assert r2["duplicate"] is True
        assert r1["incident"]["incident_id"] == r2["incident"]["incident_id"]
        # different request id → new incident
        r3 = await soc.create_incident(ALICE, "dup test", client_request_id="abd")
        assert r3["duplicate"] is False

    @pytest.mark.asyncio
    async def test_same_request_id_different_user_not_deduped(self):
        r1 = await soc.create_incident(ALICE, "x", client_request_id="same")
        r2 = await soc.create_incident(BOB, "x", client_request_id="same")
        assert r2["duplicate"] is False


# ── Authorization ────────────────────────────────────────────────────────────

class TestAuthorization:
    @pytest.mark.asyncio
    async def test_non_involved_analyst_cannot_transition(self):
        inc = await _make_incident(actor=ALICE)
        with pytest.raises(PermissionError):
            await soc.transition(BOB, inc["incident_id"], "triaged")

    @pytest.mark.asyncio
    async def test_non_involved_analyst_cannot_assign(self):
        inc = await _make_incident(actor=ALICE)
        with pytest.raises(PermissionError):
            await soc.assign(BOB, inc["incident_id"], "carol")

    @pytest.mark.asyncio
    async def test_assignee_can_act_after_assignment(self):
        inc = await _make_incident(actor=ALICE)
        await soc.assign(ALICE, inc["incident_id"], "bob")
        r = await soc.transition(BOB, inc["incident_id"], "triaged")
        assert r["to"] == "triaged"

    @pytest.mark.asyncio
    async def test_creator_can_assign(self):
        inc = await _make_incident(actor=ALICE)
        r = await soc.assign(ALICE, inc["incident_id"], "carol")
        assert r["assignee"] == "carol"

    @pytest.mark.asyncio
    async def test_lead_can_act_on_any_incident(self):
        inc = await _make_incident(actor=ALICE)
        r = await soc.transition(BOSS, inc["incident_id"], "triaged")
        assert r["to"] == "triaged"
        await soc.assign(BOSS, inc["incident_id"], "dave")


# ── Notes / evidence separation ──────────────────────────────────────────────

class TestNotesEvidence:
    @pytest.mark.asyncio
    async def test_note_edit_author_only(self):
        inc = await _make_incident()
        iid = inc["incident_id"]
        n = await soc.add_note(ALICE, iid, "initial observation")
        nid = n["note"]["note_id"]
        with pytest.raises(PermissionError):
            await soc.edit_note(BOB, nid, "hijacked")
        r = await soc.edit_note(ALICE, nid, "corrected observation")
        assert r["updated"] is True
        # lead may moderate
        await soc.edit_note(BOSS, nid, "lead correction")
        detail = await soc.get_incident(BOSS, iid)
        note = next(x for x in detail["notes"] if x["note_id"] == nid)
        assert note["body"] == "lead correction"
        assert note["edit_count"] == 2

    @pytest.mark.asyncio
    async def test_evidence_immutable_after_adjudication(self):
        inc = await _make_incident()
        iid = inc["incident_id"]
        await soc.add_evidence(ALICE, iid, scan_id="scan-42", kind="scan",
                               note="phase2 result")
        await soc.add_note(ALICE, iid, "looks benign actually")
        r = await soc.adjudicate(BOSS, iid, "false_positive", "verified clean")
        assert r["state"] == "false_positive"
        detail = await soc.get_incident(BOSS, iid)
        refs = detail["incident"]["evidence_refs"]
        assert len(refs) == 1                      # NOT deleted
        assert refs[0]["adjudicated"]["verdict"] == "false_positive"
        assert detail["incident"]["adjudication"]["verdict"] == "false_positive"

    @pytest.mark.asyncio
    async def test_evidence_requires_reference(self):
        inc = await _make_incident()
        with pytest.raises(ValueError):
            await soc.add_evidence(ALICE, inc["incident_id"])

    @pytest.mark.asyncio
    async def test_evidence_validates_existing_id(self):
        inc = await _make_incident()
        with pytest.raises(LookupError):
            await soc.add_evidence(ALICE, inc["incident_id"],
                                   evidence_id="ev-does-not-exist")


# ── Audit integrity ──────────────────────────────────────────────────────────

class TestAudit:
    @pytest.mark.asyncio
    async def test_every_action_audited(self):
        inc = await _make_incident()
        iid = inc["incident_id"]
        await soc.transition(ALICE, iid, "triaged")
        await soc.assign(ALICE, iid, "bob")
        await soc.add_note(BOB, iid, "on it")
        await soc.add_evidence(BOB, iid, scan_id="s1", kind="scan")
        await soc.transition(BOB, iid, "investigating")
        trail = await soc.audit_trail(BOSS, iid)
        actions = [e["action"] for e in trail["events"]]
        assert actions == ["created", "transition", "assigned",
                           "note_added", "evidence_added", "transition"]
        assert trail["immutable"] is True
        # actors recorded correctly
        assert trail["events"][1]["actor"] == "alice"
        assert trail["events"][3]["actor"] == "bob"

    @pytest.mark.asyncio
    async def test_transition_events_carry_from_to(self):
        inc = await _make_incident()
        iid = inc["incident_id"]
        await soc.transition(ALICE, iid, "triaged")
        trail = await soc.audit_trail(ALICE, iid)
        ev = trail["events"][-1]
        assert ev["from"] == "open" and ev["to"] == "triaged"

    @pytest.mark.asyncio
    async def test_audit_has_no_mutation_path(self):
        # audit_trail is read-only; there is intentionally no update/delete API
        assert not hasattr(soc, "update_event")
        assert not hasattr(soc, "delete_event")
        assert not hasattr(soc, "delete_incident")


# ── Reports ──────────────────────────────────────────────────────────────────

class TestReports:
    @pytest.mark.asyncio
    async def test_report_generation_and_retrieval(self):
        inc = await _make_incident()
        iid = inc["incident_id"]
        await soc.transition(ALICE, iid, "triaged")
        await soc.add_evidence(ALICE, iid, scan_id="s9", kind="scan")
        r = await soc.generate_report(BOSS, iid)
        rep = r["report"]
        assert rep["report_id"].startswith("rep-")
        assert rep["incident"]["state"] == "triaged"
        assert len(rep["timeline"]) >= 2
        assert len(rep["evidence"]) == 1
        assert rep["notes_summary"] == []
        fetched = await soc.get_report(BOSS, rep["report_id"])
        assert fetched["report"]["report_id"] == rep["report_id"]
        with pytest.raises(LookupError):
            await soc.get_report(BOSS, "rep-nope")


# ── Validation / sanitization ────────────────────────────────────────────────

class TestValidation:
    @pytest.mark.asyncio
    async def test_empty_title_rejected(self):
        with pytest.raises(ValueError):
            await soc.create_incident(ALICE, "   ")

    @pytest.mark.asyncio
    async def test_bad_severity_priority_rejected(self):
        with pytest.raises(ValueError):
            await soc.create_incident(ALICE, "x", severity="catastrophic")
        with pytest.raises(ValueError):
            await soc.create_incident(ALICE, "x", priority="p9")

    @pytest.mark.asyncio
    async def test_note_sanitized(self):
        inc = await _make_incident()
        n = await soc.add_note(ALICE, inc["incident_id"],
                               "token=abc123 password=hunter2")
        body = n["note"]["body"]
        assert "hunter2" not in body or "[REDACTED]" in body


# ── Overview ─────────────────────────────────────────────────────────────────

class TestOverview:
    @pytest.mark.asyncio
    async def test_overview_counts(self):
        await _make_incident(severity="critical")
        await _make_incident(actor=BOB, severity="low")
        ov = await soc.overview(BOSS)
        assert ov["total"] == 2
        assert ov["by_state"].get("open") == 2
        assert ov["by_severity"].get("critical") == 1
        assert len(ov["recent"]) == 2


# ── API surface ──────────────────────────────────────────────────────────────

from fastapi.testclient import TestClient
from main import app, _issue_auth_token


@pytest.fixture
def client():
    phase2_store.reset_memory()
    return TestClient(app)


def _h(user):
    return {"Authorization": f"Bearer {_issue_auth_token(user)}"}


class TestAPI:
    def test_unauthenticated_rejected(self, client):
        assert client.get("/api/soc/incidents/").status_code == 401
        assert client.get("/api/soc/overview/").status_code == 401
        assert client.post("/api/soc/incidents/",
                           json={"title": "x"}).status_code == 401

    def test_create_and_lifecycle_via_api(self, client):
        r = client.post("/api/soc/incidents/", headers=_h("alice"),
                        json={"title": "BEC attempt", "severity": "high",
                              "url": "https://pay.example.evil.com"})
        assert r.status_code == 200
        iid = r.json()["incident"]["incident_id"]

        r = client.post(f"/api/soc/incidents/{iid}/transition/",
                        headers=_h("alice"), json={"to_state": "triaged"})
        assert r.status_code == 200 and r.json()["to"] == "triaged"

        # invalid transition → 400
        r = client.post(f"/api/soc/incidents/{iid}/transition/",
                        headers=_h("alice"), json={"to_state": "closed"})
        assert r.status_code == 400

        # detail + audit
        d = client.get(f"/api/soc/incidents/{iid}/", headers=_h("alice"))
        assert d.status_code == 200
        assert d.json()["incident"]["state"] == "triaged"
        a = client.get(f"/api/soc/incidents/{iid}/audit/", headers=_h("alice"))
        assert a.json()["count"] == 2

    def test_cross_user_action_denied_via_api(self, client):
        r = client.post("/api/soc/incidents/", headers=_h("alice"),
                        json={"title": "mine"})
        iid = r.json()["incident"]["incident_id"]
        r = client.post(f"/api/soc/incidents/{iid}/transition/",
                        headers=_h("bob"), json={"to_state": "triaged"})
        assert r.status_code == 403

    def test_adjudicate_lead_only_via_api(self, client, monkeypatch):
        monkeypatch.setenv("SOC_LEAD_USERS", "boss")
        r = client.post("/api/soc/incidents/", headers=_h("alice"),
                        json={"title": "fp candidate"})
        iid = r.json()["incident"]["incident_id"]
        r = client.post(f"/api/soc/incidents/{iid}/adjudicate/",
                        headers=_h("alice"),
                        json={"verdict": "false_positive"})
        assert r.status_code == 403
        r = client.post(f"/api/soc/incidents/{iid}/adjudicate/",
                        headers=_h("boss"),
                        json={"verdict": "false_positive",
                              "rationale": "verified"})
        assert r.status_code == 200
        assert r.json()["state"] == "false_positive"

    def test_overview_and_list_via_api(self, client):
        client.post("/api/soc/incidents/", headers=_h("alice"),
                    json={"title": "one"})
        ov = client.get("/api/soc/overview/", headers=_h("alice"))
        assert ov.status_code == 200 and ov.json()["total"] == 1
        lst = client.get("/api/soc/incidents/?state=open",
                         headers=_h("alice"))
        assert lst.json()["count"] == 1

    def test_existing_endpoints_unaffected(self, client):
        assert client.get("/api/health/").status_code == 200
        assert client.get("/api/intel/feeds/").status_code == 200
