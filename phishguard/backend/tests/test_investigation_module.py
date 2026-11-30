"""M34 — Unified investigation tests.

Covers: normalized investigation records across submission kinds, org
tenant isolation (incl. cross-tenant IDOR), idempotent submission, SOC
incident linking, opt-in auto-record on modality endpoints, unified
investigation identity in responses, and API auth gating.
"""

import pytest

import phase2_store
from investigation_module import service as inv


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    monkeypatch.setattr("db.get_db", lambda: None)
    monkeypatch.setenv("SOC_LEAD_USERS", "boss")
    phase2_store.reset_memory()
    try:
        import main as _m
        _m._RATE_LIMIT_STORE.clear()
    except Exception:
        pass
    yield
    try:
        import main as _m
        _m._RATE_LIMIT_STORE.clear()
    except Exception:
        pass
    phase2_store.reset_memory()


def _ctx(user="ana", org="org-a", role="analyst"):
    return {"username": user, "org_id": org, "org_role": role,
            "soc_role": "analyst"}


ENSEMBLE_RESULT = {
    "ensemble_score_percent": 87.5,
    "ensemble_risk_level": "phishing",
    "reasons": ["lookalike domain", "credential form"],
    "analysis_status": "completed",
    "xai": {"engine_signals": [{"source": "ml"}, {"source": "nlp"}]},
}

EMAIL_RESULT = {
    "investigation_id": "eml-abc123",
    "subject": "Urgent: verify your account",
    "sender": "ceo@evil.example",
    "narrative": "Possible BEC attempt.",
    "fusion": {"risk_level": "high", "risk_index": 0.82,
               "factors": [{"name": "spf_fail", "weight": 0.4,
                            "detail": "SPF hard fail"}]},
    "authentication": {"spf": "fail", "dkim": "none", "dmarc": "fail"},
}

DOC_RESULT = {
    "investigation_id": "doc-def456",
    "filename": "invoice.pdf",
    "detected_format": "pdf",
    "status": "completed",
    "extraction": {"metrics": {"pages": 2}},
    "entities": {"urls": [{"url": "https://evil.example"}],
                 "emails": []},
    "urls_classified": [{"url": "https://evil.example",
                         "classification": "phishing"}],
    "fusion": {"risk_level": "suspicious", "risk_index": 0.61},
}


# ── Service: recording & normalization ───────────────────────────────────────

class TestRecordAndNormalize:
    @pytest.mark.asyncio
    async def test_url_investigation_normalized(self):
        r = await inv.record_investigation(
            _ctx(), "url", ENSEMBLE_RESULT,
            target="https://evil.example/login", client="web")
        d = r["investigation"]
        assert d["investigation_id"].startswith("inv-")
        assert d["kind"] == "url" and d["org_id"] == "org-a"
        assert d["risk"] == {"score": 87.5, "level": "phishing",
                             "index": None}
        assert d["summary"]["top_reasons"] == ["lookalike domain",
                                               "credential form"]
        assert d["modality_ref"] is None
        # report is detail-only (stripped from list/public shape)
        assert "report" not in d
        det = await inv.get_investigation(_ctx(), d["investigation_id"])
        assert det["investigation"]["report"]["ensemble_score_percent"] == 87.5

    @pytest.mark.asyncio
    async def test_email_preserves_modality_ref(self):
        r = await inv.record_investigation(
            _ctx(), "email", EMAIL_RESULT, target="subject",
            filename="msg.eml", client="android")
        d = r["investigation"]
        assert d["kind"] == "email"
        assert d["modality_ref"] == "eml-abc123"
        assert d["risk"]["index"] == 0.82
        assert d["risk"]["score"] == pytest.approx(82.0)
        assert d["summary"]["sender"] == "ceo@evil.example"

    @pytest.mark.asyncio
    async def test_document_kind_inference(self):
        r = await inv.record_investigation(
            _ctx(), None, DOC_RESULT, filename="invoice.pdf",
            client="web")
        assert r["investigation"]["kind"] == "document"
        assert r["investigation"]["modality_ref"] == "doc-def456"
        assert r["investigation"]["summary"]["urls_classified"][0][
            "classification"] == "phishing"

    @pytest.mark.asyncio
    async def test_eml_extension_infers_email(self):
        r = await inv.record_investigation(
            _ctx(), None, EMAIL_RESULT, filename="a.eml")
        assert r["investigation"]["kind"] == "email"

    @pytest.mark.asyncio
    async def test_kind_normalization_rejects_unknown(self):
        assert inv.normalize_kind("url", False) == "url"
        assert inv.normalize_kind("bogus", False) == "url"
        assert inv.normalize_kind(None, True, "x.pdf") == "document"
        assert inv.normalize_kind(None, True, "x.eml") == "email"
        assert inv.normalize_kind("qr", True, "qr.png") == "qr"

    @pytest.mark.asyncio
    async def test_missing_risk_fields_stay_null(self):
        r = await inv.record_investigation(_ctx(), "url", {"foo": 1},
                                         target="https://x.example")
        risk = r["investigation"]["risk"]
        assert risk == {"score": None, "level": None, "index": None}

    @pytest.mark.asyncio
    async def test_idempotent_client_request_id(self):
        a = await inv.record_investigation(
            _ctx(), "url", ENSEMBLE_RESULT, target="https://a.example",
            client_request_id="req-1")
        b = await inv.record_investigation(
            _ctx(), "url", ENSEMBLE_RESULT, target="https://a.example",
            client_request_id="req-1")
        assert b["duplicate"] is True
        assert b["investigation"]["investigation_id"] == \
            a["investigation"]["investigation_id"]
        # different creator, same request id → separate record
        c = await inv.record_investigation(
            _ctx("other"), "url", ENSEMBLE_RESULT,
            target="https://a.example", client_request_id="req-1")
        assert c["duplicate"] is False

    @pytest.mark.asyncio
    async def test_summary_sanitized(self):
        evil = {"ensemble_score_percent": 50, "ensemble_risk_level": "safe",
                "reasons": ["token=abc123 password=hunter2"]}
        r = await inv.record_investigation(_ctx(), "url", evil,
                                           target="https://x.example")
        s = str(r["investigation"]["summary"])
        assert "hunter2" not in s and "abc123" not in s


# ── Service: listing, detail, tenant isolation ───────────────────────────────

class TestIsolation:
    @pytest.mark.asyncio
    async def test_org_scoped_list_and_detail(self):
        await inv.record_investigation(_ctx(org="org-a"), "url",
                                       ENSEMBLE_RESULT, target="https://a")
        await inv.record_investigation(_ctx(org="org-b"), "url",
                                       ENSEMBLE_RESULT, target="https://b")
        la = await inv.list_investigations(_ctx(org="org-a"))
        lb = await inv.list_investigations(_ctx(org="org-b"))
        assert la["count"] == 1 and lb["count"] == 1
        assert la["investigations"][0]["target"] == "https://a"
        # list responses never embed the stored report
        assert "report" not in la["investigations"][0]

    @pytest.mark.asyncio
    async def test_cross_org_detail_is_404_equivalent(self):
        r = await inv.record_investigation(_ctx(org="org-a"), "url",
                                           ENSEMBLE_RESULT, target="https://a")
        iid = r["investigation"]["investigation_id"]
        with pytest.raises(LookupError):
            await inv.get_investigation(_ctx(org="org-b"), iid)
        with pytest.raises(LookupError):
            await inv.link_incident(_ctx(org="org-b"), iid)

    @pytest.mark.asyncio
    async def test_kind_filter(self):
        await inv.record_investigation(_ctx(), "url", ENSEMBLE_RESULT,
                                       target="https://a")
        await inv.record_investigation(_ctx(), "email", EMAIL_RESULT,
                                       filename="m.eml")
        only_email = await inv.list_investigations(_ctx(), kind="email")
        assert only_email["count"] == 1
        assert only_email["investigations"][0]["kind"] == "email"


# ── Service: SOC incident linking ────────────────────────────────────────────

class TestSocLink:
    @pytest.mark.asyncio
    async def test_link_creates_incident_and_links_both_ways(self):
        r = await inv.record_investigation(
            _ctx(), "url", ENSEMBLE_RESULT, target="https://evil.example")
        iid = r["investigation"]["investigation_id"]
        link = await inv.link_incident(_ctx(), iid, title="Confirmed phish",
                                       severity="critical", priority="p1")
        inc_id = link["incident_id"]
        assert inc_id.startswith("inc-")
        # investigation now references the incident
        det = await inv.get_investigation(_ctx(), iid)
        assert det["investigation"]["soc_incident_id"] == inc_id
        # incident exists in same org with evidence ref back
        from soc_module import service as soc
        detail = await soc.get_incident(_ctx(), inc_id)
        assert detail["incident"]["org_id"] == "org-a"
        refs = detail["incident"].get("evidence_refs") or []
        assert any(r.get("kind") == "investigation"
                   and r.get("scan_id") == iid for r in refs)
        # idempotent — second link returns same incident
        again = await inv.link_incident(_ctx(), iid)
        assert again["duplicate"] is True
        assert again["incident_id"] == inc_id

    @pytest.mark.asyncio
    async def test_link_default_title_and_metadata(self):
        r = await inv.record_investigation(
            _ctx(), "document", DOC_RESULT, filename="inv.pdf")
        iid = r["investigation"]["investigation_id"]
        link = await inv.link_incident(_ctx(), iid)
        from soc_module import service as soc
        detail = await soc.get_incident(_ctx(), link["incident_id"])
        assert "inv.pdf" in detail["incident"]["title"]


# ── Service: auto-record ─────────────────────────────────────────────────────

class TestAutoRecord:
    @pytest.mark.asyncio
    async def test_auto_record_public_org_and_id(self):
        uid = await inv.auto_record("url", "https://x.example",
                                    ENSEMBLE_RESULT, client="extension")
        assert uid and uid.startswith("inv-")
        docs = await phase2_store.find_many(inv.INVESTIGATIONS, {})
        assert len(docs) == 1
        assert docs[0]["org_id"] == "public"
        assert docs[0]["creator"] == "anonymous"
        assert docs[0]["client"] == "extension"

    @pytest.mark.asyncio
    async def test_auto_record_never_raises(self):
        # Broken store path → returns None, no exception
        uid = await inv.auto_record("url", "https://x", "not-a-dict",
                                    client="web")
        assert uid is None or uid.startswith("inv-")


# ── API surface ──────────────────────────────────────────────────────────────

from fastapi.testclient import TestClient
from main import app, _issue_auth_token


@pytest.fixture
def client():
    phase2_store.reset_memory()
    return TestClient(app)


def _h(user):
    return {"Authorization": f"Bearer {_issue_auth_token(user)}"}


class TestInvestigationsAPI:
    def test_unauthenticated_rejected(self, client):
        assert client.get("/api/investigations/").status_code == 401
        assert client.post("/api/investigations/",
                           data={"url": "https://x.example"}).status_code == 401

    def test_submit_url_kind(self, client, monkeypatch):
        async def fake_ensemble(url, text=None, image=None,
                                record_investigation=None):
            return dict(ENSEMBLE_RESULT)
        monkeypatch.setattr("main.analyze_ensemble", fake_ensemble)
        r = client.post("/api/investigations/", headers=_h("ana"),
                        data={"kind": "url", "url": "https://evil.example",
                              "client": "web"})
        assert r.status_code == 200
        body = r.json()
        inv_id = body["investigation"]["investigation_id"]
        assert inv_id.startswith("inv-")
        assert body["investigation"]["risk"]["level"] == "phishing"
        assert body["investigation"]["report"]["ensemble_score_percent"] == 87.5

        # visible in history
        lst = client.get("/api/investigations/", headers=_h("ana"))
        assert lst.json()["count"] == 1
        assert lst.json()["investigations"][0]["investigation_id"] == inv_id

        # detail includes report
        det = client.get(f"/api/investigations/{inv_id}/", headers=_h("ana"))
        assert det.status_code == 200
        assert det.json()["investigation"]["report"]["reasons"]

    def test_submit_email_kind(self, client, monkeypatch):
        async def fake_email(file, do_dns=True, record_investigation=None):
            return dict(EMAIL_RESULT)
        monkeypatch.setattr("main.email_analyze", fake_email)
        r = client.post(
            "/api/investigations/", headers=_h("ana"),
            files={"file": ("msg.eml", b"From: a@b.c\r\n\r\nbody",
                            "message/rfc822")},
            data={"client": "android"})
        assert r.status_code == 200
        inv = r.json()["investigation"]
        assert inv["kind"] == "email"
        assert inv["modality_ref"] == "eml-abc123"

    def test_submit_document_kind(self, client, monkeypatch):
        async def fake_doc(file, do_ocr=True, record_investigation=None):
            return dict(DOC_RESULT)
        monkeypatch.setattr("main.document_analyze", fake_doc)
        r = client.post(
            "/api/investigations/", headers=_h("ana"),
            files={"file": ("invoice.pdf", b"%PDF-1.4 fake",
                            "application/pdf")},
            data={"kind": "document"})
        assert r.status_code == 200
        inv = r.json()["investigation"]
        assert inv["kind"] == "document"
        assert inv["filename"] == "invoice.pdf"

    def test_url_kind_requires_url(self, client, monkeypatch):
        async def fake_ensemble(url, text=None, image=None,
                                record_investigation=None):
            return dict(ENSEMBLE_RESULT)
        monkeypatch.setattr("main.analyze_ensemble", fake_ensemble)
        r = client.post("/api/investigations/", headers=_h("ana"),
                        data={"kind": "url"})
        assert r.status_code == 400

    def test_idempotent_submit(self, client, monkeypatch):
        async def fake_ensemble(url, text=None, image=None,
                                record_investigation=None):
            return dict(ENSEMBLE_RESULT)
        monkeypatch.setattr("main.analyze_ensemble", fake_ensemble)
        payload = {"kind": "url", "url": "https://a.example",
                   "client_request_id": "req-42"}
        r1 = client.post("/api/investigations/", headers=_h("ana"),
                         data=payload)
        r2 = client.post("/api/investigations/", headers=_h("ana"),
                         data=payload)
        assert r1.json()["investigation"]["investigation_id"] == \
            r2.json()["investigation"]["investigation_id"]
        assert r2.json()["duplicate"] is True

    def test_link_incident_via_api(self, client, monkeypatch):
        async def fake_ensemble(url, text=None, image=None,
                                record_investigation=None):
            return dict(ENSEMBLE_RESULT)
        monkeypatch.setattr("main.analyze_ensemble", fake_ensemble)
        r = client.post("/api/investigations/", headers=_h("ana"),
                        data={"kind": "url", "url": "https://evil.example"})
        iid = r.json()["investigation"]["investigation_id"]
        r = client.post(f"/api/investigations/{iid}/incident/",
                        headers=_h("ana"),
                        json={"title": "Phish confirmed", "severity": "high"})
        assert r.status_code == 200
        assert r.json()["incident_id"].startswith("inc-")
        # second call idempotent
        r2 = client.post(f"/api/investigations/{iid}/incident/",
                         headers=_h("ana"), json={})
        assert r2.json()["duplicate"] is True

    def test_cross_tenant_idor_via_api(self, client, monkeypatch):
        """Investigation created under org A is invisible to org B."""
        import asyncio
        from enterprise_module import context as ent

        async def setup():
            oa = await ent.create_org("TenantA", "system")
            await ent.add_member(oa["org_id"], "aliceA", "analyst", "system")
            ob = await ent.create_org("TenantB", "system")
            await ent.add_member(ob["org_id"], "bobB", "analyst", "system")
            return oa["org_id"], ob["org_id"]
        asyncio.run(setup())

        async def fake_ensemble(url, text=None, image=None,
                                record_investigation=None):
            return dict(ENSEMBLE_RESULT)
        monkeypatch.setattr("main.analyze_ensemble", fake_ensemble)

        r = client.post("/api/investigations/", headers=_h("aliceA"),
                        data={"kind": "url", "url": "https://a.example"})
        iid = r.json()["investigation"]["investigation_id"]

        lb = client.get("/api/investigations/", headers=_h("bobB"))
        assert lb.json()["count"] == 0
        d = client.get(f"/api/investigations/{iid}/", headers=_h("bobB"))
        assert d.status_code == 404
        li = client.post(f"/api/investigations/{iid}/incident/",
                         headers=_h("bobB"), json={})
        assert li.status_code == 404

    def test_auto_record_flag_on_scan_endpoint(self, client, monkeypatch):
        """Opt-in record_investigation on /api/scan/ adds
        unified_investigation_id to the response (public pseudo-org)."""
        async def fake_score(url, **kwargs):
            return dict(ENSEMBLE_RESULT)
        monkeypatch.setattr("main.calculate_ensemble_score", fake_score)

        r = client.post("/api/scan/", data={"url": "https://x.example",
                                            "record_investigation": "1"})
        assert r.status_code == 200
        body = r.json()
        assert body.get("unified_investigation_id", "").startswith("inv-")

        # Without the flag → no unified id, no additional record
        r2 = client.post("/api/scan/", data={"url": "https://y.example"})
        assert "unified_investigation_id" not in r2.json()

        import asyncio
        from investigation_module import service as inv_svc
        ctx = {"username": "anonymous", "org_id": "public",
               "org_role": "viewer", "soc_role": "analyst"}
        docs = asyncio.run(inv_svc.list_investigations(ctx))
        assert docs["count"] == 1   # only the flagged scan recorded

    def test_existing_endpoints_unaffected(self, client):
        assert client.get("/api/health/").status_code == 200
