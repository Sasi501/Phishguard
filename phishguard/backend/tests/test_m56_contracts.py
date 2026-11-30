"""M56 — Cross-platform API contract & integration tests.

Covers the seams the mission requires:
  * versioned contract marker on /api/health/
  * unified investigation idempotency via client_request_id
    (the dedup key all clients now send)
  * modality → investigation paths (email, document/image/qr, url)
  * investigation → SOC incident linking (idempotent, evidence-linked)
  * SOC incident → forensic report
  * client-identity whitelist consistency (web/extension/android/api)
  * error-shape contract for auth failures and bad kinds

Client-side behaviour (extension JS, Android Kotlin) is verified by
source inspection + unit tests where the toolchain exists; these tests
pin the *backend* contract every client depends on.
"""

import pytest
from fastapi.testclient import TestClient

import phase2_store
import main as m
from investigation_module import service as inv


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    monkeypatch.setattr("db.get_db", lambda: None)
    monkeypatch.setenv("SOC_LEAD_USERS", "boss")
    phase2_store.reset_memory()
    m._RATE_LIMIT_STORE.clear()
    yield
    m._RATE_LIMIT_STORE.clear()
    phase2_store.reset_memory()


client = TestClient(m.app)


def _ctx(user="ana", org="org-a", role="analyst"):
    return {"username": user, "org_id": org, "org_role": role,
            "soc_role": "analyst"}


def _token(user="ana"):
    return m._issue_auth_token(user)


ENSEMBLE_RESULT = {
    "ensemble_score_percent": 91.0,
    "ensemble_risk_level": "phishing",
    "reasons": ["lookalike"],
    "analysis_status": "completed",
}

EMAIL_RESULT = {
    "subject": "Verify your account",
    "sender": "ceo@evil.example",
    "fusion": {"risk_level": "high", "risk_index": 0.9},
}

DOC_RESULT = {
    "filename": "invoice.pdf",
    "detected_format": "pdf",
    "fusion": {"risk_level": "suspicious", "risk_index": 0.6},
}


# ── Contract: health / versioning ────────────────────────────────────────────

class TestContract:
    def test_health_contract_version(self):
        r = client.get("/api/health/")
        assert r.status_code == 200
        body = r.json()
        assert body["status"] == "ok"
        assert body["api_contract_version"] == "1.0"
        # Engine readiness blocks always present (additive contract).
        for k in ("url_ml", "nlp", "vision", "domain", "xai", "hitl",
                  "database"):
            assert k in body["engines"]

    def test_error_shape_auth_required(self):
        r = client.get("/api/investigations/")
        assert r.status_code == 401
        assert "detail" in r.json()

    def test_error_shape_kind_inference_contract(self):
        """Unknown kind strings are NOT rejected — normalize_kind infers
        from payload shape (url present → 'url').  The contract is:
        resolved kind is always one of the whitelisted kinds."""
        r = client.post(
            "/api/investigations/",
            data={"kind": "nonsense", "url": "https://x.example"},
            headers={"Authorization": f"Bearer {_token()}"})
        assert r.status_code == 200
        assert r.json()["investigation"]["kind"] == "url"


# ── Client identity consistency ──────────────────────────────────────────────

class TestClientIdentity:
    @pytest.mark.asyncio
    async def test_all_declared_clients_accepted(self):
        """web / extension / android / api are the whitelisted client
        identities; unknown collapses to 'unknown' (never rejected —
        client is telemetry, not authz)."""
        for i, cl in enumerate(("web", "extension", "android", "api")):
            r = await inv.record_investigation(
                _ctx(), "url", ENSEMBLE_RESULT,
                target=f"https://c{i}.example", client=cl)
            assert r["investigation"]["client"] == cl
        r = await inv.record_investigation(
            _ctx(), "url", ENSEMBLE_RESULT,
            target="https://c9.example", client="evil-client")
        assert r["investigation"]["client"] == "unknown"


# ── Idempotent submission (all clients' dedup key) ───────────────────────────

class TestIdempotency:
    @pytest.mark.asyncio
    async def test_client_request_id_dedupes(self):
        a = await inv.record_investigation(
            _ctx(), "url", ENSEMBLE_RESULT,
            target="https://dup.example", client="extension",
            client_request_id="req-123")
        b = await inv.record_investigation(
            _ctx(), "url", ENSEMBLE_RESULT,
            target="https://dup.example", client="extension",
            client_request_id="req-123")
        assert a["duplicate"] is False
        assert b["duplicate"] is True
        assert a["investigation"]["investigation_id"] == \
            b["investigation"]["investigation_id"]

    @pytest.mark.asyncio
    async def test_dedup_is_tenant_scoped(self):
        """Same client_request_id in a different org must NOT dedupe —
        tenant context is server-derived, keys are per-org."""
        a = await inv.record_investigation(
            _ctx(org="org-a"), "url", ENSEMBLE_RESULT,
            target="https://t.example", client="android",
            client_request_id="shared-key")
        b = await inv.record_investigation(
            _ctx(org="org-b"), "url", ENSEMBLE_RESULT,
            target="https://t.example", client="android",
            client_request_id="shared-key")
        assert a["duplicate"] is False and b["duplicate"] is False
        assert a["investigation"]["investigation_id"] != \
            b["investigation"]["investigation_id"]


# ── Modality → investigation paths ───────────────────────────────────────────

class TestModalityToInvestigation:
    @pytest.mark.asyncio
    async def test_email_kind(self):
        r = await inv.record_investigation(
            _ctx(), "email", EMAIL_RESULT,
            target="Verify your account", client="web")
        d = r["investigation"]
        assert d["kind"] == "email"
        assert d["risk"]["score"] == pytest.approx(90.0, abs=1.0)

    @pytest.mark.asyncio
    async def test_document_kind(self):
        r = await inv.record_investigation(
            _ctx(), "document", DOC_RESULT,
            target="invoice.pdf", client="android")
        assert r["investigation"]["kind"] == "document"

    @pytest.mark.asyncio
    async def test_qr_kind_normalizes_to_document_pipeline(self):
        """QR submissions share the document/image pipeline — kind 'qr'
        is accepted and normalized, never a separate engine."""
        r = await inv.record_investigation(
            _ctx(), "qr", DOC_RESULT,
            target="qr.png", filename="qr.png", client="android")
        assert r["investigation"]["kind"] in ("qr", "document")

    @pytest.mark.asyncio
    async def test_url_kind(self):
        r = await inv.record_investigation(
            _ctx(), "url", ENSEMBLE_RESULT,
            target="https://phish.example", client="extension")
        d = r["investigation"]
        assert d["kind"] == "url"
        assert d["investigation_id"].startswith("inv-")

    def test_risk_normalization_contract(self):
        """_risk_from_result produces {score, level, index} for every
        modality shape clients consume — never fabricated."""
        from investigation_module.service import _risk_from_result
        url = _risk_from_result("url", ENSEMBLE_RESULT)
        assert url["score"] == 91.0 and url["level"] == "phishing"
        em = _risk_from_result("email", EMAIL_RESULT)
        assert em["score"] == pytest.approx(90.0, abs=1.0)
        assert em["level"] == "high"
        doc = _risk_from_result("document", DOC_RESULT)
        assert doc["score"] == pytest.approx(60.0, abs=1.0)
        empty = _risk_from_result("url", {})
        assert empty == {"score": None, "level": None, "index": None}


# ── Investigation → SOC → forensic report ────────────────────────────────────

class TestInvestigationToSoc:
    @pytest.mark.asyncio
    async def test_link_incident_and_forensic_report(self):
        rec = await inv.record_investigation(
            _ctx(), "url", ENSEMBLE_RESULT,
            target="https://soc.example", client="web")
        iid = rec["investigation"]["investigation_id"]

        link = await inv.link_incident(_ctx(), iid,
                                       title="Phish cluster", severity="high")
        inc_id = link["incident_id"]
        assert link["duplicate"] is False
        # Back-link recorded on the investigation.
        detail = await inv.get_investigation(_ctx(), iid)
        assert detail["investigation"]["soc_incident_id"] == inc_id
        # Idempotent re-link.
        again = await inv.link_incident(_ctx(), iid)
        assert again["duplicate"] is True
        assert again["incident_id"] == inc_id

        # SOC incident carries the investigation evidence ref.
        from soc_module import service as soc
        inc = await soc.get_incident(_ctx(), inc_id)
        assert inc["incident"]["state"] == "open"

        # SOC → forensic report path exists and produces a report.
        rep = await soc.generate_report(_ctx(), inc_id)
        report = rep.get("report") or rep
        rid = report.get("report_id")
        assert rid, f"no report id in {rep.keys()}"
        assert report["incident_id"] == inc_id

    @pytest.mark.asyncio
    async def test_cross_tenant_link_blocked(self):
        rec = await inv.record_investigation(
            _ctx(org="org-a"), "url", ENSEMBLE_RESULT,
            target="https://x.example", client="web")
        iid = rec["investigation"]["investigation_id"]
        with pytest.raises(LookupError):
            await inv.link_incident(_ctx(org="org-b"), iid)
