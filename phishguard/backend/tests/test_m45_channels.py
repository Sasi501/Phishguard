"""M45 — Multi-channel unified intake contract tests.

Covers the versioned intake envelope, SMS/message URL extraction,
scheme policy, idempotency across client types, tenant boundaries and
error shapes.  In-memory store; no real network analysis.
"""

import pytest

import phase2_store
from investigation_module import intake, service as inv_svc


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    monkeypatch.setattr("db.get_db", lambda: None)
    phase2_store.reset_memory()
    yield
    phase2_store.reset_memory()


CTX = {"username": "u1", "org_id": "orgA", "org_role": "analyst"}
OTHER = {"username": "u2", "org_id": "orgB", "org_role": "analyst"}


class TestExtraction:
    def test_multi_url_extraction(self):
        r = intake.extract_message_urls(
            "Your account is suspended. Visit https://evil.example/login "
            "or www.paypa1-secure.xyz now!")
        assert len(r["urls"]) >= 2
        assert all(u.startswith("http") for u in r["urls"])
        assert r["suspicious_language"] is True
        assert r["content_hash"]

    def test_bare_domain_becomes_https(self):
        r = intake.extract_message_urls("check evil-login.xyz today")
        assert "https://evil-login.xyz/" in r["urls"]

    def test_dangerous_schemes_rejected(self):
        r = intake.extract_message_urls(
            "javascript:alert(1) ftp://bad.example data:text/html,x")
        assert r["urls"] == []

    def test_obfuscation_flags(self):
        r = intake.extract_message_urls(
            "hxxp://evil[dot]example[dot]com verify now")
        assert "hxxp_scheme" in r["obfuscation_flags"] or \
               "bracket_dot" in r["obfuscation_flags"]

    def test_shortener_flag(self):
        r = intake.extract_message_urls("go to https://bit.ly/abc123 now")
        assert "url_shortener" in r["obfuscation_flags"]
        assert r["shorteners"]

    def test_snippet_privacy_and_limits(self):
        long_text = "A" * (intake.MAX_TEXT + 100) + " https://x.example"
        r = intake.extract_message_urls(long_text)
        assert r["truncated"] is True
        assert len(r["snippet"]) <= intake.MAX_SNIPPET

    def test_url_cap(self):
        text = " ".join(f"https://d{i}.example/" for i in range(10))
        r = intake.extract_message_urls(text)
        assert len(r["urls"]) <= intake.MAX_MESSAGE_URLS
        assert r["dropped_over_limit"] >= 1


class TestEnvelope:
    def test_envelope_fields_and_whitelist(self):
        env = intake.envelope("android", "qr", "req-1", "https://x.example",
                              {"snippet": "hi", "org_id": "EVIL",
                               "role": "admin"})
        assert env["intake_version"] == intake.INTAKE_VERSION
        assert env["client_type"] == "android"
        assert env["input_type"] == "qr"
        assert env["client_request_id"] == "req-1"
        assert env["content_hash"]
        assert env["submitted_at"] > 0
        # client-supplied tenant/role fields are NOT propagated
        assert "org_id" not in env and "role" not in env

    def test_envelope_unknown_client_normalized(self):
        env = intake.envelope("curl-bot", "url", None, "x")
        assert env["client_type"] == "unknown"


class TestInvestigationIntake:
    @pytest.mark.asyncio
    async def test_intake_persisted_and_idempotent(self):
        env = intake.envelope("extension", "url", "crid-9", "https://a.example")
        r1 = await inv_svc.record_investigation(
            CTX, "url", {"ensemble_score_percent": 10},
            target="https://a.example", client="extension",
            client_request_id="crid-9", intake=env)
        assert r1["investigation"]["intake"]["intake_version"]
        r2 = await inv_svc.record_investigation(
            CTX, "url", {"ensemble_score_percent": 10},
            target="https://a.example", client="extension",
            client_request_id="crid-9", intake=env)
        assert r2["duplicate"] is True
        assert r1["investigation"]["investigation_id"] == \
            r2["investigation"]["investigation_id"]

    @pytest.mark.asyncio
    async def test_same_request_id_different_tenant_not_deduped(self):
        env = intake.envelope("web", "url", "shared-key", "https://a.example")
        await inv_svc.record_investigation(
            CTX, "url", {}, target="https://a.example", client="web",
            client_request_id="shared-key", intake=env)
        r2 = await inv_svc.record_investigation(
            OTHER, "url", {}, target="https://a.example", client="web",
            client_request_id="shared-key", intake=env)
        assert not r2.get("duplicate")  # tenant-scoped idempotency

    @pytest.mark.asyncio
    async def test_kind_normalization_consistent(self):
        # filename inference is identical for every channel
        assert inv_svc.normalize_kind(None, has_file=True,
                                      filename="a.eml") == "email"
        assert inv_svc.normalize_kind(None, has_file=True,
                                      filename="a.png") == "document"
        assert inv_svc.normalize_kind("qr", has_file=True,
                                      filename="x.bin") == "qr"
        assert inv_svc.normalize_kind("garbage", has_file=False) == "url"

    @pytest.mark.asyncio
    async def test_legacy_records_have_null_intake(self):
        r = await inv_svc.record_investigation(
            CTX, "url", {}, target="https://b.example", client="api")
        assert r["investigation"]["intake"] is None
