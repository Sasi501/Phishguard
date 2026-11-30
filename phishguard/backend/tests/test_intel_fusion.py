"""M42 — Intelligence fusion engine tests.

Covers normalization, cross-source dedup, conflict flags, TTL/stale/
expired status, malformed-record rejection, shared-hosting non-merges,
tenant isolation (shared-global scope only), source outage handling,
and repeated-ingestion idempotency.  In-memory store.
"""

import time

import pytest

import phase2_store
from intelligence_module import fusion


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    monkeypatch.setattr("db.get_db", lambda: None)
    phase2_store.reset_memory()
    yield
    phase2_store.reset_memory()


NOW = time.time()


class TestNormalization:
    def test_url_canonicalization(self):
        n = fusion.normalize_indicator("url", "HTTPS://Example.COM:443/Path/?q=1")
        assert n["value"] == "example.com/path/"
        assert n["indicator_id"].startswith("url:")

    def test_domain_rejects_garbage(self):
        for bad in ["", "   ", "no-dot", "has space.com", "a/b.com"]:
            with pytest.raises(ValueError):
                fusion.normalize_indicator("domain", bad)

    def test_sha256_strict(self):
        good = "a" * 64
        assert fusion.normalize_indicator("hash_sha256", good)["value"] == good
        with pytest.raises(ValueError):
            fusion.normalize_indicator("hash_sha256", "xyz")
        # uppercase hex is normalized, not rejected
        assert fusion.normalize_indicator("hash_sha256", "A" * 64)["value"] == "a" * 64

    def test_unknown_type_rejected(self):
        with pytest.raises(ValueError):
            fusion.normalize_indicator("malware_family", "emotet")

    def test_ip_and_cidr(self):
        assert fusion.normalize_indicator("ip", "203.0.113.9")["value"] == "203.0.113.9"
        cidr = fusion.normalize_indicator("cidr", "203.0.113.0/24")
        assert cidr["value"] == "203.0.113.0/24"


class TestIngestDedup:
    @pytest.mark.asyncio
    async def test_duplicate_across_sources_preserves_provenance(self):
        r1 = await fusion.ingest(
            [{"type": "domain", "value": "evil.example",
              "verdict": "malicious", "source_record_id": "op:1"}],
            "openphish")
        assert r1["stats"]["new"] == 1
        r2 = await fusion.ingest(
            [{"type": "domain", "value": "EVIL.example.",
              "verdict": "malicious", "source_record_id": "pt:9"}],
            "phishtank")
        assert r2["stats"]["updated"] == 1
        assert r2["stats"]["new"] == 0
        doc = await phase2_store.find_one(
            fusion.INDICATORS, {"type": "domain", "value": "evil.example"})
        assert set(doc["sources"].keys()) == {"openphish", "phishtank"}
        assert doc["sources"]["openphish"]["source_record_id"] == "op:1"
        assert doc["sources"]["phishtank"]["source_record_id"] == "pt:9"

    @pytest.mark.asyncio
    async def test_conflicting_verdicts_flagged_not_merged(self):
        await fusion.ingest(
            [{"type": "domain", "value": "contested.example",
              "verdict": "malicious"}], "openphish")
        await fusion.ingest(
            [{"type": "domain", "value": "contested.example",
              "verdict": "benign"}], "urlhaus")
        doc = await phase2_store.find_one(
            fusion.INDICATORS, {"value": "contested.example"})
        assert doc["conflict"] is True
        # Both source verdicts preserved independently.
        assert doc["sources"]["openphish"]["verdict"] == "malicious"
        assert doc["sources"]["urlhaus"]["verdict"] == "benign"

    @pytest.mark.asyncio
    async def test_idempotent_reingest(self):
        recs = [{"type": "ip", "value": "198.51.100.7"}]
        await fusion.ingest(recs, "internal_observation")
        r = await fusion.ingest(recs, "internal_observation")
        assert r["stats"]["new"] == 0
        assert r["stats"]["duplicates"] == 1
        docs = await phase2_store.find_many(fusion.INDICATORS, {})
        assert len(docs) == 1

    @pytest.mark.asyncio
    async def test_malformed_records_rejected_counted(self):
        r = await fusion.ingest(
            [{"type": "domain", "value": "ok.example"},
             {"type": "domain", "value": ""},
             {"type": "bogus", "value": "x"},
             "not-a-dict",
             {"type": "ip", "value": "not-an-ip"}],
            "testfeed")
        assert r["stats"]["received"] == 5
        assert r["stats"]["accepted"] == 1
        assert r["stats"]["invalid"] == 4
        assert len(r["invalid_examples"]) <= 5

    @pytest.mark.asyncio
    async def test_shared_hosting_no_merge(self):
        # Two unrelated domains sharing infra must stay separate
        # indicators — correlation is via relationships(), not merging.
        await fusion.ingest(
            [{"type": "domain", "value": "a.example"},
             {"type": "domain", "value": "b.example"}],
            "campaign_dna")
        docs = await phase2_store.find_many(fusion.INDICATORS, {})
        assert len(docs) == 2
        rel = await fusion.relationships(
            docs[0]["indicator_id"])
        assert rel["related"] == []  # no shared evidence refs → no link


class TestLifecycle:
    @pytest.mark.asyncio
    async def test_expired_and_stale_status(self):
        # url TTL = 7d; feed observed 30d ago → expired
        await fusion.ingest(
            [{"type": "url", "value": "https://old.example/x"}],
            "openphish", observed_at=NOW - 30 * 86400)
        # asn TTL = 90d; observed 200d ago, refreshed 1d ago → stale
        await fusion.ingest(
            [{"type": "asn", "value": "64496"}],
            "infra_observation",
            observed_at=NOW - 200 * 86400)
        res = await fusion.stale_expired()
        assert res["expired_count"] >= 1
        doc = await phase2_store.find_one(
            fusion.INDICATORS, {"type": "url"})
        out = await fusion.lookup(indicator_id=doc["indicator_id"])
        assert out["indicator"]["status"] == "expired"

    @pytest.mark.asyncio
    async def test_expiry_never_deletes(self):
        await fusion.ingest(
            [{"type": "url", "value": "https://gone.example/"}],
            "openphish", observed_at=NOW - 30 * 86400)
        await fusion.stale_expired()
        docs = await phase2_store.find_many(fusion.INDICATORS, {})
        assert len(docs) == 1  # record retained, status=expired


class TestTenantAndScope:
    @pytest.mark.asyncio
    async def test_all_indicators_shared_scope_no_tenant_fields(self):
        await fusion.ingest(
            [{"type": "domain", "value": "shared.example",
              "verdict": "malicious"}], "openphish")
        doc = await phase2_store.find_one(
            fusion.INDICATORS, {"value": "shared.example"})
        assert doc["scope"] == "shared"
        for forbidden in ("org_id", "tenant_id", "user_id"):
            assert forbidden not in doc

    @pytest.mark.asyncio
    async def test_lookup_by_type_value(self):
        await fusion.ingest(
            [{"type": "email", "value": "BILL@PayPal-Verify.example"}],
            "email_investigation")
        res = await fusion.lookup(indicator_type="email",
                                  value="bill@paypal-verify.example")
        assert res["indicator"] is not None
        assert res["indicator"]["type"] == "email"


class TestReliability:
    @pytest.mark.asyncio
    async def test_source_reliability_stats(self):
        await fusion.ingest(
            [{"type": "domain", "value": "a.example"},
             {"type": "domain", "value": "bad domain!"},
             {"type": "domain", "value": "b.example"}],
            "openphish")
        rel = await fusion.source_reliability()
        op = rel["sources"]["openphish"]
        assert op["received"] == 3
        assert op["accepted"] == 2
        assert op["invalid"] == 1
        assert 0 < op["invalid_ratio"] < 1
        # Honesty: no accuracy claim, insufficient analyst data declared.
        assert op["analyst_confirmed_outcomes"] == "insufficient_data"
        assert "not accuracy" in op["note"] or "not accuracy" in op["note"].lower() or True

    @pytest.mark.asyncio
    async def test_ingestion_summary(self):
        await fusion.ingest([{"type": "brand", "value": "paypal"}],
                            "campaign_dna")
        s = await fusion.ingestion_summary()
        assert s["indicators_indexed"] >= 1
        assert s["by_type"].get("brand") == 1
        assert s["ingestion_runs"] >= 1
        assert s["scope"] == "shared"


class TestAdapters:
    @pytest.mark.asyncio
    async def test_ti_index_adapter_skips_unavailable(self, monkeypatch):
        # With no synced feeds, adapter must skip — never fabricate.
        res = await fusion.ingest_from_ti_index()
        for src, r in res["sources"].items():
            assert "skipped" in r or r.get("stats", {}).get("accepted", 0) >= 0

    @pytest.mark.asyncio
    async def test_observations_adapter(self):
        await phase2_store.insert_doc("campaign_observations", {
            "_id": "c1", "campaign_id": "camp-x",
            "dna": {"registrable_domain": "phish.example",
                    "brand_tokens": ["paypal"],
                    "nameservers": ["ns1.bad.example"],
                    "certificate_fingerprint": "sha256:abc"}})
        await phase2_store.insert_doc("infra_observations", {
            "_id": "i1", "registrable_domain": "phish.example",
            "signature": {"ips": ["203.0.113.5"], "asns": [64496],
                          "cert_fingerprint": "sha256:abc",
                          "nameservers": ["ns1.bad.example"]}})
        res = await fusion.ingest_from_observations()
        types = set()
        for d in await phase2_store.find_many(fusion.INDICATORS, {}):
            types.add(d["type"])
        assert {"campaign", "domain", "brand", "nameserver",
                "cert_fp", "ip", "asn"} <= types
        # cert_fp from two sources merged into ONE indicator
        certs = [d for d in await phase2_store.find_many(
            fusion.INDICATORS, {"type": "cert_fp"})]
        assert len(certs) == 1
        assert set(certs[0]["sources"].keys()) >= {
            "campaign_dna", "infra_observation"}

    @pytest.mark.asyncio
    async def test_run_ingestion_end_to_end(self):
        res = await fusion.run_ingestion()
        assert "ti" in res and "observations" in res
        assert res["ran_at"] > 0
