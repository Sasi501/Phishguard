"""M31 — Infrastructure Intelligence & Predictive Evaluation tests.

Covers the acceptance matrix: missing DNS/TLS data, stale feeds,
infrastructure changes, duplicate campaigns, benign shared infrastructure,
temporal leakage, and source failure — without fabricating unavailable data.
"""

import time
from unittest.mock import patch

import pytest

import phase2_store
from infra_module import collectors, service as infra_service
from infra_module.changes import diff_infrastructure, infra_signature
from infra_module import reliability as feed_reliability
from campaign_module.dna import build_dna
from campaign_module.service import compare_fingerprints
from graph_module.graph import entities_and_edges_from_dna
from behavior_module.snapshot import build_snapshot, _infra_digest
from behavior_module.service import diff_snapshots
from predictive_module.evaluate import (drift_report, evaluate,
                                        temporal_split)


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr("db.get_db", lambda: None)
    phase2_store.reset_memory()
    from fastapi.testclient import TestClient
    from main import app
    return TestClient(app)


@pytest.fixture(autouse=True)
def _clean_state():
    phase2_store.reset_memory()
    infra_service._CACHE.clear()
    infra_service._INFLIGHT.clear()
    infra_service._LAST_LIVE.clear()
    yield
    phase2_store.reset_memory()
    infra_service._CACHE.clear()
    infra_service._INFLIGHT.clear()
    infra_service._LAST_LIVE.clear()


# ── SSRF / input validation ──────────────────────────────────────────────────

class TestSSRGUard:
    @pytest.mark.parametrize("url", [
        "http://127.0.0.1/",
        "http://localhost/admin",
        "http://169.254.169.254/latest/meta-data",
        "http://10.0.0.5/",
        "http://[::1]/",
        "ftp://example.com/",
        "file:///etc/passwd",
        "notaurl",
        "",
    ])
    def test_rejected_targets(self, url):
        rep = infra_service.collect_infrastructure(url)
        assert rep["status"] in ("rejected", "failed")
        assert rep.get("error")

    def test_report_has_no_fabricated_fields(self):
        rep = infra_service.collect_infrastructure("http://127.0.0.1/")
        assert "dns" not in rep or rep.get("dns") is None


# ── Missing / unavailable data honesty ───────────────────────────────────────

def _fake_dns_all_absent(hostname):
    from infra_module.provenance import ABSENT, field
    return {t: field(None, ABSENT, f"dns:{t}") for t in
            ("a", "aaaa", "mx", "ns", "txt")}


def _fake_tls_down(hostname):
    from infra_module.provenance import UNAVAILABLE
    return {"state": UNAVAILABLE, "detail": "connect:timeout"}


class TestMissingData:
    def test_unresolvable_domain_reports_states_not_fabrication(self):
        with patch.object(infra_service.collectors, "collect_dns",
                          side_effect=_fake_dns_all_absent), \
             patch.object(infra_service.collectors, "collect_tls",
                          side_effect=_fake_tls_down):
            rep = infra_service.collect_infrastructure("https://no-such-host.invalid/")
        assert rep["status"] == "failed"
        for k, f in rep["dns"].items():
            assert f["state"] == "absent" and f["value"] is None
            assert f["source"] == f"dns:{k.upper()}" or f["source"].startswith("dns:")
            assert "observed_at" in f
        assert rep["tls"]["state"] == "unavailable"
        assert rep["asn"][0]["state"] == "unavailable"
        assert any("No infrastructure data" in l for l in rep["limitations"])

    def test_partial_data_marks_status_completed(self):
        from infra_module.provenance import PRESENT, field

        def dns_ok(hostname):
            out = _fake_dns_all_absent(hostname)
            out["a"] = field(["93.184.216.34"], PRESENT, "dns:A")
            return out

        def asn_ok(ip):
            from infra_module.provenance import CONFIRMED, field as f2
            return f2({"asn": 15169, "ip": ip}, CONFIRMED, "asn:cymru")

        with patch.object(infra_service.collectors, "collect_dns",
                          side_effect=dns_ok), \
             patch.object(infra_service.collectors, "collect_tls",
                          side_effect=_fake_tls_down), \
             patch.object(infra_service.collectors, "collect_asn_for_ip",
                          side_effect=asn_ok):
            rep = infra_service.collect_infrastructure("https://partial.example/")
        assert rep["status"] == "completed"
        assert rep["dns"]["a"]["value"] == ["93.184.216.34"]
        assert rep["tls"]["state"] == "unavailable"   # honestly absent
        assert rep["asn"][0]["value"]["asn"] == 15169

    def test_provenance_fields_present_on_every_dns_entry(self):
        rep = infra_service.collect_infrastructure("https://example.com/")
        # Whatever the network outcome, shape must be provenance-complete.
        for k, f in (rep.get("dns") or {}).items():
            assert {"value", "state", "source", "observed_at"} <= set(f)


# ── Rate limiting / caching ──────────────────────────────────────────────────

class TestRateLimit:
    def test_second_call_serves_cache(self):
        with patch.object(infra_service.collectors, "collect_dns",
                          side_effect=_fake_dns_all_absent), \
             patch.object(infra_service.collectors, "collect_tls",
                          side_effect=_fake_tls_down):
            r1 = infra_service.collect_infrastructure("https://cache-test.example/")
            r2 = infra_service.collect_infrastructure("https://cache-test.example/")
        assert r2["cache"]["hit"] is True
        assert r2["cache"]["stale"] is False

    def test_rate_limited_without_cache(self):
        key = infra_service._cache_key("rl.example", "rl.example")
        infra_service._LAST_LIVE[key] = time.time()
        rep = infra_service.collect_infrastructure("https://rl.example/")
        assert rep["status"] == "rate_limited"
        assert rep["retry_after_seconds"] > 0

    def test_stale_cache_served_within_interval(self):
        key = infra_service._cache_key("stale.example", "stale.example")
        old_report = {"status": "completed", "hostname": "stale.example"}
        infra_service._CACHE[key] = {"report": old_report,
                                     "stored_at": time.time() - 9999}
        infra_service._LAST_LIVE[key] = time.time()
        rep = infra_service.collect_infrastructure("https://stale.example/")
        assert rep["cache"]["hit"] is True and rep["cache"]["stale"] is True


# ── Infrastructure change monitoring ─────────────────────────────────────────

def _sig(ips=None, ns=None, asn=None, fp="fp1", issuer="le", at=1):
    return {"ips": ips or ["1.1.1.1"], "nameservers": ns or ["ns1.x.com"],
            "mx": ["mx.x.com"], "asns": asn or [13335],
            "cert_fingerprint": fp, "tls_issuer": issuer,
            "observed_at": at}


class TestInfraChanges:
    def test_first_observation(self):
        d = diff_infrastructure(None, _sig())
        assert d["is_first_observation"] and not d["changed"]

    def test_no_change(self):
        d = diff_infrastructure(_sig(), _sig(at=2))
        assert not d["changed"] and d["severity"] == "none"

    def test_ip_and_cert_change(self):
        d = diff_infrastructure(_sig(), _sig(ips=["5.5.5.5"], fp="fp2", at=2))
        assert d["changed"]
        types = {c["type"] for c in d["changes"]}
        assert "ip_set_changed" in types and "certificate_changed" in types
        assert all(c.get("heuristic") for c in d["changes"])

    def test_missing_coverage_not_fabricated_as_change(self):
        prev = _sig()
        prev["asns"] = []          # previous lacked ASN data
        curr = _sig(asn=[64512], at=2)
        d = diff_infrastructure(prev, curr)
        assert not any(c["type"] == "asn_changed" for c in d["changes"])
        assert any("asns" in n for n in d["coverage_notes"])

    @pytest.mark.asyncio
    async def test_record_and_diff_persisted(self):
        rep1 = {"registrable_domain": "site.example", "hostname": "site.example",
                "observed_at": time.time(), "status": "completed"}
        rep2 = dict(rep1, observed_at=time.time() + 1)
        sig1 = _sig(ips=["1.1.1.1"], at=rep1["observed_at"])
        sig2 = _sig(ips=["9.9.9.9"], at=rep2["observed_at"])

        d1, stored1 = await infra_service.record_infrastructure(rep1, sig1)
        d2, stored2 = await infra_service.record_infrastructure(rep2, sig2)
        assert stored1 and stored2
        assert d1["is_first_observation"]
        assert d2["changed"] and d2["severity"] == "medium"

        docs = await phase2_store.find_many(
            infra_service.OBSERVATIONS_COLLECTION,
            {"registrable_domain": "site.example"})
        assert len(docs) == 2
        assert all("signature" in d and "observed_at" in d for d in docs)

    def test_signature_extracts_report_fields(self):
        rep = {
            "dns": {"a": {"value": ["1.2.3.4"], "state": "present"},
                    "ns": {"value": ["ns1.example.com"], "state": "present"},
                    "mx": {"value": [], "state": "absent"}},
            "tls": {"certificate_fingerprint": "deadbeef",
                    "issuer": "Let's Encrypt", "state": "confirmed"},
            "asn": [{"value": {"asn": 13335}, "state": "confirmed"}],
            "observed_at": 123.0,
        }
        sig = infra_signature(rep)
        assert sig["ips"] == ["1.2.3.4"]
        assert sig["nameservers"] == ["ns1.example.com"]
        assert sig["asns"] == [13335]
        assert sig["cert_fingerprint"] == "deadbeef"


# ── Snapshot / behaviour-change integration ─────────────────────────────────

def _ctx_with_infra(infra=None):
    return {"url": "https://a.example/", "final_url": "https://a.example/",
            "hostname": "a.example", "registrable_domain": "a.example",
            "guardian": {}, "ti_details": {}, "infrastructure": infra}


class TestSnapshotIntegration:
    def test_digest_present_when_infra_collected(self):
        infra = {"dns": {"a": {"value": ["1.1.1.1"], "state": "present"},
                         "ns": {"value": ["ns.x"], "state": "present"},
                         "mx": {"value": [], "state": "absent"},
                         "aaaa": {"value": [], "state": "absent"},
                         "txt": {"value": [], "state": "absent"}},
                 "tls": {"certificate_fingerprint": "fp", "issuer": "LE",
                         "state": "confirmed"},
                 "asn": [{"value": {"asn": 1}, "state": "confirmed"}],
                 "observed_at": 1.0}
        snap = build_snapshot(_ctx_with_infra(infra))
        assert snap["infrastructure"]["cert_fingerprint"] == "fp"
        assert snap["infrastructure"]["asns"] == [1]

    def test_digest_none_without_infra(self):
        snap = build_snapshot(_ctx_with_infra(None))
        assert snap["infrastructure"] is None

    def test_diff_detects_infra_change(self):
        infra_a = {"dns": {"a": {"value": ["1.1.1.1"], "state": "present"},
                           "ns": {"value": [], "state": "absent"},
                           "mx": {"value": [], "state": "absent"},
                           "aaaa": {"value": [], "state": "absent"},
                           "txt": {"value": [], "state": "absent"}},
                   "tls": {"certificate_fingerprint": "fp1", "issuer": "LE",
                           "state": "confirmed"},
                   "asn": [], "observed_at": 1.0}
        infra_b = dict(infra_a)
        infra_b["dns"] = dict(infra_a["dns"])
        infra_b["dns"]["a"] = {"value": ["2.2.2.2"], "state": "present"}
        infra_b["tls"] = {"certificate_fingerprint": "fp2", "issuer": "LE",
                          "state": "confirmed"}
        infra_b["observed_at"] = 2.0
        prev = build_snapshot(_ctx_with_infra(infra_a))
        curr = build_snapshot(_ctx_with_infra(infra_b))
        d = diff_snapshots(prev, curr)
        types = {c["type"] for c in d["changes"]}
        assert "infra_ips_changed" in types
        assert "infra_cert_fingerprint_changed" in types

    def test_diff_ignores_missing_infra_coverage(self):
        prev = build_snapshot(_ctx_with_infra(None))
        curr = build_snapshot(_ctx_with_infra(
            {"dns": {}, "tls": {}, "asn": [], "observed_at": 1}))
        d = diff_snapshots(prev, curr)
        assert not any(c["type"].startswith("infra_") for c in d["changes"])


# ── DNA / graph / campaign integration ───────────────────────────────────────

def _infra_report(ips=None, ns=None, asn=None, fp=None, issuer=None):
    return {
        "dns": {
            "a": {"value": ips or [], "state": "present" if ips else "absent"},
            "aaaa": {"value": [], "state": "absent"},
            "mx": {"value": [], "state": "absent"},
            "ns": {"value": ns or [], "state": "present" if ns else "absent"},
            "txt": {"value": [], "state": "absent"},
        },
        "tls": {"certificate_fingerprint": fp, "issuer": issuer,
                "state": "confirmed" if fp else "unavailable"},
        "asn": [{"value": {"asn": a}, "state": "confirmed"}
                for a in (asn or [])],
        "rdns": {"value": None, "state": "unavailable"},
        "observed_at": time.time(),
    }


class TestDNAGraph:
    def test_dna_populates_infra_fields(self):
        ctx = _ctx_with_infra(_infra_report(
            ips=["1.2.3.4"], ns=["ns1.example.com"], asn=[13335],
            fp="abc123", issuer="LE"))
        ctx["metadata"] = {}
        dna = build_dna(ctx)
        assert dna["nameservers"] == ["ns1.example.com"]
        assert dna["asn"] == [13335]
        assert dna["certificate_fingerprint"] == "abc123"
        assert "nameservers" not in dna["unavailable_features"]
        assert "1.2.3.4" in dna["resolved_ips"]

    def test_dna_keeps_unavailable_when_not_collected(self):
        ctx = _ctx_with_infra(None)
        ctx["metadata"] = {}
        dna = build_dna(ctx)
        assert dna["nameservers"] is None and dna["asn"] is None
        assert dna["certificate_fingerprint"] is None
        assert set(dna["unavailable_features"]) == {
            "nameservers", "asn", "certificate_fingerprint"}

    def test_graph_entities_for_asn_and_cert(self):
        ctx = _ctx_with_infra(_infra_report(asn=[13335], fp="fp9",
                                            issuer="LE"))
        ctx["metadata"] = {}
        dna = build_dna(ctx)
        entities, edges = entities_and_edges_from_dna(dna)
        types = {e["type"] for e in entities}
        assert "asn" in types and "tls_certificate" in types
        rels = {e["rel"] for e in edges}
        assert "belongs_to_asn" in rels and "presents_certificate" in rels

    def test_no_infra_no_invented_entities(self):
        ctx = _ctx_with_infra(None)
        ctx["metadata"] = {}
        dna = build_dna(ctx)
        entities, edges = entities_and_edges_from_dna(dna)
        assert not any(e["type"] in ("asn", "tls_certificate")
                       for e in entities)


# ── Benign shared infrastructure (acceptance) ────────────────────────────────

class TestBenignSharedInfra:
    def _dna(self, **kw):
        base = {"registrable_domain": "a.com", "hostname": "a.com",
                "resolved_ips": [], "mx_records": [], "rdns": None,
                "ssl_issuer": None, "nameservers": None, "asn": None,
                "certificate_fingerprint": None, "redirect_hosts": [],
                "form_hosts": [], "path_tokens": [], "brand_tokens": [],
                "page": {}, "ti_sources": [], "url": "https://a.com/"}
        base.update(kw)
        return base

    def test_shared_cdn_ip_alone_not_linkable(self):
        # Two unrelated sites behind the same CDN IP — must NOT reach a
        # linkable classification on infrastructure evidence alone.
        a = self._dna(registrable_domain="shop-a.com", hostname="shop-a.com",
                      resolved_ips=["104.16.1.1"], ssl_issuer="cloudflare",
                      url="https://shop-a.com/")
        b = self._dna(registrable_domain="blog-b.com", hostname="blog-b.com",
                      resolved_ips=["104.16.1.1"], ssl_issuer="cloudflare",
                      url="https://blog-b.com/")
        cmp = compare_fingerprints(a, b)
        assert cmp["classification"] not in ("strong_candidate", "possible")
        assert cmp["score"] < 0.45

    def test_shared_ip_plus_brand_still_bounded(self):
        a = self._dna(registrable_domain="a.com", hostname="a.com",
                      resolved_ips=["9.9.9.9"], brand_tokens=["paypal"],
                      url="https://a.com/")
        b = self._dna(registrable_domain="b.com", hostname="b.com",
                      resolved_ips=["9.9.9.9"], brand_tokens=["paypal"],
                      url="https://b.com/")
        cmp = compare_fingerprints(a, b)
        # infra group is capped — brand+ip cannot exceed caps into strong.
        assert cmp["classification"] != "strong_candidate"

    def test_shared_cert_fingerprint_is_strong_signal(self):
        a = self._dna(registrable_domain="a.com", hostname="a.com",
                      certificate_fingerprint="fpX", asn=[64512],
                      nameservers=["ns.shared.com"],
                      url="https://a.com/")
        b = self._dna(registrable_domain="b.com", hostname="b.com",
                      certificate_fingerprint="fpX", asn=[64512],
                      nameservers=["ns.shared.com"],
                      url="https://b.com/")
        cmp = compare_fingerprints(a, b)
        sigs = {c["signal"] for c in cmp["contributions"]}
        assert {"shared_cert_fingerprint", "shared_asn",
                "shared_nameserver"} <= sigs


# ── Feed reliability / stale feeds / source failure ──────────────────────────

class TestFeedReliability:
    def test_all_unavailable_when_never_synced(self, monkeypatch):
        from intelligence_module import feed_manager
        for s in feed_manager.FEED_SOURCES:
            feed_manager._TELEMETRY[s].update(
                {"last_attempt": None, "last_success": None,
                 "entries_indexed": None, "sync_count": 0,
                 "consecutive_failures": 0, "total_failures": 0})
        monkeypatch.setattr(feed_manager.ti, "get_ti_feed_status", lambda: {
            "source_statuses": {s: {"status": "unavailable"}
                                for s in feed_manager.FEED_SOURCES},
            "total_blacklisted_domains": 0,
            "total_blacklisted_urls": 0,
            "last_sync_timestamp": None,
            "is_syncing": False,
        })
        rep = feed_reliability.reliability_report()
        assert rep["summary"]["usable_sources"] == 0
        assert all(s["grade"] == "unreliable" for s in rep["sources"])
        assert all(s["heuristic"] for s in rep["sources"])

    def test_stale_feed_scores_low(self, monkeypatch):
        from intelligence_module import feed_manager
        old = time.time() - feed_manager.STALE_TTL - 100
        feed_manager._TELEMETRY["openphish"].update(
            {"last_attempt": old, "last_success": old,
             "entries_indexed": 500, "sync_count": 3,
             "consecutive_failures": 2, "total_failures": 2})
        # TI status must report the source as available for freshness to be
        # classified from telemetry age rather than "unavailable".
        monkeypatch.setattr(feed_manager.ti, "get_ti_feed_status", lambda: {
            "source_statuses": {"openphish": {"status": "available"}},
            "total_blacklisted_domains": 0,
            "total_blacklisted_urls": 0,
            "last_sync_timestamp": old,
            "is_syncing": False,
        })
        rep = feed_reliability.reliability_report()
        oph = next(s for s in rep["sources"] if s["source"] == "openphish")
        assert oph["observed"]["freshness"] == "stale"
        assert oph["reliability_score"] < 0.5

    def test_fresh_healthy_feed_scores_high(self, monkeypatch):
        from intelligence_module import feed_manager
        now = time.time()
        feed_manager._TELEMETRY["urlhaus"].update(
            {"last_attempt": now, "last_success": now,
             "entries_indexed": 9000, "sync_count": 5,
             "consecutive_failures": 0, "total_failures": 0})
        monkeypatch.setattr(feed_manager.ti, "get_ti_feed_status", lambda: {
            "source_statuses": {"urlhaus": {"status": "available"}},
            "total_blacklisted_domains": 0,
            "total_blacklisted_urls": 0,
            "last_sync_timestamp": now,
            "is_syncing": False,
        })
        rep = feed_reliability.reliability_report()
        uh = next(s for s in rep["sources"] if s["source"] == "urlhaus")
        assert uh["observed"]["entries_indexed"] == 9000
        assert uh["reliability_score"] >= 0.9
        assert uh["grade"] == "high"

    def test_source_failure_degrades_not_crashes(self):
        rep = feed_reliability.reliability_report()
        assert rep["summary"]["total_sources"] == 3
        assert "caveat" in rep


# ── Predictive evaluation ────────────────────────────────────────────────────

def _recs(n_pos=8, n_neg=8, drift=False):
    recs = []
    t = 1000.0
    for i in range(n_pos):
        recs.append({"score": 0.9 if not drift or i < 4 else 0.2,
                     "label": "phishing", "timestamp": t + i})
    for i in range(n_neg):
        recs.append({"score": 0.1 if not drift or i >= 4 else 0.8,
                     "label": "safe", "timestamp": t + 100 + i})
    return recs


class TestTemporalSplit:
    def test_split_is_time_ordered(self):
        recs = _recs()
        sp = temporal_split(recs, test_fraction=0.25)
        assert sp["counts"]["test"] == 4
        assert sp["test_window"][0] > sp["train_window"][1]
        # No test timestamp may precede any train timestamp (leakage check).
        assert min(r["time"] for r in sp["test"]) > \
            max(r["time"] for r in sp["train"])

    def test_missing_timestamps_excluded_not_placed(self):
        recs = _recs() + [{"score": 0.5, "label": "phishing"},   # no ts
                          {"score": 0.5, "label": "safe"}]
        sp = temporal_split(recs)
        total_timed = sp["counts"]["timed"]
        assert total_timed == 16
        assert sp["counts"]["excluded"] >= 2

    def test_shuffled_input_still_splits_by_time(self):
        recs = list(reversed(_recs()))
        sp = temporal_split(recs, test_fraction=0.25)
        times = [r["time"] for r in sp["train"] + sp["test"]]
        assert times == sorted(times)


class TestEvaluate:
    def test_perfect_separation_metrics(self):
        recs = [{"score": 0.9, "label": "phishing", "timestamp": i}
                for i in range(10)] + \
               [{"score": 0.1, "label": "safe", "timestamp": 10 + i}
                for i in range(10)]
        ev = evaluate(recs)
        assert ev["pr_auc"] == 1.0 and ev["roc_auc"] == 1.0
        assert ev["brier_score"] < 0.02
        assert ev["at_threshold"]["precision"] == 1.0
        assert ev["at_threshold"]["recall"] == 1.0
        assert ev["at_threshold"]["false_positive_rate"] == 0.0

    def test_single_class_reports_null_not_fabricated(self):
        recs = [{"score": 0.5, "label": "safe", "timestamp": i}
                for i in range(10)]
        ev = evaluate(recs)
        assert ev["pr_auc"] is None and ev["roc_auc"] is None
        assert any("Single-class" in n for n in ev["notes"])

    def test_empty_input(self):
        ev = evaluate([])
        assert ev["n"] == 0 and ev["pr_auc"] is None
        assert any("No evaluable" in n for n in ev["notes"])

    def test_calibration_bins_present(self):
        ev = evaluate(_recs())
        assert ev["calibration"] and ev["ece"] is not None
        total = sum(c["count"] for c in ev["calibration"])
        assert total == ev["n"]

    def test_label_normalisation(self):
        recs = [{"score": 0.9, "label": 1, "timestamp": i} for i in range(5)] + \
               [{"score": 0.1, "label": 0, "timestamp": 5 + i}
                for i in range(5)]
        ev = evaluate(recs)
        assert ev["class_balance"]["positives"] == 5


class TestDrift:
    def test_stable_series_no_drift(self):
        recs = []
        t = 0.0
        for w in range(4):
            for i in range(5):
                recs.append({"score": 0.6 if i < 2 else 0.4,
                             "label": "phishing" if i < 2 else "safe",
                             "timestamp": t})
                t += 1
        rep = drift_report(recs, windows=4)
        assert rep["drift_detected"] is False
        assert rep["heuristic"] is True

    def test_shifted_series_flags_drift(self):
        recs = [{"score": 0.9, "label": "phishing", "timestamp": i}
                for i in range(5)] + \
               [{"score": 0.1, "label": "safe", "timestamp": 10 + i}
                for i in range(5)]
        rep = drift_report(recs, windows=2)
        assert rep["drift_detected"] is True
        types = {i["type"] for i in rep["indicators"]}
        assert "score_distribution_shift" in types or \
               "base_rate_shift" in types

    def test_insufficient_data_honest(self):
        rep = drift_report([{"score": 0.5, "label": "safe",
                             "timestamp": 1}], windows=4)
        assert rep["drift_detected"] is None
        assert "Insufficient" in rep["note"]


# ── API surface ──────────────────────────────────────────────────────────────

class TestAPI:
    def test_infra_endpoint_ssrf_rejected(self, client):
        r = client.post("/api/infra/analyze/",
                        json={"url": "http://127.0.0.1/", "record": False})
        assert r.status_code == 200
        assert r.json()["status"] == "rejected"

    def test_infra_endpoint_missing_url(self, client):
        r = client.post("/api/infra/analyze/", json={"url": ""})
        assert r.status_code == 400

    def test_reliability_endpoint(self, client):
        r = client.get("/api/intel/feeds/reliability/")
        assert r.status_code == 200
        body = r.json()
        assert body["summary"]["total_sources"] == 3
        assert all("heuristic" in s for s in body["sources"])

    def test_evaluate_endpoint(self, client):
        recs = [{"score": 0.9, "label": "phishing", "timestamp": i}
                for i in range(10)] + \
               [{"score": 0.1, "label": "safe", "timestamp": 10 + i}
                for i in range(10)]
        r = client.post("/api/predictive/evaluate/",
                        json={"records": recs, "temporal": True})
        assert r.status_code == 200
        body = r.json()
        assert "temporal_split" in body and "evaluation" in body
        assert body["temporal_split"]["counts"]["test"] > 0

    def test_evaluate_endpoint_rejects_oversized(self, client):
        r = client.post("/api/predictive/evaluate/",
                        json={"records": [{"score": 0.5, "label": "safe"}] * 5001})
        assert r.status_code == 413

    def test_drift_endpoint_requires_analyst(self, client):
        r = client.get("/api/predictive/drift/")
        assert r.status_code == 401

    def test_existing_endpoints_unaffected(self, client):
        assert client.get("/api/health/").status_code == 200
        assert client.get("/api/intel/feeds/").status_code == 200


# ── Live collection smoke (skipped without network/DNS) ─────────────────────

@pytest.mark.live
class TestLiveCollection:
    def test_example_com_collects(self):
        try:
            rep = infra_service.collect_infrastructure("https://example.com/")
        except Exception:
            pytest.skip("network unavailable")
        if rep.get("status") == "failed" and not any(
                (rep.get("dns") or {}).values()):
            pytest.skip("DNS unreachable in this environment")
        assert rep["status"] in ("completed", "partial", "failed")
        for f in (rep.get("dns") or {}).values():
            assert "state" in f and "observed_at" in f
        # Never fabricate: tls may be confirmed/unavailable/error — all valid.
        assert rep["tls"].get("state") in (
            "confirmed", "unavailable", "error", "blocked")
