"""M48 — Network threat-intelligence tests.

All tests use synthetic report/history fixtures — no live DNS/TLS/network.
"""

import time

from infra_module import hosting, network_intel, passive_dns
from infra_module.provenance import CONFIRMED, PRESENT, UNAVAILABLE


def _report(**kw):
    base = {
        "status": "completed",
        "hostname": "evil.example",
        "registrable_domain": "evil.example",
        "observed_at": time.time(),
        "dns": {
            "a": {"value": ["1.2.3.4"], "state": "present"},
            "aaaa": {"value": [], "state": "absent"},
            "mx": {"value": [], "state": "absent"},
            "ns": {"value": ["ns1.example-dns.com"], "state": "present"},
            "txt": {"value": [], "state": "absent"},
        },
        "tls": {"state": "unavailable", "detail": "no_tls"},
        "asn": [{"value": {"asn": 14061, "prefix": "1.2.3.0/24"},
                 "state": "confirmed"}],
        "rdns": {"value": None, "state": "unavailable"},
    }
    base.update(kw)
    return base


def _hist_entry(reg, ips, ns=None, fp=None, asns=None, age=0):
    return {
        "registrable_domain": reg,
        "observed_at": time.time() - age,
        "signature": {
            "ips": ips, "nameservers": ns or [], "mx": [],
            "asns": asns or [], "cert_fingerprint": fp,
            "tls_issuer": None,
        },
    }


def _ids(analysis):
    return {f["id"] for f in analysis["findings"]}


# ── Contract ────────────────────────────────────────────────────────────────

def test_analysis_shape_and_provenance():
    a = network_intel.analyze_network_intelligence(_report())
    assert a["analyzer"] == "infra_module.network_intel"
    assert a["version"] == network_intel.ANALYZER_VERSION
    assert isinstance(a["findings"], list)
    assert "timeline" in a and "passive_dns" in a
    for f in a["findings"]:
        assert f["severity"] in ("info", "low", "medium", "high", "critical")
        assert f["confidence"] in ("high", "medium", "low")
        assert f["provenance"]["analyzer"] == "infra_module.network_intel"
        assert f["heuristic"] is True


def test_unavailable_data_reported_not_fabricated():
    a = network_intel.analyze_network_intelligence(_report())
    ids = _ids(a)
    # TLS unavailable → cert analysis reports the gap, not guesses.
    assert "cert_data_unavailable" in ids
    # MX absent → info finding, not an alert.
    assert "mx_absent" in ids


# ── Nameservers ─────────────────────────────────────────────────────────────

def test_free_dns_is_feature_not_verdict():
    r = _report()
    r["dns"]["ns"]["value"] = ["ella.ns.cloudflare.com",
                               "bob.ns.cloudflare.com"]
    a = network_intel.analyze_network_intelligence(r)
    f = [x for x in a["findings"] if x["id"] == "ns_free_dns_provider"][0]
    assert f["severity"] == "info"  # never medium+


def test_ns_churn_detected():
    hist = [_hist_entry("evil.example", ["1.1.1.1"], ns=["a.ns.x"]),
            _hist_entry("evil.example", ["1.1.1.1"], ns=["b.ns.y"]),
            _hist_entry("evil.example", ["1.1.1.1"], ns=["c.ns.z"])]
    a = network_intel.analyze_network_intelligence(_report(), history=hist)
    assert "ns_churn" in _ids(a)


# ── Certificates ────────────────────────────────────────────────────────────

def _tls_report(**kw):
    # OCI16 — not_before must be relative to now: a hardcoded date ages past
    # NEW_CERT_DAYS (14d) and the cert_newly_issued assertion becomes a
    # time-bomb failure. Issue "5 days ago" so the finding always fires.
    from datetime import datetime, timedelta, timezone
    nb = datetime.now(timezone.utc) - timedelta(days=5)
    na = nb + timedelta(days=90)
    fmt = "%b %d %H:%M:%S %Y GMT"
    r = _report()
    r["tls"] = {
        "state": CONFIRMED,
        "certificate_fingerprint": "ab" * 32,
        "issuer": "Let's Encrypt", "subject_cn": "evil.example",
        "not_before": nb.strftime(fmt),
        "not_after": na.strftime(fmt),
        "san_count": 3, "tls_version": "TLSv1.3",
    }
    r["tls"].update(kw)
    return r


def test_newly_issued_cert_flagged_low():
    a = network_intel.analyze_network_intelligence(_tls_report())
    assert "cert_newly_issued" in _ids(a)
    f = [x for x in a["findings"] if x["id"] == "cert_newly_issued"][0]
    assert f["severity"] in ("low", "info")


def test_self_signed_like_flagged():
    a = network_intel.analyze_network_intelligence(
        _tls_report(issuer="evil.example", subject_cn="evil.example"))
    assert "cert_self_signed_like" in _ids(a)


def test_cert_reuse_across_domains():
    fp = "ab" * 32
    hist = [_hist_entry("other1.com", ["9.9.9.9"], fp=fp),
            _hist_entry("other2.com", ["9.9.9.9"], fp=fp),
            _hist_entry("other3.com", ["9.9.9.9"], fp=fp)]
    a = network_intel.analyze_network_intelligence(
        _tls_report(certificate_fingerprint=fp), history=hist)
    f = [x for x in a["findings"]
         if x["id"] == "cert_reused_across_domains"]
    assert f and "CDN" in f[0]["detail"]  # caveat present


def test_cert_reuse_ignores_same_domain():
    fp = "ab" * 32
    hist = [_hist_entry("evil.example", ["1.1.1.1"], fp=fp)]
    a = network_intel.analyze_network_intelligence(
        _tls_report(certificate_fingerprint=fp), history=hist)
    assert "cert_reused_across_domains" not in _ids(a)


# ── IPs / fast-flux / reuse ─────────────────────────────────────────────────

def test_fast_flux_many_ips():
    r = _report()
    r["dns"]["a"]["value"] = [f"1.2.3.{i}" for i in range(6)]
    a = network_intel.analyze_network_intelligence(r)
    assert "fast_flux_candidate" in _ids(a)


def test_ip_churn_detected():
    hist = [_hist_entry("evil.example", [f"10.0.0.{i}"])
            for i in range(8)]
    r = _report()
    r["dns"]["a"]["value"] = ["1.2.3.4"]
    a = network_intel.analyze_network_intelligence(r, history=hist)
    assert "ip_churn_fast_flux" in _ids(a)


def test_ip_shared_across_domains_is_low_info():
    hist = [_hist_entry(f"shared{i}.com", ["1.2.3.4"]) for i in range(5)]
    a = network_intel.analyze_network_intelligence(_report(), history=hist)
    f = [x for x in a["findings"] if x["id"] == "ip_shared_across_domains"]
    assert f and f[0]["severity"] == "low"
    assert "NOT malicious" in f[0]["detail"]


# ── ASN / hosting ───────────────────────────────────────────────────────────

def test_hosting_provider_is_feature_only():
    a = network_intel.analyze_network_intelligence(_report())  # ASN 14061 = DO
    f = [x for x in a["findings"]
         if x["id"] == "hosting_provider_identified"]
    assert f and f[0]["severity"] == "info"
    assert "digitalocean" in f[0]["evidence"]["providers"]


def test_hosting_dataset_versioned():
    assert hosting.dataset_version() == "hosting-asns-1.0.0"
    assert hosting.provider_for_asn(14061) == "digitalocean"
    assert hosting.provider_for_asn(12345) is None


# ── MX / SPF ────────────────────────────────────────────────────────────────

def test_spf_permissive_all_flagged():
    r = _report()
    r["dns"]["mx"]["value"] = ["10 mail.evil.example"]
    r["dns"]["mx"]["state"] = "present"
    r["dns"]["txt"]["value"] = ["v=spf1 +all"]
    r["dns"]["txt"]["state"] = "present"
    a = network_intel.analyze_network_intelligence(r)
    f = [x for x in a["findings"] if x["id"] == "spf_permissive_all"]
    assert f and f[0]["severity"] == "medium"


def test_spf_missing_with_mx():
    r = _report()
    r["dns"]["mx"]["value"] = ["10 mail.evil.example"]
    r["dns"]["mx"]["state"] = "present"
    a = network_intel.analyze_network_intelligence(r)
    assert "spf_missing_with_mx" in _ids(a)


def test_spf_ptr_mechanism():
    r = _report()
    r["dns"]["txt"]["value"] = ["v=spf1 ptr ~all"]
    r["dns"]["txt"]["state"] = "present"
    a = network_intel.analyze_network_intelligence(r)
    assert "spf_ptr_mechanism" in _ids(a)


# ── Timeline ────────────────────────────────────────────────────────────────

def test_timeline_built_from_history():
    hist = [_hist_entry("evil.example", ["1.1.1.1"], ns=["a.ns"], age=200),
            _hist_entry("evil.example", ["2.2.2.2"], ns=["b.ns"], age=100),
            _hist_entry("evil.example", ["3.3.3.3"], ns=["c.ns"], age=0)]
    a = network_intel.analyze_network_intelligence(_report(), history=hist)
    tl = a["timeline"]
    assert tl["observation_count"] == 3
    types = {e["type"] for e in tl["events"]}
    assert "first_observed" in types and "last_observed" in types
    assert "ips_changed" in types and "nameservers_changed" in types


def test_timeline_empty_without_history():
    a = network_intel.analyze_network_intelligence(_report(), history=[])
    assert a["timeline"]["observation_count"] == 0


# ── Correlation ─────────────────────────────────────────────────────────────

def test_ti_context_finding():
    a = network_intel.analyze_network_intelligence(
        _report(), ti_details={"ti_hits": 3, "ti_sources": ["openphish"]})
    f = [x for x in a["findings"] if x["id"] == "ti_feed_context"]
    assert f and f[0]["evidence"]["ti_hits"] == 3


def test_campaign_shared_infra():
    camp = [{"campaign_id": "c1",
             "dna": {"resolved_ips": ["1.2.3.4"], "asn": [{"asn": 14061}],
                     "certificate_fingerprint": "ff" * 32}}]
    a = network_intel.analyze_network_intelligence(
        _report(), campaign_matches=camp)
    f = [x for x in a["findings"]
         if x["id"] == "shared_infra_with_campaigns"]
    assert f and f[0]["severity"] == "medium"


# ── Passive DNS ─────────────────────────────────────────────────────────────

def test_passive_dns_internal_unavailable_without_store():
    # Internal provider may be unavailable in test env — must be a field,
    # never an exception.
    res = passive_dns.query_passive_dns(domain="nonexistent-test.invalid")
    assert "internal" in res and "external" in res
    assert res["internal"]["state"] in (
        CONFIRMED, PRESENT, UNAVAILABLE)
    assert res["external"]["state"] == UNAVAILABLE  # not configured


def test_passive_dns_status():
    st = passive_dns.passive_dns_status()
    assert st["internal"]["status"] == "available"
    assert st["external"]["configured"] is False
