"""
M28 — Advanced Detection Module tests.

Covers: detector contracts, evidence correctness, malformed/missing input
handling, SSRF guards on optional external-script fetch, forensic
integration, and API-shape backward compatibility.
"""

import json
from pathlib import Path

import pytest

from advanced_module.contract import SEVERITY_ORDER, finish
from advanced_module import service as adv_service
from advanced_module.dom_analyzer import analyze_dom
from advanced_module.js_analyzer import analyze_javascript, _fetch_external_script
from advanced_module.brand_signals import analyze_brand_similarity
from advanced_module.redirect_intel import analyze_redirects
from advanced_module.credential_behavior import analyze_credential_behavior

FIXTURES = Path(__file__).parent / "fixtures" / "advanced"


def _fixture(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def _manifest() -> dict:
    return json.loads((FIXTURES / "manifest.json").read_text(encoding="utf-8"))


def _signal_ids(res: dict) -> set:
    return {s["id"].split("@")[0] for s in res.get("signals", [])}


# ─── Contract ────────────────────────────────────────────────────────────────

def test_contract_severity_ordering():
    assert SEVERITY_ORDER["critical"] > SEVERITY_ORDER["high"] > SEVERITY_ORDER["info"]


def test_finish_adds_metrics():
    res = {"signals": [{"id": "x", "severity": "high", "detail": "d", "evidence": {}}],
           "metrics": {}, "status": "completed", "reason": None,
           "detector_id": "t", "detector_version": "1", "limitations": []}
    out = finish(res)
    assert out["metrics"]["signal_count"] == 1
    assert out["metrics"]["high_severity_count"] == 1


# ─── DOM behaviour ───────────────────────────────────────────────────────────

def test_dom_unavailable_without_html():
    res = analyze_dom(None, "https://x.example")
    assert res["status"] == "unavailable"
    assert res["reason"] == "no_html_captured"


def test_dom_benign_login():
    res = analyze_dom(_fixture("benign_login.html"),
                      "https://online.example-bank.example.com/login")
    assert res["status"] == "completed"
    ids = _signal_ids(res)
    assert "password_fields_present" in ids
    assert "external_form_actions" not in ids  # same-origin action
    assert "hidden_credential_inputs" not in ids
    assert res["metrics"]["password_input_count"] == 1


def test_dom_phishing_clone():
    res = analyze_dom(_fixture("phishing_clone.html"),
                      "https://paypa1-secure.xyz/login")
    ids = _signal_ids(res)
    assert "external_form_actions" in ids
    assert "hidden_credential_inputs" in ids
    assert "base_tag_hijack" in ids
    assert "iframe_embeds" in ids
    severities = {s["id"]: s["severity"] for s in res["signals"]}
    assert severities["external_form_actions"] == "high"  # password + foreign action


def test_dom_malformed_html_does_not_crash():
    res = analyze_dom(_fixture("malformed.html"), "https://broken.example.com/")
    assert res["status"] in ("completed", "partial")


def test_dom_never_collects_input_values():
    html = '<form><input type="password" name="p" value="SECRET123"></form>'
    res = analyze_dom(html, "https://x.example/")
    blob = json.dumps(res)
    assert "SECRET123" not in blob


# ─── Static JS analysis ──────────────────────────────────────────────────────

def test_js_unavailable_without_html():
    res = analyze_javascript(None)
    assert res["status"] == "unavailable"


def test_js_phishing_exfil_correlation():
    res = analyze_javascript(_fixture("phishing_clone.html"),
                             "https://paypa1-secure.xyz/login")
    ids = _signal_ids(res)
    assert "js_eval_usage" in ids
    assert "js_credential_exfil_correlation" in ids
    sev = {s["id"]: s["severity"] for s in res["signals"]}
    assert sev["js_credential_exfil_correlation"] == "high"


def test_js_obfuscated_fixture():
    res = analyze_javascript(_fixture("obfuscated_js.html"),
                             "https://account-verify.chase-support.xyz/update")
    ids = _signal_ids(res)
    assert "js_eval_usage" in ids
    assert "js_charcode_obfuscation" in ids or "js_string_decode" in ids
    assert "js_send_beacon" in ids or "js_password_reference" in ids


def test_js_benign_minimal():
    res = analyze_javascript(_fixture("minimal.html"), "https://minimal.example.com/")
    assert res["status"] == "completed"
    # No medium+ signals on a page with no scripts.
    assert not any(s["severity"] in ("high", "critical")
                   for s in res["signals"])


def test_js_external_scripts_not_fetched_by_default():
    res = analyze_javascript(_fixture("suspicious_legit.html"),
                             "https://online.firstregional.example.com/")
    assert res["metrics"]["external_scripts_fetched"] == 0
    assert any("not fetched" in l for l in res["limitations"])


def test_js_external_fetch_with_injected_fetcher():
    seen = []

    def fake_fetcher(url):
        seen.append(url)
        return "fetch('/steal'); eval(atob('x'));"

    res = analyze_javascript(_fixture("benign_login.html"),
                             "https://online.example-bank.example.com/login",
                             fetcher=fake_fetcher)
    assert res["metrics"]["external_scripts_fetched"] == 1
    assert seen and seen[0].endswith("/static/app.js")
    raw_ids = {s["id"] for s in res["signals"]}
    assert any(i.startswith("js_eval_usage@external:") for i in raw_ids)


def test_js_external_fetch_rejects_non_http():
    res = analyze_javascript(
        '<html><script src="javascript:alert(1)"></script><script src="file:///etc/passwd"></script></html>',
        "https://x.example/", fetcher=lambda u: "evil()")
    assert res["metrics"]["external_scripts_fetched"] == 0


def test_js_fetcher_ssrf_guard():
    # _fetch_external_script must refuse non-http(s) and unsafe targets.
    assert _fetch_external_script("file:///etc/passwd") is None
    assert _fetch_external_script("javascript:alert(1)") is None
    assert _fetch_external_script("http://127.0.0.1:8000/") is None  # loopback blocked


def test_js_caps_inline_script_size():
    huge = "<script>" + "a" * (600 * 1024) + "</script>"
    res = analyze_javascript(huge, "https://x.example/")
    assert res["status"] == "completed"
    assert res["metrics"]["inline_script_bytes"] <= 512 * 1024 + 4096


# ─── Brand similarity ────────────────────────────────────────────────────────

def test_brand_phishing_title_corroborated():
    res = analyze_brand_similarity(
        _fixture("phishing_clone.html"), "https://paypa1-secure.xyz/login")
    ids = _signal_ids(res)
    assert "brand_token_in_page_title" in ids
    assert "brand_impersonation_domain" in ids or "brand_title_domain_corroboration" in ids


def test_brand_benign_mention_is_info_only():
    # News article mentions Amazon/Google in body text, not title.
    res = analyze_brand_similarity(
        _fixture("benign_news.html"), "https://news.example-herald.example.com/a")
    ids = _signal_ids(res)
    assert "brand_token_in_page_title" not in ids or all(
        s["severity"] == "info" for s in res["signals"]
        if s["id"].startswith("brand_token_in_page_title"))


def test_brand_official_domain_protective():
    res = analyze_brand_similarity(
        '<html><head><title>PayPal Login</title></head><body>hi</body></html>',
        "https://www.paypal.com/signin")
    assert "brand_impersonation_domain" not in _signal_ids(res)


def test_brand_unavailable_without_html():
    assert analyze_brand_similarity(None, "https://x.example")["status"] == "unavailable"


# ─── Redirect intelligence ───────────────────────────────────────────────────

def _ra(chain, final="https://final.example.com/", orig="https://start.example.com/"):
    return {
        "original_url": orig, "final_url": final, "redirect_chain": chain,
        "num_redirects": max(0, len(chain) - 1), "loop_detected": False,
        "suspicious_redirects": False, "has_meta_refresh": False,
        "resolution_state": "resolved", "errors": [], "blocked_reason": None,
    }


def test_redirect_missing_analysis():
    res = analyze_redirects(None, "https://x.example")
    assert res["status"] == "unavailable"


def test_redirect_downgrade_and_domain_change():
    res = analyze_redirects(_ra([
        {"url": "https://start.example.com/", "status_code": 302},
        {"url": "http://cdn.other-example.net/login?next=https://evil.example.org", "status_code": 200},
    ], final="http://cdn.other-example.net/login?next=https://evil.example.org"),
        "https://start.example.com/")
    ids = _signal_ids(res)
    assert "https_to_http_downgrade" in ids
    assert "cross_domain_destination" in ids
    assert "open_redirect_parameters" in ids


def test_redirect_ip_literal_and_shortener():
    res = analyze_redirects(_ra([
        {"url": "https://bit.ly/abc", "status_code": 301},
        {"url": "http://192.168.0.1/phish", "status_code": 200},
    ], final="http://192.168.0.1/phish"), "https://start.example.com/")
    ids = _signal_ids(res)
    assert "ip_literal_redirect_hop" in ids
    assert "shortener_hop" in ids


def test_redirect_clean_chain():
    res = analyze_redirects(_ra([
        {"url": "https://a.example.com/", "status_code": 301},
        {"url": "https://a.example.com/b", "status_code": 200},
    ], final="https://a.example.com/b", orig="https://a.example.com/"),
        "https://a.example.com/")
    assert res["status"] == "completed"
    assert not any(s["severity"] in ("high", "critical") for s in res["signals"])


# ─── Credential behaviour ────────────────────────────────────────────────────

def test_cred_behavior_correlation_high():
    guardian = {"analysis_status": "completed", "overall_risk_score": 0.8,
                "credential_forms": 1, "form_assessments": []}
    dom = analyze_dom(_fixture("phishing_clone.html"), "https://paypa1-secure.xyz/login")
    js = analyze_javascript(_fixture("phishing_clone.html"), "https://paypa1-secure.xyz/login")
    res = analyze_credential_behavior(guardian, dom, js, "https://paypa1-secure.xyz/login")
    ids = _signal_ids(res)
    assert "credential_form_with_exfil_js" in ids
    assert "credentials_to_foreign_host" in ids


def test_cred_behavior_no_evidence():
    res = analyze_credential_behavior(None, None, None)
    assert res["status"] == "unavailable"


def test_cred_behavior_guardian_gap():
    dom = analyze_dom(_fixture("benign_login.html"), "https://x.example/")
    res = analyze_credential_behavior(
        {"analysis_status": "failed"}, dom, None)
    assert "guardian_evidence_gap" in _signal_ids(res)


# ─── Service orchestration ───────────────────────────────────────────────────

def test_service_no_html_all_unavailable():
    res = adv_service.run_advanced_detection(
        html=None, page_url="https://x.example/",
        redirect_analysis={"redirect_chain": []})
    assert res["status"] == "unavailable" or res["overall"]["detectors_completed"] >= 1
    for det_id in ("dom_behavior", "js_static", "brand_similarity",
                   "browser_intel", "credential_behavior"):
        assert res["detectors"][det_id]["status"] == "unavailable"
    assert res["detectors"]["redirect_intel"]["status"] in ("completed", "unavailable")


def test_service_detector_isolation(monkeypatch):
    import advanced_module.service as svc
    monkeypatch.setattr(
        "advanced_module.dom_analyzer.analyze_dom",
        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    res = svc.run_advanced_detection(
        html=_fixture("phishing_clone.html"),
        page_url="https://paypa1-secure.xyz/login",
        redirect_analysis=_manifest()["fixtures"][2]["redirect_analysis"],
        guardian={"analysis_status": "completed", "overall_risk_score": 0.8,
                  "credential_forms": 1, "form_assessments": []})
    assert res["detectors"]["dom_behavior"]["status"] == "failed"
    assert res["detectors"]["js_static"]["status"] == "completed"
    assert res["overall"]["detectors_completed"] >= 3


def test_service_overall_counts():
    fx = [f for f in _manifest()["fixtures"] if f["file"] == "phishing_clone.html"][0]
    res = adv_service.run_advanced_detection(
        html=_fixture(fx["file"]), page_url=fx["url"],
        redirect_analysis=fx["redirect_analysis"], guardian=fx["guardian"])
    assert res["overall"]["detectors_total"] == 6
    assert res["overall"]["high_severity_signals"] >= 1
    assert res["overall"]["elapsed_ms"] >= 0


# ─── Forensic integration ────────────────────────────────────────────────────

def test_forensic_picks_up_high_advanced_signals():
    from forensic_module.service import _risk_factors, _advanced_summary
    adv = adv_service.run_advanced_detection(
        html=_fixture("phishing_clone.html"),
        page_url="https://paypa1-secure.xyz/login",
        redirect_analysis=_manifest()["fixtures"][2]["redirect_analysis"],
        guardian={"analysis_status": "completed", "overall_risk_score": 0.8,
                  "credential_forms": 1, "form_assessments": []})
    ctx = {"url": "https://paypa1-secure.xyz/login",
           "final_url": "http://paypa1-secure.xyz/login",
           "advanced_detection": adv}
    factors = _risk_factors(ctx)
    adv_factors = [f for f in factors if str(f.get("source", "")).startswith("advanced_detection")]
    assert adv_factors, "expected advanced high-severity signals in risk factors"
    assert all(f["severity"] in ("high", "critical") for f in adv_factors)
    summary = _advanced_summary(adv)
    assert summary["detectors"]["js_static"]["signal_count"] > 0
    assert summary["top_signals"]


def test_forensic_advanced_summary_none_safe():
    from forensic_module.service import _advanced_summary
    assert _advanced_summary(None) is None
    assert _advanced_summary({})["detectors"] == {}


# ─── Phase II context integration ────────────────────────────────────────────

def test_phase2_context_shape_when_no_html(monkeypatch):
    """advanced_detection key must exist even when no HTML is captured."""
    import phase2_context

    def fake_analyze(url, include_html=True, **kw):
        return {"redirect_analysis": {"redirect_chain": [], "final_url": url,
                                      "resolution_state": "resolved"},
                "metadata": {}, "domain_signals": [], "final_url": url}

    monkeypatch.setattr(
        "domain_module.domain_service.analyze_domain", fake_analyze)

    import asyncio
    ctx = asyncio.run(
        phase2_context.build_scan_context("https://example.com/", include_html=False))
    assert "advanced_detection" in ctx
    assert ctx["advanced_detection"]["status"] == "unavailable"
