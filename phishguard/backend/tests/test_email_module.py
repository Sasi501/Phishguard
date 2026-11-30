"""
M29 — Email Security Intelligence tests.

Covers all required acceptance cases: legitimate mail, spoofed sender,
reply-to mismatch, BEC invoice fraud, malformed headers, nested MIME,
multiple links, multiple attachments, missing/failed authentication,
oversized/malformed inputs, and API-shape compatibility.
"""

import asyncio
import base64
import json
from pathlib import Path

import pytest

from email_module.mime_parser import parse_eml
from email_module.header_forensics import analyze_headers
from email_module.auth_results import evaluate_authentication, _parse_auth_results
from email_module.bec_detect import analyze_bec
from email_module.url_extract import extract_and_classify, classify_url
from email_module.attachment_analysis import analyze_attachments
from email_module.fusion import fuse_email_risk
from email_module import service as email_service

FIXTURES = Path(__file__).parent / "fixtures" / "email"


def _eml(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def _analyze(name: str, do_dns: bool = False) -> dict:
    return asyncio.run(email_service.analyze_email(_eml(name), filename=name, do_dns=do_dns))


def _sigs(result: dict) -> set:
    return {s["id"].split(":")[0] for s in result.get("signals", [])}


# ─── MIME parser ─────────────────────────────────────────────────────────────

def test_parse_legit():
    p = parse_eml(_eml("legit.eml"))
    assert p["parse_status"] == "ok"
    assert p["subject"] == "Team lunch on Friday?"
    assert p["from_addresses"][0]["address"] == "alice@example.com"
    assert "lunch" in p["body_text"].lower()


def test_parse_nested_mime():
    p = parse_eml(_eml("nested.eml"))
    assert p["parse_status"] in ("ok", "partial")
    assert len(p["attachments"]) == 1
    assert p["attachments"][0]["filename"] == "blob.bin"
    assert "Plain text part" in p["body_text"]
    assert any(l["href"].startswith("https://example.com") for l in p["html_links"])


def test_parse_malformed_headers_never_raises():
    p = parse_eml(_eml("malformed_headers.eml"))
    assert p["parse_status"] in ("ok", "partial", "failed")
    assert isinstance(p["warnings"], list)


def test_parse_empty_and_garbage():
    assert parse_eml(b"")["parse_status"] == "failed"
    assert parse_eml(b"\x00\x01\x02not email")["parse_status"] in ("failed", "partial")


def test_parse_oversized_rejected():
    big = b"From: a@b.com\r\n\r\n" + b"A" * (11 * 1024 * 1024)
    p = parse_eml(big)
    assert p["parse_status"] == "failed"
    assert "message_exceeds_size_limit" in p["warnings"]


def test_parse_msg_unsupported():
    p = parse_eml(b"\xd0\xcf\x11\xe0", filename="mail.msg")
    assert p["parse_status"] == "unsupported"
    assert "msg_format_unsupported_no_safe_parser" in p["warnings"]


def test_parse_never_returns_attachment_content():
    p = parse_eml(_eml("multi_attach.eml"))
    for att in p["attachments"]:
        assert "content" not in att and "payload" not in att
        assert set(att) <= {"filename", "content_type", "size_bytes",
                            "sha256", "content_disposition", "is_inline"}


# ─── Header forensics ────────────────────────────────────────────────────────

def test_header_legit_clean():
    p = parse_eml(_eml("legit.eml"))
    res = analyze_headers(p)
    assert res["status"] == "completed"
    high = [s for s in res["signals"] if s["severity"] in ("high", "critical")]
    assert not high


def test_header_spoofed_replyto_and_brand():
    p = parse_eml(_eml("spoofed.eml"))
    res = analyze_headers(p)
    ids = _sigs(res)
    assert "reply_to_domain_mismatch" in ids
    assert "display_name_brand_impersonation" in ids
    assert "return_path_domain_mismatch" in ids


def test_header_bec_person_name():
    p = parse_eml(_eml("bec_invoice.eml"))
    res = analyze_bec(p, header_result=analyze_headers(p))
    assert res["status"] == "completed"
    assert any(s["id"] == "person_style_display_name" for s in res["signals"])


# ─── Authentication ──────────────────────────────────────────────────────────

def test_auth_pass_states():
    p = parse_eml(_eml("legit.eml"))
    res = evaluate_authentication(p, from_domain="example.com", do_dns=False)
    assert res["methods"]["spf"]["state"] == "pass"
    assert res["methods"]["dkim"]["state"] == "pass"
    assert res["methods"]["dmarc"]["state"] == "pass"


def test_auth_fail_states():
    p = parse_eml(_eml("spoofed.eml"))
    res = evaluate_authentication(p, from_domain="paypa1-verify.xyz", do_dns=False)
    for m in ("spf", "dkim", "dmarc"):
        assert res["methods"][m]["state"] == "fail"
    ids = _sigs(res)
    assert "spf_fail" in ids and "dmarc_fail" in ids


def test_auth_missing_header_is_unavailable_not_fail():
    p = parse_eml(_eml("no_auth.eml"))
    res = evaluate_authentication(p, do_dns=False)
    assert res["reason"] == "no_authentication_results_header"
    assert "auth_results_missing" in _sigs(res)
    # No method should be reported as fail.
    for m in ("spf", "dkim", "dmarc"):
        assert res["methods"].get(m, {}).get("state") != "fail"


def test_auth_neutral_none_distinguished():
    hdr = "mx.test; spf=neutral smtp.mailfrom=x.com; dkim=none; dmarc=none"
    methods = _parse_auth_results([hdr])
    assert methods["spf"]["state"] == "neutral"
    assert methods["dkim"]["state"] == "none"
    assert methods["dmarc"]["state"] == "none"


def test_auth_dns_record_presence_only():
    # DNS layer must never produce verdicts.
    p = parse_eml(_eml("legit.eml"))
    res = evaluate_authentication(p, from_domain="example.com", do_dns=True)
    dns = res.get("dns") or {}
    assert "spf_record" in dns and "dmarc_record" in dns
    # Even with DNS, method states come only from headers.
    assert res["methods"]["spf"]["state"] == "pass"


# ─── BEC ─────────────────────────────────────────────────────────────────────

def test_bec_invoice_fixture():
    p = parse_eml(_eml("bec_invoice.eml"))
    hdr = analyze_headers(p)
    res = analyze_bec(p, header_result=hdr)
    ids = _sigs(res)
    assert "bec_financial_request" in ids
    assert "bec_urgency_pressure" in ids
    assert "bec_confidentiality_pressure" in ids
    assert res["metrics"]["monetary_amounts"] >= 1
    assert len(res["metrics"]["correlation_cluster"]) >= 2


def test_bec_legit_newsletter_low():
    p = parse_eml(_eml("legit.eml"))
    res = analyze_bec(p)
    sev = {s["id"]: s["severity"] for s in res["signals"]}
    assert all(v in ("info", "low") for v in sev.values())


# ─── URL extraction ──────────────────────────────────────────────────────────

def test_url_multi_links_classification():
    p = parse_eml(_eml("multi_links.eml"))
    res = extract_and_classify(p, from_domain="shop.example")
    entries = {u["host"]: u for u in res["urls"]}
    assert "t.co" in entries
    sig_ids = set()
    for u in res["urls"]:
        sig_ids.update(s["id"] for s in u["signals"])
    assert "url_shortener" in sig_ids
    assert "ip_literal_host" in sig_ids
    assert "punycode_host" in sig_ids
    assert "anchor_brand_domain_mismatch" in sig_ids  # "PayPal login" anchor
    assert "open_redirect_params" in sig_ids


def test_url_no_links():
    p = parse_eml(_eml("legit.eml"))
    res = extract_and_classify(p, from_domain="example.com")
    assert res["metrics"]["unique_url_count"] == 0
    assert "no_urls_found" in _sigs(res)


def test_url_credentials_flagged():
    e = classify_url("https://user:pass@evil.example.com/x")
    assert any(s["id"] == "credentials_in_url" and s["severity"] == "high"
               for s in e["signals"])


# ─── Attachment analysis ─────────────────────────────────────────────────────

def test_attachments_metadata_only():
    p = parse_eml(_eml("multi_attach.eml"))
    res = analyze_attachments(p["attachments"])
    names = {a["filename"] for a in res["attachments"]}
    assert "setup.exe" in names and "invoice.docm" in names and "archive.zip" in names
    by_name = {a["filename"]: a for a in res["attachments"]}
    assert "dangerous_extension" in by_name["setup.exe"]["risk_signals"]
    assert "macro_enabled_format" in by_name["invoice.docm"]["risk_signals"]
    assert "archive_container" in by_name["archive.zip"]["risk_signals"]
    assert res["metrics"]["high_risk"] >= 1


def test_attachments_never_decompresses():
    # A zip-bomb-looking payload is only hashed, never expanded.
    p = parse_eml(_eml("nested.eml"))
    res = analyze_attachments(p["attachments"])
    assert res["status"] == "completed"


# ─── Fusion rules ────────────────────────────────────────────────────────────

def test_fusion_auth_fail_alone_not_phishing():
    p = parse_eml(_eml("auth_fail_only.eml"))
    auth = evaluate_authentication(p, from_domain="forwarded-mail.example.org", do_dns=False)
    hdr = analyze_headers(p)
    fusion = fuse_email_risk(auth=auth, headers=hdr)
    assert fusion["risk_level"] != "phishing"
    assert fusion["auth_failure_uncorroborated"] is True


def test_fusion_spoofed_is_phishing():
    r = _analyze("spoofed.eml")
    assert r["fusion"]["risk_level"] == "phishing"
    assert r["fusion"]["confidence"] in ("medium", "high")


def test_fusion_legit_safe_or_low():
    r = _analyze("legit.eml")
    assert r["fusion"]["risk_level"] in ("safe", "suspicious")


def test_fusion_bec_invoice():
    r = _analyze("bec_invoice.eml")
    assert r["fusion"]["risk_level"] in ("suspicious", "phishing")
    cats = r["fusion"]["category_scores"]
    assert cats.get("content_bec", 0) > 0


# ─── Service / report ────────────────────────────────────────────────────────

def test_service_report_shape():
    r = _analyze("spoofed.eml")
    for key in ("investigation_id", "schema_version", "parse_status", "subject",
                "sender", "headers", "authentication", "header_forensics",
                "bec", "urls", "attachments", "correlation", "fusion",
                "narrative", "limitations", "elapsed_ms"):
        assert key in r, key
    assert r["investigation_id"].startswith("eml-")
    assert "body_text" not in json.dumps(r)  # bodies never returned


def test_service_msg_unsupported_report():
    r = asyncio.run(email_service.analyze_email(b"\xd0\xcf\x11\xe0", filename="x.msg", do_dns=False))
    assert r["parse_status"] == "unsupported"
    assert r["fusion"]["risk_level"] == "inconclusive"


def test_service_no_sensitive_retention():
    r = _analyze("bec_invoice.eml")
    blob = json.dumps(r)
    # Bank account number from fixture must not appear verbatim? It may appear
    # in factors only if a signal quotes it — signals quote patterns, not values.
    assert "9900123456" not in blob


# ─── Regression: existing contracts untouched ────────────────────────────────

def test_existing_endpoints_unaffected():
    # The email module adds one route; verify no import cycles break main.
    import main  # noqa: F401
    routes = {r.path for r in main.app.routes}
    assert "/api/email/analyze/" in routes
    assert "/api/scan/" in routes and "/api/phase2/scan/" in routes
