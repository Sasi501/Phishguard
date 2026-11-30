"""
M29 — Email analysis orchestration and investigation report.

``analyze_email`` runs the full pipeline: MIME parse → header forensics →
authentication evaluation → BEC → URL extraction → attachment metadata →
threat-graph correlation → risk fusion → deterministic report.

The report is evidence-only: every claim traces to a recorded signal;
nothing is inferred beyond the evidence. Raw bodies and attachment contents
are never persisted or returned.
"""

import json
import time
import uuid
from typing import Any, Optional

from intelligence_module.evidence import sanitize_evidence_text

from .attachment_analysis import analyze_attachments
from . import attachment_content
from .auth_results import evaluate_authentication
from .bec_detect import analyze_bec
from .campaign_correlation import correlate_email
from .fusion import fuse_email_risk
from .header_forensics import analyze_headers
from .mime_parser import parse_eml
from .url_extract import extract_and_classify


def _sender_domain(parsed: dict) -> str:
    from_addrs = parsed.get("from_addresses") or []
    if not from_addrs:
        return ""
    addr = (from_addrs[0].get("address") or "")
    host = addr.split("@")[-1].strip().strip(">").lower()
    try:
        from domain_module.domain_intelligence import _get_registrable_domain
        return _get_registrable_domain(host)[0]
    except Exception:
        parts = host.split(".")
        return ".".join(parts[-2:]) if len(parts) >= 2 else host


def _url_hosts(url_result: dict) -> list[str]:
    hosts = []
    for u in (url_result.get("urls") or [])[:5]:
        h = u.get("host") or ""
        if h:
            hosts.append(h)
    return hosts


def _narrative(report: dict) -> str:
    """Deterministic analyst-facing summary (3-6 sentences)."""
    parts = []
    subj = report.get("subject") or "(no subject)"
    parts.append(f"Email '{subj[:120]}' from "
                 f"{report.get('sender', '(unknown)')[:120]} was analysed.")
    fusion = report.get("fusion") or {}
    parts.append(f"Overall assessment: {fusion.get('risk_level', 'unknown')} "
                 f"(heuristic index {fusion.get('risk_index', 0):.2f}, "
                 f"{fusion.get('confidence', 'unknown')} evidence coverage).")
    auth = report.get("authentication") or {}
    methods = auth.get("methods") or {}
    states = {m: (methods.get(m) or {}).get("state", "not_evaluated")
              for m in ("spf", "dkim", "dmarc")}
    parts.append("Authentication: " + ", ".join(f"{k.upper()}={v}" for k, v in states.items()) + ".")
    n_factors = len(fusion.get("factors") or [])
    parts.append(f"{n_factors} evidence factor(s) were recorded across header, "
                 "content, URL, attachment and graph-correlation analysis.")
    if report.get("attachments"):
        na = len(report["attachments"].get("attachments") or [])
        parts.append(f"{na} attachment(s) present; metadata risk analysed and "
                     "supported contents statically inspected — nothing was "
                     "executed, unpacked or fetched.")
    parts.append("All findings derive from recorded evidence; message bodies and "
                 "attachment contents are not retained.")
    return " ".join(parts)


async def analyze_email(
    data: bytes,
    filename: str = "",
    do_dns: bool = True,
    do_attachment_content: bool = True,
    do_attachment_ocr: bool = True,
) -> dict[str, Any]:
    """Full email analysis pipeline. ``data`` is raw .eml bytes."""
    started = time.time()
    investigation_id = f"eml-{uuid.uuid4().hex[:12]}"

    parsed = parse_eml(data, filename)

    report: dict[str, Any] = {
        "investigation_id": investigation_id,
        "schema_version": "1.0",
        "module": "email_security_intelligence",
        "module_version": "1.0.0",
        "generated_at": started,
        "elapsed_ms": 0.0,
        "parse_status": parsed.get("parse_status"),
        "parse_warnings": parsed.get("warnings") or [],
        "subject": sanitize_evidence_text(parsed.get("subject") or "")[:300],
        "sender": "",
        "recipients_count": len(parsed.get("to_addresses") or []),
        "date": parsed.get("date"),
        "headers": {},
        "authentication": {},
        "header_forensics": {},
        "bec": {},
        "urls": {},
        "attachments": {},
        "attachment_content": {},
        "correlation": {},
        "fusion": {},
        "limitations": [
            "Email analysis is evidence-based; it does not execute attachments, "
            "load remote content, or contact the sender.",
            "Authentication verdicts depend on headers written by the receiving "
            "MTAs; missing headers mean 'not evaluated', not 'failed'.",
            ".msg files are unsupported (no safe parser installed).",
        ],
    }

    if parsed.get("parse_status") in ("failed", "unsupported"):
        report["fusion"] = {
            "risk_level": "inconclusive",
            "risk_index": 0.0,
            "confidence": "none",
            "verdict_note": "Message could not be parsed; analysis inconclusive.",
            "factors": [],
        }
        report["narrative"] = _narrative(report)
        report["elapsed_ms"] = round((time.time() - started) * 1000, 2)
        return report

    sender_domain = _sender_domain(parsed)
    from_addr = (parsed.get("from_addresses") or [{}])[0].get("address", "")
    report["sender"] = sanitize_evidence_text(from_addr)[:200]
    report["sender_domain"] = sender_domain
    report["headers"] = {
        "from": parsed.get("from_addresses") or [],
        "reply_to": parsed.get("reply_to") or [],
        "return_path": parsed.get("return_path"),
        "message_id": parsed.get("message_id"),
        "precedence": parsed.get("precedence"),
        "x_mailer": parsed.get("x_mailer"),
        "received_hops": parsed.get("received_count"),
        "stats": parsed.get("stats"),
    }

    # ── Detectors (sync, isolated) ───────────────────────────────────────
    header_res = analyze_headers(parsed)
    auth_res = evaluate_authentication(parsed, from_domain=sender_domain, do_dns=do_dns)
    bec_res = analyze_bec(parsed, header_result=header_res)
    url_res = extract_and_classify(parsed, from_domain=sender_domain)
    att_res = analyze_attachments(parsed.get("attachments") or [])

    # ── M39 — bounded attachment content inspection (static only) ────────
    content_res: dict = {}
    att_url_hosts: list[str] = []
    if not do_attachment_content:
        content_res = {"detector_id": "email_attachment_content",
                       "detector_version": "1.0.0", "status": "disabled",
                       "reason": "disabled_by_caller",
                       "signals": [], "attachments": [], "metrics": {},
                       "limitations": ["Attachment content inspection disabled "
                                       "for this request."]}
    if do_attachment_content:
        try:
            content_res = attachment_content.inspect_attachment_content(
                data, parsed, investigation_id=investigation_id,
                sender_domain=sender_domain,
                body_urls=parsed.get("body_urls_raw") or [],
                do_ocr=do_attachment_ocr)
        except Exception:
            content_res = {"detector_id": "email_attachment_content",
                           "status": "failed", "signals": [],
                           "attachments": [], "metrics": {},
                           "limitations": ["Content inspection failed safely."]}
        # Merge content signals into the attachment-risk category (fusion
        # caps this category — content findings cannot inflate risk alone).
        seen_sig = {(s.get("id"), json.dumps(s.get("evidence") or {}, sort_keys=True, default=str)[:200])
                    for s in att_res.get("signals") or []}
        for s in content_res.get("signals") or []:
            key = (s.get("id"), json.dumps(s.get("evidence") or {}, sort_keys=True, default=str)[:200])
            if key not in seen_sig and len(att_res.get("signals") or []) < 40:
                att_res.setdefault("signals", []).append(s)
                seen_sig.add(key)
        # Collect hosts of attachment-extracted URLs for graph correlation.
        host_seen = set()
        for entry in content_res.get("attachments") or []:
            for u in entry.get("urls") or []:
                h = attachment_content._host_of(u)
                if h and h not in host_seen:
                    host_seen.add(h)
                    att_url_hosts.append(h)
    report["attachment_content"] = content_res

    report["header_forensics"] = header_res
    report["authentication"] = auth_res
    report["bec"] = bec_res
    report["urls"] = {k: v for k, v in url_res.items() if k != "urls"}
    report["urls"]["url_entries"] = url_res.get("urls") or []
    report["attachments"] = att_res

    # ── Async correlation (graph) ────────────────────────────────────────
    corr_hosts = _url_hosts(url_res)
    for h in att_url_hosts:
        if h not in corr_hosts:
            corr_hosts.append(h)
    corr_res = await correlate_email(sender_domain, corr_hosts[:8])
    report["correlation"] = corr_res

    # ── Fusion + report ──────────────────────────────────────────────────
    report["fusion"] = fuse_email_risk(
        auth=auth_res, headers=header_res, bec=bec_res,
        urls=url_res, attachments=att_res, correlation=corr_res)
    report["narrative"] = _narrative(report)
    report["elapsed_ms"] = round((time.time() - started) * 1000, 2)
    return report


async def record_email_evidence(report: dict) -> list[dict]:
    """Persist a compact evidence summary via the intelligence module.

    Stores only the fused assessment + factor list — never bodies, headers
    beyond sender/subject, or attachment contents.
    """
    try:
        from intelligence_module.evidence import record_evidence
    except Exception:
        return []
    records = []
    scan_id = report.get("investigation_id", "unknown")
    fusion = report.get("fusion") or {}
    try:
        rec = await record_evidence(
            scan_id=scan_id, source="email_api", engine="email_module",
            evidence_type="email_assessment",
            finding={
                "risk_level": fusion.get("risk_level"),
                "risk_index": fusion.get("risk_index"),
                "confidence": fusion.get("confidence"),
                "sender_domain": report.get("sender_domain"),
                "subject": (report.get("subject") or "")[:200],
                "factor_count": len(fusion.get("factors") or []),
                "urls_found": (report.get("urls") or {}).get("metrics", {}).get("unique_url_count"),
                "attachments": (report.get("attachments") or {}).get("metrics", {}).get("attachment_count"),
                "attachment_content": {
                    "inspected": (report.get("attachment_content") or {}).get("metrics", {}).get("inspected"),
                    "attachment_urls": (report.get("attachment_content") or {}).get("metrics", {}).get("unique_attachment_urls"),
                    "qr_payloads": (report.get("attachment_content") or {}).get("metrics", {}).get("qr_payloads"),
                },
            },
            confidence=fusion.get("confidence"),
            provenance={"origin": "email_intake", "module_version": "1.0.0"},
        )
        records.append(rec)
        for f in (fusion.get("factors") or [])[:10]:
            rec = await record_evidence(
                scan_id=scan_id, source="email_api", engine="email_module",
                evidence_type="email_factor",
                finding={"signal": f.get("signal"), "severity": f.get("severity"),
                         "detail": f.get("detail"), "category": f.get("category")},
                confidence=fusion.get("confidence"),
                provenance={"origin": "email_intake", "detector": f.get("source")},
            )
            records.append(rec)
    except Exception:
        pass
    return records
