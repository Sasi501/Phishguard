"""M35 acceptance — end-to-end demonstrations A-E.

Runs real modality pipelines against fixtures/generated inputs, then the
investigation + SOC layers, on the in-memory phase2 store (no Mongo).
Prints a JSON evidence bundle to stdout.

Run from backend/:  ../venv_win/Scripts/python.exe ../reports/m35_acceptance/e2e_demo.py
"""
import asyncio
import json
import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[2] / "backend"
sys.path.insert(0, str(BACKEND))

import phase2_store  # noqa: E402


def _ctx(user="demo-analyst", org="org-demo", role="analyst"):
    return {"username": user, "org_id": org, "org_role": role,
            "soc_role": "analyst", "role": "analyst"}


async def demo_a_email_to_incident():
    """A. Email phishing -> investigation -> SOC incident -> forensic report."""
    from email_module.service import analyze_email
    from investigation_module import service as inv
    from soc_module import service as soc

    eml = (BACKEND / "tests/fixtures/email/bec_invoice.eml").read_bytes()
    report = await analyze_email(eml, filename="bec_invoice.eml", do_dns=False)
    rec = await inv.record_investigation(
        _ctx(), "email", report,
        target=report.get("subject") or "bec_invoice.eml",
        filename="bec_invoice.eml", client="web")
    inv_id = rec["investigation"]["investigation_id"]

    link = await inv.link_incident(_ctx(), inv_id,
                                   title="BEC invoice fraud campaign")
    inc_id = link.get("incident_id") or link.get("soc_incident_id")
    # Drive lifecycle: open -> triaged -> investigating -> contained -> closed
    actor = _ctx(user="demo-analyst", role="analyst")
    for st in ("triaged", "investigating", "contained", "closed"):
        await soc.transition(actor, inc_id, st, reason="demo flow")
    rep = await soc.generate_report(actor, inc_id)
    audit = await soc.audit_trail(actor, inc_id)
    return {
        "email_subject": report.get("subject"),
        "email_risk": (report.get("fusion") or {}).get("risk_level"),
        "spf": (report.get("authentication") or {}).get("spf"),
        "investigation_id": inv_id,
        "soc_incident_id": inc_id,
        "report_id": rep.get("report", {}).get("report_id") or rep.get("report_id"),
        "audit_events": audit.get("count"),
        "final_state": "closed",
    }


async def demo_b_qr_to_campaign():
    """B. QR phishing payload -> document pipeline -> investigation -> incident."""
    import io
    import qrcode
    from document_module.service import analyze_document
    from investigation_module import service as inv

    qr = qrcode.make("https://login-verify.example.com/auth")
    buf = io.BytesIO()
    qr.save(buf, format="PNG")
    report = await analyze_document(buf.getvalue(), filename="qr.png",
                                    do_ocr=False)
    qr_info = ((report.get("detectors") or {}).get("image", {})
               .get("qr") or {})
    rec = await inv.record_investigation(
        _ctx(), "qr", report, filename="qr.png", client="android")
    d = rec["investigation"]
    link = await inv.link_incident(_ctx(), d["investigation_id"],
                                   title="QR phishing -> credential harvest")
    return {
        "detected_format": report.get("detected_format"),
        "qr_status": qr_info.get("status"),
        "qr_payloads": len(qr_info.get("payloads") or qr_info.get("urls") or []),
        "urls_found": len((report.get("entities") or {}).get("urls") or []),
        "investigation_id": d["investigation_id"],
        "risk": d.get("risk"),
        "soc_incident_id": link.get("incident_id") or link.get("soc_incident_id"),
    }


async def demo_c_document_to_evidence():
    """C. Document attachment -> analysis -> persisted threat evidence."""
    import fitz
    from document_module.service import analyze_document, record_document_evidence
    from investigation_module import service as inv
    from soc_module import service as soc

    doc = fitz.open()
    page = doc.new_page()
    page.insert_text((72, 72),
                     "Invoice INV-2026-991. Pay at https://billing-secure.example.com/pay")
    pdf_bytes = doc.tobytes()
    doc.close()

    report = await analyze_document(pdf_bytes, filename="invoice.pdf",
                                    do_ocr=False)
    ev_ids = await record_document_evidence(report)
    rec = await inv.record_investigation(
        _ctx(), "document", report, filename="invoice.pdf", client="web")
    inv_id = rec["investigation"]["investigation_id"]
    link = await inv.link_incident(_ctx(), inv_id, title="Malicious PDF invoice")
    inc_id = link.get("incident_id") or link.get("soc_incident_id")
    if ev_ids:
        await soc.add_evidence(_ctx(), inc_id,
                               evidence_id=ev_ids[0].get("_id"),
                               note="document analysis evidence")
    return {
        "detected_format": report.get("detected_format"),
        "pages": (report.get("extraction") or {}).get("metrics", {}).get("pages"),
        "evidence_ids": ev_ids,
        "investigation_id": inv_id,
        "soc_incident_id": inc_id,
    }


async def demo_d_behaviour_to_alert():
    """D. Website behaviour change -> diff severity -> recorded snapshot history."""
    from behavior_module.service import record_snapshot, get_history

    base = {
        "url": "https://secure-login-example.com/auth",
        "final_url": "https://secure-login-example.com/auth",
        "registrable_domain": "secure-login-example.com",
        "hostname": "secure-login-example.com",
        "domain_result": {},
        "redirect_analysis": {"redirect_chain": [],
                              "resolution_state": "completed",
                              "final_url": "https://secure-login-example.com/auth",
                              "num_redirects": 0},
        "metadata": {"age_days": 400, "ssl_valid": True,
                     "ssl_issuer": "Example CA",
                     "resolved_ips": ["93.184.216.34"],
                     "mx_records": ["mx.example.com"], "rdns": "mx.example.com"},
        "ti_details": {"ti_hits": 0, "ti_sources": []},
        "domain_score": 0.05, "domain_signals": [],
        "guardian": {"analysis_status": "completed", "overall_risk_score": 0.1,
                     "overall_confidence": 0.8, "credential_forms": 0,
                     "total_forms": 0, "form_assessments": [], "forms": []},
        "html_hash": "baseline-hash", "html_size": 4096, "errors": [],
    }
    r1 = await record_snapshot(dict(base))
    changed = dict(base)
    changed["html_hash"] = "tampered-hash-2"
    g = dict(base["guardian"])
    g.update({
        "credential_forms": 1, "total_forms": 1,
        "form_assessments": [{
            "has_credentials": True,
            "field_evidence": {"has_credentials": True,
                               "credential_fields": {"password": [{}],
                                                     "email": [{}]}},
            "url_evidence": {"origin_comparison": {
                "action_hostname": "collect.evil.net"}},
        }],
    })
    changed["guardian"] = g
    r2 = await record_snapshot(changed)
    hist = await get_history("secure-login-example.com")
    return {
        "first_observation": r1["is_first_observation"],
        "diff_changed": r2["diff"]["changed"],
        "diff_severity": r2["diff"]["severity"],
        "diff_changes": [c.get("type") for c in r2["diff"]["changes"]][:5],
        "history_depth": len(hist),
        "note": "severity>=medium feeds the predictive 'behaviour_change' "
                "factor and SOC alerting path",
    }


async def demo_e_cross_client_shared_investigation():
    """E. Chrome/Android/Web submissions share one org-scoped investigation list."""
    from investigation_module import service as inv

    result = {"ensemble_score_percent": 55.0, "ensemble_risk_level": "suspicious",
              "reasons": ["shortened url"], "analysis_status": "completed"}
    ids = {}
    for client, user in (("chrome-extension", "ext-user"),
                         ("android", "android-user"),
                         ("web", "web-user")):
        rec = await inv.record_investigation(
            _ctx(user=user), "url", result,
            target="https://shared-campaign.example/phish",
            client=client)
        ids[client] = rec["investigation"]["investigation_id"]
    listing = await inv.list_investigations(_ctx(), limit=50)
    targets = [i.get("target") for i in listing.get("investigations", [])]
    return {
        "investigation_ids": ids,
        "distinct_ids": len(set(ids.values())),
        "org_list_count": listing.get("count"),
        "shared_target_visible_to_all":
            targets.count("https://shared-campaign.example/phish"),
        "clients": sorted(ids.keys()),
    }


async def main():
    phase2_store.reset_memory()
    import db
    db.get_db = lambda: None  # force memory backend
    out = {}
    for name, fn in (("A_email_to_incident", demo_a_email_to_incident),
                     ("B_qr_to_campaign", demo_b_qr_to_campaign),
                     ("C_document_to_evidence", demo_c_document_to_evidence),
                     ("D_behaviour_to_alert", demo_d_behaviour_to_alert),
                     ("E_cross_client_shared", demo_e_cross_client_shared_investigation)):
        try:
            out[name] = await fn()
        except Exception as e:
            out[name] = {"ERROR": f"{type(e).__name__}: {e}"}
    print(json.dumps(out, indent=2, default=str))


if __name__ == "__main__":
    asyncio.run(main())
