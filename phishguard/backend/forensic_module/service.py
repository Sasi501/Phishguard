"""
AI-Powered Phishing Forensics (Phase II Module 5).

Assembles a structured incident report for an analyst: subject identity,
redirect timeline, per-engine findings, credential-guardian evidence,
campaign linkage, behaviour changes, predictive assessment, and a
rule-based narrative summary. Reports are evidence bundles — every claim is
tied to a concrete signal collected during analysis; nothing is inferred
beyond the recorded evidence.

Narrative generation is deterministic templating (no LLM dependency), so the
report is reproducible and auditable. An optional LLM polish step may be
added later behind the same contract.
"""

import time
import uuid
from typing import Any, Optional

from phase2_store import find_one, insert_doc

REPORTS_COLLECTION = "forensic_reports"

_SEVERITY_ORDER = {"critical": 3, "high": 2, "medium": 1, "low": 0, "none": -1}


def _risk_factors(ctx: dict[str, Any],
                  campaign: Optional[dict] = None,
                  behavior: Optional[dict] = None,
                  prediction: Optional[dict] = None) -> list[dict[str, Any]]:
    """Aggregate findings from every Phase II module into one factor list."""
    factors: list[dict[str, Any]] = []

    meta = ctx.get("metadata") or {}
    if meta.get("age_days") is not None and meta["age_days"] < 30:
        factors.append({"signal": "very_new_domain", "severity": "high",
                        "detail": f"Domain is {meta['age_days']} days old.", "source": "domain_intelligence"})
    if meta.get("ssl_valid") is False:
        factors.append({"signal": "invalid_ssl", "severity": "medium",
                        "detail": "No valid SSL certificate observed.", "source": "domain_intelligence"})

    ti = ctx.get("ti_details") or {}
    if int(ti.get("ti_hits") or 0) > 0:
        factors.append({"signal": "threat_intel_match", "severity": "critical",
                        "detail": f"Matched {ti.get('ti_hits')} threat-feed hit(s): {', '.join(ti.get('ti_sources') or [])}.",
                        "source": "threat_intelligence"})

    ra = ctx.get("redirect_analysis") or {}
    if ra.get("suspicious_redirects"):
        factors.append({"signal": "suspicious_redirects", "severity": "medium",
                        "detail": "Redirect chain flagged suspicious.", "source": "redirect_analysis"})
    if ra.get("resolution_state") == "blocked":
        factors.append({"signal": "blocked_destination", "severity": "medium",
                        "detail": "A redirect destination was blocked by SSRF protection.",
                        "source": "redirect_analysis"})

    guardian = ctx.get("guardian") or {}
    gr = guardian.get("overall_risk_score")
    if isinstance(gr, (int, float)) and gr >= 0.5:
        factors.append({"signal": "credential_submission_risk", "severity": "high",
                        "detail": f"Credential forms assessed at risk {gr:.2f}.",
                        "source": "credential_guardian"})
    elif guardian.get("credential_forms"):
        factors.append({"signal": "credential_forms", "severity": "low",
                        "detail": "Credential-collection forms detected.", "source": "credential_guardian"})

    if campaign:
        for m in (campaign.get("matches") or [])[:3]:
            factors.append({"signal": "campaign_link", "severity": "medium",
                            "detail": f"Possible campaign link to {m.get('domain')} (score {m.get('score')}, {m.get('confidence')} confidence).",
                            "source": "campaign_dna"})

    if behavior and behavior.get("diff", {}).get("changed"):
        diff = behavior["diff"]
        factors.append({"signal": "behaviour_change", "severity": diff.get("severity", "low"),
                        "detail": f"Site changed since last observation ({diff.get('severity')}): "
                                  f"{len(diff.get('changes') or [])} change(s).",
                        "source": "behaviour_change"})

    if prediction:
        pred = prediction.get("prediction") or {}
        if pred.get("risk_level") in ("high", "moderate"):
            factors.append({"signal": "predictive_risk", "severity": "medium" if pred["risk_level"] == "moderate" else "high",
                            "detail": f"Predictive model estimates {pred['risk_level']} emerging risk (score {pred.get('score')}). This is a prediction, not confirmed intelligence.",
                            "source": "predictive_intelligence"})

    # M28 — advanced detection: only high/critical evidence signals become
    # risk factors; lower severities remain visible in sections only.
    adv = ctx.get("advanced_detection") or {}
    adv_factors = 0
    for det_id, det in (adv.get("detectors") or {}).items():
        for sig in (det.get("signals") or []):
            sev = sig.get("severity")
            if sev in ("high", "critical") and adv_factors < 8:
                factors.append({
                    "signal": f"advanced_{sig.get('id', 'signal')}",
                    "severity": sev,
                    "detail": f"[{det_id}] {sig.get('detail', '')}",
                    "source": f"advanced_detection:{det_id}",
                })
                adv_factors += 1

    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    return sorted(factors, key=lambda f: order.get(f.get("severity"), 4))


def _build_narrative(subject: dict, factors: list[dict],
                     campaign: Optional[dict], behavior: Optional[dict],
                     prediction: Optional[dict]) -> str:
    """Deterministic analyst-facing narrative (3-6 sentences)."""
    parts = []
    n_crit = sum(1 for f in factors if f.get("severity") == "critical")
    n_high = sum(1 for f in factors if f.get("severity") == "high")

    if n_crit:
        parts.append(
            f"Analysis of {subject['url']} found {n_crit} critical finding(s), including confirmed "
            "threat-intelligence matches or newly introduced credential-collection behaviour."
        )
    elif n_high:
        parts.append(
            f"Analysis of {subject['url']} found {n_high} high-severity finding(s) warranting analyst review."
        )
    elif factors:
        parts.append(
            f"Analysis of {subject['url']} found {len(factors)} lower-severity indicator(s); "
            "no critical or high-severity evidence was recorded."
        )
    else:
        parts.append(
            f"Analysis of {subject['url']} recorded no significant phishing indicators in the available evidence."
        )

    if campaign and campaign.get("matches"):
        top = campaign["matches"][0]
        dims = (top.get("dimension_groups") or top.get("matched_dimensions")
                or top.get("dimensions_matched") or "unknown")
        n_dims = len(dims) if isinstance(dims, list) else dims
        parts.append(
            f"Campaign DNA analysis found a possible link to {top.get('domain')} "
            f"({n_dims} shared dimensions); this is association evidence, not confirmed attribution."
        )
    if behavior and behavior.get("diff", {}).get("changed"):
        parts.append(
            f"The site changed since its previous observation (severity: "
            f"{behavior['diff'].get('severity')})."
        )
    if prediction:
        pred = prediction.get("prediction") or {}
        parts.append(
            f"Predictive intelligence estimates {pred.get('risk_level', 'unknown')} emerging risk; "
            "this is a model prediction and not confirmed threat intelligence."
        )
    parts.append(
        "All findings are derived from recorded engine evidence; raw page content and "
        "credential values were not retained."
    )
    return " ".join(parts)


def generate_report(ctx: dict[str, Any],
                    campaign: Optional[dict] = None,
                    behavior: Optional[dict] = None,
                    prediction: Optional[dict] = None,
                    ensemble: Optional[dict] = None) -> dict[str, Any]:
    """Build the structured forensic report. Pure function — no persistence."""
    subject = {
        "url": ctx.get("url"),
        "final_url": ctx.get("final_url"),
        "registrable_domain": ctx.get("registrable_domain"),
        "hostname": ctx.get("hostname"),
    }

    # Timeline: redirect hops + analysis timestamp
    timeline = []
    ra = ctx.get("redirect_analysis") or {}
    for i, hop in enumerate(ra.get("redirect_chain") or []):
        timeline.append({
            "step": i + 1,
            "url": hop.get("url") if isinstance(hop, dict) else hop,
            "status_code": hop.get("status_code") if isinstance(hop, dict) else None,
            "note": hop.get("note") if isinstance(hop, dict) else None,
        })
    timeline.append({
        "step": len(timeline) + 1,
        "event": "analysis_completed",
        "observed_at": time.time(),
    })

    factors = _risk_factors(ctx, campaign, behavior, prediction)
    overall = "clean"
    if any(f.get("severity") == "critical" for f in factors):
        overall = "critical"
    elif any(f.get("severity") == "high" for f in factors):
        overall = "high"
    elif factors:
        overall = "suspicious"

    sections = {
        "domain_intelligence": {
            "domain_score": ctx.get("domain_score"),
            "signals": ctx.get("domain_signals") or [],
            "metadata": {
                k: (ctx.get("metadata") or {}).get(k)
                for k in ("age_days", "ssl_valid", "ssl_issuer", "resolved_ips",
                          "mx_records", "rdns")
            },
        },
        "threat_intelligence": ctx.get("ti_details") or {},
        "credential_guardian": _guardian_summary(ctx.get("guardian")),
        "campaign_dna": {
            "campaign_id": (campaign or {}).get("campaign_id"),
            "matches": (campaign or {}).get("matches") or [],
        },
        "behaviour_change": (behavior or {}).get("diff") if behavior else None,
        "predictive_intelligence": (prediction or {}).get("prediction") if prediction else None,
        # M28 — additive: per-detector advanced evidence summary (signals live
        # in advanced_detection.detectors; section carries counts + top signals).
        "advanced_detection": _advanced_summary(ctx.get("advanced_detection")),
        "ensemble": {
            "ensemble_score_percent": (ensemble or {}).get("ensemble_score_percent"),
            "ensemble_risk_level": (ensemble or {}).get("ensemble_risk_level"),
            "fusion_method": (ensemble or {}).get("fusion_method"),
            "xai_summary": (ensemble or {}).get("xai_summary"),
        } if ensemble else None,
    }

    return {
        "report_id": f"fr-{uuid.uuid4().hex[:12]}",
        "generated_at": time.time(),
        "subject": subject,
        "overall_assessment": overall,
        "risk_factors": factors,
        "timeline": timeline,
        "sections": sections,
        "narrative": _build_narrative(subject, factors, campaign, behavior, prediction),
        "evidence_note": "Structured evidence only; raw HTML and credential values are never stored.",
    }


def _advanced_summary(adv: Optional[dict]) -> Optional[dict]:
    """Compact, persistence-safe summary of M28 advanced detection evidence."""
    if adv is None:
        return None
    detectors = adv.get("detectors") or {}
    per_detector = {}
    top_signals = []
    for det_id, det in detectors.items():
        sigs = det.get("signals") or []
        per_detector[det_id] = {
            "status": det.get("status"),
            "signal_count": len(sigs),
            "high_severity": sum(1 for s in sigs if s.get("severity") in ("high", "critical")),
        }
        for s in sigs:
            if s.get("severity") in ("high", "critical") and len(top_signals) < 10:
                top_signals.append({
                    "detector": det_id, "id": s.get("id"),
                    "severity": s.get("severity"), "detail": s.get("detail"),
                })
    return {
        "status": adv.get("status"),
        "module_version": adv.get("module_version"),
        "overall": adv.get("overall"),
        "detectors": per_detector,
        "top_signals": top_signals,
    }


def _guardian_summary(guardian: Optional[dict]) -> Optional[dict]:
    if not guardian:
        return None
    return {
        "analysis_status": guardian.get("analysis_status"),
        "status_reason": guardian.get("status_reason"),
        "overall_risk_score": guardian.get("overall_risk_score"),
        "overall_confidence": guardian.get("overall_confidence"),
        "total_forms": guardian.get("total_forms"),
        "credential_forms": guardian.get("credential_forms"),
        "form_count": len(guardian.get("form_assessments") or []),
    }


async def store_report(report: dict[str, Any]) -> str:
    doc = dict(report)
    doc["_id"] = doc.get("report_id") or doc.get("_id")
    await insert_doc(REPORTS_COLLECTION, doc)
    return report.get("report_id")


async def get_report(report_id: str) -> Optional[dict]:
    """Retrieve a stored forensic report by id (None when absent)."""
    return await find_one(REPORTS_COLLECTION, {"_id": report_id})
