"""
M29 — Email risk fusion.

Combines the email-module detectors into one evidence-weighted assessment.
This is a HEURISTIC INDEX, not a calibrated probability — weights are
documented, capped per category to prevent correlated-signal inflation,
and authentication failures alone can never reach ``phishing``.
"""

from typing import Any, Optional

# Category weights (sum capped at 1.0). Each category contributes at most its
# cap regardless of how many correlated signals it contains.
CATEGORY_WEIGHTS = {
    "authentication": 0.30,   # SPF/DKIM/DMARC fails + misalignment
    "header_integrity": 0.25, # reply-to/return-path/display-name spoofing
    "content_bec": 0.20,       # BEC vocabulary clusters
    "url_risk": 0.15,          # extracted URL risk signals
    "attachment_risk": 0.10,   # attachment metadata risk
}

_SEV_WEIGHT = {"info": 0.0, "low": 0.15, "medium": 0.4, "high": 0.7, "critical": 1.0}


def _category_score(result: Optional[dict]) -> tuple[float, list[dict]]:
    """Best (max) signal severity per detector result → 0..1 category score."""
    if not result:
        return 0.0, []
    best = 0.0
    factors = []
    for s in result.get("signals") or []:
        sev = s.get("severity", "info")
        w = _SEV_WEIGHT.get(sev, 0.0)
        if w > best:
            best = w
        if w >= 0.4:
            factors.append({"signal": s.get("id"), "severity": sev,
                            "detail": s.get("detail"), "source": result.get("detector_id")})
    return best, factors[:10]


def fuse_email_risk(
    auth: Optional[dict] = None,
    headers: Optional[dict] = None,
    bec: Optional[dict] = None,
    urls: Optional[dict] = None,
    attachments: Optional[dict] = None,
    correlation: Optional[dict] = None,
) -> dict[str, Any]:
    """Produce the fused email assessment."""
    scores: dict[str, float] = {}
    factors: list[dict] = []

    for key, res in (("authentication", auth), ("header_integrity", headers),
                     ("content_bec", bec), ("url_risk", urls),
                     ("attachment_risk", attachments)):
        cat_score, cat_factors = _category_score(res)
        scores[key] = round(cat_score * CATEGORY_WEIGHTS[key], 4)
        for f in cat_factors:
            f["category"] = key
        factors.extend(cat_factors)

    # Graph linkage contributes a small additive bump (association evidence).
    graph_score = 0.0
    if correlation and correlation.get("metrics", {}).get("hosts_with_linkage"):
        graph_score = 0.05 * min(correlation["metrics"]["hosts_with_linkage"], 3)
        factors.append({"signal": "threat_graph_linkage", "severity": "low",
                        "detail": "Sender/URL hosts have prior threat-graph observations.",
                        "source": "email_campaign_correlation", "category": "correlation"})

    risk_index = min(1.0, sum(scores.values()) + graph_score)

    # ── Verdict rules (documented, conservative) ────────────────────────
    # Authentication failures alone cap at "suspicious".
    auth_failed = any(
        (auth or {}).get("methods", {}).get(m, {}).get("state") == "fail"
        for m in ("spf", "dkim", "dmarc"))
    auth_misaligned = any(
        (auth or {}).get("metrics", {}).get(f"{m}_aligned") is False
        for m in ("spf", "dkim"))
    high_factors = [f for f in factors if f.get("severity") in ("high", "critical")]
    medium_factors = [f for f in factors if f.get("severity") == "medium"]
    # Corroboration must come from OUTSIDE the authentication category —
    # auth-failure signals alone never corroborate themselves.
    corroborating = [f for f in factors if f.get("category") != "authentication"]
    corr_high = [f for f in corroborating if f.get("severity") in ("high", "critical")]
    corr_medium = [f for f in corroborating if f.get("severity") == "medium"]

    if auth_failed and not high_factors and not medium_factors:
        # Auth failure with zero corroborating content/header evidence.
        risk_level = "suspicious"
        verdict_note = ("Authentication failure detected but no corroborating "
                        "content, header or URL evidence — treated as suspicious, "
                        "not phishing (forwarding/misconfiguration possible).")
    elif high_factors or corr_high or risk_index >= 0.55 or \
            ((auth_failed or auth_misaligned) and corr_medium and risk_index >= 0.45):
        risk_level = "phishing"
        verdict_note = "Multiple independent evidence categories corroborate phishing/BEC indicators."
    elif medium_factors or risk_index >= 0.30 or auth_failed or auth_misaligned:
        risk_level = "suspicious"
        verdict_note = "Some phishing indicators present; evidence is incomplete or weakly corroborated."
    elif factors:
        risk_level = "suspicious"
        verdict_note = "Weak indicators only — review recommended."
    else:
        risk_level = "safe"
        verdict_note = "No significant phishing indicators in available evidence."

    # Confidence is qualitative coverage, not a probability.
    coverage = sum(1 for r in (auth, headers, bec, urls, attachments)
                   if r and r.get("status") == "completed")
    confidence = ("high" if coverage >= 5 else
                  "medium" if coverage >= 3 else
                  "low" if coverage >= 1 else "none")

    return {
        "risk_level": risk_level,
        "risk_index": round(risk_index, 4),
        "risk_index_kind": "heuristic_evidence_index_not_probability",
        "confidence": confidence,
        "verdict_note": verdict_note,
        "category_scores": scores,
        "factors": factors,
        "auth_failure_uncorroborated": auth_failed and not (corr_high or corr_medium),
    }
