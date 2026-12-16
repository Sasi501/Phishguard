"""M30 — Document risk fusion.

Deterministic evidence-index fusion over detector signals. Severities map
to bounded contributions; the index is a heuristic score (0..1), not a
calibrated probability. Verdict rules are conservative: single low/medium
signals cap at ``suspicious``; ``phishing`` requires high-severity active
content or multiple corroborating categories.
"""

from typing import Any, Optional

_SEV_WEIGHT = {"critical": 0.34, "high": 0.22, "medium": 0.12,
               "suspicious": 0.12, "low": 0.04, "info": 0.0}

_CATEGORY_OF = {
    "pdf_": "pdf", "docx_": "office", "xlsx_": "office",
    "html_": "html", "qr_": "qr", "ocr_": "image", "image_": "image",
}


def _category(signal_id: str) -> str:
    for prefix, cat in _CATEGORY_OF.items():
        if signal_id.startswith(prefix):
            return cat
    return "entity"


def fuse_document_risk(detectors: dict[str, Optional[dict]],
                       entity_result: Optional[dict] = None) -> dict[str, Any]:
    factors: list[dict] = []
    category_scores: dict[str, float] = {}

    for det_name, res in detectors.items():
        if not res:
            continue
        for s in (res.get("signals") or [])[:40]:
            sev = s.get("severity", "info")
            sid = s.get("id", "unknown")
            cat = _category(sid)
            w = _SEV_WEIGHT.get(sev, 0.0)
            category_scores[cat] = round(category_scores.get(cat, 0.0) + w, 4)
            factors.append({
                "signal": sid, "severity": sev,
                "detail": (s.get("detail") or "")[:300],
                "category": cat,
                "detector": det_name,
            })

    # Entity correlation contributes its classified-URL signal count.
    risky_urls = 0
    if entity_result:
        for s in (entity_result.get("signals") or [])[:40]:
            sev = s.get("severity", "info")
            sid = s.get("id", "unknown")
            w = _SEV_WEIGHT.get(sev, 0.0)
            category_scores["entity"] = round(
                category_scores.get("entity", 0.0) + w * 0.5, 4)  # dampened
            factors.append({
                "signal": sid, "severity": sev,
                "detail": (s.get("detail") or "")[:300],
                "category": "entity", "detector": "entity_correlation",
            })
        risky_urls = (entity_result.get("metrics") or {}).get("risky_url_count", 0)

    # Deduplicate near-identical factors.
    seen = set()
    deduped = []
    for f in factors:
        key = (f["signal"], f["detail"][:80])
        if key not in seen:
            seen.add(key)
            deduped.append(f)
    factors = deduped[:60]

    risk_index = min(1.0, sum(_SEV_WEIGHT.get(f["severity"], 0.0)
                              for f in factors))

    high = [f for f in factors if f["severity"] in ("high", "critical")]
    medium = [f for f in factors if f["severity"] == "medium"]
    low = [f for f in factors if f["severity"] in ("low", "info")]

    # Detector-status awareness: when every content detector failed or was
    # unavailable, zero signals means "could not assess" — not "clean".
    statuses = [(res or {}).get("status") for res in detectors.values()]
    assessable = {"completed", "completed_empty"}
    no_assessable = (
        bool(statuses)
        and not any(s in assessable for s in statuses)
        and any(s in ("failed", "error", "unavailable") for s in statuses)
    )

    if any(f["signal"].startswith(("pdf_javascript", "pdf_launch",
                                   "docx_vba", "xlsx_vba", "qr_dangerous"))
           for f in high):
        risk_level = "phishing" if len(high) >= 1 and (
            len(medium) + len(high) >= 2 or risky_urls > 0) else "suspicious"
    elif len(high) >= 2 or (high and medium) or risky_urls >= 2:
        risk_level = "suspicious"
    elif high or medium or risky_urls:
        risk_level = "inconclusive"
    elif not factors and no_assessable:
        risk_level = "inconclusive"
    elif low:
        risk_level = "clean"
    else:
        risk_level = "clean"

    confidence = ("high" if len(factors) >= 3 else
                  "medium" if factors else "low")

    return {
        "risk_level": risk_level,
        "risk_index": round(risk_index, 4),
        "confidence": confidence,
        "inconclusive_reason": (
            "no detector completed analysis" if no_assessable else None
        ),
        "category_scores": category_scores,
        "factors": factors,
        "verdict_note": (
            "Heuristic evidence index over static document analysis; "
            "not a calibrated probability and not a verdict on intent."
        ),
    }
