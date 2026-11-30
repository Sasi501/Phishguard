"""
Central Risk Calibration (M19, Module 1).

Pure normalization layer over the existing ensemble fusion output. It does
NOT rescore, reweight, or alter any engine — it translates the fusion result
into the project's canonical risk bands and exposes per-engine contributions,
missing-engine state, and an honest statement about what the number means.

Canonical bands (deterministic mapping of the existing 0–1 fusion score):

    >= 0.85  CRITICAL
    >= 0.70  HIGH        (matches existing 'phishing' threshold)
    >= 0.35  MEDIUM      (matches existing 'suspicious' threshold)
    >= 0.15  LOW
    else     SAFE

``calibrated_probability`` is always ``None`` today: no calibration artifact
(platt/isotonic regression evaluated on held-out data) exists, so reporting
a probability would be an unsupported claim. ``score_kind`` distinguishes
model output from heuristic weighting.
"""

from typing import Any, Optional

# Documented band boundaries — view-layer mapping only, not new thresholds
# for detection. Detection thresholds live in fusion_engine.
BAND_BOUNDARIES = [
    (0.85, "CRITICAL"),
    (0.70, "HIGH"),
    (0.35, "MEDIUM"),
    (0.15, "LOW"),
    (0.00, "SAFE"),
]

# Known correlated-signal groups: engines that share input features can
# double-count evidence. Documented, not corrected — weights unchanged.
CORRELATED_GROUPS = {
    "url_text_lexical": ["url_ml", "nlp"],
}


def band_for_score(score: Optional[float]) -> str:
    if score is None:
        return "UNKNOWN"
    for boundary, band in BAND_BOUNDARIES:
        if score >= boundary:
            return band
    return "SAFE"


# engine_status / individual_scores keys → FUSION_WEIGHTS keys.
ENGINE_TO_WEIGHT_KEY = {
    "url_ml": "ml",
    "nlp": "nlp",
    "vision": "vision",
    "domain_intelligence": "domain",
    "ml": "ml",
    "domain": "domain",
}


def _engine_weight(engine_key: str) -> Optional[float]:
    try:
        from ensemble_module.fusion_engine import FUSION_WEIGHTS
        return FUSION_WEIGHTS.get(ENGINE_TO_WEIGHT_KEY.get(engine_key, engine_key))
    except Exception:
        return None


def calibrate_ensemble(ensemble_result: Optional[dict],
                       extra_signals: Optional[dict] = None) -> dict[str, Any]:
    """Build the central calibration view from a fusion-engine result.

    ``ensemble_result`` is the dict returned by ``calculate_ensemble_score``
    (or a stored copy of an ``/api/analyze-ensemble/`` response).
    ``extra_signals`` optionally carries non-fusion contributions
    (e.g. credential guardian, discovery) for transparency — they are listed,
    never folded into the fused score.
    """
    if not isinstance(ensemble_result, dict):
        return {"band": "UNKNOWN", "score_kind": "unavailable",
                "reason": "No ensemble result supplied."}

    score_pct = ensemble_result.get("ensemble_score_percent")
    score = (score_pct / 100.0) if isinstance(score_pct, (int, float)) else None
    fusion_method = ensemble_result.get("fusion_method") or "unavailable"
    risk_level = ensemble_result.get("ensemble_risk_level") or "unavailable"
    analysis_status = ensemble_result.get("analysis_status") or "unknown"

    if fusion_method == "meta_learner":
        score_kind = "meta_learner_model"
    elif fusion_method == "weighted_available_engines":
        score_kind = "weighted_heuristic"
    else:
        score_kind = "unavailable"

    engine_status = ensemble_result.get("engine_status") or {}
    individual = ensemble_result.get("individual_scores_percent") or {}

    # Reconstruct per-engine weighted contributions over the active set —
    # mirrors fusion's renormalisation so displayed shares sum to ~1.
    weights = {k: _engine_weight(k) for k in individual}
    active_weight = sum(w for w in weights.values() if w) or 0.0
    contributions = []
    for key, pct in individual.items():
        w = weights.get(key)
        status = engine_status.get(key) or {}
        share = None
        if w and active_weight:
            share = round((pct / 100.0) * w / active_weight, 4)
        contributions.append({
            "engine": key,
            "score_percent": pct,
            "configured_weight": w,
            "normalized_contribution": share,
            "status": status.get("status", "unknown"),
            "applicable": status.get("applicable", True),
        })
    contributions.sort(key=lambda c: -(c["normalized_contribution"] or 0))

    missing_applicable = [
        k for k, s in engine_status.items()
        if s.get("applicable", True) and s.get("status") != "available"
    ]
    not_applicable = [
        k for k, s in engine_status.items() if not s.get("applicable", True)
    ]

    correlated_notes = [
        {"group": g, "engines": engines,
         "note": "Engines share lexical/URL input features; their scores are "
                 "not fully independent and may correlate."}
        for g, engines in CORRELATED_GROUPS.items()
        if sum(1 for e in engines if e in individual) > 1
    ]

    band = band_for_score(score)
    # Preserve the fusion engine's own verdict alongside the canonical band —
    # calibration never silently overrides detection semantics.
    band_consistent = (
        (risk_level == "phishing" and band in ("HIGH", "CRITICAL"))
        or (risk_level == "suspicious" and band in ("MEDIUM", "HIGH", "CRITICAL"))
        or (risk_level == "safe" and band in ("SAFE", "LOW"))
        or risk_level in ("unavailable",)
    )

    return {
        "band": band,
        "legacy_risk_level": risk_level,
        "band_mapping": "deterministic view over fusion score; detection "
                        "thresholds unchanged",
        "score_percent": score_pct,
        "score_kind": score_kind,
        "calibrated_probability": None,
        "calibrated": False,
        "calibration_note": (
            "No held-out calibration artifact exists; the fused score is a "
            "model/heuristic output, not a calibrated probability."
        ),
        "fusion_method": fusion_method,
        "analysis_status": analysis_status,
        "engine_contributions": contributions,
        "missing_applicable_engines": missing_applicable,
        "not_applicable_engines": not_applicable,
        "evidence_completeness": (
            "partial" if analysis_status == "partial" else analysis_status
        ),
        "correlated_signal_groups": correlated_notes,
        "extra_signals": extra_signals or {},
        "band_consistent_with_legacy": band_consistent,
    }
