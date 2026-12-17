"""OCI28 — controlled-fixture probe of the ensemble fusion engine.

Runs ``fusion_engine.calculate_ensemble_score`` with stubbed engine
callables (the same patch points the regression tests use) across targeted
scenarios and policy combinations. Fully deterministic, no network, no
model inference — it audits FUSION BEHAVIOUR, not engine accuracy.

Scenario expectations are hand-specified from evidence semantics (e.g. a
compromised old domain with a high URL-ML score SHOULD stay phishing). They
are fixture expectations, NOT population accuracy claims.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from contextlib import ExitStack
from unittest.mock import AsyncMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))))

from ensemble_module import fusion_engine  # noqa: E402
from ensemble_module.oci28 import common  # noqa: E402


def _redirect(state: str = "completed") -> dict:
    return {
        "original_url": "https://submitted.test/",
        "final_url": "https://final.test/",
        "redirect_chain": [{"url": "https://final.test/", "status_code": 200}],
        "num_redirects": 1, "loop_detected": False,
        "suspicious_redirects": False, "has_meta_refresh": False,
        "resolution_state": state, "errors": [],
    }


def _domain_result(domain_score=0.6, *, age_days=None, status="available",
                   ti_hits=0, redirect_state="completed") -> dict:
    res = {
        "status": status,
        "domain_score": domain_score,
        "domain_risk_level": "safe",
        "domain_signals": [],
        "metadata": {"age_days": age_days, "ssl_valid": True},
        "ti_status": {"status": "available", "url_scope": "final_url"},
        "ti_details": {"status": "available", "ti_hits": ti_hits,
                       "ti_sources": ["openphish"] if ti_hits else []},
        "redirect_analysis": _redirect(redirect_state),
    }
    if status != "available":
        res["domain_score"] = None
        res["reason"] = "fixture: domain engine unavailable"
    return res


# ---------------------------------------------------------------------------
# Policy combinations under test
# ---------------------------------------------------------------------------
POLICIES = {
    "legacy_default": {},
    "moderation_off": {"FUSION_DOMAIN_AGE_MODERATION": "off"},
    "moderation_soft": {"FUSION_DOMAIN_AGE_MODERATION": "soft"},
    "moderation_consistent": {"FUSION_DOMAIN_AGE_MODERATION": "consistent"},
    "meta_disabled": {"FUSION_META_LEARNER": "disabled"},
    "unvalidated_excluded": {"FUSION_UNVALIDATED_POLICY": "exclude_experimental"},
    "proposed": {
        "FUSION_DOMAIN_AGE_MODERATION": "consistent",
        "FUSION_META_LEARNER": "disabled",
        "FUSION_UNVALIDATED_POLICY": "exclude_experimental",
    },
    # Evidence-driven candidate: meta-learner is a synthetic rule replica
    # (mean |meta-weighted| = 0.38 on random vectors) and domain-age
    # suppression caused a demonstrated FN on compromised aged domains.
    "recommended": {
        "FUSION_DOMAIN_AGE_MODERATION": "off",
        "FUSION_META_LEARNER": "disabled",
        "FUSION_UNVALIDATED_POLICY": "exclude_experimental",
    },
}

# ---------------------------------------------------------------------------
# Targeted scenarios. expected = risk level the EVIDENCE supports.
# ---------------------------------------------------------------------------
def _scenarios() -> list[dict]:
    S = []

    def add(name, expected, rationale, multimodal=True,
            depends_on_experimental=False, **kw):
        S.append({
            "name": name, "expected": expected, "rationale": rationale,
            "multimodal": multimodal,
            "depends_on_experimental": depends_on_experimental,
            "url": kw.pop("url", "https://submitted.test/login"),
            "text": kw.pop("text", "Verify your account now" if multimodal else None),
            "image_bytes": kw.pop("image_bytes", b"png" if multimodal else None),
            "ml_score": kw.pop("ml_score", 0.4),
            "nlp_score": kw.pop("nlp_score", 0.3),
            "vision_score": kw.pop("vision_score", 0.3),
            "domain": kw.pop("domain", _domain_result(0.6)),
            "ml_ready": kw.pop("ml_ready", True),
            "nlp_ready": kw.pop("nlp_ready", True),
            "vision_ready": kw.pop("vision_ready", True),
            "domain_ready": kw.pop("domain_ready", True),
        })

    # --- Domain-age moderation cases -------------------------------------
    add("compromised_old_domain_phish", "phishing",
        "ml=0.95 on a 3000-day-old domain: compromised aged domains are a "
        "real phishing vector; evidence still supports phishing.",
        ml_score=0.95, nlp_score=0.6, vision_score=0.5,
        domain=_domain_result(0.8, age_days=3000))
    add("compromised_old_domain_phish_url_only", "phishing",
        "Same evidence, URL-only scan (no text/image): moderation must not "
        "produce a different verdict than the multimodal path.",
        multimodal=False, ml_score=0.95,
        domain=_domain_result(0.8, age_days=3000))
    add("new_domain_phish", "phishing",
        "ml=0.95 on a 30-day-old domain: no moderation applies.",
        ml_score=0.95, nlp_score=0.6, vision_score=0.5,
        domain=_domain_result(0.8, age_days=30))
    add("aged_domain_benign", "safe",
        "All engines low on an old domain: moderation irrelevant, stays safe.",
        ml_score=0.05, nlp_score=0.1, vision_score=0.1,
        domain=_domain_result(0.1, age_days=3000))

    # --- Unvalidated-engine dominance ------------------------------------
    add("unvalidated_engines_dominate", "safe",
        "Only the toy NLP + placeholder vision scores are elevated; "
        "validated engines are quiet. Unvalidated scores must not create "
        "a phishing verdict alone.",
        ml_score=0.15, nlp_score=0.6, vision_score=0.6,
        domain=_domain_result(0.2, age_days=3000))
    add("validated_engines_agree_phish", "phishing",
        "ml + domain both high: validated evidence supports phishing even "
        "with experimental engines excluded.",
        ml_score=0.9, nlp_score=0.1, vision_score=0.1,
        domain=_domain_result(0.85, age_days=400))

    # --- Conflicting engines ----------------------------------------------
    add("ml_only_high_rest_low", "suspicious",
        "ml=0.9 with all other engines near zero: single-engine evidence "
        "is suspicious, not conclusive phishing.",
        ml_score=0.9, nlp_score=0.05, vision_score=0.05,
        domain=_domain_result(0.1, age_days=400))
    add("nlp_vision_high_ml_domain_low", "suspicious",
        "Text+vision elevated, URL+domain quiet: conflicting evidence "
        "lands suspicious, not phishing.",
        depends_on_experimental=True,
        ml_score=0.2, nlp_score=0.7, vision_score=0.65,
        domain=_domain_result(0.15, age_days=100))

    # --- Missing / failed engines ------------------------------------------
    add("url_only_scan", "suspicious",
        "URL-only: only ml+domain measured; missing engines must not "
        "imply safety (ml=0.6 keeps it suspicious).",
        multimodal=False, ml_score=0.6,
        domain=_domain_result(0.4, age_days=100))
    add("ml_engine_failed", "suspicious",
        "URL-ML failed but applicable: remaining engines still measured; "
        "partial scan, not auto-safe.",
        depends_on_experimental=True,
        multimodal=True, ml_ready=False, ml_score=0.0,
        nlp_score=0.7, vision_score=0.6,
        domain=_domain_result(0.5, age_days=100))
    add("all_engines_low", "safe",
        "Every engine low: safe verdict expected.",
        ml_score=0.05, nlp_score=0.05, vision_score=0.05,
        domain=_domain_result(0.05, age_days=5000))
    add("all_engines_high", "phishing",
        "Every engine high: phishing verdict expected.",
        ml_score=0.95, nlp_score=0.9, vision_score=0.85,
        domain=_domain_result(0.9, age_days=10))
    add("ti_match_domain_low", "suspicious",
        "TI hit raises domain evidence; combined with moderate ml -> "
        "suspicious/phishing territory.",
        ml_score=0.5, nlp_score=0.4, vision_score=0.4,
        domain=_domain_result(0.7, age_days=2000, ti_hits=1))
    add("borderline_all_half", "suspicious",
        "All engines at 0.5: borderline should not collapse to safe.",
        ml_score=0.5, nlp_score=0.5, vision_score=0.5,
        domain=_domain_result(0.5, age_days=800))
    return S


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------
async def _run_one(scn: dict, env: dict) -> dict:
    domain_ready = scn.get("domain_ready", True)
    with ExitStack() as stack:
        for k, v in env.items():
            stack.enter_context(patch.dict(os.environ, {k: v}))
        stack.enter_context(patch.multiple(
            fusion_engine, ML_READY=scn["ml_ready"], NLP_READY=scn["nlp_ready"],
            VISION_READY=scn["vision_ready"], DOMAIN_READY=domain_ready))
        stack.enter_context(patch(
            "detector.hitl_service.check_hitl_override",
            new=AsyncMock(return_value=None)))
        stack.enter_context(patch.object(
            fusion_engine, "predict_url",
            return_value={"ml_score": scn["ml_score"],
                          "ml_risk_level": "safe"}))
        stack.enter_context(patch.object(
            fusion_engine, "analyze_domain", return_value=scn["domain"]))
        stack.enter_context(patch.object(
            fusion_engine, "analyze_text_with_nlp",
            return_value={"nlp_score": scn["nlp_score"],
                          "suspicious_keywords": []}))
        stack.enter_context(patch.object(
            fusion_engine, "analyze_image_with_vision",
            return_value={"vision_score": scn["vision_score"]}))
        res = await fusion_engine.calculate_ensemble_score(
            scn["url"], text=scn["text"], image_bytes=scn["image_bytes"])
    eng = {k: {"status": v.get("status"), "applicable": v.get("applicable"),
               "excluded": v.get("excluded_from_fusion", False)}
           for k, v in (res.get("engine_status") or {}).items()}
    return {
        "score_percent": res.get("ensemble_score_percent"),
        "risk_level": res.get("ensemble_risk_level"),
        "fusion_method": res.get("fusion_method"),
        "analysis_status": res.get("analysis_status"),
        "fusion_config": res.get("fusion_config"),
        "engine_status": eng,
        "individual_scores_percent": res.get("individual_scores_percent"),
    }


def _level_correct(got: str, expected: str) -> bool:
    if expected == "any":
        return got in ("safe", "suspicious", "phishing")
    return got == expected


async def run_probe(policies=None, repeats: int = 1,
                    scenario_names=None) -> dict:
    policies = policies or list(POLICIES)
    scenarios = _scenarios()
    if scenario_names:
        scenarios = [s for s in scenarios if s["name"] in scenario_names]

    results = {}
    for pol_name in policies:
        env = POLICIES[pol_name]
        rows = []
        for scn in scenarios:
            row = {"scenario": scn["name"], "expected": scn["expected"],
                   "multimodal": scn["multimodal"],
                   "depends_on_experimental": scn["depends_on_experimental"],
                   "rationale": scn["rationale"]}
            # repeat for determinism check on first policy only
            runs = [await _run_one(scn, env) for _ in range(repeats)]
            row["runs"] = runs
            row["deterministic"] = all(
                r == runs[0] for r in runs[1:]) if len(runs) > 1 else None
            row["primary"] = runs[0]
            row["correct"] = _level_correct(runs[0]["risk_level"],
                                            scn["expected"])
            rows.append(row)
        acc = sum(1 for r in rows if r["correct"]) / max(1, len(rows))
        indep = [r for r in rows if not r["depends_on_experimental"]]
        acc_indep = (sum(1 for r in indep if r["correct"])
                     / max(1, len(indep)))
        results[pol_name] = {
            "env": env, "n": len(rows),
            "fixture_expectation_accuracy": round(acc, 4),
            "fixture_expectation_accuracy_excl_experimental_dependent":
                round(acc_indep, 4),
            "rows": rows,
        }

    # meta-vs-weighted divergence on seeded random vectors (no labels —
    # measures method disagreement, not accuracy)
    divergence = _random_vector_divergence()
    return {"policies": results, "random_vector_divergence": divergence,
            "note": ("Fixture expectations are hand-specified evidence "
                     "semantics — NOT population accuracy. Determinism "
                     "checked by repeating each scenario.")}


def _random_vector_divergence(n: int = 400, seed: int = 28) -> dict:
    """Compare meta-learner vs weighted-fusion scores on random vectors."""
    import numpy as np
    rng = np.random.RandomState(seed)
    X = rng.rand(n, 4)
    try:
        clf = fusion_engine.get_meta_learner()
    except Exception:
        clf = None
    if clf is None:
        return {"status": "meta_learner_unavailable"}
    deltas = []
    w = fusion_engine.FUSION_WEIGHTS
    for row in X:
        scores = {"ml": row[0], "nlp": row[1], "vision": row[2],
                  "domain": row[3]}
        meta = float(clf.predict_proba([row])[0][1])
        weighted = sum(scores[k] * w[k] for k in scores) / sum(w.values())
        deltas.append(abs(meta - weighted))
    arr = np.asarray(deltas)
    return {
        "status": "ok", "n": n, "seed": seed,
        "mean_abs_delta": round(float(arr.mean()), 4),
        "p50_abs_delta": round(float(np.percentile(arr, 50)), 4),
        "p95_abs_delta": round(float(np.percentile(arr, 95)), 4),
        "max_abs_delta": round(float(arr.max()), 4),
        "note": "Random uniform vectors — measures method disagreement "
                "only; the meta-learner was trained on synthetic data.",
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="OCI28 fusion probe")
    ap.add_argument("--out", default="")
    ap.add_argument("--repeats", type=int, default=3)
    ap.add_argument("--policies", default="",
                    help="comma-separated policy names (default: all)")
    ap.add_argument("--scenarios", default="",
                    help="comma-separated scenario names (default: all)")
    args = ap.parse_args()

    policies = args.policies.split(",") if args.policies else None
    names = args.scenarios.split(",") if args.scenarios else None
    out = asyncio.run(run_probe(policies=policies, repeats=args.repeats,
                                scenario_names=names))
    dest = args.out or os.path.join(
        common.RESULTS_DIR, "oci28_fusion_probe.json")
    common.write_json(dest, out)
    print(f"[oci28-probe] wrote {dest}")
    for name, res in out["policies"].items():
        print(f"[oci28-probe] {name}: fixture-acc={res['fixture_expectation_accuracy']} "
              f"({res['n']} scenarios)")
    print(f"[oci28-probe] divergence: {out['random_vector_divergence']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
