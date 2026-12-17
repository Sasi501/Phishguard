"""OCI28 — labelled held-out evaluation of the URL-only ensemble path.

Uses the REAL labelled URL corpus (``backend/ml/data/dataset.csv``, the
CatBoost training/eval corpus — 99,997 rows) and the REAL served URL-ML
engine (CatBoost ``predict_url``). NLP/Vision are not applicable (no text/
image submitted) and Domain Intelligence is stubbed unavailable (it needs
live network). This measures exactly what a production URL-only scan fuses:
``ensemble_score == moderated? ml_score`` with weights renormalised to the
single measured engine.

Caveats recorded honestly:
* The URL corpus is the CatBoost model's own training corpus, so ml_score
  quality here is optimistic — this eval measures the FUSION path
  (passthrough fidelity, moderation absence, calibration of the emitted
  score), not CatBoost generalisation.
* Multimodal labelled eval (real NLP/Vision/Domain scores on labelled
  examples) is BLOCKED locally: torch engines need >=3GB RAM and domain
  intelligence needs network. See report.
"""
from __future__ import annotations

import argparse
import asyncio
import csv
import os
import random
import sys
import time
from contextlib import ExitStack
from unittest.mock import AsyncMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))))

from ensemble_module import fusion_engine  # noqa: E402
from ensemble_module.oci28 import common  # noqa: E402


def _load_sample(n_per_class: int, seed: int) -> list[dict]:
    rng = random.Random(seed)
    by_label = {0: [], 1: []}
    with open(common.ML_DATASET, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            try:
                by_label[int(row["label"])].append(row["url"].strip())
            except Exception:
                continue
    out = []
    for label, urls in by_label.items():
        rng.shuffle(urls)
        for u in urls[:n_per_class]:
            out.append({"url": u, "label": label})
    rng.shuffle(out)
    return out


async def _ensemble_url_only(url: str, ml_score: float) -> dict:
    """Run calculate_ensemble_score with ONLY the real ml score; all other
    engines unavailable/not-applicable (URL-only production path)."""
    unavailable_domain = {
        "status": "unavailable", "reason": "oci28 fixture: domain engine stubbed",
        "domain_score": None, "domain_risk_level": "unavailable",
        "domain_signals": [], "metadata": {},
        "ti_status": {"status": "unavailable", "url_scope": "final_url"},
        "redirect_analysis": {
            "original_url": url, "final_url": url, "redirect_chain": [],
            "num_redirects": 0, "loop_detected": False,
            "suspicious_redirects": False, "has_meta_refresh": False,
            "resolution_state": "unavailable", "errors": ["oci28 stub"],
        },
    }
    with ExitStack() as stack:
        stack.enter_context(patch(
            "detector.hitl_service.check_hitl_override",
            new=AsyncMock(return_value=None)))
        stack.enter_context(patch.object(
            fusion_engine, "predict_url",
            return_value={"ml_score": ml_score, "ml_risk_level": "safe"}))
        stack.enter_context(patch.object(
            fusion_engine, "analyze_domain", return_value=unavailable_domain))
        res = await fusion_engine.calculate_ensemble_score(url)
    return res


def run(n_per_class: int = 250, seed: int = 28,
        dataset: str = common.ML_DATASET) -> dict:
    common.ensure_dirs()
    t0 = time.time()
    snap0 = common.resource_snapshot()

    # Real engine scores (CPU-bound; SHAP included in predict_url).
    from ml.ml_service import predict_url
    sample = _load_sample(n_per_class, seed)
    rows = []
    for i, item in enumerate(sample):
        try:
            ml = float(predict_url(item["url"]).get("ml_score"))
        except Exception:
            ml = None
        rows.append({"url": item["url"], "label": item["label"],
                     "ml_score": ml, "error": None if ml is not None else "predict_failed"})
        if (i + 1) % 50 == 0:
            print(f"[oci28-label] scored {i+1}/{len(sample)}")

    # Ensemble URL-only fusion per row (cheap; engines stubbed).
    async def _all():
        for r in rows:
            if r["ml_score"] is None:
                continue
            res = await _ensemble_url_only(r["url"], r["ml_score"])
            r["ensemble_score"] = (res.get("ensemble_score_percent") or 0) / 100.0
            r["risk_level"] = res.get("ensemble_risk_level")
            r["fusion_method"] = res.get("fusion_method")
            r["analysis_status"] = res.get("analysis_status")
    asyncio.run(_all())

    ok = [r for r in rows if r.get("ensemble_score") is not None]
    y = [r["label"] for r in ok]
    ens = [r["ensemble_score"] for r in ok]
    ml_only = [r["ml_score"] for r in ok]

    # Passthrough fidelity: ensemble score should equal ml score (single
    # measured engine, no moderation since domain age unknown).
    deltas = [abs(e - m) for e, m in zip(ens, ml_only)]
    max_delta = max(deltas) if deltas else None

    m = common.metrics_at_threshold(y, ens, 0.5)
    m["ece_15bin"] = common.ece(y, ens)
    bins = common.reliability_bins(y, ens)
    ml_metrics = common.metrics_at_threshold(y, ml_only, 0.5)

    # risk-level distribution
    from collections import Counter
    levels = Counter(r["risk_level"] for r in ok)
    methods = Counter(r["fusion_method"] for r in ok)
    statuses = Counter(r["analysis_status"] for r in ok)

    out = {
        "eval": "oci28_labelled_url_only_ensemble",
        "utc": common.utcnow(),
        "dataset": {"path": os.path.abspath(dataset),
                    "sha256": common.sha256_file(dataset)
                    if os.path.exists(dataset) else None,
                    "n_sampled": len(sample), "per_class": n_per_class,
                    "seed": seed,
                    "caveat": "CatBoost training corpus — ml scores optimistic; "
                              "measures fusion passthrough, not engine accuracy."},
        "engines": {"ml": "real predict_url (CatBoost+SHAP)",
                    "nlp": "not_applicable (no text)",
                    "vision": "not_applicable (no image)",
                    "domain": "stubbed unavailable (network required)",
                    "meta_learner": "not triggered (<3 measured engines)"},
        "n_scored": len(ok), "n_errors": len(rows) - len(ok),
        "passthrough": {"max_abs_ensemble_minus_ml": max_delta,
                        "mean_abs_delta": round(sum(deltas) / max(1, len(deltas)), 6)},
        "ensemble_metrics_at_0.5": m,
        "ml_only_metrics_at_0.5": ml_metrics,
        "reliability_bins": bins,
        "risk_level_counts": dict(levels),
        "fusion_method_counts": dict(methods),
        "analysis_status_counts": dict(statuses),
        "elapsed_s": round(time.time() - t0, 1),
        "resource_snapshot_end": common.resource_snapshot(),
        "snapshot_start": snap0,
    }

    dest = os.path.join(common.RESULTS_DIR, "oci28_labelled_url_eval.json")
    common.write_json(dest, out)

    # Calibration plot (PNG, committable under results/)
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        fig, ax = plt.subplots(figsize=(6, 6))
        xs = [b["mean_score"] for b in bins]
        ys = [b["empirical_rate"] for b in bins]
        ns = [b["n"] for b in bins]
        ax.plot([0, 1], [0, 1], "k--", lw=1, label="perfect calibration")
        ax.plot(xs, ys, "o-", label="ensemble (URL-only)")
        for x, yv, n in zip(xs, ys, ns):
            ax.annotate(str(n), (x, yv), textcoords="offset points",
                        xytext=(4, 4), fontsize=7)
        ax.set_xlabel("mean fused score")
        ax.set_ylabel("empirical phishing rate")
        ax.set_title("OCI28 URL-only ensemble calibration (n=%d)" % len(ok))
        ax.legend()
        fig.tight_layout()
        fig.savefig(os.path.join(common.RESULTS_DIR,
                                 "oci28_calibration_url_only.png"), dpi=120)
        plt.close(fig)
        out["calibration_plot"] = "oci28_calibration_url_only.png"
        common.write_json(dest, out)
    except Exception as exc:
        out["calibration_plot_error"] = str(exc)
        common.write_json(dest, out)

    print(f"[oci28-label] wrote {dest}")
    print(f"[oci28-label] ensemble@0.5: {m}")
    print(f"[oci28-label] passthrough max|delta|={max_delta}")
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="OCI28 labelled URL-only eval")
    ap.add_argument("--per-class", type=int, default=250)
    ap.add_argument("--seed", type=int, default=28)
    ap.add_argument("--dataset", default=common.ML_DATASET)
    args = ap.parse_args()
    run(args.per_class, args.seed, args.dataset)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
