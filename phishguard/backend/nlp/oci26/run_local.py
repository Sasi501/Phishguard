"""OCI26 — local feasible-scope runner.

Runs the TF-IDF baseline end-to-end and records BLOCKED status for transformer
work that cannot safely run on this host's available RAM. Does not import
torch/transformers, does not promote weights, and never publishes artifacts.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import types

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from nlp.oci26 import common  # noqa: E402
from nlp.oci26 import train_tfidf  # noqa: E402


def _ns(**kw):
    return types.SimpleNamespace(**kw)


def main() -> int:
    ap = argparse.ArgumentParser(description="OCI26 local runner (resource-aware)")
    ap.add_argument("--data-dir", default=common.DATA_DIR)
    ap.add_argument("--model-name", default="tfidf_logreg_v1")
    ap.add_argument("--seed", type=int, default=25)
    ap.add_argument("--skip-tfidf", action="store_true")
    args = ap.parse_args()
    common.ensure_dirs()
    snap = common.resource_snapshot()
    summary = {
        "milestone": "OCI26",
        "utc": common.utcnow(),
        "resource_snapshot": snap,
        "dataset": {"data_dir": os.path.abspath(args.data_dir),
                    "manifest_sha256": common.sha256_file(os.path.join(args.data_dir, "manifest.json"))},
        "components": {},
    }

    # 1) TF-IDF baseline — always feasible locally.
    if not args.skip_tfidf:
        targs = _ns(data_dir=args.data_dir, model_name=args.model_name, seed=args.seed,
                    C=2.0, max_iter=1000, max_word_features=120000,
                    max_char_features=60000, limit=0, bench_samples=256, bench_warmup=8)
        res = train_tfidf.train(targs)
        summary["components"]["tfidf_logreg"] = {
            "status": "COMPLETED",
            "metrics": os.path.join(common.RESULTS_DIR, f"{args.model_name}_metrics.json"),
            "model_artifact": res["model_artifact"],
            "test_f1": res["splits"]["test"]["at_selected_threshold"]["f1"],
            "external_eval_f1": res["splits"]["external_eval"]["at_selected_threshold"]["f1"],
            "threshold": res["splits"]["test"]["at_selected_threshold"]["threshold"],
        }
    else:
        summary["components"]["tfidf_logreg"] = {"status": "SKIPPED"}

    avail = snap.get("ram_available_gb")
    # 2) DistilBERT fine-tune — needs several GB; gate at 6GB available.
    need_train = 6.0
    summary["components"]["distilbert_finetune"] = {
        "status": "BLOCKED" if (avail is None or avail < need_train) else "READY_TO_RUN",
        "reason": None if (avail is not None and avail >= need_train) else
                  f"insufficient RAM ({avail}GB available < {need_train}GB required)",
        "script": "backend/nlp/oci26/train_distilbert.py",
        "command": "py -3 -m nlp.oci26.train_distilbert --plan-only  # then run on >=6GB host",
    }
    # 3) Existing DistilBERT eval — needs ~4GB for torch+model.
    need_eval = 4.0
    summary["components"]["distilbert_existing_eval"] = {
        "status": "BLOCKED" if (avail is None or avail < need_eval) else "READY_TO_RUN",
        "reason": None if (avail is not None and avail >= need_eval) else
                  f"insufficient RAM ({avail}GB available < {need_eval}GB required)",
        "script": "backend/nlp/oci26/evaluate_hf.py --mode seqcls --model-path nlp/models",
    }
    # 4) XLM-R zero-shot eval — ~2.2GB model; gate at 5GB.
    need_xlmr = 5.0
    summary["components"]["xlmr_zero_shot_eval"] = {
        "status": "BLOCKED" if (avail is None or avail < need_xlmr) else "READY_TO_RUN",
        "reason": None if (avail is not None and avail >= need_xlmr) else
                  f"insufficient RAM ({avail}GB available < {need_xlmr}GB required) or model ~2.2GB",
        "script": "backend/nlp/oci26/evaluate_hf.py --mode xlmr",
        "note": "Polarity defect fixed in evaluate_hf (label lookup) and nlp_service; eval still pending resources.",
    }

    summary_path = os.path.join(common.RESULTS_DIR, "oci26_run_summary.json")
    common.write_json(summary_path, summary)

    # Versioned manifest: candidate artifacts only; nothing promoted.
    manifest = {
        "manifest": "oci26-nlp",
        "version": "0.1.0",
        "milestone": "OCI26",
        "generated_utc": common.utcnow(),
        "status": "CANDIDATE_ONLY_NO_PROMOTION",
        "dataset": summary["dataset"],
        "artifacts": [],
        "deployed_baseline": {
            "path": "backend/nlp/models",
            "note": "Existing 6-sample DistilBERT toy fine-tune preserved unchanged (experimental baseline). "
                    "See backend/MODEL_MANIFEST.json for its sha256 provenance.",
        },
        "rollback": {
            "procedure": [
                "Candidate models live only under backend/nlp/oci26/models (git-ignored).",
                "The served model remains backend/nlp/models; OCI26 does not modify it.",
                "To promote a candidate later: stop service, back up backend/nlp/models to "
                "backend/nlp/models.rollback-<date>, copy candidate weights into backend/nlp/models, "
                "update backend/MODEL_MANIFEST.json hashes via deploy/oci/release/package_models.sh, "
                "restart, and re-run /api/analyze-text smoke + OCI26 eval gates.",
                "Rollback = restore backend/nlp/models.rollback-<date> and previous MODEL_MANIFEST.json.",
            ]
        },
        "publication": "No weights or datasets published; all artifacts local/git-ignored pending approval.",
    }
    tf = summary["components"].get("tfidf_logreg", {})
    if tf.get("status") == "COMPLETED":
        manifest["artifacts"].append({
            "name": "tfidf_logreg_v1",
            "kind": "tfidf_logreg_candidate",
            "path": tf["model_artifact"]["path"],
            "sha256": tf["model_artifact"]["sha256"],
            "bytes": tf["model_artifact"]["bytes"],
            "status": "candidate_not_promoted",
            "metrics": tf["metrics"],
            "test_f1": tf["test_f1"],
            "external_eval_f1": tf["external_eval_f1"],
        })
    manifest_path = os.path.join(common.OCI26_DIR, "model_manifest.json")
    common.write_json(manifest_path, manifest)
    print(f"[oci26] summary -> {summary_path}")
    print(f"[oci26] manifest -> {manifest_path}")
    for k, v in summary["components"].items():
        print(f"[oci26] {k}: {v['status']}" + (f" ({v.get('reason')})" if v.get('reason') else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
