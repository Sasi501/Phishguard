"""OCI27 — local feasible-scope runner.

Always runs (no torch): fixture build + leakage audit + visual-intel evidence
eval. Resource-gates torch work: existing-weight eval (>=3GB) and linear-probe
train/eval (>=5GB). Writes results + model manifest; never promotes weights.
"""
from __future__ import annotations

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))))

from vision_module.oci27 import common, dataset  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description="OCI27 local runner")
    ap.add_argument("--data-dir", default=common.FIXTURES_DIR)
    ap.add_argument("--seed", type=int, default=common.SEED)
    ap.add_argument("--limit", type=int, default=0, help="fixture limit (debug)")
    ap.add_argument("--vi-split", default="test")
    ap.add_argument("--vi-max-cases", type=int, default=0)
    ap.add_argument("--skip-vi", action="store_true")
    ap.add_argument("--force-torch", action="store_true",
                    help="attempt torch stages even below RAM gate (unsafe)")
    args = ap.parse_args()

    common.ensure_dirs()
    snap = common.resource_snapshot()
    summary = {
        "milestone": "OCI27",
        "utc": common.utcnow(),
        "resource_snapshot": snap,
        "components": {},
    }

    # 1) Fixture dataset + leakage audit — always feasible.
    built = dataset.build_dataset(seed=args.seed, data_dir=args.data_dir,
                                  limit=args.limit)
    manifest = built["manifest"]
    summary["dataset"] = {
        "data_dir": os.path.abspath(args.data_dir),
        "manifest": os.path.join(args.data_dir, "manifest.json"),
        "manifest_sha256": common.sha256_file(
            os.path.join(args.data_dir, "manifest.json")),
        "n_fixtures": manifest["n_fixtures"],
        "class_counts": manifest["class_counts"],
        "splits": manifest["splits"],
        "leakage_audit": manifest["leakage_audit"],
        "provenance": manifest["provenance"],
    }
    summary["components"]["fixture_dataset"] = {
        "status": "COMPLETED" if manifest["leakage_audit"]["passed"]
                  else "LEAKAGE_AUDIT_FAILED",
        "n": manifest["n_fixtures"],
    }

    # Commit-able provenance copy: manifest is metadata+hashes only (the
    # rendered PNGs themselves stay git-ignored under data/).
    common.write_json(os.path.join(common.RESULTS_DIR,
                                   "oci27_fixture_manifest.json"), manifest)

    # 2) Visual-intel evidence eval (do_vision=False) — feasible locally.
    if not args.skip_vi:
        from vision_module.oci27 import visual_intel_eval
        vi = visual_intel_eval.run_eval(
            split=args.vi_split, data_dir=args.data_dir,
            max_cases=args.vi_max_cases, do_ocr=True)
        vi_path = os.path.join(
            common.RESULTS_DIR, f"oci27_visual_intel_{args.vi_split}.json")
        common.write_json(vi_path, vi)
        summary["components"]["visual_intel_evidence_eval"] = {
            "status": "COMPLETED",
            "results": vi_path,
            "overall": vi["overall"],
            "ocr_status_counts": vi["ocr_status_counts"],
            "note": vi["note"],
        }
    else:
        summary["components"]["visual_intel_evidence_eval"] = {"status": "SKIPPED"}

    avail = snap.get("ram_available_gb")

    def _gate(name, need, script, extra=None):
        ok = args.force_torch or (avail is not None and avail >= need)
        entry = {
            "status": "READY_TO_RUN" if ok else "BLOCKED",
            "reason": None if ok else
                      f"insufficient RAM ({avail}GB available < {need}GB required)",
            "script": script,
        }
        if extra:
            entry.update(extra)
        summary["components"][name] = entry

    # 3) Existing served weights eval — torch+torchvision, ~3GB.
    _gate("existing_weights_eval", 3.0,
          "py -3 -m vision_module.oci27.evaluate_torch --backend existing",
          {"weights_sha256": common.sha256_file(common.SERVED_WEIGHTS)
           if os.path.exists(common.SERVED_WEIGHTS) else None,
           "provenance": "oci24_placeholder_scaffold"})

    # 4) Linear-probe train + eval — ~5GB.
    probe_model = os.path.join(common.MODELS_DIR, "oci27_probe.joblib")
    _gate("linear_probe_train", 5.0,
          "py -3 -m vision_module.oci27.train_probe",
          {"command": "then py -3 -m vision_module.oci27.evaluate_torch "
                      "--backend probe"})
    probe_exists = os.path.exists(probe_model)
    _gate("linear_probe_eval", 3.0,
          "py -3 -m vision_module.oci27.evaluate_torch --backend probe "
          f"--model {probe_model}",
          {"model_exists": probe_exists})
    if not probe_exists:
        summary["components"]["linear_probe_eval"]["status"] = "NOT_TRAINED"
        summary["components"]["linear_probe_eval"]["reason"] = \
            "no candidate artifact; run linear_probe_train first"

    summary_path = os.path.join(common.RESULTS_DIR, "oci27_run_summary.json")
    common.write_json(summary_path, summary)

    # Model manifest — candidate-only, rollback documented.
    manifest_doc = {
        "manifest": "oci27-vision",
        "version": "0.1.0",
        "milestone": "OCI27",
        "generated_utc": common.utcnow(),
        "status": "CANDIDATE_ONLY_NO_PROMOTION",
        "served_model": {
            "path": common.SERVED_WEIGHTS,
            "sha256": common.sha256_file(common.SERVED_WEIGHTS)
            if os.path.exists(common.SERVED_WEIGHTS) else None,
            "status": ("PLACEHOLDER_SCAFFOLD — trained on 2 identical images; "
                       "OCI24 audit + OCI27 eval. NOT production-grade."),
        },
        "dataset": {
            "fixtures_manifest": summary["dataset"]["manifest"],
            "manifest_sha256": summary["dataset"]["manifest_sha256"],
            "n_fixtures": summary["dataset"]["n_fixtures"],
            "leakage_audit_passed":
                summary["dataset"]["leakage_audit"]["passed"],
        },
        "artifacts": [],
        "rollback": {
            "procedure": [
                "OCI27 writes candidates only under "
                "backend/vision_module/oci27/models (git-ignored).",
                "Served weights remain backend/vision_module/models/"
                "efficientnet_b3_phishguard.pth — untouched by OCI27.",
                "To promote a future candidate: stop service, back up "
                "vision_module/models to vision_module/models.rollback-<date>, "
                "copy candidate state_dict, update provenance/manifest, "
                "restart, re-run /api/analyze-vision smoke + OCI27 eval gates.",
                "Rollback = restore the .rollback-<date> directory.",
            ]
        },
        "publication": ("No weights, screenshots, or datasets published; "
                        "fixtures are git-ignored, results are hashes+metrics."),
    }
    probe_path = os.path.join(common.MODELS_DIR, "oci27_probe.joblib")
    if os.path.exists(probe_path):
        manifest_doc["artifacts"].append({
            "name": "oci27_probe",
            "kind": "linear_probe_candidate",
            "path": os.path.abspath(probe_path),
            "sha256": common.sha256_file(probe_path),
            "bytes": os.path.getsize(probe_path),
            "status": "candidate_not_promoted",
            "training_data": "synthetic fixtures only",
        })
    manifest_path = os.path.join(common.OCI27_DIR, "model_manifest.json")
    common.write_json(manifest_path, manifest_doc)

    print(f"[oci27] summary -> {summary_path}")
    print(f"[oci27] manifest -> {manifest_path}")
    for k, v in summary["components"].items():
        print(f"[oci27] {k}: {v['status']}"
              + (f" ({v.get('reason')})" if v.get("reason") else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
