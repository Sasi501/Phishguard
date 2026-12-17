"""OCI27 — linear-probe training on frozen EfficientNet-B3 features.

Trains a sklearn LogisticRegression over ImageNet-pretrained EfficientNet-B3
features extracted from the OCI27 fixture train split, selects a decision
threshold on val, and reports held-out test metrics. This is the
"pretrained-feature baseline" compared against the served (placeholder)
EfficientNet weights.

The candidate is trained ONLY on synthetic fixtures — it is a pipeline
verification artifact, NOT a production model. Status:
CANDIDATE_ONLY_NO_PROMOTION.

Usage:
    py -3 -m vision_module.oci27.train_probe --plan-only
    py -3 -m vision_module.oci27.train_probe            # needs >=5GB RAM
"""
from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))))

from vision_module.oci27 import common, dataset  # noqa: E402


def _load_split_images(data_dir: str, split: str):
    manifest = dataset.load_manifest(data_dir)
    records = dataset.records_for_split(manifest, split)
    from vision_module.oci27.torch_common import decode_image
    images, labels, metas = [], [], []
    for r in records:
        with open(dataset.image_path(data_dir, r), "rb") as f:
            images.append(decode_image(f.read()))
        labels.append(int(r["label"]))
        metas.append(r)
    return images, labels, metas, manifest


def train(args) -> dict:
    import joblib
    import numpy as np
    from sklearn.linear_model import LogisticRegression
    from vision_module.oci27 import torch_common

    torch_common.require_ram(args.min_ram_gb, "linear-probe training")
    common.ensure_dirs()

    data_dir = args.data_dir
    dataset.load_manifest(data_dir)
    manifest_sha = common.sha256_file(os.path.join(data_dir, "manifest.json"))

    Xtr_parts, ytr = [], []
    model, transform, feat_dim = torch_common.load_backbone()
    for split in ("train", "val"):
        images, labels, _, _ = _load_split_images(data_dir, split)
        feats = torch_common.extract_features(model, transform, images,
                                              batch_size=args.batch_size)
        if split == "train":
            Xtr_parts.append(feats); ytr.extend(labels)
        else:
            Xva, yva = feats, labels
    Xtr = np.vstack(Xtr_parts)
    ytr = np.asarray(ytr, dtype=int)
    yva = np.asarray(yva, dtype=int)

    clf = LogisticRegression(C=args.C, max_iter=args.max_iter,
                             class_weight="balanced", random_state=args.seed)
    clf.fit(Xtr, ytr)

    # threshold on val
    proba_va = clf.predict_proba(Xva)[:, list(clf.classes_).index(1)]
    thr = common.choose_threshold(yva, proba_va)

    # held-out test metrics (reporting only)
    images_te, yte, metas_te, _ = _load_split_images(data_dir, "test")
    Xte = torch_common.extract_features(model, transform, images_te,
                                        batch_size=args.batch_size)
    proba_te = clf.predict_proba(Xte)[:, list(clf.classes_).index(1)]
    test_metrics = common.metrics_at_threshold(yte, proba_te, thr["threshold"])
    test_by_scenario = {}
    for scen in sorted({m["scenario"] for m in metas_te}):
        idx = [i for i, m in enumerate(metas_te) if m["scenario"] == scen]
        test_by_scenario[scen] = common.metrics_at_threshold(
            yte[idx], proba_te[idx], thr["threshold"])

    artifact = {
        "kind": "oci27_linear_probe",
        "status": "CANDIDATE_ONLY_NO_PROMOTION",
        "training_data": "oci27 synthetic fixtures ONLY — not real-world "
                         "phishing screenshots; must not be promoted",
        "seed": args.seed,
        "backbone": {"arch": "efficientnet_b3",
                     "weights": "EfficientNet_B3_Weights.DEFAULT (ImageNet)",
                     "feature_dim": int(feat_dim),
                     "input_size": list(torch_common.INPUT_SIZE),
                     "frozen": True},
        "clf": clf,
        "threshold": thr["threshold"],
        "dataset_manifest_sha256": manifest_sha,
        "val_metrics_at_selected": thr["val_metrics_at_selected"],
        "test_metrics": test_metrics,
    }
    out_path = args.out or os.path.join(common.MODELS_DIR, "oci27_probe.joblib")
    joblib.dump(artifact, out_path)

    result = {
        "artifact": {"path": os.path.abspath(out_path),
                     "sha256": common.sha256_file(out_path),
                     "bytes": os.path.getsize(out_path)},
        "threshold": thr["threshold"],
        "val_metrics": thr["val_metrics_at_selected"],
        "test_metrics": test_metrics,
        "test_by_scenario": test_by_scenario,
        "n_train": int(len(ytr)), "n_val": int(len(yva)),
        "n_test": int(len(yte)),
        "resource_snapshot": common.resource_snapshot(),
    }
    res_path = os.path.join(
        common.RESULTS_DIR, "oci27_probe_train_metrics.json")
    common.write_json(res_path, result)
    common.append_log(os.path.join(common.LOGS_DIR, "train_probe.log"),
                      f"trained probe -> {out_path} test_f1="
                      f"{test_metrics['f1']:.4f}")
    return result


def main() -> int:
    ap = argparse.ArgumentParser(description="OCI27 linear-probe training")
    ap.add_argument("--data-dir", default=common.FIXTURES_DIR)
    ap.add_argument("--out", default="")
    ap.add_argument("--C", type=float, default=2.0)
    ap.add_argument("--max-iter", type=int, default=1000)
    ap.add_argument("--batch-size", type=int, default=8)
    ap.add_argument("--seed", type=int, default=common.SEED)
    ap.add_argument("--min-ram-gb", type=float, default=5.0)
    ap.add_argument("--plan-only", action="store_true")
    args = ap.parse_args()

    if args.plan_only:
        snap = common.resource_snapshot()
        manifest = dataset.load_manifest(args.data_dir)
        print(json.dumps({
            "plan": "linear_probe on frozen efficientnet_b3 features",
            "dataset": args.data_dir,
            "n_fixtures": manifest["n_fixtures"],
            "splits": manifest["splits"],
            "leakage_passed": manifest["leakage_audit"]["passed"],
            "min_ram_gb": args.min_ram_gb,
            "ram_available_gb": snap.get("ram_available_gb"),
            "feasible": (snap.get("ram_available_gb") or 0) >= args.min_ram_gb,
        }, indent=2))
        return 0

    res = train(args)
    print(f"[oci27-train] test F1={res['test_metrics']['f1']:.4f} "
          f"threshold={res['threshold']}")
    print(f"[oci27-train] artifact -> {res['artifact']['path']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
