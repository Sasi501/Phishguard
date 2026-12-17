"""OCI27 — torch-backed vision model evaluation (resource-gated).

Evaluates a scorer (existing served weights OR trained linear probe) over the
OCI27 fixture splits and robustness variants. Records classification metrics,
per-scenario/theme/viewport breakdowns, CPU latency and memory.

Usage:
    py -3 -m vision_module.oci27.evaluate_torch --backend existing
    py -3 -m vision_module.oci27.evaluate_torch --backend probe \
        --model vision_module/oci27/models/oci27_probe.joblib
"""
from __future__ import annotations

import argparse
import io
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))))

from vision_module.oci27 import common, dataset  # noqa: E402


def _variant_payloads(png_bytes: bytes) -> dict[str, bytes]:
    """Robustness variants of one fixture image (all local PIL ops)."""
    from PIL import Image, ImageOps
    img = Image.open(io.BytesIO(png_bytes)).convert("RGB")
    out = {"orig": png_bytes}

    small = img.resize((img.width // 2, img.height // 2), Image.BILINEAR)
    buf = io.BytesIO(); small.save(buf, "PNG"); out["resize_50pct"] = buf.getvalue()

    tiny = img.resize((max(16, img.width // 4), max(16, img.height // 4)),
                      Image.BILINEAR)
    buf = io.BytesIO(); tiny.save(buf, "PNG"); out["resize_25pct"] = buf.getvalue()

    buf = io.BytesIO(); img.save(buf, "JPEG", quality=30); out["jpeg_q30"] = buf.getvalue()
    buf = io.BytesIO(); img.save(buf, "JPEG", quality=85); out["jpeg_q85"] = buf.getvalue()

    gray = ImageOps.grayscale(img).convert("RGB")
    buf = io.BytesIO(); gray.save(buf, "PNG"); out["grayscale"] = buf.getvalue()

    inv = ImageOps.invert(img)
    buf = io.BytesIO(); inv.save(buf, "PNG"); out["inverted"] = buf.getvalue()
    return out


def _read_records(split: str) -> list[dict]:
    manifest = dataset.load_manifest()
    return dataset.records_for_split(manifest, split)


def _score_rows(scorer, records: list[dict], data_dir: str,
                variant: str | None = None) -> list[dict]:
    rows = []
    for r in records:
        path = dataset.image_path(data_dir, r)
        with open(path, "rb") as f:
            payload = f.read()
        if variant:
            payload = _variant_payloads(payload)[variant]
        try:
            score = float(scorer(payload))
        except Exception as exc:
            score = float("nan")
            r = dict(r); r["error"] = f"{type(exc).__name__}:{exc}"
        rows.append({**{k: r[k] for k in
                         ("fixture_id", "label", "scenario", "brand",
                          "template", "theme", "viewport", "group", "split")},
                     "score": score})
    return rows


def evaluate_backend(name: str, scorer, data_dir: str,
                     bench_n: int = 48) -> dict:
    import numpy as np
    import psutil

    proc = psutil.Process()
    rss_before = proc.memory_info().rss / 1e6

    # warmup + latency on test payloads
    test_records = _read_records("test")
    payloads = []
    for r in test_records[:bench_n]:
        with open(dataset.image_path(data_dir, r), "rb") as f:
            payloads.append(f.read())
    bench = common.benchmark_callable(scorer, payloads,
                                      warmup=2, max_samples=bench_n)
    rss_after = proc.memory_info().rss / 1e6

    # scores per split at threshold 0.5
    splits_out = {}
    for split in ("train", "val", "test"):
        records = _read_records(split)
        rows = _score_rows(scorer, records, data_dir)
        ok = np.array([not np.isnan(r["score"]) for r in rows])
        yt = np.array([r["label"] for r, o in zip(rows, ok) if o])
        yp = np.array([r["score"] for r, o in zip(rows, ok) if o])
        m = common.metrics_at_threshold(yt, yp, 0.5)
        splits_out[split] = {
            "n_scored": int(len(yt)),
            "n_errors": int((~ok).sum()),
            "at_0.5": m,
            "by_scenario": common.slice_metrics(
                [r for r, o in zip(rows, ok) if o], "scenario", 0.5),
            "by_theme": common.slice_metrics(
                [r for r, o in zip(rows, ok) if o], "theme", 0.5),
            "by_viewport": common.slice_metrics(
                [r for r, o in zip(rows, ok) if o], "viewport", 0.5),
            "by_brand": common.slice_metrics(
                [r for r, o in zip(rows, ok) if o], "brand", 0.5),
        }
    # robustness variants on a bounded test subset
    robustness = {}
    variants = ["orig", "resize_50pct", "resize_25pct", "jpeg_q30",
                "jpeg_q85", "grayscale", "inverted"]
    sub = test_records[: max(8, bench_n // 2)]
    for var in variants:
        rows = _score_rows(scorer, sub, data_dir, variant=None if var == "orig" else var)
        yt = [r["label"] for r in rows]
        yp = [r["score"] for r in rows]
        robustness[var] = common.metrics_at_threshold(yt, yp, 0.5)

    return {
        "backend": name,
        "threshold": 0.5,
        "splits": splits_out,
        "robustness_test_subset": {"n": len(sub), "variants": robustness},
        "latency": bench,
        "memory": {
            "process_rss_mb_before": round(rss_before, 1),
            "process_rss_mb_after": round(rss_after, 1),
            "rss_delta_mb": round(rss_after - rss_before, 1),
        },
        "resource_snapshot": common.resource_snapshot(),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="OCI27 torch vision evaluation")
    ap.add_argument("--backend", choices=["existing", "probe", "both"],
                    default="existing")
    ap.add_argument("--model", default=os.path.join(
        common.MODELS_DIR, "oci27_probe.joblib"))
    ap.add_argument("--data-dir", default=common.FIXTURES_DIR)
    ap.add_argument("--min-ram-gb", type=float, default=3.0)
    ap.add_argument("--bench-n", type=int, default=48)
    ap.add_argument("--out", default="")
    args = ap.parse_args()

    common.ensure_dirs()
    avail = common.resource_snapshot().get("ram_available_gb")
    if avail is None or avail < args.min_ram_gb:
        print(f"[oci27-eval] BLOCKED: {avail}GB available < "
              f"{args.min_ram_gb}GB required for torch evaluation")
        return 2

    results = {"milestone": "OCI27", "utc": common.utcnow(), "backends": {}}
    if args.backend in ("existing", "both"):
        from vision_module.oci27 import torch_common
        scorer = torch_common.existing_model_scorer()
        results["backends"]["existing_served_weights"] = evaluate_backend(
            "existing_served_weights", scorer, args.data_dir, args.bench_n)
        results["backends"]["existing_served_weights"]["weights"] = {
            "path": common.SERVED_WEIGHTS,
            "sha256": common.sha256_file(common.SERVED_WEIGHTS)
            if os.path.exists(common.SERVED_WEIGHTS) else None,
            "provenance": "oci24_placeholder_scaffold (2 identical images)",
        }
    if args.backend in ("probe", "both"):
        if not os.path.exists(args.model):
            print(f"[oci27-eval] probe model not found: {args.model}")
            results["backends"]["linear_probe"] = {"status": "NOT_TRAINED"}
        else:
            from vision_module.oci27 import torch_common
            scorer, art = torch_common.probe_scorer(args.model)
            results["backends"]["linear_probe"] = evaluate_backend(
                "linear_probe", scorer, args.data_dir, args.bench_n)
            results["backends"]["linear_probe"]["artifact"] = {
                "path": os.path.abspath(args.model),
                "sha256": common.sha256_file(args.model),
                "threshold": art.get("threshold"),
            }

    out = args.out or os.path.join(
        common.RESULTS_DIR, f"oci27_torch_eval_{args.backend}.json")
    common.write_json(out, results)
    print(f"[oci27-eval] wrote {out}")
    for name, res in results["backends"].items():
        if "splits" in res:
            t = res["splits"]["test"]["at_0.5"]
            print(f"[oci27-eval] {name}: test F1={t['f1']:.4f} "
                  f"FPR={t['fpr']:.4f} AUC={t.get('roc_auc')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
