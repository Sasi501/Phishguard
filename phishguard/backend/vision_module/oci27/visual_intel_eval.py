"""OCI27 — visual-intel evidence pipeline evaluation on OCI27 fixtures.

Runs ``visual_intel.analyze_visual_intelligence`` with the EfficientNet
classifier DISABLED (``do_vision=False``) so this measures the *evidence*
pipeline only: OCR tokens, colour palette, login vocabulary, domain
relation. This is the honest separation required by OCI27 — screenshot
classification (vision model) vs brand similarity / OCR evidence.

Feasible locally: PIL + heuristics only. OCR engine may be unavailable on
this host; that is recorded, not hidden.
"""
from __future__ import annotations

import argparse
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))))

import numpy as np  # noqa: E402

from vision_module.oci27 import common, dataset  # noqa: E402


def _predicted_positive(result: dict) -> bool:
    """Same rule as vision_module.evaluate_visual_intel: a brand candidate at
    medium+ confidence on a non-official domain counts as positive."""
    for c in result.get("brand_candidates") or []:
        if c.get("confidence") in ("medium", "high"):
            rel = (c.get("domain_evidence") or {}).get("relation")
            if rel != "official":
                return True
    return False


def run_eval(split: str = "test", data_dir: str = common.FIXTURES_DIR,
             max_cases: int = 0, do_ocr: bool = True) -> dict:
    from vision_module.visual_intel import analyze_visual_intelligence

    manifest = dataset.load_manifest(data_dir)
    records = dataset.records_for_split(manifest, split)
    if max_cases:
        records = records[:max_cases]

    rows = []
    t0 = time.time()
    for i, r in enumerate(records):
        path = dataset.image_path(data_dir, r)
        with open(path, "rb") as f:
            img = f.read()
        res = analyze_visual_intelligence(
            img, page_url=r["url_bar"], input_scope="oci27_fixture",
            do_vision=False, do_ocr=do_ocr)
        top = (res.get("brand_candidates") or [{}])[0]
        rows.append({
            "fixture_id": r["fixture_id"], "label": r["label"],
            "scenario": r["scenario"], "brand": r["brand"],
            "template": r["template"], "theme": r["theme"],
            "viewport": r["viewport"], "group": r["group"],
            "predicted": _predicted_positive(res),
            "top_brand": top.get("brand"),
            "top_score": top.get("similarity_score"),
            "top_confidence": top.get("confidence"),
            "ocr_status": (res.get("features", {}).get("ocr") or {}).get("status"),
            "vision_status": (res.get("features", {}).get("vision") or {}).get("status"),
            "status": res.get("status"),
            "elapsed_ms": res.get("elapsed_ms"),
        })
        if (i + 1) % 50 == 0:
            print(f"[oci27-vi] {i+1}/{len(records)}")

    # binary metrics: treat 'predicted' as phishing-probability proxy is not
    # possible (rule-based), so report confusion-style counts at the rule.
    yt = np.array([r["label"] for r in rows], dtype=int)
    yp = np.array([1 if r["predicted"] else 0 for r in rows], dtype=int)
    tn = int(((yt == 0) & (yp == 0)).sum()); fp = int(((yt == 0) & (yp == 1)).sum())
    fn = int(((yt == 1) & (yp == 0)).sum()); tp = int(((yt == 1) & (yp == 1)).sum())
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0

    per_scenario = {}
    for scen in sorted({r["scenario"] for r in rows}):
        sub = [r for r in rows if r["scenario"] == scen]
        s_yt = np.array([r["label"] for r in sub]); s_yp = np.array(
            [1 if r["predicted"] else 0 for r in sub])
        s_tp = int(((s_yt == 1) & (s_yp == 1)).sum())
        s_fp = int(((s_yt == 0) & (s_yp == 1)).sum())
        s_fn = int(((s_yt == 1) & (s_yp == 0)).sum())
        s_tn = int(((s_yt == 0) & (s_yp == 0)).sum())
        s_p = s_tp / (s_tp + s_fp) if s_tp + s_fp else 0.0
        s_r = s_tp / (s_tp + s_fn) if s_tp + s_fn else 0.0
        per_scenario[scen] = {
            "n": len(sub), "tp": s_tp, "fp": s_fp, "tn": s_tn, "fn": s_fn,
            "precision": round(s_p, 4), "recall": round(s_r, 4),
            "f1": round(2 * s_p * s_r / (s_p + s_r) if s_p + s_r else 0.0, 4),
        }

    ocr_counts = {}
    for r in rows:
        ocr_counts[r["ocr_status"]] = ocr_counts.get(r["ocr_status"], 0) + 1

    return {
        "eval": "oci27_visual_intel_evidence_only",
        "note": ("Evidence pipeline only — EfficientNet vision score disabled "
                 "(do_vision=False). Measures brand-similarity/OCR/domain "
                 "signals, NOT screenshot classification."),
        "split": split, "n": len(rows),
        "elapsed_s": round(time.time() - t0, 1),
        "overall": {"tp": tp, "fp": fp, "tn": tn, "fn": fn,
                    "precision": round(prec, 4), "recall": round(rec, 4),
                    "f1": round(f1, 4), "fpr": round(fpr, 4)},
        "per_scenario": per_scenario,
        "ocr_status_counts": ocr_counts,
        "rows": rows,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="OCI27 visual-intel fixture eval")
    ap.add_argument("--split", default="test")
    ap.add_argument("--data-dir", default=common.FIXTURES_DIR)
    ap.add_argument("--max-cases", type=int, default=0)
    ap.add_argument("--no-ocr", action="store_true")
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    res = run_eval(args.split, args.data_dir, args.max_cases,
                   do_ocr=not args.no_ocr)
    out = args.out or os.path.join(
        common.RESULTS_DIR, f"oci27_visual_intel_{args.split}.json")
    common.write_json(out, res)
    print(f"[oci27-vi] wrote {out}")
    print(json_dumps_small(res["overall"], res["per_scenario"],
                           res["ocr_status_counts"]))
    return 0


def json_dumps_small(overall, per_scenario, ocr):
    import json
    return json.dumps({"overall": overall, "per_scenario": per_scenario,
                       "ocr_status_counts": ocr}, indent=2)


if __name__ == "__main__":
    raise SystemExit(main())
