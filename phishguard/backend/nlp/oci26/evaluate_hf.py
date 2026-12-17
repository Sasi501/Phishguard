"""OCI26 — held-out evaluation for HF sequence-classifiers and XLM-R zero-shot.

Resource-gated: refuses to load torch/transformers unless enough RAM is free.
Fixes the OCI24 XLM-R polarity defect by looking up the "phishing scam" label
score explicitly instead of assuming scores[0].
"""
from __future__ import annotations

import argparse
import json
import os
import sys

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from nlp.oci26 import common  # noqa: E402

XLMR_REPO = "joeddav/xlm-roberta-large-xnli"
XLMR_REVISION = "b227ee8435ceadfa86dc1368a34254e2838bf242"
DISTILBERT_ID = "distilbert/distilbert-base-uncased"
DISTILBERT_REVISION = "12040accade4e8a0f71eabdb258fecc2e7e948be"


def _resource_gate(args, kind: str) -> dict:
    snap = common.resource_snapshot()
    req = args.min_available_gb
    ok = snap.get("ram_available_gb") is not None and snap["ram_available_gb"] >= req
    return {"ok": ok, "required_gb": req, "snapshot": snap,
            "reason": None if ok else f"{kind}: {snap.get('ram_available_gb')}GB available < {req}GB required"}


def _load_seqclf(args):
    import torch
    from transformers import AutoModelForSequenceClassification, AutoTokenizer
    torch.set_num_threads(args.torch_threads)
    src = args.model_path or DISTILBERT_ID
    revision = None if args.model_path else DISTILBERT_REVISION
    tok = AutoTokenizer.from_pretrained(src, revision=revision)
    model = AutoModelForSequenceClassification.from_pretrained(src, revision=revision, num_labels=2)
    model.eval()
    return tok, model


def _seqclf_probs(tok, model, texts, batch_size: int, max_length: int) -> np.ndarray:
    import torch
    probs = []
    with torch.no_grad():
        for i in range(0, len(texts), batch_size):
            batch = texts[i:i + batch_size]
            enc = tok(batch, return_tensors="pt", truncation=True, padding=True, max_length=max_length)
            logits = model(**enc).logits
            p = torch.nn.functional.softmax(logits, dim=-1)[:, 1].cpu().numpy()
            probs.append(p)
    return np.concatenate(probs) if probs else np.array([])


def _load_zero_shot(args):
    from transformers import pipeline
    return pipeline(
        "zero-shot-classification",
        model=XLMR_REPO,
        revision=XLMR_REVISION,
        device=-1,
    )


XLMR_MAX_CHARS = 1200


def _zero_shot_probs(pipe, texts) -> np.ndarray:
    labels = ["phishing scam", "legitimate message"]
    out = []
    for text in texts:
        # Bound compute: zero-shot NLI is expensive on CPU; cap chars.
        res = pipe(text[:XLMR_MAX_CHARS], candidate_labels=labels,
                   hypothesis_template="This message is {}.")
        score_map = dict(zip(res.get("labels", []), res.get("scores", [])))
        # OCI24 fix: never assume scores[0] is phishing — look up the label.
        out.append(float(score_map.get("phishing scam", 0.0)))
    return np.array(out, dtype=float)


def _split_results(df, probs, threshold: float) -> dict:
    y = df[common.LABEL_COL].to_numpy(dtype=int)
    res = {
        "n": int(len(df)),
        "at_0.5": common.metrics_at_threshold(y, probs, 0.5),
        "at_selected_threshold": common.metrics_at_threshold(y, probs, threshold),
    }
    if "source" in df.columns:
        res["per_source"] = {
            src: common.metrics_at_threshold(
                g[common.LABEL_COL].to_numpy(dtype=int),
                probs[g.index.to_numpy()], threshold,
            ) for src, g in df.groupby("source")
        }
    if "language" in df.columns:
        res["by_language"] = common.group_metrics(df, probs, threshold, ["language"])["language"]
    return res


def run(args) -> int:
    common.ensure_dirs()
    kind = "xlmr_zero_shot" if args.mode == "xlmr" else "hf_seqcls"
    gate = _resource_gate(args, kind)
    status_path = os.path.join(common.RESULTS_DIR, f"{args.model_name}_eval_status.json")
    if not gate["ok"]:
        common.write_json(status_path, {"status": "BLOCKED", "reason": gate["reason"],
                                        "snapshot": gate["snapshot"], "utc": common.utcnow()})
        print(f"[oci26] {kind} eval BLOCKED: {gate['reason']}", file=sys.stderr)
        return 2

    splits = common.load_all_splits(args.data_dir)
    eval_names = [s for s in args.splits.split(",") if s in splits]
    results = {"model_name": args.model_name, "mode": args.mode,
               "created_utc": common.utcnow(), "config": vars(args), "splits": {}}

    if args.mode == "xlmr":
        pipe = _load_zero_shot(args)
        for name in eval_names:
            df = splits[name]
            if args.max_samples:
                df = df.sample(n=min(args.max_samples, len(df)), random_state=args.seed).reset_index(drop=True)
            probs = _zero_shot_probs(pipe, df[common.TEXT_COL].tolist())
            results["splits"][name] = _split_results(df, probs, args.threshold)
        out = os.path.join(common.RESULTS_DIR, f"{args.model_name}_xlmr_metrics.json")
    else:
        tok, model = _load_seqclf(args)
        for name in eval_names:
            df = splits[name]
            if args.max_samples:
                df = df.sample(n=min(args.max_samples, len(df)), random_state=args.seed).reset_index(drop=True)
            probs = _seqclf_probs(tok, model, df[common.TEXT_COL].tolist(), args.batch_size, args.max_length)
            results["splits"][name] = _split_results(df, probs, args.threshold)
        out = os.path.join(common.RESULTS_DIR, f"{args.model_name}_hf_metrics.json")

    # Latency benchmark on a small test subset.
    bench_df = splits.get("test", splits[eval_names[0]])
    if args.max_samples:
        bench_df = bench_df.sample(n=min(args.max_samples, len(bench_df)), random_state=args.seed)
    bench_texts = bench_df[common.TEXT_COL].head(args.bench_samples).tolist()
    if args.mode == "xlmr":
        results["latency_benchmark"] = common.benchmark_predict(
            lambda texts: _zero_shot_probs(pipe, texts), bench_texts,
            warmup=args.bench_warmup, max_samples=min(args.bench_samples, len(bench_texts)))
    else:
        results["latency_benchmark"] = common.benchmark_predict(
            lambda texts: _seqclf_probs(tok, model, texts, args.batch_size, args.max_length),
            bench_texts, warmup=args.bench_warmup, max_samples=min(args.bench_samples, len(bench_texts)))

    common.write_json(out, results)
    common.write_json(status_path, {"status": "EVALUATED", "metrics": out, "utc": common.utcnow()})
    print(f"[oci26] wrote {out}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="OCI26 HF/XLM-R held-out evaluation")
    ap.add_argument("--data-dir", default=common.DATA_DIR)
    ap.add_argument("--mode", choices=["seqcls", "xlmr"], default="seqcls")
    ap.add_argument("--model-name", default="distilbert_oci26_v1")
    ap.add_argument("--model-path", default="", help="local HF dir; empty = pinned distilbert-base")
    ap.add_argument("--splits", default="test,external_eval")
    ap.add_argument("--threshold", type=float, default=0.5)
    ap.add_argument("--max-samples", type=int, default=0)
    ap.add_argument("--batch-size", type=int, default=8)
    ap.add_argument("--max-length", type=int, default=256)
    ap.add_argument("--bench-samples", type=int, default=64)
    ap.add_argument("--bench-warmup", type=int, default=4)
    ap.add_argument("--torch-threads", type=int, default=4)
    ap.add_argument("--min-available-gb", type=float, default=4.0)
    ap.add_argument("--seed", type=int, default=25)
    args = ap.parse_args()
    return run(args)


if __name__ == "__main__":
    raise SystemExit(main())
