"""OCI26 — reproducible DistilBERT fine-tune on the OCI25 corpus.

Resource-aware: refuses to start unless enough RAM is available (transformer
fine-tuning needs several GB). Use --plan-only to emit the exact run plan on
constrained hosts. Seeds are fixed; validation drives early stopping/model
selection; test/external eval are separate scripts (evaluate_hf.py).
"""
from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from nlp.oci26 import common  # noqa: E402

MODEL_ID = "distilbert/distilbert-base-uncased"
MODEL_REVISION = "12040accade4e8a0f71eabdb258fecc2e7e948be"  # pinned (MODEL_MANIFEST.json)


def build_plan(args) -> dict:
    splits = common.load_all_splits(args.data_dir)
    counts = {k: len(v) for k, v in splits.items()}
    est_train_steps = int(np_ceil(counts["train"] / (args.batch_size * max(1, args.grad_accum)))) * args.epochs if args.max_train_samples == 0 else int(np_ceil(min(args.max_train_samples, counts["train"]) / (args.batch_size * max(1, args.grad_accum)))) * args.epochs
    return {
        "model_id": MODEL_ID,
        "revision": MODEL_REVISION,
        "dataset": os.path.abspath(args.data_dir),
        "counts": counts,
        "max_train_samples": args.max_train_samples or "all",
        "epochs": args.epochs,
        "batch_size": args.batch_size,
        "grad_accum": args.grad_accum,
        "max_length": args.max_length,
        "lr": args.lr,
        "warmup_ratio": args.warmup_ratio,
        "weight_decay": args.weight_decay,
        "seed": args.seed,
        "estimated_optimizer_steps": est_train_steps,
        "early_stopping": "eval_loss, patience via save_total_limit=1 + load_best_model_at_end",
        "output_dir": os.path.abspath(args.output_dir),
    }


def np_ceil(a: float, b: float = 1.0) -> int:
    import math
    return int(math.ceil(a / b))


def resource_check(args, plan: dict) -> dict:
    snap = common.resource_snapshot()
    # Rough floor: weights+grads+Adam ~= 1.6GB for 66M params, plus activations,
    # tokenizer/dataset overhead, OS headroom. Conservative default 6GB.
    required = args.min_available_gb
    ok = (snap.get("ram_available_gb") is not None and snap["ram_available_gb"] >= required)
    return {
        "ok": ok,
        "required_available_gb": required,
        "snapshot": snap,
        "reason": None if ok else (
            f"insufficient RAM: {snap.get('ram_available_gb')}GB available < "
            f"{required}GB required for safe CPU fine-tuning"
        ),
        "plan": plan,
    }


def run(args) -> int:
    common.ensure_dirs()
    plan = build_plan(args)
    check = resource_check(args, plan)
    status_path = os.path.join(common.RESULTS_DIR, "distilbert_oci26_status.json")
    if args.plan_only:
        print(json.dumps({"plan": plan, "resource_check": check}, indent=2))
        return 0
    if not check["ok"]:
        common.write_json(status_path, {"status": "BLOCKED", "reason": check["reason"],
                                        "plan": plan, "snapshot": check["snapshot"],
                                        "utc": common.utcnow()})
        print(f"[oci26] distilbert BLOCKED: {check['reason']}", file=sys.stderr)
        return 2

    # Heavy imports only after the resource gate passes.
    import random
    import numpy as np
    import torch
    from datasets import Dataset
    from transformers import (
        AutoModelForSequenceClassification,
        AutoTokenizer,
        DataCollatorWithPadding,
        Trainer,
        TrainingArguments,
    )

    seed = args.seed
    random.seed(seed); np.random.seed(seed); torch.manual_seed(seed)
    try:
        torch.set_num_threads(args.torch_threads)
    except Exception:
        pass

    out_dir = args.output_dir
    os.makedirs(out_dir, exist_ok=True)
    log_path = os.path.join(common.LOGS_DIR, "distilbert_train.log")
    common.append_log(log_path, f"start plan={json.dumps(plan)}")

    tokenizer = AutoTokenizer.from_pretrained(MODEL_ID, revision=MODEL_REVISION)
    model = AutoModelForSequenceClassification.from_pretrained(
        MODEL_ID, revision=MODEL_REVISION, num_labels=2,
    )

    def load(name):
        df = common.load_split(args.data_dir, name)
        if name == "train" and args.max_train_samples:
            df = df.sample(n=min(args.max_train_samples, len(df)), random_state=seed).reset_index(drop=True)
        return Dataset.from_pandas(df[[common.TEXT_COL, common.LABEL_COL]].reset_index(drop=True))

    def tok(batch):
        return tokenizer(batch[common.TEXT_COL], truncation=True, max_length=args.max_length)

    train_ds = load("train").map(tok, batched=True, batch_size=256, remove_columns=[common.TEXT_COL])
    val_ds = load("val").map(tok, batched=True, batch_size=256, remove_columns=[common.TEXT_COL])
    common.append_log(log_path, f"tokenized train={len(train_ds)} val={len(val_ds)}")

    targs = TrainingArguments(
        output_dir=out_dir,
        num_train_epochs=args.epochs,
        per_device_train_batch_size=args.batch_size,
        per_device_eval_batch_size=args.eval_batch_size,
        gradient_accumulation_steps=args.grad_accum,
        learning_rate=args.lr,
        warmup_ratio=args.warmup_ratio,
        weight_decay=args.weight_decay,
        eval_strategy="epoch",
        save_strategy="epoch",
        save_total_limit=1,
        load_best_model_at_end=True,
        metric_for_best_model="eval_loss",
        greater_is_better=False,
        logging_steps=20,
        report_to=[],
        seed=seed,
        data_seed=seed,
        dataloader_num_workers=0,
        fp16=False,
        bf16=False,
    )
    trainer = Trainer(
        model=model,
        args=targs,
        train_dataset=train_ds,
        eval_dataset=val_ds,
        data_collator=DataCollatorWithPadding(tokenizer=tokenizer),
    )
    trainer.train()
    trainer.save_model(out_dir)
    tokenizer.save_pretrained(out_dir)
    metrics = trainer.evaluate(eval_dataset=val_ds)
    common.write_json(os.path.join(out_dir, "oci26_train_metrics.json"), metrics)
    common.write_json(status_path, {"status": "TRAINED", "output_dir": out_dir,
                                    "val_metrics": metrics, "plan": plan,
                                    "utc": common.utcnow()})
    common.append_log(log_path, f"done metrics={metrics}")
    print(f"[oci26] distilbert trained -> {out_dir}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="OCI26 DistilBERT fine-tune (resource-gated)")
    ap.add_argument("--data-dir", default=common.DATA_DIR)
    ap.add_argument("--output-dir", default=os.path.join(common.MODELS_DIR, "distilbert_oci26_v1"))
    ap.add_argument("--model-name", default="distilbert_oci26_v1")
    ap.add_argument("--seed", type=int, default=25)
    ap.add_argument("--epochs", type=int, default=2)
    ap.add_argument("--batch-size", type=int, default=8)
    ap.add_argument("--eval-batch-size", type=int, default=16)
    ap.add_argument("--grad-accum", type=int, default=1)
    ap.add_argument("--max-length", type=int, default=256)
    ap.add_argument("--lr", type=float, default=2e-5)
    ap.add_argument("--warmup-ratio", type=float, default=0.06)
    ap.add_argument("--weight-decay", type=float, default=0.01)
    ap.add_argument("--max-train-samples", type=int, default=0, help="0 = all")
    ap.add_argument("--torch-threads", type=int, default=4)
    ap.add_argument("--min-available-gb", type=float, default=6.0)
    ap.add_argument("--plan-only", action="store_true")
    args = ap.parse_args()
    return run(args)


if __name__ == "__main__":
    raise SystemExit(main())
