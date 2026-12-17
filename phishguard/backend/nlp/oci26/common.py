"""Shared helpers for OCI26 NLP experiments."""
from __future__ import annotations

import hashlib
import json
import os
import time
from datetime import datetime, timezone
from typing import Callable, Iterable

import numpy as np
import pandas as pd

NLP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BACKEND_DIR = os.path.dirname(NLP_DIR)
DATA_DIR = os.path.join(NLP_DIR, "data", "engineered", "oci25-final")
OCI26_DIR = os.path.join(NLP_DIR, "oci26")
MODELS_DIR = os.path.join(OCI26_DIR, "models")
RESULTS_DIR = os.path.join(OCI26_DIR, "results")
LOGS_DIR = os.path.join(OCI26_DIR, "logs")

SPLIT_FILES = {
    "train": "train.csv",
    "val": "val.csv",
    "test": "test.csv",
    "external_eval": "external_eval/combined.csv",
}
EVAL_SOURCES = [
    "phishing_validation_zenodo",
    "tamarillo_agent_phishing",
    "codered_synthetic_examples",
]

TEXT_COL = "text"
LABEL_COL = "label"
GROUP_COLS = ["source", "category", "benign_subtype", "threat_category", "language"]


def ensure_dirs() -> None:
    for d in (MODELS_DIR, RESULTS_DIR, LOGS_DIR):
        os.makedirs(d, exist_ok=True)


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_text(s: str) -> str:
    return hashlib.sha256((s or "").encode("utf-8", "replace")).hexdigest()


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def write_json(path: str, obj) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False)


def append_log(path: str, line: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(f"{utcnow()} {line}\n")


def load_split(data_dir: str, name: str) -> pd.DataFrame:
    path = os.path.join(data_dir, SPLIT_FILES[name])
    df = pd.read_csv(path, dtype={"label": int})
    df[TEXT_COL] = df[TEXT_COL].fillna("").astype(str)
    df[LABEL_COL] = df[LABEL_COL].astype(int)
    for col in df.columns:
        if col not in (TEXT_COL, LABEL_COL):
            df[col] = df[col].fillna("")
    return df


def load_all_splits(data_dir: str) -> dict[str, pd.DataFrame]:
    return {name: load_split(data_dir, name) for name in SPLIT_FILES}


def _safe_div(a: float, b: float) -> float | None:
    return float(a / b) if b else None


def ece(y_true: np.ndarray, y_prob: np.ndarray, n_bins: int = 15) -> float:
    """Expected calibration error over equal-width probability bins."""
    y_true = np.asarray(y_true, dtype=int)
    y_prob = np.asarray(y_prob, dtype=float)
    if y_true.size == 0:
        return float("nan")
    bins = np.linspace(0.0, 1.0, n_bins + 1)
    inds = np.digitize(y_prob, bins) - 1
    inds = np.clip(inds, 0, n_bins - 1)
    total = float(len(y_true))
    err = 0.0
    for b in range(n_bins):
        mask = inds == b
        if not mask.any():
            continue
        conf = float(y_prob[mask].mean())
        acc = float(y_true[mask].mean())
        err += (mask.sum() / total) * abs(acc - conf)
    return float(err)


def metrics_at_threshold(y_true, y_prob, threshold: float = 0.5) -> dict:
    from sklearn.metrics import (
        average_precision_score,
        brier_score_loss,
        confusion_matrix,
        roc_auc_score,
    )

    y_true = np.asarray(y_true, dtype=int)
    y_prob = np.asarray(y_prob, dtype=float)
    y_pred = (y_prob >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    f1 = _safe_div(2 * tp, 2 * tp + fp + fn)
    out = {
        "n": int(len(y_true)),
        "positives": int(y_true.sum()),
        "negatives": int(len(y_true) - y_true.sum()),
        "threshold": float(threshold),
        "tp": int(tp),
        "fp": int(fp),
        "tn": int(tn),
        "fn": int(fn),
        "precision": float(precision if precision is not None else 0.0),
        "recall": float(recall if recall is not None else 0.0),
        "f1": float(f1 if f1 is not None else 0.0),
        "fpr": float(_safe_div(fp, fp + tn) or 0.0),
        "fnr": float(_safe_div(fn, fn + tp) or 0.0),
        "accuracy": float((tp + tn) / max(1, len(y_true))),
        "brier_score": float(brier_score_loss(y_true, y_prob)),
        "ece_15bin": float(ece(y_true, y_prob)),
    }
    try:
        out["roc_auc"] = float(roc_auc_score(y_true, y_prob)) if len(set(y_true)) > 1 else None
    except Exception:
        out["roc_auc"] = None
    try:
        out["pr_auc"] = float(average_precision_score(y_true, y_prob)) if len(set(y_true)) > 1 else None
    except Exception:
        out["pr_auc"] = None
    return out


def choose_threshold(y_true, y_prob, metric: str = "f1") -> dict:
    """Pick a decision threshold on validation probabilities.

    Primary: maximize F1. Tie-break: higher recall, then lower FPR, then the
    threshold closest to 0.5 for stability.
    """
    y_true = np.asarray(y_true, dtype=int)
    y_prob = np.asarray(y_prob, dtype=float)
    candidates = np.unique(np.concatenate([[0.05, 0.1, 0.3, 0.5, 0.7, 0.9], np.linspace(0.05, 0.95, 91)]))
    best = None
    for t in candidates:
        m = metrics_at_threshold(y_true, y_prob, float(t))
        key = (m["f1"], m["recall"], -m["fpr"], -abs(float(t) - 0.5))
        if best is None or key > best[0]:
            best = (key, float(t), m)
    return {"threshold": best[1], "selection_metric": metric, "val_metrics_at_selected": best[2]}


def group_metrics(df: pd.DataFrame, y_prob, threshold: float, cols: Iterable[str]) -> dict:
    """Per-group metrics for the requested columns (combined key)."""
    probs = np.asarray(y_prob, dtype=float)
    out = {}
    work = df.copy()
    work["__prob"] = probs
    work["__pred"] = (probs >= threshold).astype(int)
    for col in cols:
        if col not in work.columns:
            continue
        bucket = {}
        for key, g in work.groupby(col, dropna=False):
            k = str(key)
            yt = g[LABEL_COL].to_numpy(dtype=int)
            yp = (g["__prob"].to_numpy(dtype=float) >= threshold).astype(int)
            if len(set(yt)) < 2:
                # Single-class group: count-based rates only; P/R/F1 are
                # undefined when the group has no positives (all-benign) —
                # report null rather than a misleading 0.
                tn = int(((yt == 0) & (yp == 0)).sum())
                fp = int(((yt == 0) & (yp == 1)).sum())
                fn = int(((yt == 1) & (yp == 0)).sum())
                tp = int(((yt == 1) & (yp == 1)).sum())
                has_pos = int(yt.sum()) > 0
                bucket[k] = {
                    "n": int(len(g)), "positives": int(yt.sum()),
                    "tp": tp, "fp": fp, "tn": tn, "fn": fn,
                    "precision": (_safe_div(tp, tp + fp) if has_pos else None),
                    "recall": (_safe_div(tp, tp + fn) if has_pos else None),
                    "f1": (_safe_div(2 * tp, 2 * tp + fp + fn) if has_pos else None),
                    "fpr": _safe_div(fp, fp + tn), "fnr": _safe_div(fn, fn + tp),
                }
            else:
                bucket[k] = metrics_at_threshold(g[LABEL_COL].to_numpy(dtype=int),
                                                 g["__prob"].to_numpy(dtype=float), threshold)
        out[col] = bucket
    return out


def resource_snapshot() -> dict:
    snap = {"utc": utcnow()}
    try:
        import psutil
        vm = psutil.virtual_memory()
        snap.update({
            "ram_total_gb": round(vm.total / 1e9, 2),
            "ram_available_gb": round(vm.available / 1e9, 2),
            "ram_used_percent": vm.percent,
        })
        snap["process_rss_mb"] = round(psutil.Process().memory_info().rss / 1e6, 1)
    except Exception:
        snap["ram_available_gb"] = None
    try:
        import torch  # noqa: F401
        snap["torch_available"] = True
    except Exception:
        snap["torch_available"] = False
    return snap


def benchmark_predict(predict_proba: Callable[[list[str]], np.ndarray],
                      texts: list[str], warmup: int = 8,
                      max_samples: int = 256) -> dict:
    """CPU latency benchmark for a predict_proba(texts)->(n,2) callable."""
    sample = list(texts[:max_samples])
    for t in sample[:warmup]:
        predict_proba([t])
    lat = []
    t0 = time.perf_counter()
    for t in sample:
        s = time.perf_counter()
        predict_proba([t])
        lat.append((time.perf_counter() - s) * 1000.0)
    total = time.perf_counter() - t0
    arr = np.asarray(lat, dtype=float)
    return {
        "n": int(len(sample)),
        "total_seconds": round(total, 4),
        "per_sample_ms": {
            "mean": round(float(arr.mean()), 3),
            "p50": round(float(np.percentile(arr, 50)), 3),
            "p95": round(float(np.percentile(arr, 95)), 3),
            "max": round(float(arr.max()), 3),
        },
        "samples_per_second": round(len(sample) / total, 3) if total > 0 else None,
    }
