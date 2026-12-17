"""Shared helpers for OCI28 ensemble audit."""
from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone

ENSEMBLE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BACKEND_DIR = os.path.dirname(ENSEMBLE_DIR)
OCI28_DIR = os.path.dirname(os.path.abspath(__file__))
RESULTS_DIR = os.path.join(OCI28_DIR, "results")
ML_DATASET = os.path.join(BACKEND_DIR, "ml", "data", "dataset.csv")


def ensure_dirs() -> None:
    os.makedirs(RESULTS_DIR, exist_ok=True)


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def write_json(path: str, obj) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False)


def resource_snapshot() -> dict:
    snap = {"utc": utcnow()}
    try:
        import psutil
        vm = psutil.virtual_memory()
        snap.update({
            "ram_total_gb": round(vm.total / 1e9, 2),
            "ram_available_gb": round(vm.available / 1e9, 2),
        })
        snap["process_rss_mb"] = round(
            psutil.Process().memory_info().rss / 1e6, 1)
    except Exception:
        snap["ram_available_gb"] = None
    return snap


def _safe_div(a, b):
    return float(a / b) if b else None


def metrics_at_threshold(y_true, y_prob, threshold=0.5) -> dict:
    import numpy as np
    from sklearn.metrics import (
        average_precision_score, brier_score_loss, confusion_matrix,
        roc_auc_score)
    y_true = np.asarray(y_true, dtype=int)
    y_prob = np.asarray(y_prob, dtype=float)
    y_pred = (y_prob >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    out = {
        "n": int(len(y_true)), "positives": int(y_true.sum()),
        "threshold": float(threshold),
        "tp": int(tp), "fp": int(fp), "tn": int(tn), "fn": int(fn),
        "precision": float(_safe_div(tp, tp + fp) or 0.0),
        "recall": float(_safe_div(tp, tp + fn) or 0.0),
        "f1": float(_safe_div(2 * tp, 2 * tp + fp + fn) or 0.0),
        "fpr": float(_safe_div(fp, fp + tn) or 0.0),
        "fnr": float(_safe_div(fn, fn + tp) or 0.0),
        "accuracy": float((tp + tn) / max(1, len(y_true))),
        "brier_score": float(brier_score_loss(y_true, y_prob)),
    }
    try:
        out["roc_auc"] = (float(roc_auc_score(y_true, y_prob))
                          if len(set(y_true)) > 1 else None)
    except Exception:
        out["roc_auc"] = None
    try:
        out["pr_auc"] = (float(average_precision_score(y_true, y_prob))
                         if len(set(y_true)) > 1 else None)
    except Exception:
        out["pr_auc"] = None
    return out


def ece(y_true, y_prob, n_bins=15) -> float:
    import numpy as np
    y_true = np.asarray(y_true, dtype=int)
    y_prob = np.asarray(y_prob, dtype=float)
    if y_true.size == 0:
        return float("nan")
    bins = np.linspace(0.0, 1.0, n_bins + 1)
    inds = np.clip(np.digitize(y_prob, bins) - 1, 0, n_bins - 1)
    total = float(len(y_true))
    err = 0.0
    for b in range(n_bins):
        mask = inds == b
        if not mask.any():
            continue
        err += (mask.sum() / total) * abs(
            float(y_true[mask].mean()) - float(y_prob[mask].mean()))
    return float(err)


def reliability_bins(y_true, y_prob, n_bins=10) -> list[dict]:
    """Equal-width calibration bins: mean confidence vs empirical rate."""
    import numpy as np
    y_true = np.asarray(y_true, dtype=int)
    y_prob = np.asarray(y_prob, dtype=float)
    bins = np.linspace(0.0, 1.0, n_bins + 1)
    inds = np.clip(np.digitize(y_prob, bins) - 1, 0, n_bins - 1)
    out = []
    for b in range(n_bins):
        mask = inds == b
        if not mask.any():
            continue
        out.append({
            "bin": b,
            "lo": round(float(bins[b]), 3),
            "hi": round(float(bins[b + 1]), 3),
            "n": int(mask.sum()),
            "mean_score": round(float(y_prob[mask].mean()), 4),
            "empirical_rate": round(float(y_true[mask].mean()), 4),
        })
    return out
