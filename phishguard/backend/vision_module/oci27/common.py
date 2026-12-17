"""Shared helpers for OCI27 vision experiments."""
from __future__ import annotations

import hashlib
import json
import os
import time
from datetime import datetime, timezone
from typing import Callable, Iterable

import numpy as np

VISION_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BACKEND_DIR = os.path.dirname(VISION_DIR)
OCI27_DIR = os.path.dirname(os.path.abspath(__file__))
FIXTURES_DIR = os.path.join(OCI27_DIR, "data", "fixtures")
MANIFEST_PATH = os.path.join(FIXTURES_DIR, "manifest.json")
SPLITS_PATH = os.path.join(FIXTURES_DIR, "splits.json")
MODELS_DIR = os.path.join(OCI27_DIR, "models")
RESULTS_DIR = os.path.join(OCI27_DIR, "results")
LOGS_DIR = os.path.join(OCI27_DIR, "logs")
SERVED_WEIGHTS = os.path.join(VISION_DIR, "models", "efficientnet_b3_phishguard.pth")

SEED = 27
LABEL_NAMES = {0: "benign", 1: "phishing"}

# Leakage groups: a (brand, template) pair is the campaign/template unit.
# Splits are assigned per group so no brand-template combination crosses splits.
GROUP_COLS = ["brand", "template"]


def ensure_dirs() -> None:
    for d in (FIXTURES_DIR, MODELS_DIR, RESULTS_DIR, LOGS_DIR):
        os.makedirs(d, exist_ok=True)


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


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


def append_log(path: str, line: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(f"{utcnow()} {line}\n")


def _safe_div(a: float, b: float):
    return float(a / b) if b else None


def ece(y_true: np.ndarray, y_prob: np.ndarray, n_bins: int = 15) -> float:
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
        err += (mask.sum() / total) * abs(float(y_true[mask].mean())
                                          - float(y_prob[mask].mean()))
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
        "tp": int(tp), "fp": int(fp), "tn": int(tn), "fn": int(fn),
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


def choose_threshold(y_true, y_prob) -> dict:
    """Maximize F1 on validation probabilities; tie-break recall, -FPR, 0.5."""
    y_true = np.asarray(y_true, dtype=int)
    y_prob = np.asarray(y_prob, dtype=float)
    candidates = np.unique(np.concatenate(
        [[0.05, 0.1, 0.3, 0.5, 0.7, 0.9], np.linspace(0.05, 0.95, 91)]))
    best = None
    for t in candidates:
        m = metrics_at_threshold(y_true, y_prob, float(t))
        key = (m["f1"], m["recall"], -m["fpr"], -abs(float(t) - 0.5))
        if best is None or key > best[0]:
            best = (key, float(t), m)
    return {"threshold": best[1], "val_metrics_at_selected": best[2]}


def slice_metrics(rows: list[dict], key: str, threshold: float) -> dict:
    """Group rows by metadata[key] and report metrics per value."""
    buckets: dict[str, list[dict]] = {}
    for r in rows:
        buckets.setdefault(str(r.get(key, "")), []).append(r)
    out = {}
    for k, rs in sorted(buckets.items()):
        yt = [int(r["label"]) for r in rs]
        yp = [float(r["score"]) for r in rs]
        out[k] = metrics_at_threshold(yt, yp, threshold)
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
    try:
        import torchvision  # noqa: F401
        snap["torchvision_available"] = True
    except Exception:
        snap["torchvision_available"] = False
    return snap


def benchmark_callable(fn: Callable[[bytes], float], payloads: list[bytes],
                       warmup: int = 2, max_samples: int = 64) -> dict:
    """Per-image latency benchmark for a bytes->phishing_prob callable."""
    sample = list(payloads[:max_samples])
    for p in sample[:warmup]:
        fn(p)
    lat = []
    t0 = time.perf_counter()
    for p in sample:
        s = time.perf_counter()
        fn(p)
        lat.append((time.perf_counter() - s) * 1000.0)
    total = time.perf_counter() - t0
    arr = np.asarray(lat, dtype=float)
    return {
        "n": int(len(sample)),
        "total_seconds": round(total, 4),
        "per_image_ms": {
            "mean": round(float(arr.mean()), 3),
            "p50": round(float(np.percentile(arr, 50)), 3),
            "p95": round(float(np.percentile(arr, 95)), 3),
            "max": round(float(arr.max()), 3),
        },
        "images_per_second": round(len(sample) / total, 3) if total > 0 else None,
    }
