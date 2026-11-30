"""Predictive model evaluation & drift monitoring (M31).

Provides:

* ``temporal_split`` — strictly time-ordered train/test separation so
  evaluation never leaks future observations into training.
* ``evaluate`` — precision / recall / F1 / PR-AUC / ROC-AUC / Brier score /
  calibration bins / false-positive rate for (score, label, timestamp)
  records.  Metrics that are undefined for degenerate inputs are reported as
  ``None`` with an explicit note — never fabricated.
* ``drift_report`` — compares predicted-score distributions and observed
  positive rates across time windows to flag drift.  Heuristic, labelled.

All functions are pure; no model is trained here.  Trained models require an
approved, documented, time-separated dataset — see module docstring notes in
the M31 report.
"""

import math
import time
from typing import Any, Optional

# Label normalisation.
_POSITIVE = {"phishing", "malicious", "positive", "1", "bad", "threat"}
_NEGATIVE = {"safe", "benign", "negative", "0", "good", "legitimate"}


def _label_to_binary(label: Any) -> Optional[int]:
    if isinstance(label, bool):
        return int(label)
    if isinstance(label, (int, float)):
        return 1 if label else 0
    s = str(label or "").strip().lower()
    if s in _POSITIVE:
        return 1
    if s in _NEGATIVE:
        return 0
    return None


def _score_of(rec: dict) -> Optional[float]:
    for key in ("score", "risk_score", "risk_index", "probability"):
        v = rec.get(key)
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            return float(v)
    pred = rec.get("prediction")
    if isinstance(pred, dict):
        v = pred.get("score")
        if isinstance(v, (int, float)):
            return float(v)
    return None


def _time_of(rec: dict) -> Optional[float]:
    for key in ("timestamp", "observed_at", "created_at", "ts"):
        v = rec.get(key)
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            # Heuristic: seconds vs milliseconds.
            return float(v) / 1000.0 if v > 1e12 else float(v)
    return None


def _prepare(records: list[dict]) -> tuple[list[dict], dict]:
    """Normalise records → [{score,label,time}] plus coverage stats."""
    out, dropped = [], {"missing_score": 0, "missing_label": 0,
                        "missing_timestamp": 0}
    for r in records or []:
        score = _score_of(r)
        label = _label_to_binary(r.get("label", r.get("verdict")))
        ts = _time_of(r)
        if score is None:
            dropped["missing_score"] += 1
            continue
        if label is None:
            dropped["missing_label"] += 1
            continue
        if ts is None:
            dropped["missing_timestamp"] += 1
        out.append({"score": max(0.0, min(1.0, score)), "label": label,
                    "time": ts, "raw": r})
    return out, dropped


def temporal_split(records: list[dict],
                   test_fraction: float = 0.2) -> dict[str, Any]:
    """Split records by timestamp: earliest (1-f) → train, latest f → test.

    Records without timestamps cannot be placed in time and are excluded from
    both splits (counted in ``excluded``) — assigning them arbitrarily would
    risk temporal leakage.
    """
    prepared, dropped = _prepare(records)
    timed = [r for r in prepared if r["time"] is not None]
    excluded = len(prepared) - len(timed) + sum(
        dropped[k] for k in ("missing_score", "missing_label"))

    timed.sort(key=lambda r: r["time"])
    n_test = max(1, int(round(len(timed) * test_fraction))) if timed else 0
    if len(timed) > 1:
        n_test = min(n_test, len(timed) - 1)
    train = timed[:-n_test] if n_test else timed
    test = timed[-n_test:] if n_test else []

    return {
        "train": [{"score": r["score"], "label": r["label"],
                   "time": r["time"]} for r in train],
        "test": [{"score": r["score"], "label": r["label"],
                  "time": r["time"]} for r in test],
        "train_window": [train[0]["time"], train[-1]["time"]] if train else None,
        "test_window": [test[0]["time"], test[-1]["time"]] if test else None,
        "counts": {"total": len(records or []), "timed": len(timed),
                   "train": len(train), "test": len(test),
                   "excluded": excluded},
        "leakage_guard": ("Test window strictly follows train window; "
                          "records without timestamps are excluded."),
        "dropped": dropped,
    }


def _pr_auc(pairs: list[tuple[float, int]]) -> Optional[float]:
    """Average-precision approximation of PR-AUC (rank-based)."""
    pos = sum(l for _, l in pairs)
    if pos == 0:
        return None
    ordered = sorted(pairs, key=lambda p: -p[0])
    tp = fp = 0
    ap_sum = 0.0
    for _, label in ordered:
        if label:
            tp += 1
            ap_sum += tp / (tp + fp)
    return round(ap_sum / pos, 4)


def _roc_auc(pairs: list[tuple[float, int]]) -> Optional[float]:
    pos = sum(l for _, l in pairs)
    neg = len(pairs) - pos
    if pos == 0 or neg == 0:
        return None
    ordered = sorted(pairs, key=lambda p: -p[0])
    tp = fp = 0
    auc = 0.0
    prev_fpr = 0.0
    for _, label in ordered:
        if label:
            tp += 1
        else:
            fp += 1
            fpr = fp / neg
            tpr = tp / pos
            auc += (fpr - prev_fpr) * tpr
            prev_fpr = fpr
    # tail
    auc += (1.0 - prev_fpr) * (tp / pos)
    return round(auc, 4)


def _brier(pairs: list[tuple[float, int]]) -> Optional[float]:
    if not pairs:
        return None
    return round(sum((s - l) ** 2 for s, l in pairs) / len(pairs), 4)


def _calibration(pairs: list[tuple[float, int]], bins: int = 10) -> list[dict]:
    out = []
    for i in range(bins):
        lo, hi = i / bins, (i + 1) / bins
        bucket = [(s, l) for s, l in pairs if lo <= s < hi or (i == bins - 1 and s == 1.0)]
        if not bucket:
            continue
        avg_score = sum(s for s, _ in bucket) / len(bucket)
        avg_label = sum(l for _, l in bucket) / len(bucket)
        out.append({
            "bin": f"{lo:.1f}-{hi:.1f}", "count": len(bucket),
            "mean_score": round(avg_score, 4),
            "observed_rate": round(avg_label, 4),
            "gap": round(avg_score - avg_label, 4),
        })
    return out


def _ece(calib: list[dict]) -> Optional[float]:
    total = sum(c["count"] for c in calib)
    if not total:
        return None
    return round(sum(abs(c["gap"]) * c["count"] for c in calib) / total, 4)


def _metrics_at(pairs: list[tuple[float, int]], threshold: float) -> dict:
    tp = fp = tn = fn = 0
    for s, l in pairs:
        pred = s >= threshold
        if pred and l:
            tp += 1
        elif pred and not l:
            fp += 1
        elif not pred and l:
            fn += 1
        else:
            tn += 1
    precision = tp / (tp + fp) if (tp + fp) else None
    recall = tp / (tp + fn) if (tp + fn) else None
    f1 = (2 * precision * recall / (precision + recall)
          if precision is not None and recall is not None
          and (precision + recall) else None)
    fpr = fp / (fp + tn) if (fp + tn) else None
    return {"threshold": threshold, "tp": tp, "fp": fp, "tn": tn, "fn": fn,
            "precision": round(precision, 4) if precision is not None else None,
            "recall": round(recall, 4) if recall is not None else None,
            "f1": round(f1, 4) if f1 is not None else None,
            "false_positive_rate": round(fpr, 4) if fpr is not None else None}


def evaluate(records: list[dict], name: str = "model",
             threshold: float = 0.5) -> dict[str, Any]:
    """Evaluate (score,label,timestamp) records.  ``records`` may also be the
    output of :func:`temporal_split`'s ``test`` list."""
    prepared, dropped = _prepare(records)
    pairs = [(r["score"], r["label"]) for r in prepared]
    pos = sum(l for _, l in pairs)
    neg = len(pairs) - pos

    notes = []
    if not pairs:
        notes.append("No evaluable records (missing score or label).")
    if pos == 0 or neg == 0:
        notes.append("Single-class dataset — ranking/calibration metrics "
                     "are undefined and reported as null.")

    # Best-F1 threshold sweep (heuristic model selection on the eval set —
    # reported, not hidden).
    thresholds = [i / 20 for i in range(1, 20)]
    sweep = [_metrics_at(pairs, t) for t in thresholds]
    best = max((m for m in sweep if m["f1"] is not None),
               key=lambda m: m["f1"], default=None)

    calib = _calibration(pairs)
    return {
        "model": name,
        "n": len(pairs),
        "class_balance": {"positives": pos, "negatives": neg,
                          "positive_rate": round(pos / len(pairs), 4)
                          if pairs else None},
        "at_threshold": _metrics_at(pairs, threshold),
        "best_f1_threshold": best,
        "pr_auc": _pr_auc(pairs),
        "roc_auc": _roc_auc(pairs),
        "brier_score": _brier(pairs),
        "ece": _ece(calib),
        "calibration": calib,
        "dropped": dropped,
        "notes": notes,
        "heuristic": True,
    }


def compare_models(results: list[dict]) -> dict[str, Any]:
    """Side-by-side summary of several evaluate() results."""
    return {
        "models": [{
            "model": r.get("model"),
            "n": r.get("n"),
            "pr_auc": r.get("pr_auc"),
            "roc_auc": r.get("roc_auc"),
            "brier_score": r.get("brier_score"),
            "ece": r.get("ece"),
            "f1_at_best": (r.get("best_f1_threshold") or {}).get("f1"),
            "fpr_at_best": (r.get("best_f1_threshold") or {})
                           .get("false_positive_rate"),
        } for r in results],
        "note": ("Comparison is descriptive only — different models may be "
                 "evaluated on different datasets."),
    }


def _window_stats(records: list[dict], window: int) -> list[dict]:
    """Group prepared records into `window`-sized chronological buckets."""
    timed = sorted((r for r in records if r["time"] is not None),
                   key=lambda r: r["time"])
    if not timed:
        return []
    buckets = []
    size = max(1, math.ceil(len(timed) / window))
    for i in range(0, len(timed), size):
        chunk = timed[i:i + size]
        buckets.append({
            "start": chunk[0]["time"], "end": chunk[-1]["time"],
            "n": len(chunk),
            "mean_score": round(sum(r["score"] for r in chunk) / len(chunk), 4),
            "observed_positive_rate": round(
                sum(r["label"] for r in chunk) / len(chunk), 4),
        })
    return buckets


def drift_report(records: list[dict], windows: int = 4) -> dict[str, Any]:
    """Detect prediction drift across time windows.

    Flags drift when the mean predicted score or observed positive rate moves
    materially between the earliest and latest windows, or when score
    variance collapses (model stopped discriminating).  Heuristic thresholds,
    explicitly labelled.
    """
    prepared, dropped = _prepare(records)
    buckets = _window_stats(prepared, windows)
    if len(buckets) < 2:
        return {
            "drift_detected": None, "windows": buckets,
            "note": "Insufficient time-separated data for drift assessment.",
            "heuristic": True,
        }

    first, last = buckets[0], buckets[-1]
    score_shift = abs(last["mean_score"] - first["mean_score"])
    label_shift = abs(last["observed_positive_rate"]
                      - first["observed_positive_rate"])
    # Discrimination collapse = predicted scores are near-constant overall
    # (not merely stable window means — identical distributions are fine).
    all_scores = [r["score"] for r in prepared]
    score_spread = (max(all_scores) - min(all_scores)) if all_scores else 0.0

    indicators = []
    if score_shift >= 0.15:
        indicators.append({"type": "score_distribution_shift",
                           "detail": f"Mean score moved {score_shift:.3f} "
                                     f"between first and last window."})
    if label_shift >= 0.20:
        indicators.append({"type": "base_rate_shift",
                           "detail": f"Observed positive rate moved "
                                     f"{label_shift:.3f} between windows."})
    if score_spread < 0.01 and len(buckets) >= 2:
        indicators.append({"type": "discrimination_collapse",
                           "detail": "Predicted scores are near-constant "
                                     "across the whole series."})

    return {
        "drift_detected": bool(indicators),
        "indicators": indicators,
        "windows": buckets,
        "score_shift_first_last": round(score_shift, 4),
        "base_rate_shift_first_last": round(label_shift, 4),
        "dropped": dropped,
        "heuristic": True,
        "note": ("Drift indicators are heuristic alarms for analyst review, "
                 "not proof of model failure."),
    }


def now_ts() -> float:
    return time.time()
