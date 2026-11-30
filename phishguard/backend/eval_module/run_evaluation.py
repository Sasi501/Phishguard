"""M41 Tasks 3-7 — Leakage-resistant evaluation, metrics, calibration, drift.

Evaluates the *production* CatBoost URL classifier and an *experimental*
domain-grouped retrain against:

1. ``unseen_feed``   — fresh feed snapshot downloaded AFTER the production
   model was trained (genuinely unseen URLs/domains). Primary real-world
   generalization evidence.
2. ``domain_holdout``— experimental CatBoost retrained on a registrable-
   domain-disjoint split of ``ml/data/dataset.csv``. Measures within-era
   domain generalization. This is an experimental artifact; the production
   ``catboost_model.cbm`` is never touched.

Also reports: class-imbalance notes, calibration (ECE/Brier/reliability),
threshold sweep, per-feed and domain-novel breakdowns, feature PSI drift
between the training corpus and the fresh snapshot, inference latency,
and bootstrap confidence intervals.

Campaign grouping: feed data carries no campaign IDs. Registrable-domain
grouping is used as the campaign proxy — documented limitation.

Temporal separation: impossible retroactively — ``dataset.csv`` has no
timestamps and the feeds expose none. The snapshot pipeline
(``dataset_prep``) creates dated snapshots so temporal evaluation becomes
possible going forward. Recorded as NOT AVAILABLE, not fabricated.

Usage (from backend/):
    python -m eval_module.run_evaluation \
        --snapshot eval_data/snapshots/<date> \
        --dataset ml/data/dataset.csv \
        --model ml/models/catboost_model.cbm \
        --out reports/m41_ml_validation/baseline_metrics.json
"""

import argparse
import json
import math
import os
import sys
import time
from urllib.parse import urlparse

import numpy as np
import pandas as pd

BACKEND = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BACKEND)

from catboost import CatBoostClassifier, Pool  # noqa: E402
from sklearn.metrics import (  # noqa: E402
    average_precision_score, brier_score_loss, confusion_matrix,
    f1_score, precision_score, recall_score, roc_auc_score,
)

from ml.feature_extractor import (  # noqa: E402
    MODEL_FEATURE_NAMES, extract_features,
)


# ─── helpers ────────────────────────────────────────────────────────────────

def reg_domain(url: str) -> str:
    try:
        import tldextract
        ext = tldextract.extract(urlparse(url).netloc)
        return f"{ext.domain}.{ext.suffix}" if ext.suffix else urlparse(url).netloc.lower()
    except Exception:
        h = urlparse(url).netloc.lower().split(":")[0]
        parts = h.split(".")
        return ".".join(parts[-2:]) if len(parts) >= 2 else h


def extract_matrix(urls: list[str]) -> np.ndarray:
    rows = []
    for u in urls:
        try:
            rows.append(extract_features(u))
        except Exception:
            rows.append({n: 0 for n in MODEL_FEATURE_NAMES})
    df = pd.DataFrame(rows)
    return df[list(MODEL_FEATURE_NAMES)].to_numpy(dtype=np.float64)


def ece_score(y, p, n_bins: int = 10) -> float:
    """Expected Calibration Error (equal-width bins)."""
    y = np.asarray(y); p = np.asarray(p)
    if len(y) == 0:
        return None
    bins = np.linspace(0, 1, n_bins + 1)
    ece, total = 0.0, len(y)
    for i in range(n_bins):
        m = (p >= bins[i]) & (p < bins[i + 1] if i < n_bins - 1 else p <= bins[i + 1])
        if m.sum() == 0:
            continue
        conf = p[m].mean()
        acc = y[m].mean()
        ece += abs(conf - acc) * m.sum() / total
    return float(ece)


def reliability_bins(y, p, n_bins: int = 10) -> list[dict]:
    y = np.asarray(y); p = np.asarray(p)
    bins = np.linspace(0, 1, n_bins + 1)
    out = []
    for i in range(n_bins):
        lo, hi = bins[i], bins[i + 1]
        m = (p >= lo) & (p < hi if i < n_bins - 1 else p <= hi)
        n = int(m.sum())
        out.append({
            "bin": f"{lo:.1f}-{hi:.1f}", "n": n,
            "mean_pred": round(float(p[m].mean()), 4) if n else None,
            "observed_rate": round(float(y[m].mean()), 4) if n else None,
        })
    return out


def metrics_block(y_true, y_prob, threshold: float = 0.5,
                  latency_ms: float | None = None) -> dict:
    y_true = np.asarray(y_true); y_prob = np.asarray(y_prob)
    y_pred = (y_prob >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred,
                                      labels=[0, 1]).ravel()
    out = {
        "n": int(len(y_true)),
        "positives": int(y_true.sum()),
        "negatives": int(len(y_true) - y_true.sum()),
        "threshold": threshold,
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "pr_auc": round(float(average_precision_score(y_true, y_prob)), 4)
                  if len(set(y_true)) > 1 else None,
        "roc_auc": round(float(roc_auc_score(y_true, y_prob)), 4)
                    if len(set(y_true)) > 1 else None,
        "brier": round(float(brier_score_loss(y_true, y_prob)), 4),
        "ece": round(ece_score(y_true, y_prob), 4),
        "fpr": (round(float(fp / (fp + tn)), 4) if (fp + tn) else None),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp),
                             "fn": int(fn), "tp": int(tp)},
    }
    if latency_ms is not None:
        out["mean_latency_ms_per_url"] = round(latency_ms, 3)
    return out


def bootstrap_ci(y_true, y_prob, threshold=0.5, n_boot=500, seed=41):
    """95% percentile CI for F1 and FPR via bootstrap resampling."""
    rng = np.random.default_rng(seed)
    y_true = np.asarray(y_true); y_prob = np.asarray(y_prob)
    n = len(y_true)
    f1s, fprs = [], []
    for _ in range(n_boot):
        idx = rng.integers(0, n, n)
        yt, yp = y_true[idx], (y_prob[idx] >= threshold).astype(int)
        f1s.append(f1_score(yt, yp, zero_division=0))
        tn, fp, fn, tp = confusion_matrix(yt, yp, labels=[0, 1]).ravel()
        fprs.append(fp / (fp + tn) if (fp + tn) else np.nan)
    def ci(v):
        v = np.asarray(v); v = v[~np.isnan(v)]
        return [round(float(np.percentile(v, 2.5)), 4),
                round(float(np.percentile(v, 97.5)), 4)]
    return {"f1_95ci": ci(f1s), "fpr_95ci": ci(fprs), "bootstraps": n_boot}


def psi(reference: np.ndarray, current: np.ndarray,
        feature_names: list[str], n_bins: int = 10) -> dict:
    """Population Stability Index per feature. PSI > 0.25 = significant."""
    out = {}
    ref = np.asarray(reference, dtype=float)
    cur = np.asarray(current, dtype=float)
    for j, name in enumerate(feature_names):
        r, c = ref[:, j], cur[:, j]
        r = r[np.isfinite(r)]; c = c[np.isfinite(c)]
        if len(r) == 0 or len(c) == 0:
            out[name] = None
            continue
        # quantile bins from reference; fall back to equal-width if degenerate
        qs = np.unique(np.quantile(r, np.linspace(0, 1, n_bins + 1)))
        if len(qs) < 3:
            qs = np.linspace(r.min(), r.max() + 1e-9, n_bins + 1)
        rb = np.histogram(r, bins=qs)[0] / len(r)
        cb = np.histogram(c, bins=qs)[0] / len(c)
        rb = np.clip(rb, 1e-4, None); cb = np.clip(cb, 1e-4, None)
        out[name] = round(float(np.sum((cb - rb) * np.log(cb / rb))), 4)
    return out


# ─── evaluation blocks ─────────────────────────────────────────────────────

def load_snapshot(snapshot_dir: str) -> pd.DataFrame:
    frames = []
    for fn in ("phishing_combined.csv", "legit_tranco.csv"):
        p = os.path.join(snapshot_dir, fn)
        if os.path.exists(p):
            frames.append(pd.read_csv(p))
    if not frames:
        raise FileNotFoundError(f"no usable CSVs in {snapshot_dir}")
    df = pd.concat(frames, ignore_index=True)
    return df.drop_duplicates(subset=["url"])



def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--snapshot", required=True)
    ap.add_argument("--dataset", default="ml/data/dataset.csv")
    ap.add_argument("--model", default="ml/models/catboost_model.cbm")
    ap.add_argument("--out", required=True)
    ap.add_argument("--max-per-class", type=int, default=4000)
    ap.add_argument("--domain-test-frac", type=float, default=0.2)
    args = ap.parse_args()

    results = {"milestone": "M41", "generated_utc":
               pd.Timestamp.now(tz="UTC").isoformat(), "evaluations": {}}

    # ── load training corpus + domain universe ────────────────────────────
    print("[*] loading training dataset for domain universe + drift reference")
    train_df = pd.read_csv(args.dataset)
    train_df["reg_domain"] = train_df["url"].map(reg_domain)
    train_domains = set(train_df["reg_domain"])
    print(f"    {len(train_df)} rows, {len(train_domains)} registrable domains")

    # ── production model ──────────────────────────────────────────────────
    print("[*] loading production CatBoost model")
    prod = CatBoostClassifier()
    prod.load_model(args.model)

    # ── Eval 1: unseen feed snapshot ──────────────────────────────────────
    print("[*] unseen-feed evaluation")
    snap = load_snapshot(args.snapshot)
    snap["reg_domain"] = snap["url"].map(reg_domain)
    snap["domain_novel"] = ~snap["reg_domain"].isin(train_domains)
    rng = np.random.default_rng(41)
    parts = []
    for label in (1, 0):
        sub = snap[snap["label"] == label]
        if len(sub) > args.max_per_class:
            sub = sub.sample(args.max_per_class, random_state=41)
        parts.append(sub)
    eval_df = pd.concat(parts).sample(frac=1.0, random_state=41)
    urls = eval_df["url"].tolist()
    y = eval_df["label"].to_numpy()

    t0 = time.time(); X = extract_matrix(urls); t_ext = time.time() - t0
    t0 = time.time(); probs = prod.predict_proba(X)[:, 1]; t_inf = time.time() - t0
    lat_ms = t_inf / len(urls) * 1000

    # Canonical-path variant: bare-domain URLs ("https://example.com", the
    # most common legit form) have path_length=0, which the production
    # model was never trained on (all training legit rows carry "/").
    # Evaluate both forms — the difference IS the finding.
    from urllib.parse import urlunparse
    def _canon(u: str) -> str:
        p = urlparse(u)
        if p.path in ("", "/"):
            return urlunparse(p._replace(path="/"))
        return u
    urls_c = [_canon(u) for u in urls]
    X_c = extract_matrix(urls_c)
    probs_c = prod.predict_proba(X_c)[:, 1]

    unseen = {
        "description": "Production model on post-training feed snapshot "
                       "(unseen URLs; domain overlap with training corpus "
                       "measured separately).",
        "snapshot": os.path.abspath(args.snapshot),
        "n": int(len(y)), "feature_extraction_s": round(t_ext, 1),
        "mean_latency_ms_per_url": round(lat_ms, 3),
        "overall": metrics_block(y, probs, latency_ms=lat_ms),
        "overall_ci": bootstrap_ci(y, probs),
        "domain_novel": metrics_block(
            eval_df.loc[eval_df["domain_novel"], "label"].to_numpy(),
            probs[eval_df["domain_novel"].to_numpy()]),
        "domain_seen": metrics_block(
            eval_df.loc[~eval_df["domain_novel"], "label"].to_numpy(),
            probs[~eval_df["domain_novel"].to_numpy()]),
        "canonical_path_variant": {
            "description": "Same URLs with empty path normalised to '/'. "
                           "Isolates the path_length=0 out-of-distribution "
                           "failure on bare-domain legit URLs.",
            "overall": metrics_block(y, probs_c, latency_ms=lat_ms),
            "by_feed": {},
        },
        "by_feed": {},
        "threshold_sweep": [],
        "reliability_bins": reliability_bins(y, probs),
    }
    # per-feed breakdown via snapshot membership
    for fn, key in (("phishing_combined.csv", "phishing_feeds"),
                    ("legit_tranco.csv", "tranco_legit")):
        p = os.path.join(args.snapshot, fn)
        if os.path.exists(p):
            src_urls = set(pd.read_csv(p)["url"])
            mask = eval_df["url"].isin(src_urls).to_numpy()
            if mask.sum():
                unseen["by_feed"][key] = metrics_block(y[mask], probs[mask])
    for th in (0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9):
        m = metrics_block(y, probs, threshold=th)
        unseen["threshold_sweep"].append({
            "threshold": th, "precision": m["precision"],
            "recall": m["recall"], "f1": m["f1"], "fpr": m["fpr"]})
    results["evaluations"]["unseen_feed"] = unseen

    # ── Eval 2: domain-grouped experimental retrain ───────────────────────
    print("[*] domain-grouped experimental retrain (production model untouched)")
    domains = np.array(sorted(train_domains))
    rng2 = np.random.default_rng(42)
    rng2.shuffle(domains)
    n_test = int(len(domains) * args.domain_test_frac)
    test_domains = set(domains[:n_test].tolist())
    is_test = train_df["reg_domain"].isin(test_domains).to_numpy()
    tr = train_df[~is_test]; te = train_df[is_test]
    print(f"    train {len(tr)} urls / {len(set(tr.reg_domain))} domains; "
          f"test {len(te)} urls / {len(test_domains)} held-out domains")

    Xtr = extract_matrix(tr["url"].tolist())
    ytr = tr["label"].to_numpy()
    Xte = extract_matrix(te["url"].tolist())
    yte = te["label"].to_numpy()

    exp_model = CatBoostClassifier(
        iterations=400, learning_rate=0.08, depth=8, l2_leaf_reg=3,
        eval_metric="AUC", random_seed=42, verbose=0,
        early_stopping_rounds=30, auto_class_weights="Balanced",
    )
    exp_model.fit(Xtr, ytr)
    exp_probs = exp_model.predict_proba(Xte)[:, 1]
    exp_metrics = metrics_block(yte, exp_probs)
    exp_metrics["ci"] = bootstrap_ci(yte, exp_probs, n_boot=300)
    results["evaluations"]["domain_holdout_experimental"] = {
        "description": "EXPERIMENTAL CatBoost retrained on a registrable-"
                       "domain-disjoint split. Measures generalization to "
                       "unseen domains within the same data era. NOT the "
                       "production model.",
        "config": {"iterations": 400, "learning_rate": 0.08, "depth": 8,
                   "l2_leaf_reg": 3, "auto_class_weights": "Balanced",
                   "split": "registrable-domain grouped, seed 42"},
        "train_domains": int(len(set(tr.reg_domain))),
        "test_domains": int(len(test_domains)),
        **exp_metrics,
    }

    # ── Eval 3: class-imbalance / prevalence analysis ─────────────────────
    # Both corpora are ~50/50 balanced; real deployment prevalence is far
    # lower. Report what precision would be at assumed prevalences using
    # the model's score distribution (Bayesian adjustment on the test set).
    prev_analysis = {}
    for name, yt, yp_ in (("unseen_feed", y, probs),
                          ("domain_holdout", yte, exp_probs)):
        yt = np.asarray(yt); yp_ = np.asarray(yp_)
        # empirical TPR/FPR at 0.5
        pred = (yp_ >= 0.5).astype(int)
        tp = ((pred == 1) & (yt == 1)).sum(); fn = ((pred == 0) & (yt == 1)).sum()
        fp = ((pred == 1) & (yt == 0)).sum(); tn = ((pred == 0) & (yt == 0)).sum()
        tpr = tp / max(tp + fn, 1); fpr = fp / max(fp + tn, 1)
        for prev in (0.01, 0.05, 0.10):
            # precision under prevalence π: π·TPR / (π·TPR + (1-π)·FPR)
            prec = (prev * tpr) / (prev * tpr + (1 - prev) * fpr) \
                if (prev * tpr + (1 - prev) * fpr) else None
            prev_analysis.setdefault(name, {})[f"precision_at_prev_{prev}"] = \
                round(prec, 4) if prec is not None else None
        prev_analysis[name]["note"] = (
            "Train/test corpora are ~50/50 balanced; real-world phishing "
            "prevalence is far lower. Precision_at_prev_* applies the "
            "measured TPR/FPR at threshold 0.5 under assumed prevalences — "
            "an approximation, not a measured deployment metric.")
    results["evaluations"]["class_imbalance_analysis"] = prev_analysis

    # ── Eval 4: feature drift (training corpus vs fresh snapshot) ─────────
    print("[*] feature drift PSI (train corpus vs snapshot)")
    ref_idx = rng.choice(len(train_df), size=min(20000, len(train_df)),
                         replace=False)
    cur_idx = rng.choice(len(eval_df), size=min(20000, len(eval_df)),
                         replace=False)
    X_ref = extract_matrix(train_df["url"].iloc[ref_idx].tolist())
    X_cur = X[cur_idx]
    drift = psi(X_ref, X_cur, MODEL_FEATURE_NAMES)
    results["evaluations"]["feature_drift"] = {
        "description": "PSI per feature: training corpus (dataset.csv) vs "
                       "fresh feed snapshot. PSI>0.25 conventionally "
                       "significant; PSI>0.10 worth monitoring.",
        "psi_by_feature": drift,
        "max_psi": max((v for v in drift.values() if v is not None),
                       default=None),
        "significant_features": sorted(
            [k for k, v in drift.items() if v is not None and v > 0.25]),
    }

    # score-distribution drift between the two eval sets
    results["evaluations"]["score_distribution"] = {
        "unseen_feed_mean_score": round(float(probs.mean()), 4),
        "unseen_feed_pos_rate_at_0.5": round(float((probs >= 0.5).mean()), 4),
        "domain_holdout_mean_score": round(float(exp_probs.mean()), 4),
        "domain_holdout_pos_rate_at_0.5":
            round(float((exp_probs >= 0.5).mean()), 4),
        "note": "Balanced eval sets -> ~0.5 pos-rate expected; deviation "
                "indicates score-distribution shift, not necessarily drift "
                "in the wild.",
    }

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    print(f"[+] wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
