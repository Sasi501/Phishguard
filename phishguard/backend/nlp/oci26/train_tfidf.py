"""OCI26 — TF-IDF + logistic-regression baseline for the OCI25 corpus.

Reproducible classical baseline: word+char TF-IDF -> LogisticRegression.
Validation selects the decision threshold; test and external eval are scored
once with that fixed threshold. Model bytes stay under nlp/oci26/models
(git-ignored); metrics/cards/manifests are tracked.
"""
from __future__ import annotations

import argparse
import os
import sys

import joblib
import numpy as np
import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from nlp.oci26 import common  # noqa: E402


def build_vectorizer(max_word_features: int, max_char_features: int):
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.pipeline import FeatureUnion

    word = TfidfVectorizer(
        analyzer="word", ngram_range=(1, 2), min_df=2, max_features=max_word_features,
        sublinear_tf=True, strip_accents="unicode", lowercase=True,
        token_pattern=r"(?u)\b\w[\w<>/=+\-]*\b",
    )
    char = TfidfVectorizer(
        analyzer="char_wb", ngram_range=(3, 5), min_df=2, max_features=max_char_features,
        sublinear_tf=True, strip_accents="unicode", lowercase=True,
    )
    return FeatureUnion([("word", word), ("char", char)])


def _proba1(clf, X) -> np.ndarray:
    proba = clf.predict_proba(X)
    classes = list(clf.classes_)
    return proba[:, classes.index(1)]


def train(args) -> dict:
    common.ensure_dirs()
    log_path = os.path.join(common.LOGS_DIR, "tfidf_train.log")
    common.append_log(log_path, f"start args={vars(args)}")

    splits = common.load_all_splits(args.data_dir)
    train_df = splits["train"]
    val_df = splits["val"]
    test_df = splits["test"]
    eval_df = splits["external_eval"]
    if args.limit:
        train_df = train_df.sample(n=min(args.limit, len(train_df)), random_state=args.seed).reset_index(drop=True)
        common.append_log(log_path, f"limit applied train_n={len(train_df)}")

    common.append_log(log_path, f"loaded train={len(train_df)} val={len(val_df)} test={len(test_df)} eval={len(eval_df)}")
    vec = build_vectorizer(args.max_word_features, args.max_char_features)
    X_train = vec.fit_transform(train_df[common.TEXT_COL])
    X_val = vec.transform(val_df[common.TEXT_COL])
    common.append_log(log_path, f"vectorized train_shape={X_train.shape} nnz={X_train.nnz}")

    from sklearn.linear_model import LogisticRegression
    clf = LogisticRegression(
        solver="liblinear", C=args.C, max_iter=args.max_iter,
        class_weight="balanced", random_state=args.seed,
    )
    common.append_log(log_path, "fit logistic regression")
    clf.fit(X_train, train_df[common.LABEL_COL].to_numpy())
    common.append_log(log_path, "fit done")

    val_prob = _proba1(clf, X_val)
    sel = common.choose_threshold(val_df[common.LABEL_COL].to_numpy(), val_prob)
    threshold = float(sel["threshold"])
    common.append_log(log_path, f"selected threshold={threshold:.4f} val_f1={sel['val_metrics_at_selected']['f1']:.4f}")

    results = {
        "model": args.model_name,
        "framework": "scikit-learn TF-IDF + LogisticRegression",
        "created_utc": common.utcnow(),
        "seed": args.seed,
        "config": vars(args),
        "dataset": {
            "data_dir": os.path.abspath(args.data_dir),
            "manifest": os.path.join(args.data_dir, "manifest.json"),
        },
        "threshold_selection": sel,
        "splits": {},
    }

    for name, df, X in [
        ("val", val_df, X_val),
        ("test", test_df, vec.transform(test_df[common.TEXT_COL])),
        ("external_eval", eval_df, vec.transform(eval_df[common.TEXT_COL])),
    ]:
        prob = _proba1(clf, X)
        y = df[common.LABEL_COL].to_numpy(dtype=int)
        results["splits"][name] = {
            "at_0.5": common.metrics_at_threshold(y, prob, 0.5),
            "at_selected_threshold": common.metrics_at_threshold(y, prob, threshold),
        }
        if name == "external_eval":
            results["splits"][name]["per_source"] = {
                src: common.metrics_at_threshold(
                    g[common.LABEL_COL].to_numpy(dtype=int),
                    prob[g.index.to_numpy()], threshold,
                )
                for src, g in eval_df.groupby("source")
            }

    # Per-category diagnostics on test + external eval.
    for name, df, X in [("test", test_df, vec.transform(test_df[common.TEXT_COL])),
                        ("external_eval", eval_df, vec.transform(eval_df[common.TEXT_COL]))]:
        prob = _proba1(clf, X)
        results[f"{name}_by_group"] = common.group_metrics(df, prob, threshold, common.GROUP_COLS)

    # Persist candidate model (git-ignored) + metrics.
    os.makedirs(common.MODELS_DIR, exist_ok=True)
    model_path = os.path.join(common.MODELS_DIR, f"{args.model_name}.joblib")
    bundle = {
        "kind": "tfidf_logreg",
        "vectorizer": vec,
        "classifier": clf,
        "threshold": threshold,
        "config": vars(args),
        "dataset_manifest": results["dataset"]["manifest"],
        "created_utc": results["created_utc"],
    }
    joblib.dump(bundle, model_path, compress=3)
    results["model_artifact"] = {
        "path": model_path,
        "sha256": common.sha256_file(model_path),
        "bytes": os.path.getsize(model_path),
    }

    # CPU latency benchmark on held-out test texts.
    bench_texts = test_df[common.TEXT_COL].tolist()
    results["latency_benchmark"] = common.benchmark_predict(
        lambda texts: _proba1(clf, vec.transform(texts)), bench_texts,
        warmup=args.bench_warmup, max_samples=args.bench_samples,
    )
    before = common.resource_snapshot()
    joblib.load(model_path)  # cold-load check
    after = common.resource_snapshot()
    results["cold_load"] = {"before": before, "after": after,
                            "load_ok": True}

    out_json = os.path.join(common.RESULTS_DIR, f"{args.model_name}_metrics.json")
    common.write_json(out_json, results)
    common.write_json(os.path.join(common.RESULTS_DIR, f"{args.model_name}_threshold.json"),
                      {"threshold": threshold, "selection": sel})
    common.append_log(log_path, f"wrote {out_json} model={model_path}")
    return results


def main() -> int:
    ap = argparse.ArgumentParser(description="OCI26 TF-IDF baseline")
    ap.add_argument("--data-dir", default=common.DATA_DIR)
    ap.add_argument("--model-name", default="tfidf_logreg_v1")
    ap.add_argument("--seed", type=int, default=25)
    ap.add_argument("--C", type=float, default=2.0)
    ap.add_argument("--max-iter", type=int, default=1000)
    ap.add_argument("--max-word-features", type=int, default=120000)
    ap.add_argument("--max-char-features", type=int, default=60000)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--bench-samples", type=int, default=256)
    ap.add_argument("--bench-warmup", type=int, default=8)
    args = ap.parse_args()
    res = train(args)
    t = res["splits"]["test"]["at_selected_threshold"]
    e = res["splits"]["external_eval"]["at_selected_threshold"]
    print(f"[oci26] tfidf test F1={t['f1']:.4f} P={t['precision']:.4f} R={t['recall']:.4f} "
          f"FPR={t['fpr']:.4f} | external F1={e['f1']:.4f}")
    print(f"[oci26] artifacts: {res['model_artifact']['path']} sha256={res['model_artifact']['sha256'][:16]}…")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
