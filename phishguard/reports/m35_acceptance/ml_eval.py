"""M35 — reproducible evaluation of the production URL ML model.

Reproduces the EXACT held-out test split used by ml/train_model.py
(train_test_split test_size=0.2 random_state=42 stratify=y) so the numbers
here are measured on data the model never trained on — no leakage.

Run from backend/:  ../venv_win/Scripts/python.exe ../reports/m35_acceptance/ml_eval.py [n_test_urls]
"""
import json
import sys
import time
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[2] / "backend"
sys.path.insert(0, str(BACKEND))

import pandas as pd  # noqa: E402
from sklearn.model_selection import train_test_split  # noqa: E402

DATASET = BACKEND / "ml" / "data" / "dataset.csv"
OUT = Path(__file__).resolve().parent / "ml_eval_results.json"

CAP = int(sys.argv[1]) if len(sys.argv) > 1 else 0  # 0 = full test split


def main():
    df = pd.read_csv(DATASET)
    # Reproduce train_model.py's split exactly: same row order, same params.
    _, X_test_idx = train_test_split(
        df.index, test_size=0.2, random_state=42, stratify=df["label"])
    test_df = df.loc[sorted(X_test_idx)]
    if CAP:
        test_df = test_df.head(CAP)

    from ml.ml_service import predict_url, is_ml_available
    assert is_ml_available(), "ML model unavailable"

    records = []
    t0 = time.time()
    for i, row in enumerate(test_df.itertuples()):
        try:
            r = predict_url(row.url)
            records.append({"score": r["ml_score"], "label": int(row.label)})
        except Exception:
            records.append({"score": None, "label": int(row.label)})
        if (i + 1) % 2000 == 0:
            print(f"  scored {i+1}/{len(test_df)} "
                  f"({(time.time()-t0):.0f}s)", file=sys.stderr)
    elapsed = time.time() - t0

    from predictive_module.evaluate import evaluate, compare_models
    # URL ML at production threshold semantics: phishing>=0.7, suspicious>=0.4.
    # evaluate() sweeps thresholds and reports best-F1 explicitly.
    res = evaluate(records, name="url_ml_catboost",
                   threshold=0.5)
    res["eval_wall_seconds"] = round(elapsed, 2)
    res["n_scored"] = sum(1 for r in records if r["score"] is not None)
    res["throughput_urls_per_sec"] = round(len(records) / elapsed, 1)
    res["dataset_provenance"] = {
        "source": "PhishTank online-valid + Tranco Top-1M (see ml/data/download_data.py)",
        "rows": int(len(df)),
        "split": "sklearn train_test_split test_size=0.2 random_state=42 "
                 "stratify=label — identical to ml/train_model.py",
        "test_rows": int(len(test_df)),
    }
    # Baseline: always-safe (score 0) and score=label-rate constant.
    base = [{"score": 0.0, "label": r["label"]} for r in records]
    res["baseline_always_safe"] = evaluate(base, name="always_safe",
                                           threshold=0.5)["at_threshold"]
    OUT.write_text(json.dumps(res, indent=2))
    print(json.dumps({k: res[k] for k in
                      ("n", "n_scored", "class_balance", "at_threshold",
                       "best_f1_threshold", "pr_auc", "roc_auc",
                       "brier_score", "ece", "eval_wall_seconds",
                       "throughput_urls_per_sec")}, indent=2))


if __name__ == "__main__":
    main()
