# M41 — Controlled Model Improvement (Task 8)

## Decision: DEFERRED — evaluation infrastructure delivered instead

Per the milestone rule "If reliable labelled data is unavailable, deliver
the evaluation infrastructure and document why training is deferred" —
that condition applies here, with one important nuance documented below.

## What the evaluation proved

| Finding | Evidence |
|---|---|
| Production CatBoost generalizes well to unseen domains **within the same data era** | domain-holdout experimental model: F1 0.985, FPR 0.0175, ECE 0.006 |
| Production CatBoost generalizes well to **genuinely new campaigns** when URLs are canonical | unseen-feed canonical variant: F1 0.970, FPR 0.0025, recall 0.944 |
| Production CatBoost **fails catastrophically on bare-domain URLs** (`path_length=0`) | as-is unseen-feed: FPR 0.9998, F1 0.649 — a feature-coverage defect, not a weights problem |
| All neural components are demo artifacts | inventory: 6-row NLP corpus, 2-image vision corpus, 7-row meta-learner |

## Why no new model was trained/promoted

1. **The production model does not need retraining to fix the defect.**
   The failure is an input-canonicalisation gap, not a learning deficiency —
   canonicalising `path=""`→`"/"` before feature extraction recovers
   F1 0.649→0.970 without touching the artifact. Retraining is a *defense
   in depth* option, not a requirement.
2. **No reliable labelled data for the components that DO need it.**
   DistilBERT/EfficientNet-B3/meta-learner require real phishing/ham text
   corpora, screenshot datasets, and out-of-fold engine predictions —
   none exist in the repo. Training replacements on synthetic data would
   repeat the exact mistake this milestone documented.
3. **Preservation rules.** Production artifacts (`catboost_model.cbm`,
   `.onnx`, `efficientnet_b3_phishguard.pth`, `meta_learner.pkl`) were not
   modified; the experimental domain-holdout model was trained in-memory
   for evaluation only and discarded.

## Recommended follow-up (requires separate approval)

- **R1 (defect fix, highest priority):** canonicalise empty path → `/` in
  `extract_features` or `predict_url`; add regression test. Evidence:
  this report + `baseline_metrics.json`.
- **R2:** retrain CatBoost on canonicalised URLs *including* bare-domain
  negatives, on a domain-grouped split, versioned as `catboost_model.v2`
  with rollback to v1. Evaluation infra (`run_evaluation.py`) already
  supports holdout comparison.
- **R3:** acquire real labelled corpora (phishing email/text datasets,
  screenshot datasets) before attempting NLP/vision retraining.
- **R4:** schedule `dataset_prep.py` snapshots to enable temporal eval.
