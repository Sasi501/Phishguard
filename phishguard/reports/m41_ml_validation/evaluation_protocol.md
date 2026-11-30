# M41 — Evaluation Protocol

## Scope decision (evaluation-first)

Only the **CatBoost URL classifier** has real training provenance
(see `model_inventory.md`). DistilBERT (6 synthetic rows), EfficientNet-B3
(2 placeholder images) and the meta-learner (7 hand-set rows) are demo
artifacts — evaluating them would produce numbers without meaning, so they
are documented as unevaluable rather than assigned fabricated metrics.

## Evaluations executed

### E1 — Unseen-feed generalization (primary)

- **Data:** `eval_data/snapshots/2026-11-30/` — OpenPhish + PhishTank
  (phishing) and Tranco Top-1M (presumed-legit), downloaded ~3.5 months
  after the training corpus.
- **Sample:** up to 4,000 URLs per class, seeded (41), deduplicated.
- **Model:** production `ml/models/catboost_model.cbm`, unmodified.
- **Metrics:** P/R/F1/PR-AUC/ROC-AUC/Brier/ECE(10-bin)/FPR, confusion
  matrix, mean per-URL inference latency, bootstrap 95% CIs (500 resamples)
  for F1 and FPR, reliability bins, threshold sweep 0.3–0.9.
- **Subsets:** `domain_novel` (registrable domain absent from training
  corpus) vs `domain_seen`; per-feed breakdown (phishing feeds vs Tranco).

### E2 — Domain-grouped holdout (experimental retrain)

- **Data:** `ml/data/dataset.csv` split by registrable domain
  (tldextract), 80/20, seed 42 → 75,864 train URLs / 48,528 domains,
  24,132 test URLs / 12,131 unseen domains.
- **Model:** experimental CatBoostClassifier, config recorded in
  `baseline_metrics.json` (iterations=400, lr=0.08, depth=8,
  auto_class_weights=Balanced). **Not** the production artifact.
- **Purpose:** measures within-era unseen-domain generalization — isolates
  the domain-leakage inflation in the original random-split metrics.

### E3 — Canonical-path variant

Same E1 data with empty URL paths normalised to `/`. Isolates the
`path_length=0` out-of-distribution defect discovered during E1 (see
`calibration_report.md` / FINAL report).

### E4 — Class-imbalance analysis

Measured TPR/FPR at threshold 0.5 applied under assumed prevalences
(1%, 5%, 10%) via Bayesian precision adjustment. Labelled approximation —
the corpora are balanced; real deployment prevalence is unknown.

### E5 — Feature drift

PSI per feature between a 20k-row reference sample of `dataset.csv` and
the eval sample of the fresh snapshot. PSI>0.25 = significant drift.

### E6 — Score-distribution summary

Mean score and positive-rate-at-0.5 for both eval sets.

## NOT executed (with reasons)

| Planned eval | Reason |
|---|---|
| Temporal train/val/test split | `dataset.csv` has no timestamps — impossible retroactively; snapshot pipeline enables it prospectively |
| True campaign-grouped split | No campaign IDs in any available feed; domain-grouping used as documented proxy |
| Multilingual model eval | No labelled multilingual phishing corpus exists locally; XLM-R is zero-shot NLI, DistilBERT trained on 6 rows — no meaningful eval possible without fabricating data |
| Vision model eval | EfficientNet-B3 trained on 2 placeholder images — unevaluable |
| Meta-learner eval | Trained on 7 rows — unevaluable |
| Ensemble-level eval | Requires simultaneous live runs of all engines; engine-level evidence reported instead |
| Predictive-model eval | No labelled future-outcome data exists; heuristic remains heuristic (see Task 5 notes in FINAL report) |

## Metric definitions

Standard sklearn definitions; ECE = 10-bin equal-width expected calibration
error; Brier = mean squared error of predicted probabilities; PSI =
Σ (actual%−expected%)·ln(actual%/expected%) over reference quantile bins.
Confidence intervals: bootstrap percentile, 500 resamples, seed 41.
