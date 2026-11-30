# M41 — Real-World ML Validation, Temporal Evaluation & Predictive Intelligence: FINAL REPORT

## Verdict: PASS — evaluation-first milestone; one production defect found

The milestone's core question — *do the ML systems generalize to real-world,
previously unseen phishing?* — has a definitive, evidence-backed answer:

**The CatBoost URL classifier generalizes well to unseen campaigns and
unseen domains — except for a single catastrophic input-canonicalisation
defect that makes the most common legitimate URL form score as phishing.**

## Headline results (`baseline_metrics.json`)

| Evaluation | P | R | F1 | FPR | ROC-AUC | ECE |
|---|---|---|---|---|---|---|
| Unseen feed, **as-is URLs** | 0.490 | 0.961 | **0.649** | **0.9998** | 0.932 | 0.505 |
| Unseen feed, **canonical `/`** | 0.997 | 0.944 | **0.970** | **0.0025** | 0.993 | 0.017 |
| Domain-holdout (experimental retrain) | 0.987 | 0.982 | **0.985** | 0.0175 | 0.998 | 0.006 |

The as-is/canonical pair isolates the defect: `path_length=0` (bare-domain
URL like `https://example.com`) is out-of-distribution — all 49,997 legit
training rows carry a `/` path. The model outputs p(phishing)≈0.98–1.0 for
`https://example.com`, `https://google.com`, `https://pardot.com` — and
≈0.004–0.08 for the identical URLs with a trailing slash. **Live exposure
confirmed:** `predict_url()` receives raw user input with no
normalisation. This is a code defect requiring remediation (recommended
fix in `model_improvement_report.md`), not a threshold problem — the
threshold sweep shows FPR≈1.0 at every threshold.

## Inventory verdict (model_inventory.md)

Only **CatBoost** (+ its ONNX derivative) has real training provenance.
DistilBERT (6 synthetic sentences), EfficientNet-B3 (2 placeholder images),
XLM-R (off-the-shelf zero-shot NLI), and the meta-learner (7 hand-set rows)
are **demo/scaffold artifacts — unevaluable, documented, not fabricated
metrics assigned**. Fusion weights and NLP thresholds are hand-set
heuristics; no calibration artifact exists for fused scores.

## Leakage & protocol (leakage_audit.md, evaluation_protocol.md)

- Random-split training metrics (F1 0.979) confirmed optimistic —
  domain-grouped holdout is the honest generalization measure.
- Domain-grouped split verified disjoint (48.5k/12.1k domains); campaign
  IDs unavailable → domain grouping used as documented proxy.
- Temporal split impossible retroactively (no timestamps in any source);
  the post-training snapshot provides strict temporal separation by
  construction; `dataset_prep.py` enables true temporal evals prospectively.
- No train/test contamination: production model never evaluated on its own
  training corpus; experimental retrain kept separate and discarded.

## Predictive intelligence (Task 5)

`predictive_module` remains **explicitly a heuristic**
(`predictive-heuristic-v1`), correctly separating `prediction` from
`confirmed_intelligence` by contract. Live-data check: `drift_report()`
executed against MongoDB `site_snapshots` (8 records) — plumbing works,
`discrimination_collapse` heuristic alarm fired on constant scores;
insufficient data for any statistical claim. **No trained predictive
model was built** — no labelled future-outcome data exists; prediction
targets with measurable horizons are defined as future work.

## Calibration & drift (calibration_report.md, drift_report.md)

- CatBoost is well-calibrated where its feature space is covered
  (ECE 0.006–0.017); miscalibration is entirely the path-length defect.
- **No threshold changes recommended** — evidence does not support any.
- PSI drift: `path_length` 2.87 (the defect), four features at watch level,
  rest stable. Feed-freshness tracking delivered via dated snapshots.

## Deliverables

`reports/m41_ml_validation/`: model_inventory, dataset_provenance,
leakage_audit, evaluation_protocol, baseline_metrics.json,
temporal_evaluation, campaign_generalization, calibration_report,
drift_report, model_improvement_report, M41_FINAL_REPORT.
Code: `backend/eval_module/{__init__,dataset_prep,run_evaluation}.py`,
`backend/eval_data/snapshots/2026-11-30/` (manifest + SHA-256'd CSVs).

## Acceptance checklist

- [x] Every evaluated model has documented provenance (inventory table)
- [x] Dataset leakage checks reproducible (seeds, configs, manifest hashes)
- [x] Temporal/campaign-separated eval where data permits — documented
      where it does not
- [x] Metrics reproducible (`run_evaluation.py` + snapshot)
- [x] Production models untouched (experimental retrain in-memory only)
- [x] Heuristic predictions distinguished from trained predictions
- [x] No unsupported accuracy/production-readiness claims
- [x] **Real-world generalization question answered with evidence**

Nothing staged or committed.
