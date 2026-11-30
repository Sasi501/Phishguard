# M41 — Leakage Audit

## Leakage vectors checked

### 1. Domain leakage in production training split — CONFIRMED RISK (historical)

`ml/train_model.py` uses `train_test_split(stratify=y, random_state=42)` —
a **random URL-level split**. Measured on `dataset.csv`: 99,996 URLs map to
60,659 registrable domains; ~21% of rows share a host with other rows.
Nothing prevents the same domain (and its path variants) appearing in both
train and test. The stored metrics (F1 0.979) are therefore **optimistic**
for unseen-domain generalization.

### 2. Domain leakage in this milestone's evaluations — CONTROLLED

- `unseen_feed`: snapshot downloaded 2026-11-30, ~3.5 months after the
  training corpus (2026-08-07). Domains overlapping the training corpus
  are measured separately (`domain_novel` vs `domain_seen` subsets) rather
  than silently mixed.
- `domain_holdout_experimental`: registrable-domain-grouped split
  (tldextract eTLD+1), 48,528 train domains / 12,131 held-out test domains,
  seed 42. No domain appears in both sides **by construction** — verified
  by set disjointness of `reg_domain`.

### 3. Campaign leakage — PROXY ONLY, documented

Feed data carries no campaign identifiers. Campaigns were approximated by
registrable domain. This **under**-estimates leakage: a single campaign
routinely spans multiple domains (DGA, compromised hosts), so
domain-grouping does not guarantee campaign separation. Conversely, path-
variant clustering within a domain is captured. True campaign-level
evaluation requires feed metadata that does not exist in these sources —
recorded as a limitation, not hidden.

### 4. Temporal leakage — NOT POSSIBLE retroactively, prevented prospectively

`dataset.csv` has no timestamps → no temporal split can be constructed.
The fresh snapshot is strictly post-training (temporal separation by
construction for the unseen-feed eval). `dataset_prep.py` now writes dated
snapshots so future evals can do proper temporal splits.

### 5. Train/test contamination of the production artifact — BY DESIGN BOUNDED

The production `.cbm` was trained on `dataset.csv`; evaluating it on rows
from that file would be contaminated, so **no in-corpus evaluation of the
production model is reported**. The domain-holdout numbers come from a
separately trained experimental model (documented config, not deployed).

### 6. Label leakage

Labels come only from feed membership; features are URL-string-derived
only — no label-derived feature exists in `feature_extractor.py`.
`auto_class_weights="Balanced"` affects loss weighting, not leakage.

## Reproducibility

All splits use fixed seeds (42 / 41). `baseline_metrics.json` records the
snapshot path, domain counts, and configs. Re-run:

```
cd backend
python -m eval_module.dataset_prep --out eval_data
python -m eval_module.run_evaluation \
    --snapshot eval_data/snapshots/<date> \
    --out ../reports/m41_ml_validation/baseline_metrics.json
```
