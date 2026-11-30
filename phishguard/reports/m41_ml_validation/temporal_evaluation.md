# M41 — Temporal Evaluation

## Verdict: NOT POSSIBLE retroactively — infrastructure delivered prospectively

## Why

- `ml/data/dataset.csv` contains only `(url, label)` — **no timestamps**.
  No temporal train/validation/test split can be constructed from it.
- The phishing feeds (PhishTank `online-valid`, OpenPhish `feed.txt`)
  expose **no per-URL observation timestamps** — only "currently listed".
- The snapshot pipeline records only the *fetch date*, which is the sole
  temporal anchor available.

## What WAS done instead — strict temporal separation by construction

The `unseen_feed` evaluation uses a snapshot downloaded **2026-11-30**,
~3.5 months **after** the production model's training corpus
(file mtime 2026-08-07, trained ~2026-08-10). Every URL in that snapshot
post-dates training — this is a genuine temporal holdout even though it is
not a time-series split.

## Prospective capability (delivered)

`eval_module/dataset_prep.py` writes dated snapshots
(`eval_data/snapshots/<YYYY-MM-DD>/`). Running it periodically builds a
time-ordered corpus; combined with per-snapshot manifest hashes, future
milestones can perform true temporal splits (train on snapshots ≤ T,
test on > T) and feed-freshness drift checks. `predictive_module/evaluate.py`
already provides `temporal_split` for exactly this.

## Live-data temporal check (Task 7 overlap)

`site_snapshots` in MongoDB (Atlas) contain `observed_at` timestamps.
`predictive_module.evaluate.drift_report` was run over the 8 stored
`guardian_risk_score` series: returned a heuristic
`discrimination_collapse` alarm (scores constant 0.0 — the monitored sites
are benign fixtures). Confirms the monitoring plumbing executes against
live data; sample size is far too small for any statistical conclusion.
