# M41 — Drift & Monitoring Report

## Tooling delivered

1. **`eval_module/dataset_prep.py`** — dated feed snapshots with SHA-256
   manifests → feed-freshness tracking and future temporal evals.
2. **`eval_module/run_evaluation.py` → `feature_drift` block** — PSI per
   feature between the training corpus and any new snapshot. Reproducible:
   ```
   python -m eval_module.run_evaluation --snapshot eval_data/snapshots/<date> ...
   ```
3. **`predictive_module/evaluate.py` (M31, reused)** — `drift_report()`
   for prediction-distribution/observed-rate drift over timestamped
   records; verified live against MongoDB `site_snapshots`.

## Measured drift — training corpus vs 2026-11-30 snapshot

PSI (Population Stability Index; >0.25 significant, >0.10 watch):

| Feature | PSI | Status |
|---|---|---|
| **path_length** | **2.874** | **SIGNIFICANT** |
| url_length | 0.178 | watch |
| hostname_length | 0.155 | watch |
| num_dots | 0.140 | watch |
| entropy | 0.104 | watch |
| query_length, num_query_params, num_hyphens, num_at, num_special_chars, num_digits_in_domain, has_ip_address, suspicious_keywords, uses_https | ≤0.037 | stable |

### Interpretation — measured drift vs missing-data warning

- `path_length` PSI=2.87 is **real measured drift**, but its dominant
  component is the *evaluation artifact*: snapshot legit URLs lack the `/`
  path that all training legit rows had (see calibration_report.md). It is
  simultaneously (a) genuine input-distribution drift and (b) the OOD defect
  trigger. Both readings are documented; the defect classification stands
  because bare-domain URLs are a legitimate real-world input form, not a
  data error.
- Moderate PSI on `url_length`/`hostname_length`/`num_dots`/`entropy` is
  expected feed-composition drift (different mix of phishing kits and
  Tranco sampling) — watch-level, not alarming.
- **No missing-data warnings were triggered** — all 14 features populated
  for every evaluated URL; PSI was computed on complete data only.

## Score-distribution drift

| Set | mean score | pos-rate @0.5 |
|---|---|---|
| unseen_feed (as-is) | ~0.9+ | ~0.5 (balanced by construction) |
| domain_holdout (experimental) | — | see baseline_metrics.json |

Balanced eval sets make raw pos-rate uninformative; per-class score
histograms are in `reliability_bins`. True deployment-distribution drift
requires production traffic scores — **not available**; `site_snapshots`
contains only 8 records (all benign fixtures, constant 0.0 scores →
`drift_report` correctly flagged `discrimination_collapse` as a heuristic
alarm, not proof of failure).

## Feed freshness

- Snapshot manifest records fetch UTC timestamps; OpenPhish feed is tiny
  and campaign-repetitive (300→49 unique), PhishTank is the volume source.
- Recommendation: schedule `dataset_prep.py` (e.g. weekly) to build the
temporal corpus needed for Task 3's temporal splits and for feed-freshness
alerting. Not scheduled in this milestone — documented as ops follow-up.

## What is NOT claimed

- No claim of production drift — the PSI result is measured on eval
  samples, not live traffic.
- The `discrimination_collapse` alarm on 8 records is a plumbing
  demonstration, not a detected incident.
