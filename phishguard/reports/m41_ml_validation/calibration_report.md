# M41 — Calibration & Threshold Report

## CatBoost probability calibration

### Canonical-path variant (the meaningful comparison)

| Metric | Value |
|---|---|
| ECE (10-bin) | **0.0174** — well calibrated |
| Brier | 0.0233 |
| Threshold sweep | flat: F1 0.966–0.970 across 0.3–0.9; FPR ≤0.003 at all thresholds |

Reliability bins track predictions closely (see `baseline_metrics.json →
unseen_feed.canonical_path_variant` context and `reliability_bins` of the
as-is run for the degenerate case).

### As-is URLs (bare-domain defect)

ECE **0.505**, Brier 0.492 — catastrophically miscalibrated, entirely
explained by the `path_length=0` OOD artifact (see below). Not a
calibration-model problem; a feature-space coverage problem.

### Domain-holdout experimental model

ECE **0.0061**, Brier 0.0133 — excellently calibrated on unseen domains.

## THE defect found by this evaluation

**`path_length=0` (bare-domain URL, no trailing slash) is out-of-distribution
for the production model.** Every legit row in `dataset.csv` carries a `/`
path; phishing rows essentially never have an empty path. CatBoost routes
the unseen combination to a phishing leaf:

| Input | p(phishing) |
|---|---|
| `https://example.com` | 0.986 |
| `https://example.com/` | 0.005 |
| `https://www.google.com` | 0.996 |
| `https://www.google.com/` | 0.085 |
| `https://pardot.com` | 0.983 |
| `https://pardot.com/` | 0.004 |

**Live exposure:** `ml/ml_service.predict()` → `extract_features(url)`
receives the raw user-supplied URL with no normalisation
(`fusion_engine.py` line ~802 calls `predict_url(url)` directly). A user
submitting the single most common legit URL form — `https://brand.com` —
receives `ml_score ≈ 0.98`, risk level `phishing`. Other fusion engines may
dampen the final verdict, but the ML engine signal itself is wrong, and on
scans where ML dominates the weighted fusion it can drive a false verdict.

**Classification: code defect requiring remediation — NOT a threshold
problem.** Raising/lowering the 0.5 decision threshold cannot fix it (the
sweep shows FPR≈1.0 at every threshold for as-is URLs; scores are saturated
near 1.0, not borderline).

## Recommended remediation (NOT applied — requires approval)

1. **Canonicalise the URL before feature extraction** — normalise empty
   path to `/` inside `extract_features` or `predict_url` (one-line class
   of fix; preserves model artifact).
2. **Retrain with canonicalised URLs + bare-domain negatives** so the
   feature space covers the real input distribution (Task 8 candidate).
3. Add a regression test: `predict_url("https://example.com")` must not
   return `phishing`.

## Fusion thresholds & risk bands

- Fusion weights `{ml:.35, nlp:.15, vision:.20, domain:.30}` are
  hand-set constants, renormalised over measured engines. No calibration
  artifact exists for the fused score — **fusion output is not a
  calibrated probability** and must not be described as one.
- NLP thresholds (0.70/0.40) and meta-learner path are heuristic constants;
  the meta-learner itself is a 7-row toy (see inventory) — its "calibration"
  is meaningless.
- **No threshold changes are recommended from this evidence.** The only
  supported action is the path-canonicalisation defect fix above; all
  other thresholds perform as designed on the evidence available.

## Missing-data behaviour

- Engines that did not run are excluded from weight renormalisation
  (`_is_available` gating) — verified in `fusion_engine.py`; a scan with
  only URL-ML measured still produces a score from that engine alone.
- CatBoost has no missing-value concept in this schema — `extract_features`
  always emits all 14 features (zeros on extraction failure), so the model
  never sees NaN; a malformed URL silently becomes an all-zero vector,
  which scores as benign-ish. Worth noting: **extraction failure is
  indistinguishable from a clean URL to the model.**
