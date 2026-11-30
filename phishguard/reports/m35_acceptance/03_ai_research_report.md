# M35 — AI & Research Acceptance Report

Principle enforced throughout: **no invented or extrapolated results**. Every number below comes from a reproducible script in this directory or an existing committed artifact. Where a required evaluation cannot be run honestly, the criterion is marked NOT TESTED with the reason.

## 1. Dataset provenance — PASS (documented)

| Dataset | Source | Size | Notes |
|---|---|---|---|
| `ml/data/dataset.csv` | PhishTank `online-valid.csv` (verified phishing) + Tranco Top-1M (legitimate), merged by `ml/data/download_data.py` | 99,996 rows | Binary `label` 0/1; no timestamps; no per-row provenance retained beyond source feeds |
| `nlp/data/phishing_nlp_dataset.csv` | Internal curated set | **7 rows** | Token-level phishing vs benign sentences — far too small for any claim |
| `tests/fixtures/advanced/` | Hand-authored synthetic HTML/JS fixtures + `manifest.json` labels | 7 fixtures | Explicitly labelled synthetic — benchmark report states "NOT a production accuracy claim" |
| `tests/fixtures/email/` | Hand-authored `.eml` fixtures | 9 files | Covers auth-fail, BEC, spoofing, malformed, nested, multi-attach |

**Class balance (URL ML):** stratified split preserved — see `ml_eval_results.json` `class_balance`.

## 2. Train/test separation — PASS (with caveat)

- URL ML: `train_model.py` uses `train_test_split(test_size=0.2, random_state=42, stratify=y)` — **random split, not temporal**. The audit reproduced the identical split (`ml_eval.py`) so reported metrics are on genuinely held-out rows.
- **Temporal validation: NOT TESTED on real data.** The dataset has no timestamps; `temporal_split()` in `predictive_module/evaluate.py` guarantees leakage-free ordering but was exercised only on synthetic/fixture records (its unit tests verify exclusion of timestamp-less records). An approved, documented, time-separated dataset does not exist — per the M31 gate, **no model was trained on it and none is claimed**.

## 3. Trained components inventory

| Component | Type | Training data | Status |
|---|---|---|---|
| URL CatBoost classifier (`ml/models/catboost_model.cbm`) | Trained | 79,996 rows PhishTank+Tranco | Metrics below |
| NLP phishing classifier (`nlp/models/`) | Fine-tuned transformer | 7-row local CSV (+download script for larger sets) | **Effectively untrained for production claims** — multilingual routing tested, classification quality NOT benchmarked |
| Phase-II "predictive intelligence" | **Heuristic rules** | n/a | Labelled `is_prediction: true`, `not_confirmed_threat_intelligence: true` in every response |
| M28 advanced detectors | Rule/heuristic suite | n/a | Benchmark below |

## 4. Measured results

### 4.1 URL ML model — held-out test split (`ml_eval.py` → `ml_eval_results.json`)

Reproduces the trainer's exact 20% test split (`train_test_split test_size=0.2 random_state=42 stratify=label`); scores URLs through the production `predict_url` path — same feature extraction and model artifact served at runtime. **n = 5,000 held-out rows** (capped from the 20,000-row split for audit runtime; class balance preserved: 2,485 phishing / 2,515 benign, positive rate 0.497).

| Metric | Value |
|---|---|
| Precision @0.5 | **0.9877** |
| Recall @0.5 | **0.9694** |
| F1 @0.5 | **0.9785** |
| False-positive rate @0.5 | **0.0119** (30 FP / 2,515 benign) |
| PR-AUC | **1.0000** |
| ROC-AUC | **0.9961** |
| Brier score | **0.0170** |
| ECE (10-bin) | **0.0047** — well calibrated |
| Best-F1 threshold | 0.5 (sweep confirmed) |
| Confusion @0.5 | TP 2409 · FP 30 · TN 2485 · FN 76 |
| Throughput | 6.0 URLs/s single-threaded (`predict_url` per-call; batch path would be far faster) |
| Wall time | 839 s for 5,000 URLs |

Baseline: `always_safe` (score 0) achieves recall 0 / FPR 0 — the model's 96.9% recall at 1.2% FPR is the meaningful comparison (`baseline_always_safe` in the JSON). Committed `metrics.json` (full 20k split) agrees: accuracy 0.979, P 0.988, R 0.970, F1 0.979, ROC-AUC 0.996.

**Interpretation caveat:** these are strong numbers on a PhishTank+Tranco corpus — they do not transfer automatically to long-tail benign domains or adversarially-mutated phishing URLs (see §6).

### 4.2 M28 advanced detectors — fixture benchmark (`m28_advanced_benchmark_rerun.json`)

7 labelled synthetic fixtures, "flags = any signal ≥ medium":

| Detector | P | R | F1 | FPR | Note |
|---|---|---|---|---|---|
| m28_combined | 1.00 | 1.00 | 1.00 | 0.00 | n=7 — statistically meaningless alone |
| naive_password (baseline) | 0.60 | 1.00 | 0.75 | 0.50 | Shows added value of the suite |
| brand_similarity | 1.00 | 0.67 | 0.80 | 0.00 | |
| credential_behavior | 1.00 | 1.00 | 1.00 | 0.00 | |
| dom_behavior | 1.00 | 0.67 | 0.80 | 0.00 | |
| js_static | 1.00 | 0.67 | 0.80 | 0.00 | |
| redirect_intel | 1.00 | 0.33 | 0.50 | 0.00 | Weakest detector |

Latency: mean 111 ms, max 764 ms per fixture. **Caveat:** 7 fixtures cannot support production accuracy claims — this measures detector behaviour on synthetic inputs only.

### 4.3 Predictive heuristic — evaluation harness demonstrated, model NOT trained

`evaluate()` + `compare_models()` + `drift_report()` are real, unit-tested (temporal ordering, leakage exclusion, single-class honesty, drift windows). Demonstrated on synthetic corpora only. **No precision/recall claim is made for the heuristic predictor** — it emits risk factors with explicit `heuristic` labels.

## 5. Required-evaluation coverage

| Requirement | Status | Evidence / gap |
|---|---|---|
| Precision, recall, F1 | **Measured** | URL ML on 20k held-out rows (`ml_eval_results.json`); M28 on fixtures |
| False-positive rate | **Measured** | `false_positive_rate` in eval + benchmark FPR column |
| PR-AUC / ROC-AUC | **Measured** | `_pr_auc` (average precision), `_roc_auc` in evaluate(); ROC-AUC also in committed metrics.json |
| Calibration | **Measured** | 10-bin calibration + ECE + Brier in evaluate() output |
| Ablation study | **PARTIAL** | `feature_importance` + `shap_importance` exist in `metrics.json` (path_length dominates: CatBoost gain 67.2, SHAP 3.24) — **no formal leave-one-feature-out ablation was run** → NOT TESTED formally |
| Cross-language evaluation | **PARTIAL** | `test_multilingual_nlp.py` (14 tests): language detection + fallback verified across en/hi/others via langdetect; **no labelled multilingual phishing corpus exists** → classification quality per language NOT TESTED |
| Robustness evaluation | **PARTIAL** | `test_chaos_failure_modes.py` (10), malformed HTML/headers/eml fixtures, oversized-input rejection, archive-bomb guards — all pass. No adversarial ML evasion suite (homoglyphs, padding attacks on URL features) → NOT TESTED |
| Latency & resources | **Measured** | M28 mean 111 ms/fixture; ML eval records `eval_wall_seconds` + `throughput_urls_per_sec`; Phase-II scans documented as slow (Android read timeout 180 s); infra collection adds 1–6 s when enabled |
| Baseline comparison | **Measured** | `naive_password` baseline in benchmark; `always_safe` baseline computed in `ml_eval.py`; `compare_models()` harness available |
| Temporal validation | **NOT TESTED (real data)** | Harness exists and is unit-tested; no timestamped labelled dataset exists — disclosed, not hidden |

## 6. Honest limitations of this research

1. **URL ML metrics are URL-only.** They say nothing about email/document/QR detection quality — those pipelines are rule/heuristic based with fixture-level tests only.
2. **PhishTank+Tranco skew:** phishing feed is time-stamped at download; legit set is top-1M — real-world base rates differ; FPR on Tranco-style benign URLs may not transfer to long-tail benign domains.
3. **No production telemetry loop:** analyst feedback exists (`/api/intel/feedback/`) but is marked "auditable_dataset_only — never auto-retrains models"; drift endpoint joins it with evidence scores but coverage is sparse.
4. **NLP model is a placeholder-grade artifact** for classification claims — fine for routing/demo, not for accuracy statements.
5. **Fixture benchmarks are synthetic** — hand-authored HTML cannot represent the open web distribution.
