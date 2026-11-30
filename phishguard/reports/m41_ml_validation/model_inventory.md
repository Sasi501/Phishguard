# M41 — ML Model Inventory

Audit date: 2026-11-30. Artifacts inspected on disk; provenance assessed
from training scripts and stored metadata. **Findings marked
UNSUPPORTED where no real training provenance exists.**

## 1. CatBoost URL classifier — `ml/`

| Field | Value |
|---|---|
| Artifact | `ml/models/catboost_model.cbm` (1.1 MB) + `metrics.json` |
| Architecture | CatBoostClassifier, 14 numeric URL features |
| Training data | `ml/data/dataset.csv` — 99,996 URLs (49,999 phishing / 49,997 legit), `url,label` only |
| Provenance | `ml/data/download_data.py`: PhishTank `online-valid.csv` + OpenPhish `feed.txt` (phishing); Tranco Top-1M (legit). Dataset file dated 2026-08-07 |
| Training date | ~2026-08-10 (artifact mtime) |
| Feature sources | URL lexical/structural only (`ml/feature_extractor.py`): length, dots, digits, entropy, HTTPS, keywords, etc. No page content, no DNS |
| Label definition | Feed-asserted (1=phishing feed, 0=Tranco popularity) — **not verified ground truth** |
| Eval split | Random 80/20 `train_test_split(stratify=y, seed=42)` — **domain leakage possible** (same registrable domain can appear in both splits) |
| Stored metrics | acc 0.979, P 0.988, R 0.970, F1 0.979, ROC-AUC 0.996 on the random split |
| Known limitations | No timestamps/campaign IDs in dataset; random split inflates generalization estimates; URL-only features |
| Verdict | **REAL MODEL, evaluable** — but reported metrics are optimistic due to probable domain leakage |

## 2. DistilBERT NLP classifier — `nlp/`

| Field | Value |
|---|---|
| Artifact | `nlp/models/` — `model.safetensors` (267 MB), DistilBertForSequenceClassification, 2 labels |
| Training data | `nlp/data/phishing_nlp_dataset.csv` — **6 hand-written synthetic sentences** (3 phishing / 3 ham) |
| Provenance | `nlp/train_nlp.py` `download_and_prepare_data()` — inline literal list; comment says "simulate downloading… for demonstration" |
| Training date | ~2026-08-16 |
| Eval split | **None** — `train_dataset = eval_dataset = tokenized_datasets` (same 6 rows) |
| Known limitations | Trained on 6 examples; no real phishing/ham corpus; cannot support any generalization claim |
| Verdict | **UNSUPPORTED provenance — demo artifact.** Not evaluable for real-world performance; any accuracy claim would be fabricated |

## 3. XLM-R multilingual classifier — `nlp/nlp_service.py`

| Field | Value |
|---|---|
| Artifact | None local — `pipeline("zero-shot-classification", model="joeddav/xlm-roberta-large-xnli")` downloaded at runtime |
| Training data | **None** — off-the-shelf XLM-R-large XNLI zero-shot; never fine-tuned on phishing data |
| Label definition | Zero-shot candidate labels `"phishing scam"` vs `"legitimate message"` with fixed hypothesis template |
| Known limitations | Generic NLI model, not phishing-trained; thresholds 0.70/0.40 hard-coded; ~1.1 GB runtime download; keyword fallback when unavailable |
| Verdict | **Pretrained third-party model, not a PhishGuard-trained artifact.** Evaluable only as zero-shot baseline; no phishing-specific training provenance exists |

## 4. EfficientNet-B3 visual classifier — `vision_module/`

| Field | Value |
|---|---|
| Artifact | `vision_module/models/efficientnet_b3_phishguard.pth` (43 MB) |
| Training data | `vision_module/data/train/{safe,phishing}/dummy.jpg` — **one solid-colour placeholder image per class**, auto-created by `train_vision.py` |
| Training | 1 epoch, batch 4, frozen backbone, only classifier head touched |
| Provenance | `train_vision.py` docstring: "Create a dummy directory structure with fake images" |
| Verdict | **UNSUPPORTED provenance — untrained classifier head on placeholder data.** The `.pth` is effectively ImageNet features + a 2-class head fit to 2 images. Not evaluable; scores it emits are not meaningful phishing predictions |

## 5. Ensemble / meta-learner — `ensemble_module/`

| Field | Value |
|---|---|
| Artifact | `ensemble_module/models/meta_learner.pkl` — sklearn LogisticRegression |
| Training data | `train_meta_learner.py`: **7 hardcoded rows** of hand-picked engine scores |
| Fusion weights | `fusion_engine.py` `FUSION_WEIGHTS = {ml:.35, nlp:.15, vision:.20, domain:.30}`, renormalised over measured engines; meta-learner only used when ≥3 of 4 engines measured |
| Verdict | **UNSUPPORTED provenance — toy meta-learner.** Weighted fusion is the real production path; meta-learner is effectively decorative |

## 6. ONNX browser model — `extension/model/`

| Field | Value |
|---|---|
| Artifact | `extension/model/phishguard_url_classifier.onnx` + `model_meta.json` |
| Provenance | `ml/export_onnx.py` — exports the **same CatBoost model** to ONNX for onnxruntime-web in the extension |
| Verdict | Derivative of #1 — inherits its provenance and limitations exactly. Verified to exist; parity with `.cbm` assumed from exporter, not re-verified numerically in this milestone |

## 7. Central risk calibration — `ensemble_module/fusion_engine.py`

Weighted fusion + risk bands; thresholds hard-coded in module constants.
No calibration artifact (isotonic/Platt) exists anywhere in the repo —
**fusion scores are not calibrated probabilities**. ECE evaluation of the
CatBoost component is in `baseline_metrics.json`; ensemble-level calibration
cannot be evaluated without live multi-engine runs (documented gap).

## 8. Predictive heuristic — `predictive_module/service.py`

`MODEL_ID = "predictive-heuristic-v1"` — explicitly a heuristic: weighted
signal factors (domain age, TLS, IP/punycode host, campaign linkage,
behavioural diff, guardian findings). Output separates `prediction`
(heuristic estimate) from `confirmed_intelligence` by contract.
`predictive_module/evaluate.py` (M31) already provides `temporal_split`,
`evaluate` (P/R/F1/PR-AUC/ROC-AUC/Brier/calibration bins/FPR) and
`drift_report` — reused, not duplicated, by this milestone.

## 9. M28 advanced-detection benchmark — `benchmarks/run_advanced_benchmark.py`

Rule-based detector suite over `tests/fixtures/advanced/` synthetic
fixtures; explicitly labelled "NOT a production accuracy claim". Not an ML
model — listed for completeness. Reproducible via its own CLI.

## Summary verdict

| Component | Trained on real data? | Evaluable? |
|---|---|---|
| CatBoost URL | Yes (feeds, Aug 2026) | **Yes** — evaluated in this milestone |
| ONNX export | = CatBoost | Yes (derivative) |
| DistilBERT | No (6 synthetic rows) | No — demo artifact |
| XLM-R zero-shot | N/A (pretrained NLI) | Smoke-level only |
| EfficientNet-B3 | No (2 placeholder images) | No — demo artifact |
| Meta-learner | No (7 rows) | No — toy artifact |
| Fusion weights | Hand-set | Heuristic, documented |
| Predictive heuristic | N/A | Heuristic by design |

**The only production ML component with real training provenance is the
CatBoost URL classifier.** All deep-learning components are scaffold/demo
artifacts — this is the single most important finding of the inventory.
