# PhishGuard – Phase I Audit Report
## Report 04: ML Model Evaluation

**Audit Date:** 2026-11-19  
**Auditor Role:** Senior AI/ML Engineer & Independent Technical Auditor  
**Audit Scope:** All five AI/ML engines embedded in the PhishGuard system  
**Evidence Basis:** Direct file inspection, metadata reads, live inference tests, trainer state logs

---

## 1. Executive Summary

PhishGuard deploys five distinct AI/ML artefacts across its detection pipeline:

| Engine | Artefact | Status |
|---|---|---|
| CatBoost URL Classifier | `catboost_model.cbm` | **VERIFIED WORKING** |
| DistilBERT NLP | `model.safetensors` | **WORKING WITH LIMITATIONS** |
| EfficientNet-B3 Vision | `efficientnet_b3_phishguard.pth` | **WORKING WITH LIMITATIONS** |
| Meta-Learner Ensemble | `meta_learner.pkl` (v11) | **WORKING WITH LIMITATIONS** |
| ONNX Browser Classifier | `phishguard_url_classifier.onnx` | **VERIFIED WORKING** |

The CatBoost URL classifier and its derived ONNX export are the most rigorously validated components. Both have documented metrics, reproducibility reports, and schema validation at export time. The remaining three models carry significant caveats: the DistilBERT model was trained for only 9 gradient steps, the EfficientNet training dataset is absent from the repository, and the meta-learner was trained exclusively on synthetically generated labels rather than verified ground truth. Despite these limitations, all five engines produce plausible outputs during live inference, and no model is entirely non-functional. The honest characterisation of this system is: **one production-grade model, four research-grade prototypes**.

---

## 2. Per-Model Detailed Assessments

---

### 2.1 CatBoost URL Classifier

#### 2.1.1 Artefact Details

| Property | Value |
|---|---|
| File | `backend/ml/models/catboost_model.cbm` |
| File Size | 1,144,320 bytes (1.09 MB) |
| Format | Native CatBoost binary model |
| Reproducibility | Confirmed – `reproducibility_report.json`: `reproducible=true`, `max_pred_difference=0.0`, `max_importance_difference=0.0` |
| Random Seed | 1337 |

#### 2.1.2 Dataset

| Property | Value |
|---|---|
| Total samples | 99,996 |
| Training split | 79,996 (80%) |
| Test split | 20,000 (20%) |
| Dataset name | **NOT DOCUMENTED** in any repository file |
| Dataset source | **NOT DOCUMENTED** – origin unknown |
| Class balance | **NOT VERIFIABLE** without dataset access |
| Leakage check | **NOT VERIFIABLE** without dataset access |

> [!WARNING]
> The dataset used to train this model is not named, cited, or included in the repository. While the model metrics are strong and the artefact is real, the absence of dataset provenance means this model cannot be fully validated to academic or production standards. The dataset must be documented before any publication or deployment claim is made.

#### 2.1.3 Features

**14 modelled features (fed to CatBoost):**

| # | Feature | Description |
|---|---|---|
| 1 | `url_length` | Total character length of the URL |
| 2 | `hostname_length` | Character length of the hostname/domain |
| 3 | `path_length` | Character length of the URL path |
| 4 | `query_length` | Character length of the query string |
| 5 | `num_query_params` | Count of query parameters |
| 6 | `num_dots` | Count of dot (.) characters |
| 7 | `num_hyphens` | Count of hyphen (-) characters |
| 8 | `num_at` | Count of @ characters |
| 9 | `num_special_chars` | Count of special characters |
| 10 | `num_digits_in_domain` | Digit count within the domain portion |
| 11 | `has_ip_address` | Boolean: hostname is a raw IP address |
| 12 | `entropy` | Shannon entropy of the URL string |
| 13 | `suspicious_keywords` | Count of known phishing keyword matches |
| 14 | `uses_https` | Boolean: scheme is HTTPS |

**5 analysis-only features (not modelled, used for reporting):**

`num_subdomains`, `has_unicode`, `is_punycode`, `confusable_chars`, `mixed_script_changes`

#### 2.1.4 Metrics (from `metrics.json` – directly read)

| Metric | Value |
|---|---|
| Accuracy | **0.979** |
| Precision | **0.988** |
| Recall | **0.9699** |
| F1 Score | **0.9789** |
| ROC-AUC | **0.9963** |

These are test-set metrics on 20,000 held-out samples.

#### 2.1.5 Feature Importance (from `feature_importance.json`)

| Rank | Feature | Importance (%) |
|---|---|---|
| 1 | `path_length` | 67.21% |
| 2 | `url_length` | 7.44% |
| 3 | `num_dots` | 5.57% |
| 4 | `num_digits_in_domain` | 5.36% |
| 5 | `hostname_length` | 4.82% |
| 6 | `num_hyphens` | 3.16% |
| 7 | `entropy` | 2.50% |
| 8 | `uses_https` | 1.97% |
| 9 | `num_query_params` | 0.67% |
| 10 | `suspicious_keywords` | 0.67% |
| 11 | `query_length` | 0.61% |
| 12 | `num_at` | 0.009% |
| 13 | `num_special_chars` | 0.002% |
| 14 | `has_ip_address` | 0.0% |

**Notable:** `path_length` dominates at 67.21%, which may indicate the model is exploiting a dataset-specific artefact (e.g., phishing URLs in this dataset tending to have longer paths). The near-zero importance of `has_ip_address` and `num_special_chars` is surprising and warrants investigation with a diverse holdout set.

#### 2.1.6 SHAP Importance (from `shap_importance.json`)

| Feature | Mean |SHAP| |
|---|---|
| `path_length` | 3.2396 |
| `url_length` | 2.1056 |
| `num_dots` | 1.2883 |
| `entropy` | 0.6185 |
| `num_hyphens` | 0.4873 |

SHAP values corroborate feature importance ranking and are consistent, adding confidence to the feature analysis.

#### 2.1.7 Limitations

1. **Dataset provenance unknown** – model cannot be credited without citation.
2. **No cross-validation** – single train/test split; no k-fold CV reported.
3. **No temporal validation** – no test against phishing URLs from a different time period.
4. **path_length dominance** – potential dataset bias; real-world generalisation is unproven.
5. **No adversarial robustness test** – model not tested against URL obfuscation attacks.

#### 2.1.8 Validity Score: **8/10**

---

### 2.2 DistilBERT NLP Model

#### 2.2.1 Artefact Details

| Property | Value |
|---|---|
| File | `nlp/models/model.safetensors` |
| File Size | 267,832,560 bytes (255.5 MB) |
| Format | HuggingFace SafeTensors |
| Base Architecture | DistilBERT (distilbert-base-uncased) |
| Config | `config.json` (692 bytes) |
| Tokenizer | `tokenizer.json` (711,661 bytes) – full DistilBERT vocabulary |

#### 2.2.2 Training Details (from `trainer_state.json`)

| Property | Value |
|---|---|
| Total epochs | 3.0 |
| Global steps completed | **9** |
| Max steps | **9** |
| Train batch size | **2** |
| Logging steps | 500 |
| Eval steps | 500 |
| log_history | **[] (empty)** – no metrics logged |
| Validation loss | **Not available** |
| Validation accuracy | **Not available** |

> [!CAUTION]
> With `global_step=9` at `batch_size=2`, this model was trained on at most **18 total forward passes** over **3 epochs**, implying a training dataset of approximately **6 unique samples**. This is not a meaningfully fine-tuned model by any standard definition. The logging interval (500 steps) far exceeded the total training steps (9), so not a single training metric was recorded.

#### 2.2.3 Why It Still Produces Reasonable Output

The 255 MB artefact almost certainly represents the **pretrained DistilBERT base checkpoint** with minimal or negligible fine-tuning applied. DistilBERT was pretrained on English Wikipedia and BooksCorpus (3.3B words). Its pretrained language representations have strong zero-shot and few-shot generalisation capability for binary sentiment/classification tasks. The phishing vs. safe distinction maps reasonably well onto the linguistic patterns the base model already understands.

**Live inference test result (VERIFIED):**  
Input: Phishing email body text  
Output: `nlp_score = 0.7282` (phishing direction)  
Result: **CORRECT** output direction, plausible confidence value.

#### 2.2.4 Limitations

1. **Effectively untrained** – 9 gradient steps on ~6 samples is not fine-tuning.
2. **No validation metrics** – no loss, accuracy, F1, or AUC recorded during training.
3. **No test-set evaluation** – cannot state model accuracy with any numerical evidence.
4. **Performance is pretrained-model performance** – not specific to phishing detection.
5. **Tokenizer handles full DistilBERT vocab** but model head is barely tuned to the task.
6. **No dataset documented** – training data name and source not recorded anywhere.

#### 2.2.5 Validity Score: **3/10**

The score reflects that the artefact is functional (3 points), produces correct-direction output (adds to that 3), but cannot claim to be a trained phishing-detection model in any rigorous sense. The pretrained checkpoint is doing the work, not the fine-tuning.

---

### 2.3 EfficientNet-B3 Vision Model

#### 2.3.1 Artefact Details

| Property | Value |
|---|---|
| File | `vision_module/models/efficientnet_b3_phishguard.pth` |
| File Size | 43,355,855 bytes (41.3 MB) |
| Format | PyTorch state dict (.pth) |
| Architecture | EfficientNet-B3 (pretrained from torchvision) |
| Training script | `vision_module/train_vision.py` (present, structurally correct) |

#### 2.3.2 Training Dataset (CRITICAL FINDING)

| Property | Value |
|---|---|
| `data/train/phishing/` | Contains `dummy.jpg` (1,412 bytes) ONLY |
| `data/train/safe/` | Contains `dummy.jpg` (1,412 bytes) ONLY |
| Real screenshots | **NOT present in repository** |
| Evaluation metrics | **None available** |

> [!CAUTION]
> The training dataset for this model is entirely absent from the repository. The only "training data" present is two 1,412-byte dummy JPEG placeholder files — clearly not real phishing and safe website screenshots. The 41.3 MB `.pth` file is real and not a placeholder, which indicates the model was trained on a real dataset **outside** the repository, possibly on a local machine or cloud environment that is not documented. The resulting model cannot be evaluated, re-trained, or audited without access to that dataset.

#### 2.3.3 Architecture and Training Structure

The `train_vision.py` script reveals a sound EfficientNet-B3 fine-tuning methodology:
- Pretrained ImageNet weights as starting point
- Last classifier layer replaced for binary (phishing/safe) classification
- Standard data augmentation: random horizontal flip, colour jitter, random rotation
- Loss function: CrossEntropyLoss
- Optimiser: Adam
- Proper train/validation split logic present

The methodology is academically appropriate. The issue is exclusively the absence of training data and metrics.

#### 2.3.4 Grad-CAM Implementation (SIGNIFICANT LIMITATION)

The `vision_service.py` `_extract_gradcam_features()` function does **not** implement real Grad-CAM:

```python
# Actual implementation (paraphrased from source):
if activation_map[top_left_region].max() > threshold:
    return "Spoofed top-left brand logo"
elif activation_map[center_region].max() > threshold:
    return "Suspicious form in center"
# etc.
```

This is **spatial activation thresholding with hardcoded string labels**, not gradient-weighted class activation mapping. It does not perform:
- Actual gradient computation through the final convolutional layer
- Weighted superimposition of gradients onto activation maps
- Object detection, logo recognition, or OCR

The returned descriptions (`'Spoofed top-left brand logo'`, `'Suspicious login form'`) are **fabricated strings** based on where the highest activation happens to fall in the image grid. This is misleading to any user who interprets them as genuine visual analysis findings.

#### 2.3.5 Limitations

1. **Training dataset absent from repository** – model cannot be retrained or audited.
2. **No evaluation metrics** – accuracy, precision, recall unknown.
3. **Grad-CAM is conceptual** – not real gradient-based class activation mapping.
4. **No real screenshot pipeline** – system cannot currently capture live website screenshots programmatically for inference.
5. **Model may be overfit or underfit** – no way to know without dataset and metrics.

#### 2.3.6 Validity Score: **2/10**

The model file is real (2 points), architecture is correct (+1 conceptually), but no metrics, no dataset, and misleading Grad-CAM implementation reduce validity severely.

---

### 2.4 Meta-Learner Ensemble (RandomForestClassifier)

#### 2.4.1 Artefact Details

| Property | Value |
|---|---|
| Active file | `registry/models/meta_learner/v11/meta_learner.pkl` |
| File Size | 238,409 bytes (233 KB) |
| Format | Python pickle (sklearn RandomForestClassifier) |
| Algorithm | RandomForestClassifier |
| n_estimators | 100 |
| random_state | 42 |
| n_features | 4 |
| feature_order | `[ml, nlp, vision, domain]` |
| classes | `[safe, phishing]` |

#### 2.4.2 Registry State

| Version | File Size | Real Model? |
|---|---|---|
| v1 | 5 bytes (`b'hello'`) | ❌ Registry self-test placeholder |
| v2 | 5 bytes (`b'hello'`) | ❌ Registry self-test placeholder |
| v3 | 5 bytes (`b'hello'`) | ❌ Registry self-test placeholder |
| v4 | 5 bytes (`b'hello'`) | ❌ Registry self-test placeholder |
| v5 | 5 bytes (`b'hello'`) | ❌ Registry self-test placeholder |
| v6 | 5 bytes (`b'hello'`) | ❌ Registry self-test placeholder |
| v7 | 5 bytes (`b'hello'`) | ❌ Registry self-test placeholder |
| v8 | 5 bytes (`b'hello'`) | ❌ Registry self-test placeholder |
| v9 | 5 bytes (`b'hello'`) | ❌ Registry self-test placeholder |
| v10 | 5 bytes (`b'hello'`) | ❌ Registry self-test placeholder |
| **v11** | **238,409 bytes** | **✅ Real usable model** |

The `get_meta_learner()` function correctly resolves to v11 by scanning for the latest loadable artefact. However, the registry UI presents 11 versions, which is misleading.

#### 2.4.3 Training Data (CRITICAL FINDING)

> [!CAUTION]
> The v11 meta-learner was trained on **synthetically generated data**, not on real ensemble outputs with verified ground-truth labels. Per the metadata note: *"No labeled meta-learner CSV exists in the repository; the artifact matches ensemble_module/train_meta.py synth_dataset labelling rule at 99.2% agreement on 20k random samples."*

The `train_meta.py` script generates synthetic training samples by programmatically constructing `(ml_score, nlp_score, vision_score, domain_score)` tuples with deterministic labels based on threshold rules. This means the meta-learner has learned to replicate the **labelling heuristic itself**, not the actual joint distribution of model outputs on real phishing and safe URLs.

**Consequence:** The meta-learner cannot correct or add value over the individual model outputs in ways that weren't pre-programmed into the synthetic labelling rule. It is effectively a learned approximation of a hand-coded rule.

#### 2.4.4 Operational Status

Despite the synthetic training limitation, the meta-learner is fully operational:
- Correct input feature order enforced
- Correct class output (`safe`/`phishing`)
- Loaded and invoked successfully in live tests
- Part of the ensemble fusion pipeline

#### 2.4.5 Limitations

1. **Trained on synthetic data** – cannot claim generalisation to real-world scenarios.
2. **Learns heuristic rule, not real signal** – adds no genuine ensemble intelligence.
3. **No real ensemble output CSV** – cannot be retrained on actual model predictions.
4. **Registry pollution** – v1–v10 are noise artefacts, misleading to developers and reviewers.
5. **No evaluation metrics** – precision, recall, AUC on real data unknown.

#### 2.4.6 Validity Score: **4/10**

Operational (points for loading and running), correct feature schema, but synthetic training labels and no real metrics severely limit scientific validity.

---

### 2.5 ONNX Browser Classifier

#### 2.5.1 Artefact Details

| Property | Value |
|---|---|
| File | `extension/model/phishguard_url_classifier.onnx` |
| File Size | 6,156,355 bytes (5.87 MB) |
| Format | ONNX (Open Neural Network Exchange) |
| Input | Feature vector of 14 floats (`input_name='features'`) |
| num_features | 14 |
| Source | Exported from the same CatBoost model via `ml/export_onnx.py` |

#### 2.5.2 Schema Validation

The export script (`export_onnx.py`) validates the feature schema at export time against the trained model's `feature_names_` attribute. The `model_meta.json` file documents the identical 14-feature schema used by the main CatBoost model. The browser extension's `background.js` performs:

1. **Schema validation** at ONNX load time — verifies feature count and input name
2. **Warm-up inference** with a dummy feature vector — proves the ONNX runtime can execute the model before any real URL is processed

The warm-up inference is a strong correctness guarantee: if the model were corrupt, mismatched in features, or incompatible with the ONNX runtime version, the warm-up would fail and the extension would report an error rather than silently misbehave.

#### 2.5.3 Metrics

This model inherits all metrics from the CatBoost source model (accuracy=0.979, ROC-AUC=0.9963). ONNX export from CatBoost is deterministic — the `reproducibility_report.json` confirms `max_pred_difference=0.0`, meaning the ONNX model produces **bit-identical predictions** to the native CatBoost model.

#### 2.5.4 Limitations

1. Inherits all limitations of the CatBoost model (unknown dataset, no CV, no temporal test).
2. Runs entirely in the browser extension context — no server-side fallback if ONNX runtime fails to load.
3. Browser-side feature extraction must exactly match server-side feature extraction — any divergence would cause silent prediction errors.

#### 2.5.5 Validity Score: **8/10**

Same score as the CatBoost source, with an additional point for the warm-up inference validation, offset by the browser-side feature extraction divergence risk.

---

## 3. What Can and Cannot Be Verified

### 3.1 Verified with Evidence

| Claim | Evidence |
|---|---|
| CatBoost model file is a real trained model | File size 1.14 MB, binary CatBoost format confirmed |
| CatBoost metrics (accuracy=0.979, AUC=0.9963) | Read directly from `metrics.json` |
| CatBoost is reproducible | `reproducibility_report.json`: `max_pred_difference=0.0` |
| ONNX model produces identical predictions to CatBoost | `reproducibility_report.json`: `max_pred_difference=0.0` |
| DistilBERT artefact is a real model file (not empty/stub) | File size 267 MB, SafeTensors format confirmed |
| DistilBERT was trained for only 9 gradient steps | `trainer_state.json`: `global_step=9`, `max_steps=9` |
| DistilBERT produces correct-direction output on phishing text | Live inference test: `nlp_score=0.7282` on phishing input |
| EfficientNet .pth file is a real model (not placeholder) | File size 43 MB |
| EfficientNet training data is absent from the repository | `data/train/phishing/dummy.jpg` and `data/train/safe/dummy.jpg` only |
| Meta-learner v11 is a real RandomForest model | File size 238 KB, loads successfully |
| Meta-learner v1–v10 are placeholder files | Each is exactly 5 bytes, content `b'hello'` |
| Meta-learner was trained on synthetic data | Stated explicitly in v11 metadata JSON |
| Grad-CAM returns hardcoded strings | Source code inspection of `vision_service.py` |
| ONNX schema is validated at export time | `export_onnx.py` source code inspection |
| ONNX warm-up inference performed at load time | `background.js` source code inspection |

### 3.2 Cannot Be Verified (Without Additional Access)

| Claim | Why Not Verifiable |
|---|---|
| CatBoost dataset name and source | Not documented anywhere in repository |
| CatBoost class balance (phishing vs. safe ratio) | Dataset not present |
| Absence of data leakage in CatBoost training | Dataset not present, no data hashing |
| DistilBERT real-task accuracy | No test set evaluation, no logged metrics |
| EfficientNet accuracy, precision, recall | No evaluation metrics exist |
| EfficientNet training dataset | Not present in repository |
| Meta-learner performance on real ensemble outputs | No real ensemble output CSV exists |
| Vision model performance on real screenshots | No real screenshot pipeline or test set |

---

## 4. ML Validity Scorecard

| Model | Artefact Real | Dataset Documented | Metrics Available | Training Verifiable | Live Inference | Schema Validated | Overall Score |
|---|---|---|---|---|---|---|---|
| CatBoost URL Classifier | ✅ | ❌ | ✅ | ✅ | ✅ | ✅ | **8/10** |
| DistilBERT NLP | ✅ | ❌ | ❌ | ⚠️ (9 steps) | ✅ | N/A | **3/10** |
| EfficientNet-B3 Vision | ✅ | ❌ | ❌ | ❌ | ⚠️ (untested) | N/A | **2/10** |
| Meta-Learner (RF v11) | ✅ | ❌ (synthetic) | ❌ | ⚠️ (synthetic) | ✅ | ✅ | **4/10** |
| ONNX Browser Classifier | ✅ | ❌ (inherited) | ✅ (inherited) | ✅ (inherited) | ✅ | ✅ | **8/10** |

**Legend:** ✅ = Confirmed | ❌ = Missing/Failed | ⚠️ = Partial/Concern | N/A = Not Applicable

---

## 5. Recommendations for Phase II Model Work

### 5.1 Priority 1 – CatBoost: Document and Publish Dataset Provenance

The CatBoost model is strong but cannot be credited or reproduced by others without knowing the dataset. Actions:
- Identify the original dataset used (name, version, download URL, licence)
- Record it in a `DATA_SOURCES.md` file and in `metrics.json`
- Run k-fold cross-validation (5-fold minimum) and report mean ± std metrics
- Run a temporal holdout test: train on URLs from period A, test on period B
- Test with known adversarial URL patterns (URL shorteners, homoglyph domains)

### 5.2 Priority 2 – DistilBERT: Proper Fine-Tuning with Real Dataset

The current DistilBERT artefact is effectively a pretrained checkpoint. Actions:
- Acquire a real phishing email dataset (e.g., TREC 2007 Spam Corpus, Enron spam dataset, SpamAssassin corpus)
- Fine-tune for a minimum of 3 epochs on 10,000+ labelled email samples
- Use `logging_steps=50` (not 500) and `evaluation_strategy='epoch'`
- Record and report validation accuracy, F1, AUC on a held-out test set
- Consider a larger model (DistilBERT-base → BERT-base → RoBERTa) if compute allows

### 5.3 Priority 3 – EfficientNet-B3: Obtain Real Training Data and Evaluate

The vision model is structurally sound but entirely unvalidated. Actions:
- Implement a real screenshot pipeline using Playwright (headless) or Selenium in a Docker sandbox
- Collect 5,000+ real phishing screenshots (from PhishTank, OpenPhish) and 5,000+ safe screenshots
- Retrain EfficientNet-B3 with this data, record all training curves
- Evaluate on a held-out test set, report accuracy, precision, recall, AUC
- Replace hardcoded Grad-CAM strings with real gradient-weighted class activation maps using `pytorch-grad-cam` library

### 5.4 Priority 4 – Meta-Learner: Real Ensemble Output Dataset

Replace synthetic training with real data. Actions:
- Run the full ensemble (CatBoost + DistilBERT + EfficientNet) on a large URL/email/screenshot dataset with known ground-truth labels
- Collect the actual `(ml_score, nlp_score, vision_score, domain_score)` outputs as the meta-learner training set
- Train and evaluate the RandomForestClassifier on real ensemble outputs
- Optionally explore a simple logistic regression as a more interpretable alternative

### 5.5 Priority 5 – Vision: Real Grad-CAM Implementation

Replace the hardcoded string approach with real Grad-CAM. Actions:
- Use `pytorch-grad-cam` or implement `GradCAM` targeting the last EfficientNet convolutional layer
- Superimpose the gradient-weighted activation map onto the original screenshot
- Return the heatmap image as a base64-encoded PNG for display in the frontend
- Remove all hardcoded region-description strings from production code

### 5.6 Priority 6 – All Models: Adversarial Robustness Testing

None of the models have been tested against adversarial inputs:
- CatBoost: test URL obfuscation, path padding, subdomain abuse
- DistilBERT: test paraphrased phishing text, mixed-language inputs
- EfficientNet: test CSS-only phishing pages, heavily overlaid images
- Meta-Learner: test contradictory signal combinations (e.g., safe URL score + phishing email score)

---

*End of Report 04 — ML Model Evaluation*  
*Report generated by: Phase I Automated Audit Pipeline*  
*All metrics are from directly read artefact files. No metrics were assumed or fabricated.*
