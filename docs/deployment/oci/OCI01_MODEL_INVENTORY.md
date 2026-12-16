# OCI01 — AI/ML Model Inventory

Audit date: 2026-12-14 · Scope: all model artifacts in `phishguard/`
Licences verified against upstream project licences; trained weights are
project-owned fine-tunes (licence inherits base-model terms).

## Backend models (required in OCI image)

| # | Model | Architecture / format | Size | Location | Inference framework | Preprocessing | Compute | Licence | Load behaviour |
|---|-------|----------------------|------|----------|--------------------|---------------|---------|---------|----------------|
| 1 | URL/phishing classifier | CatBoost gradient boosting, `catboost_model.cbm` | 1.1 MB | `backend/ml/models/` | CatBoost (`catboost>=1.2`, CPU) | `ml/feature_extractor.py` (URL lexical/structural features, pandas/numpy) | CPU only | MIT (CatBoost); weights project-trained | Lazy singleton (`ml_service.py`), loads on first predict; ~ms inference |
| 2 | Meta-learner (ensemble fusion) | scikit-learn model, `meta_learner.pkl` (joblib) | 238 KB ×3 copies | `backend/ensemble_module/models/`, `backend/registry/models/meta_learner/{v2,v11}/` | scikit-learn / joblib | Engine score vector from fusion engine | CPU only | BSD-3 (sklearn); weights project-trained | Lazy; `fusion_engine.py` prefers registry path, falls back to bundled pkl |
| 3 | English NLP classifier | DistilBERT sequence classification, `model.safetensors` + tokenizer | 255 MB (267,832,560 B) | `backend/nlp/models/` (config: `DistilBertForSequenceClassification`, 6 layers, 768 dim, vocab 30522) | transformers + torch (CPU) | `DistilBertTokenizer`, max 512 tokens | CPU only (no CUDA on A1) | Apache-2.0 (DistilBERT base); fine-tune project-owned | Lazy singleton; first `/api/analyze-text/` pays ~40–50 s cold load (measured Win) |
| 4 | Multilingual zero-shot NLP | `joeddav/xlm-roberta-large-xnli` via `transformers.pipeline` | **~2.2 GB — NOT vendored** | Downloaded from HuggingFace hub at first use → `HF_HOME` cache | transformers + torch | pipeline tokenization | CPU only, heavy | Apache-2.0 (XLM-R); joeddav fine-tune licence unverified | **Runtime network download on first non-English scan** — P1 deployment risk |
| 5 | Vision/phishing-image classifier | EfficientNet-B3, `efficientnet_b3_phishguard.pth` | 41 MB (43,355,855 B) | `backend/vision_module/models/` | torch + torchvision (CPU) | `vision_service.py` + PIL preprocessing | CPU only | MIT (torchvision EfficientNet weights); fine-tune project-owned | Lazy singleton; `torch.load(map_location=cpu)` |
| 6 | Keyword-multilingual fallback | `nlp/multilingual_keywords.py` | code only | `backend/nlp/` | pure Python | — | CPU | project | Always available fallback |

## Client-side models (not in backend image)

| # | Model | Format | Size | Location | Runtime | Licence |
|---|-------|--------|------|----------|---------|---------|
| 7 | Extension URL classifier | ONNX | 6.2 MB (6,156,355 B) | `extension/model/phishguard_url_classifier.onnx` + `model_meta.json` | onnxruntime-web / vendored WASM in `extension/vendor/` (~11 MB) | project-trained; base arch licence to confirm |
| 8 | Android | No bundled model found — uses backend API + ML Kit barcode | — | `android/` | Retrofit/OkHttp, CameraX, ML Kit | — |

## Non-model weight/data files that must NOT ship in image

| Path | Size | Reason |
|------|------|--------|
| `backend/nlp/results/` | **767 MB** | Training checkpoints (`optimizer.pt` alone 536 MB) — exclude via `.dockerignore` |
| `backend/eval_data/` | 932 KB | Eval fixtures — exclude |
| `backend/catboost_info/` | 80 KB | CatBoost training logs — harmless but exclude |
| `backend/tests/`, `qa_m*.py`, `test_db.py` | ~4 MB | Test/QA scripts — exclude |
| `backend/venv/`, `venv_win/` | GBs | Stale/local venvs — **must** be dockerignored |
| `backend/registry/models/*/artifact.bin` (5–17 B stubs) | trivial | Self-healing test stubs — harmless |

## Findings

- **P1 — XLM-R large is not vendored.** First multilingual scan requires
  ~2.2 GB HF download inside the container. Options: pre-bake into image
  (`HF_HUB_OFFLINE=1` + prefetch during build), or accept cold-start delay.
  Also verify `joeddav/xlm-roberta-large-xnli` licence before redistribution.
- **P1 — Lockfile/runtime mismatch risk.** `requirements-lock.txt` pins
  `torch==2.14.0`, `transformers==5.17.0`, `numpy==2.5.3`, `pandas==3.0.6`
  (generated on Python 3.13). Dockerfile uses `python:3.11-slim` — verify
  aarch64 wheel availability for pinned versions or align Python version.
- **P2 — Duplicate meta-learner copies** (ensemble_module + registry v2/v11)
  are identical size; dedupe optional.
- **P2 — Model licences:** all base architectures are permissive
  (Apache-2.0/MIT/BSD); project fine-tunes inherit those terms. No GPL or
  non-commercial weights detected. Formal licence file per model still
  recommended for the beta compliance pack.
