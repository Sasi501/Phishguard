# OCI13 — AI/ML Model Identity, Provenance and Deployment Integrity

Date: 2026-12-16 · Verdict: **PASS** — every model inventoried, provenance
established or honestly marked, integrity chain closed end-to-end, and a
versioned local artifact produced and inference-verified.

## 1. Model bill of materials

| Artifact | Path | Size | SHA-256 (prefix) | Framework | Provenance | Licence | Git status |
|---|---|---|---|---|---|---|---|
| CatBoost URL classifier | `backend/ml/models/catboost_model.cbm` | 1.14 MB | `9fed1244…` | catboost 1.2.10 | Local training on `ml/data/dataset.csv` (~50k URLs); tracked since `7232588` | local | tracked |
| URL metrics/reports | `backend/ml/models/{metrics,reproducibility_report}.json` | ~1 KB | — | json | local | local | tracked |
| DistilBERT NLP | `backend/nlp/models/{config.json,model.safetensors,tokenizer.json,tokenizer_config.json}` | 268 MB total | `b2b53d22…` (weights) | transformers/torch 2.14 | **LOCAL FINE-TUNE** — `train_nlp.py` output, byte-identical to `nlp/results/checkpoint-9` | distilbert-base-uncased (MIT) base | **gitignored** |
| EfficientNet-B3 vision | `backend/vision_module/models/efficientnet_b3_phishguard.pth` | 43 MB | `b99c93c0…` | torchvision 0.29 | local training; M41 inventory: scaffold (2 placeholder images) | local | tracked |
| Meta-learner (×3 copies) | `ensemble_module/models/meta_learner.pkl`, `registry/…/v2`, `…/v11` | 238 KB each | `da439ea0…` (all identical) | sklearn 1.9.1/joblib | RandomForest on synthetic engine scores (`train_meta.py`); v11 = documented re-registration of v2 | local | tracked |
| ONNX URL classifier | `extension/model/phishguard_url_classifier.onnx` + `model_meta.json` | 6.2 MB | `eeafbb0c…` | onnxruntime 1.30 | export of catboost_model.cbm via `ml/export_onnx.py` | local | tracked |
| XLM-R zero-shot | runtime HF download | ~2.2 GB | n/a (external) | transformers pipeline | `joeddav/xlm-roberta-large-xnli` | MIT | external, **now pinned** |
| Registry placeholders | `registry/models/*/v*/artifact.bin` (v1,v3–v10, self_healing_test) | 5 bytes each | — | — | registry self-test junk (`b'hello'`) | — | tracked, **excluded from artifact** |

Full machine-readable manifest: `backend/MODEL_MANIFEST.json` (v1.1 —
added provenance/framework/licence fields + XLM-R pin).

## 2. Key provenance determinations

- **`nlp/models` = fine-tuned, NOT stock.** Conclusive: weights are
  byte-identical (SHA-256 `b2b53d22…`) to `nlp/results/checkpoint-9/
  model.safetensors`, the output of `train_nlp.py` (3 epochs × 9 steps on a
  6-row synthetic CSV, random-init head). It is a *local training artifact*
  — stock `distilbert-base-uncased` could never reproduce these bytes.
  Detection quality remains unvalidated (OCI11 P0-1); bytes preserved
  exactly as required.
- **Meta-learner**: v11 metadata honestly documents it is a re-registration
  of v2; all three copies hash-identical. Trained on synthetic data —
  scaffold per M41.
- **Vision**: scaffold per M41 (2 placeholder training images).
- **XLM-R**: was downloading unpinned `main` — **fixed**: revision pinned to
  `b227ee8435ceadfa86dc1368a34254e2838bf242` in `nlp/nlp_service.py:48`
  (repo sha verified via HF API, MIT licence).
- **HF fallback in fetch_models.py**: gated behind `ALLOW_HF_FALLBACK=1`
  with loud warning — it can never legitimately substitute for the local
  fine-tune (manifest check fails closed regardless).

## 3. Integrity chain (fail-closed at every step)

```
package_models.sh ──► dist/models-oci13-2026-12-16.tar.gz (287,486,990 B)
        │ sha256 = bb2fb19e688b137dec373feb52dfd1fa3ec5ef22eb17cebef2ddbbb9b806f451
        ▼
MODELS_ARTIFACT_URL + MODELS_ARTIFACT_SHA256 (CI secrets)
        ▼
Dockerfile ARG/ENV ──► fetch_models.py
        ├─ tarball sha256 must match            → else exit 3
        ├─ per-file sha256 vs MODEL_MANIFEST    → else exit 6/7
        ├─ path-traversal guard on tar members  → else exit 8 (NEW)
        └─ HF fallback requires ALLOW_HF_FALLBACK=1 → else exit 9 (NEW)
```

## 4. Artifact verification evidence

- **Contents**: 32 members; all 13 backend manifest models present;
  per-file SHA-256 all match; `self_healing_test/` and `nlp/results/
  (checkpoints)` verified **absent**; no `.env`/credentials/datasets.
- **Extraction + inference parity** (tarball → `/tmp`, real loads):
  - CatBoost extracted `.cbm` → `example.com` → **0.0045** (identical to
    in-repo `predict_url` post-OCI12)
  - DistilBERT extracted → phishing text → `[0.3214, 0.6786]` (consistent
    with live NLP scores)
  - meta_learner extracted → predicts normally
- `fetch_models.py` re-run locally: "all backend model artifacts present
  and verified"; `py_compile` clean on all touched files.

## 5. Changes made

| File | Change |
|---|---|
| `backend/MODEL_MANIFEST.json` | v1.0→v1.1: provenance/framework/licence per artifact, XLM-R pinned revision, packaging/exclusion policy |
| `backend/nlp/nlp_service.py` | XLM-R `revision=` pinned (was unpinned `main`) |
| `backend/fetch_models.py` | tar path-traversal guard; HF fallback opt-in only |
| `deploy/oci/release/package_models.sh` | **fixed `cd` bug** (was landing in `deploy/`, couldn't find model dirs); excludes `self_healing_test` |
| `deploy/oci/dist/models-oci13-2026-12-16.tar.gz` + `.sha256` | **local versioned artifact** (287 MB) — publish to release/OCI bucket only with authorization |

## 6. Reproducible packaging instructions

```bash
cd phishguard
bash deploy/oci/release/package_models.sh <version-tag>
# → dist/models-<tag>.tar.gz + .sha256
# publish BOTH to the artifact store (GitHub Release / OCI Object Storage),
# then set CI secrets:
#   MODELS_ARTIFACT_URL=https://…/models-<tag>.tar.gz
#   MODELS_ARTIFACT_SHA256=<contents of .sha256>
```

## 7. Redistribution rights

- Local artifacts (CatBoost, DistilBERT fine-tune, EfficientNet, meta-learner,
  ONNX): project-owned training outputs — publishable as project artefacts.
- XLM-R `joeddav/xlm-roberta-large-xnli`: MIT — runtime download OK.
- distilbert-base-uncased: MIT — HF fallback OK (but see §2).
- **No artifact was published externally** — the tarball remains local at
  `phishguard/deploy/oci/dist/` pending authorization.

## 8. Remaining limitations

- NLP/vision/meta-learner detection quality unvalidated (OCI11 P0-1, M41) —
  integrity ≠ accuracy; retraining needs separate approval + real corpora.
- Registry placeholder versions (v1,v3–v10) are preserved in the artifact
  for version-history integrity; they are 5-byte non-models by design.
- `dist/` tarball is local-only; CI builds still require the secrets above.
