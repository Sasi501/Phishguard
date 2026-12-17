# PhishGuard Distributed Inference Services

Five independently deployable FastAPI services — one image, selected by
`INFERENCE_ENGINE`. Each reuses the repository's own model code, so remote
predictions are produced by the same weights and feature pipeline as local
inference.

## Engines

| `INFERENCE_ENGINE` | Model artifact | Local path | Warm latency (measured) |
|---|---|---|---|
| `url_ml` | CatBoost `catboost_model.cbm` (1.1 MB) | `backend/ml/models/` | ~3.9 ms (Lightning AI, 4 CPU) |
| `nlp_distilbert` | DistilBERT safetensors (~257 MB) | `backend/nlp/models/` | ~50–150 ms est. |
| `nlp_xlmr` | XLM-RoBERTa zero-shot (**HF hub, ~2.2 GB**, not in repo) | downloaded at runtime | ~300–800 ms est. |
| `vision` | EfficientNet-B3 `.pth` (42 MB) | `backend/vision_module/models/` | ~30–80 ms est. |
| `meta` | `meta_learner.pkl` RandomForest (238 KB) | `backend/ensemble_module/models/` + `backend/registry/` | <1 ms |

## API contract

- `GET /health` → `{"status","engine","model_loaded","auth_required"}`
- `POST /predict` → engine-specific JSON (same shape as the local engine
  result: `ml_score`/`nlp_score`/`vision_score`/`meta_score` + detail fields)
- Auth: set `INFERENCE_SERVICE_TOKEN`; clients must send
  `Authorization: Bearer <token>`. Unset = open (local dev only).
- `INFERENCE_MAX_CONC` (default 4): saturated → HTTP 503, never queues.

Request bodies: `url_ml`→`{url}`; `nlp_*`→`{text, lang?}`;
`vision`→`{image_b64}`; `meta`→`{scores:{ml,nlp,vision,domain}}`.

## Model artifacts & gitignore caveat

`backend/nlp/models/` is **gitignored** — the DistilBERT fine-tune is
distributed only via the private model artifact
(`MODELS_ARTIFACT_URL`/`_SHA256` + `models_token` BuildKit secret, verified
against `backend/MODEL_MANIFEST.json`). Consequences:

- Docker `nlp_distilbert` builds **require** those build args/secrets —
  fail-closed otherwise. Other engines skip the fetch (weights are
  git-tracked: CatBoost, EfficientNet-B3, meta-learner, registry copies).
- Modal/Lightning deploys of `nlp_distilbert` need the weights present in
  the build context — run `python backend/fetch_models.py` with the
  artifact env vars first, or mount them via a Modal volume / Studio upload.
- `nlp_xlmr` downloads ~2.2 GB from Hugging Face at first load (pinned
  revision `b227ee84…`); no repo artifact needed.

## Deploy

- **Docker / Railway**: `railway.json` + `Dockerfile` (build arg
  `INFERENCE_ENGINE`, `REQUIREMENTS`). Railway: set the two build args as
  service variables, or duplicate the service per engine.
- **Modal**: `MODAL_ENGINE=<engine> modal deploy modal_app.py`
- **Lightning AI Studio**: `INFERENCE_ENGINE=<engine> python lightning_studio.py`,
  then expose port 8000.

## Client wiring (backend)

```
PG_REMOTE_<ENGINE>_URL=https://<service>/    # e.g. PG_REMOTE_URL_ML_URL
PG_REMOTE_<ENGINE>_TOKEN=<INFERENCE_SERVICE_TOKEN>
PG_REMOTE_<ENGINE>_TIMEOUT_S=30   (default)
PG_REMOTE_<ENGINE>_MAX_CONC=4     (default)
PG_REMOTE_MODE=prefer|remote_only|local      (default prefer)
PG_REMOTE_CB_FAILURES=3  PG_REMOTE_CB_COOLDOWN_S=30
```

Engines: `URL_ML`, `NLP_DISTILBERT`, `NLP_XLMR`, `VISION`, `META`.

- `prefer` (default): remote when configured; on failure falls back to the
  in-process model and tags the result `inference_backend=local:<engine>`
  plus `remote_error` — the fallback is explicit, never silent.
- `remote_only`: remote failure raises; the engine reports unavailable
  instead of substituting a different scorer.
- `local` / unset URL: pure in-process behaviour, response shape unchanged.

## Model-quality blockers (separate from infra readiness)

- `meta_learner.pkl` is trained on synthetic uniform data (OCI28 finding) —
  infra-ready but quality-blocked; keep `FUSION_META_LEARNER=disabled` or
  `PG_REMOTE_MODE=local` for META until retrained on out-of-fold predictions.
- `nlp_xlmr` requires a ~2.2 GB first-load HF download — fine on Lightning's
  330 GB disk, slow cold start on Railway/Modal; pre-warm or accept it.
- Vision weights carry `validation_status=unvalidated_scaffold`
  (OCI24/OCI27) — deployable, but scores are experimental.
