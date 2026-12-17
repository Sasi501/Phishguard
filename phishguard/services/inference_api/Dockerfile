# syntax=docker/dockerfile:1
# PhishGuard distributed inference service — one image, five engines.
#
#   docker build -f services/inference_api/Dockerfile \
#     --build-arg INFERENCE_ENGINE=url_ml \
#     --build-arg REQUIREMENTS=requirements/url_ml.txt \
#     -t phishguard-inference-url-ml .
#
# INFERENCE_ENGINE selects which model the app serves at runtime:
#   url_ml | nlp_distilbert | nlp_xlmr | vision | meta
# REQUIREMENTS selects the minimal dependency set (default: meta).
#
# Build context MUST be the phishguard/ app root so backend/ (with model
# artifacts under ml/models, nlp/models, vision_module/models,
# ensemble_module/models) is available at /app/backend.

FROM python:3.13-slim

ARG INFERENCE_ENGINE=meta
ARG REQUIREMENTS=requirements/meta.txt
ENV INFERENCE_ENGINE=${INFERENCE_ENGINE} \
    PHISHGUARD_BACKEND=/app/backend \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY services/inference_api/requirements /tmp/req

# CPU-only torch for the torch-based engines: installing from the PyTorch
# CPU index first keeps the multi-GB CUDA wheels out of the image; the
# requirements pins then resolve as already-satisfied.
RUN REQ_FILE=/tmp/req/$(basename ${REQUIREMENTS}) && \
    if grep -q '^torch' "$REQ_FILE"; then \
      pip install --no-cache-dir \
        torch==2.10.0 torchvision==0.25.0 \
        --index-url https://download.pytorch.org/whl/cpu; \
    fi && \
    pip install --no-cache-dir -r "$REQ_FILE"

COPY services/inference_api/app.py /app/inference_api/app.py
COPY services/inference_api/__init__.py /app/inference_api/__init__.py
COPY backend /app/backend

# Bake verified model artifacts — ONLY for engines whose weights are
# gitignored. nlp/models (DistilBERT fine-tune) is not in git, so a clean
# checkout lacks it; fetch_models.py pulls the versioned artifact
# (MODELS_ARTIFACT_URL/SHA256 build args + optional models_token BuildKit
# secret) and verifies files against backend/MODEL_MANIFEST.json.
# Fail-closed: the nlp_distilbert build fails on mismatch or missing
# artifact config. url_ml/vision/meta weights are git-tracked — fetching
# would drag the unrelated 257 MB NLP artifact into every image, so the
# step is skipped for them (git itself is the integrity control there).
ARG MODELS_ARTIFACT_URL=""
ARG MODELS_ARTIFACT_SHA256=""
ENV MODELS_ARTIFACT_URL=${MODELS_ARTIFACT_URL} \
    MODELS_ARTIFACT_SHA256=${MODELS_ARTIFACT_SHA256}
RUN --mount=type=secret,id=models_token,required=false \
    MODELS_ARTIFACT_TOKEN_FILE=/run/secrets/models_token \
    sh -c 'if [ "${INFERENCE_ENGINE}" = "nlp_distilbert" ]; then \
      python /app/backend/fetch_models.py; \
    else \
      echo "[inference_api] ${INFERENCE_ENGINE}: weights git-tracked, skipping artifact fetch"; \
    fi'

EXPOSE 8000
CMD ["uvicorn", "inference_api.app:app", "--host", "0.0.0.0", "--port", "8000"]
