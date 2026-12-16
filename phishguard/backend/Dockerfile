# PhishGuard backend — Linux image (x86_64 & ARM64/aarch64).
# Python 3.13 matches requirements-lock.txt provenance (lock generated on cp313).
# All locked deps publish manylinux aarch64 wheels (see OCI02 report).
# syntax directive: enables BuildKit secret mounts with required=false.
# syntax=docker/dockerfile:1
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    HF_HUB_OFFLINE=0

# libzbar0: QR decode backend for pyzbar (document_module). Optional at
# runtime but required for full document/QR coverage.
RUN apt-get update \
    && apt-get install -y --no-install-recommends libzbar0 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install from the pinned, audited lockfile — not requirements.txt ranges.
COPY requirements-lock.txt ./
RUN pip install --no-cache-dir -r requirements-lock.txt

COPY . .

# Bake verified model artifacts into the image. nlp/models is gitignored, so a
# clean CI checkout lacks it — fetch_models.py pulls the versioned artifact
# (MODELS_ARTIFACT_URL/SHA256 build args) or pinned HF weights, then verifies
# every file against deploy/oci/MODEL_MANIFEST.json. Build fails on mismatch.
ARG MODELS_ARTIFACT_URL=""
ARG MODELS_ARTIFACT_SHA256=""
ENV MODELS_ARTIFACT_URL=${MODELS_ARTIFACT_URL} \
    MODELS_ARTIFACT_SHA256=${MODELS_ARTIFACT_SHA256}
# OCI17.1 — the download token arrives ONLY as a BuildKit secret mount at
# /run/secrets/models_token. It is never an ARG/ENV, so it cannot persist
# in image config, layers or build logs. MODELS_ARTIFACT_TOKEN_FILE is a
# path (not a secret) and is scoped to this RUN only.
RUN --mount=type=secret,id=models_token,required=false \
    MODELS_ARTIFACT_TOKEN_FILE=/run/secrets/models_token \
    python fetch_models.py

RUN useradd --system --uid 10001 --create-home appuser \
    && chown -R appuser:appuser /app
USER appuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=10s --start-period=120s --retries=3 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/health/', timeout=8).status==200 else 1)"

# Single worker: model singletons are per-process; inference is GIL/CPU-bound.
# Multiple workers would multiply ~2 GB model memory each — do not scale
# horizontally on the Always-Free shape without re-benchmarking.
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
