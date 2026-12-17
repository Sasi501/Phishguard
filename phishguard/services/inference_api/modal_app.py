"""Modal deployment template for PhishGuard inference services.

Deploy ONE engine per Modal app to keep memory/CPU billing isolated:

    modal deploy services/inference_api/modal_app.py --name phishguard-url-ml

Set the engine via the MODAL_ENGINE env var at deploy time, e.g.:

    MODAL_ENGINE=url_ml modal deploy ...

Each app exposes a web endpoint at
    https://<workspace>--phishguard-<engine>-predict.modal.run
The endpoint speaks the same contract as the Docker image:
POST /predict, GET /health, Bearer auth via INFERENCE_SERVICE_TOKEN.

Model artifacts are baked into the image from the repo (they are committed
under backend/**/models). XLM-RoBERTa is NOT in the repo — the nlp_xlmr
app downloads joeddav/xlm-roberta-large-xnli (~2.2 GB) from Hugging Face on
first load; allow cold-start time or pre-warm with a Modal function call.
"""
from __future__ import annotations

import os

import modal

ENGINE = os.environ.get("MODAL_ENGINE", "url_ml")
APP_NAME = f"phishguard-{ENGINE.replace('_', '-')}"

REPO_ROOT = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", ".."))
BACKEND_DIR = os.path.join(REPO_ROOT, "backend")
SERVICE_DIR = os.path.dirname(os.path.abspath(__file__))

ENGINE_REQ = {
    "url_ml": "requirements/url_ml.txt",
    "nlp_distilbert": "requirements/nlp_distilbert.txt",
    "nlp_xlmr": "requirements/nlp_xlmr.txt",
    "vision": "requirements/vision.txt",
    "meta": "requirements/meta.txt",
}

# torch engines need the CPU wheel index — install torch first, then the
# requirements file (its torch pin resolves as already satisfied).
NEEDS_TORCH = ENGINE in ("nlp_distilbert", "nlp_xlmr", "vision")

app = modal.App(APP_NAME)

image = (
    modal.Image.debian_slim(python_version="3.13")
    .pip_install("fastapi==0.115.14", "uvicorn[standard]==0.34.3",
                 "pydantic==2.11.7")
)
if NEEDS_TORCH:
    image = image.pip_install(
        "torch==2.10.0", "torchvision==0.25.0",
        extra_index_url="https://download.pytorch.org/whl/cpu")
image = (
    image.add_local_dir(os.path.join(SERVICE_DIR, "requirements"),
                        "/tmp/req", copy=True)
    # requirements/<engine>.txt uses "-r base.txt" — resolved inside /tmp/req.
    .run_commands(
        f"pip install -r /tmp/req/{ENGINE_REQ[ENGINE].split('/')[-1]}")
    .add_local_dir(BACKEND_DIR, "/app/backend", copy=True)
    .add_local_file(os.path.join(SERVICE_DIR, "app.py"),
                    "/app/inference_api/app.py", copy=True)
    .add_local_file(os.path.join(SERVICE_DIR, "__init__.py"),
                    "/app/inference_api/__init__.py", copy=True)
    .env({
        "INFERENCE_ENGINE": ENGINE,
        "PHISHGUARD_BACKEND": "/app/backend",
        "INFERENCE_SERVICE_TOKEN": os.environ.get(
            "INFERENCE_SERVICE_TOKEN", ""),
        "PYTHONUNBUFFERED": "1",
    })
)


@app.function(image=image, scaledown_window=300)
@modal.asgi_app()
def fastapi_app():
    import sys
    sys.path.insert(0, "/app")
    from inference_api.app import app as fastapi
    return fastapi


@app.local_entrypoint()
def main() -> None:
    print(f"Deployed {APP_NAME}. Set PG_REMOTE_{ENGINE.upper().replace('-', '_')}_URL "
          "on the backend to route this engine remotely.")
