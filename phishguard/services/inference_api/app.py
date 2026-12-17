"""PhishGuard remote inference service — one deployable app, five engines.

Deploy independently per engine by setting INFERENCE_ENGINE:

    url_ml          CatBoost URL classifier (ml/ml_service.predict_url)
    nlp_distilbert  fine-tuned DistilBERT (nlp_service.NLPService)
    nlp_xlmr        XLM-RoBERTa zero-shot (nlp_service.MultilingualNLPService)
    vision          EfficientNet-B3 (vision_service.VisionService)
    meta            ensemble meta-learner RandomForest (fusion_engine)

The service reuses the repository's own model code so remote predictions
are bit-identical to local ones (same weights, same feature pipeline).
PHISHGUARD_BACKEND must point at the backend source root (default /app/backend
in the container image, ../backend relative to this file in a checkout).
"""
from __future__ import annotations

import base64
import binascii
import hmac
import os
import sys
import threading
from contextlib import contextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request
from pydantic import BaseModel, Field

# The service itself must never dispatch to a remote peer — force local mode
# before any backend module is imported so engine_call() always takes the
# in-process path regardless of ambient PG_REMOTE_* env vars.
os.environ["PG_REMOTE_MODE"] = "local"

# Locate the backend sources: container layout /app/backend, repo checkout
# <repo>/phishguard/services/inference_api -> <repo>/phishguard/backend.
_HERE = Path(__file__).resolve().parent
_BACKEND = Path(os.environ.get(
    "PHISHGUARD_BACKEND",
    "/app/backend" if Path("/app/backend").is_dir() else _HERE.parents[2] / "backend",
))
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

ENGINE = os.environ.get("INFERENCE_ENGINE", "url_ml").strip().lower()

# Bearer auth: when INFERENCE_SERVICE_TOKEN is set, /predict requires
# "Authorization: Bearer <token>". Unset = open (local/dev only).
_SERVICE_TOKEN = os.environ.get("INFERENCE_SERVICE_TOKEN", "").strip()

# Server-side in-flight cap — independent of the client's own semaphore.
_MAX_CONC = max(1, int(os.environ.get("INFERENCE_MAX_CONC", "4")))
_inflight_sem = threading.BoundedSemaphore(_MAX_CONC)

app = FastAPI(title=f"phishguard-inference-{ENGINE}", version="1.0.0")

# Lazy singletons — only the configured engine's heavy deps are imported.
_state: dict = {}


def _svc(key: str, factory):
    if key not in _state:
        _state[key] = factory()
    return _state[key]


def _engine_url_ml():
    from ml.ml_service import predict_url
    return predict_url


def _engine_nlp_distilbert():
    from nlp.nlp_service import _en_service
    return _en_service.analyze_text


def _engine_nlp_xlmr():
    from nlp.nlp_service import _ml_service
    return _ml_service.analyze


def _engine_vision():
    from vision_module.vision_service import _vision_service
    return _vision_service.analyze_image


def _engine_meta():
    """Load the meta-learner WITHOUT importing fusion_engine — that module
    pulls google-genai and every engine service, which a dedicated meta
    service must not need. Mirrors fusion_engine.get_meta_learner's
    registry-first lookup."""
    import joblib
    import numpy as np
    candidates = []
    try:
        from registry.registry import get_latest_model_path
        registry_path = get_latest_model_path("meta_learner")
        if registry_path:
            candidates.append(registry_path)
    except Exception:
        pass
    candidates.append(str(
        _BACKEND / "ensemble_module" / "models" / "meta_learner.pkl"))

    clf = None
    for path in candidates:
        try:
            if os.path.exists(path):
                clf = joblib.load(path)
                break
        except Exception:
            continue
    if clf is None or not hasattr(clf, "predict_proba"):
        raise RuntimeError("meta-learner unavailable")

    def predict(payload: dict) -> dict:
        s = payload["scores"]
        X = np.array([[float(s["ml"]), float(s["nlp"]),
                       float(s["vision"]), float(s["domain"])]])
        prob = float(clf.predict_proba(X)[0][1])
        return {"meta_score": round(prob, 6),
                "fusion_method": "meta_learner"}
    return predict


_FACTORIES = {
    "url_ml": _engine_url_ml,
    "nlp_distilbert": _engine_nlp_distilbert,
    "nlp_xlmr": _engine_nlp_xlmr,
    "vision": _engine_vision,
    "meta": _engine_meta,
}


def _predict_fn():
    if ENGINE not in _FACTORIES:
        raise HTTPException(500, f"unknown INFERENCE_ENGINE={ENGINE!r}")
    try:
        return _svc("fn", _FACTORIES[ENGINE])
    except Exception as exc:  # model load failure -> honest 503, never fake
        raise HTTPException(503, f"{ENGINE} model unavailable: {exc}")


class PredictRequest(BaseModel):
    url: str | None = Field(default=None, max_length=4096)
    text: str | None = Field(default=None, max_length=20000)
    lang: str | None = Field(default=None, max_length=8)
    image_b64: str | None = Field(default=None, max_length=40_000_000)
    scores: dict | None = None


def _auth(request: Request) -> None:
    if not _SERVICE_TOKEN:
        return
    header = request.headers.get("authorization", "")
    expected = f"Bearer {_SERVICE_TOKEN}"
    if not hmac.compare_digest(header, expected):
        raise HTTPException(401, "invalid or missing bearer token")


def _concurrency_slot():
    """Non-blocking in-flight cap; saturated -> honest 503, never queue."""
    if not _inflight_sem.acquire(blocking=False):
        raise HTTPException(503, f"{ENGINE} inference busy")
    try:
        yield
    finally:
        _inflight_sem.release()


_concurrency_slot = contextmanager(_concurrency_slot)


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "engine": ENGINE,
            "model_loaded": "fn" in _state,
            "auth_required": bool(_SERVICE_TOKEN)}


@app.post("/predict", dependencies=[Depends(_auth)])
def predict(req: PredictRequest) -> dict:
    with _concurrency_slot():
        return _dispatch(req)


def _dispatch(req: PredictRequest) -> dict:
    fn = _predict_fn()
    try:
        if ENGINE == "url_ml":
            if not req.url:
                raise HTTPException(422, "url required")
            out = fn(req.url)
        elif ENGINE in ("nlp_distilbert",):
            if not req.text:
                raise HTTPException(422, "text required")
            out = fn(req.text)
        elif ENGINE == "nlp_xlmr":
            if not req.text:
                raise HTTPException(422, "text required")
            out = fn(req.text, req.lang or "en")
        elif ENGINE == "vision":
            if not req.image_b64:
                raise HTTPException(422, "image_b64 required")
            try:
                image_bytes = base64.b64decode(req.image_b64, validate=True)
            except (binascii.Error, ValueError) as exc:
                raise HTTPException(422, "image_b64 is not valid base64") from exc
            if not image_bytes or len(image_bytes) > 25 * 1024 * 1024:
                raise HTTPException(422, "image_b64 empty or too large")
            out = fn(image_bytes)
        elif ENGINE == "meta":
            if not req.scores:
                raise HTTPException(422, "scores required")
            out = fn({"scores": req.scores})
        else:  # pragma: no cover
            raise HTTPException(500, "unreachable")
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(500, f"{ENGINE} inference failed: {exc}")
    if not isinstance(out, dict):
        raise HTTPException(500, "engine returned non-dict result")
    out.setdefault("engine", ENGINE)
    return out
