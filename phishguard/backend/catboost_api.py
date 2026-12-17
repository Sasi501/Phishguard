import os
import secrets
from contextlib import asynccontextmanager

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, HttpUrl
from ml.ml_service import predict_url

API_KEY = os.environ.get("ML_API_KEY")

if not API_KEY:
    raise RuntimeError("ML_API_KEY is required")


@asynccontextmanager
async def lifespan(app):
    result = predict_url("https://example.com")
    if result.get("ml_risk_level") != "safe":
        raise RuntimeError("Model startup check failed")
    yield


app = FastAPI(
    title="PhishGuard CatBoost API",
    version="1.0.0",
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
    openapi_url=None
)


class PredictionRequest(BaseModel):
    url: HttpUrl


@app.get("/health")
def health():
    return {
        "status": "ok",
        "model": "catboost"
    }


@app.post("/predict")
def predict(
    request: PredictionRequest,
    x_api_key: str = Header(default="")
):
    if not secrets.compare_digest(
        x_api_key.encode(), API_KEY.encode()
    ):
        raise HTTPException(
            status_code=401,
            detail="Unauthorized"
        )

    url = str(request.url)

    if len(url) > 4096:
        raise HTTPException(
            status_code=400,
            detail="URL too long"
        )

    return predict_url(url)
