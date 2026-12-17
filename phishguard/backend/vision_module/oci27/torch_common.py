"""OCI27 — shared torch/torchvision helpers (lazy imports, resource-gated).

All functions that touch torch import it lazily so the rest of the pipeline
(fixture generation, visual-intel eval, audits) runs without torch.
"""
from __future__ import annotations

import io
import os

from PIL import Image

from . import common

# Must match vision_module.vision_service preprocessing for comparability.
MEAN = [0.485, 0.456, 0.406]
STD = [0.229, 0.224, 0.225]
INPUT_SIZE = (300, 300)  # EfficientNet-B3 native; service uses Resize((300,300))


def ram_available_gb() -> float | None:
    try:
        import psutil
        return round(psutil.virtual_memory().available / 1e9, 2)
    except Exception:
        return None


def require_ram(min_gb: float, what: str) -> None:
    avail = ram_available_gb()
    if avail is None or avail < min_gb:
        raise RuntimeError(
            f"{what} blocked: {avail}GB RAM available < {min_gb}GB required")


def _transforms():
    from torchvision import transforms
    return transforms.Compose([
        transforms.Resize(INPUT_SIZE),
        transforms.ToTensor(),
        transforms.Normalize(MEAN, STD),
    ])


def decode_image(data: bytes) -> Image.Image:
    return Image.open(io.BytesIO(data)).convert("RGB")


def preprocess_tensor(img: Image.Image):
    return _transforms()(img).unsqueeze(0)


def existing_model_scorer():
    """Return bytes->phishing_prob using the SERVED EfficientNet-B3 weights.

    Wraps vision_module.vision_service so evaluation exercises the exact
    production path (same transform, same state dict, same index-1 logit).
    """
    require_ram(3.0, "existing-model evaluation")
    from vision_module.vision_service import analyze_image_with_vision

    def score(data: bytes) -> float:
        res = analyze_image_with_vision(data)
        return float(res.get("vision_score", 0.5))

    return score


def load_backbone(train_mode: bool = False):
    """Frozen EfficientNet-B3 backbone with ImageNet-pretrained weights.

    Returns (model, transform, feature_dim). Feature vector = output of
    features+avgpool+flatten (pre-classifier), the standard linear-probe
    representation.
    """
    import torch
    from torchvision import models

    torch.set_num_threads(min(4, os.cpu_count() or 4))
    weights = models.EfficientNet_B3_Weights.DEFAULT
    model = models.efficientnet_b3(weights=weights)
    for p in model.parameters():
        p.requires_grad = False
    model.eval()
    feat_dim = model.classifier[1].in_features
    return model, _transforms(), feat_dim


def extract_features(model, transform, images: list[Image.Image],
                     batch_size: int = 8) -> "object":
    """Extract pre-classifier features for a list of PIL images.

    Returns a numpy array (n, feat_dim). Imports torch lazily per call site;
    this function itself only needs torch via model parameters.
    """
    import numpy as np
    import torch

    feats = []
    for i in range(0, len(images), batch_size):
        batch = torch.stack([transform(im) for im in images[i:i + batch_size]])
        with torch.no_grad():
            x = model.features(batch)
            x = model.avgpool(x)
            x = torch.flatten(x, 1)
        feats.append(x.cpu().numpy())
    return np.vstack(feats) if feats else np.zeros((0, 0))


def probe_scorer(model_path: str):
    """Return bytes->phishing_prob for a trained OCI27 linear-probe artifact.

    Artifact (joblib) must contain {'clf': fitted estimator,
    'backbone': {'arch': 'efficientnet_b3', 'weights': 'DEFAULT',
    'input_size': [300,300]}, 'threshold': float}.
    """
    require_ram(3.0, "linear-probe evaluation")
    import joblib
    import numpy as np

    art = joblib.load(model_path)
    model, transform, _ = load_backbone()
    clf = art["clf"]

    def score(data: bytes) -> float:
        img = decode_image(data)
        feat = extract_features(model, transform, [img], batch_size=1)
        proba = clf.predict_proba(feat)[0]
        classes = list(clf.classes_)
        return float(proba[classes.index(1)]) if 1 in classes else float(proba[-1])

    return score, art
