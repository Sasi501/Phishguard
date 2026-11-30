"""M30 — Image preprocessing and OCR.

Pipeline: signature-verified bytes → Pillow decode (decompression-bomb
guards, first frame only) → EXIF transpose → optional downscale →
RapidOCR (bundled ONNX models, fully local — no network). Low-confidence
or empty results are reported honestly; partial OCR output is returned
with its real confidence, never fabricated.
"""

import io
import time
from typing import Any, Optional

from PIL import Image, ImageOps

from . import limits

_OCR_ENGINE = None
_OCR_FAILED = False


def _get_engine():
    """Lazy RapidOCR singleton. Returns None when unavailable."""
    global _OCR_ENGINE, _OCR_FAILED
    if _OCR_ENGINE is not None or _OCR_FAILED:
        return _OCR_ENGINE
    try:
        from rapidocr import RapidOCR
        _OCR_ENGINE = RapidOCR()
    except Exception:
        _OCR_FAILED = True
        _OCR_ENGINE = None
    return _OCR_ENGINE


def ocr_available() -> bool:
    return _get_engine() is not None


def open_image(data: bytes) -> tuple[Optional[Image.Image], list[str], dict]:
    """Decode image bytes safely. Returns (image, errors, info)."""
    errors: list[str] = []
    info: dict[str, Any] = {"format": "", "width": 0, "height": 0,
                            "mode": "", "frames": 1}
    try:
        Image.MAX_IMAGE_PIXELS = limits.MAX_IMAGE_PIXELS
        img = Image.open(io.BytesIO(data))
        info["format"] = img.format or ""
        frames = getattr(img, "n_frames", 1)
        info["frames"] = frames
        if frames > limits.MAX_IMAGE_FRAMES:
            errors.append(f"animated_image_truncated_to_first_frame:{frames}")
        img.seek(0)
        img.load()
        w, h = img.size
        info["width"], info["height"], info["mode"] = w, h, img.mode
        if w > limits.MAX_IMAGE_DIMENSION or h > limits.MAX_IMAGE_DIMENSION:
            errors.append(f"image_dimension_exceeds_limit:{w}x{h}")
            return None, errors, info
        if w * h > limits.MAX_IMAGE_PIXELS:
            errors.append(f"image_pixel_count_exceeds_limit:{w*h}")
            return None, errors, info
        img = ImageOps.exif_transpose(img)
        return img, errors, info
    except Image.DecompressionBombError:
        return None, ["decompression_bomb"], info
    except Image.DecompressionBombWarning:
        pass  # warning only — Pillow already truncated
    except Exception as exc:
        return None, [f"image_decode_failed:{type(exc).__name__}"], info


def preprocess(img: Image.Image) -> Image.Image:
    """Grayscale + autocontrast + bounded downscale for OCR."""
    g = img.convert("L")
    g = ImageOps.autocontrast(g, cutoff=1)
    w, h = g.size
    max_side = 2000
    if max(w, h) > max_side:
        scale = max_side / max(w, h)
        g = g.resize((max(1, int(w * scale)), max(1, int(h * scale))),
                     Image.LANCZOS)
    return g


def _ocr_once(engine, img: Image.Image) -> dict:
    import numpy as np
    arr = np.array(img.convert("RGB"))
    out = engine(arr)
    txts = list(getattr(out, "txts", None) or [])
    scores = [float(s) for s in (getattr(out, "scores", None) or [])]
    return {"texts": txts, "scores": scores}


def run_ocr(img: Image.Image, time_budget: float = 20.0) -> dict[str, Any]:
    """Run OCR with rotation fallback. Returns text, per-line scores, confidence."""
    engine = _get_engine()
    if engine is None:
        return {
            "detector_id": "image_ocr", "detector_version": "1.0.0",
            "status": "unavailable", "reason": "ocr_engine_unavailable",
            "text": "", "lines": [], "mean_score": None,
            "rotation_used": 0,
            "limitations": ["OCR engine (RapidOCR/onnxruntime) could not be loaded."],
        }

    start = time.monotonic()
    prep = preprocess(img)
    best = {"texts": [], "scores": [], "rotation": 0}
    best_mean = -1.0
    # Try upright, then 90° increments only when the upright pass yields
    # nothing usable — keeps typical latency low while handling rotated input.
    candidates = [0]
    first = _ocr_once(engine, prep)
    texts0 = [t for t in first["texts"] if t and t.strip()]
    if not texts0:
        candidates = [90, 270, 180]
    for rot in candidates:
        if rot and time.monotonic() - start > time_budget:
            break
        work = prep.rotate(-rot, expand=True) if rot else prep
        res = first if rot == 0 else _ocr_once(engine, work)
        texts = [t for t in res["texts"] if t and t.strip()]
        scores = res["scores"][:len(texts)] if texts else []
        mean = (sum(scores) / len(scores)) if scores else 0.0
        if texts and mean > best_mean:
            best = {"texts": texts, "scores": scores, "rotation": rot}
            best_mean = mean
        if best_mean >= 0.6:
            break

    texts = best["texts"]
    scores = best["scores"]
    mean = (sum(scores) / len(scores)) if scores else None
    low_conf = mean is not None and mean < limits.OCR_MIN_MEAN_SCORE
    limitations = []
    if not texts:
        limitations.append("OCR produced no text — image may be blank, "
                           "non-textual, or below recognition quality.")
    if low_conf:
        limitations.append("OCR mean confidence is low; extracted text may "
                           "contain recognition errors.")
    if best["rotation"]:
        limitations.append(f"Text required {best['rotation']}° rotation.")
    if getattr(img, "n_frames", 1) > 1:
        limitations.append("Only the first frame of an animated image was analysed.")

    return {
        "detector_id": "image_ocr", "detector_version": "1.0.0",
        "status": "completed" if texts else ("completed_empty" if texts == [] else "unavailable"),
        "text": "\n".join(texts)[:limits.MAX_PDF_TEXT_CHARS],
        "lines": [{"text": t[:500], "score": round(s, 4)}
                  for t, s in zip(texts, scores)][:500],
        "mean_score": round(mean, 4) if mean is not None else None,
        "rotation_used": best["rotation"],
        "signals": ([{
            "id": "ocr_low_confidence", "severity": "low",
            "detail": f"OCR mean confidence {mean:.2f} is below threshold.",
            "evidence": {"mean_score": round(mean, 4)},
        }] if low_conf else []),
        "limitations": limitations,
    }


def analyze_image(data: bytes) -> dict[str, Any]:
    """Full image pipeline: decode → info → QR → OCR."""
    img, errors, info = open_image(data)
    result: dict[str, Any] = {
        "detector_id": "image_analysis", "detector_version": "1.0.0",
        "status": "completed",
        "image_info": info,
        "errors": errors,
        "signals": [],
        "limitations": [],
    }
    if img is None:
        result["status"] = "failed"
        result["reason"] = errors[0] if errors else "image_decode_failed"
        result["limitations"].append("Image could not be decoded safely.")
        return result

    from .qr import extract_qr
    result["qr"] = extract_qr(img)
    result["signals"].extend(result["qr"].get("signals") or [])

    ocr = run_ocr(img)
    result["ocr"] = ocr
    result["signals"].extend(ocr.get("signals") or [])
    result["extracted_text"] = ocr.get("text") or ""
    result["limitations"].extend(ocr.get("limitations") or [])
    for e in errors:
        result["signals"].append({
            "id": "image_limit", "severity": "info",
            "detail": e, "evidence": {},
        })
    return result
