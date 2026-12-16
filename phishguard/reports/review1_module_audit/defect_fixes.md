# REVIEW 1 — Defect Fix Report

**Date:** 2026-12-02 · Scope: NEEDS FIX defects intended for Review 1 demonstration.

## Defects addressed

Review 1 classified exactly **one** defect as NEEDS FIX:

| ID | Severity | Module | Status |
|---|---|---|---|
| D1 | LOW | `/api/analyze-vision/` (+ shared `/api/analyze-ensemble/` image path) | **FIXED** |

Non-defect items from Review 1 were not "fixed" (correctly): D2 analyze-text latency = INFO/perf note; D3 eval_module = REVIEW 2; D4 Android runtime = environmental BLOCKED (no device); D5 = intended schema validation.

---

## D1 — `/api/analyze-vision/` returned HTTP 500 on non-image bytes

### Original issue
Uploading bytes that are not a decodable image (with `image/png` content-type) produced `500 Internal server error.` — reproduced live before fix:

```
garbage bytes  → 500 {"detail":"Internal server error."}
empty file     → 500 {"detail":"Internal server error."}
text-as-png    → 500 {"detail":"Internal server error."}
```

### Root cause
`_validate_image()` in `backend/main.py` checked only `Content-Type` (allowlist) and size (≤10 MB). It never verified the payload decodes as an image. Garbage bytes passed validation, `vision_module.vision_service.analyze_image_with_vision()` raised inside `Image.open().convert('RGB')`, and the endpoint's generic `except Exception → _internal_error()` mapped it to 500.

### Files changed
- `backend/main.py` — `_validate_image()`: after size check, `PIL.Image.open(BytesIO(data)).verify()`; failure → `400 Invalid or corrupt image data`. Shared by `/api/analyze-vision/` and `/api/analyze-ensemble/` (single fix covers both).
- `backend/tests/test_vision_image_validation.py` — **new**, 5 regression tests.

### Exact fix (diff summary)
```python
try:
    import io
    from PIL import Image
    with Image.open(io.BytesIO(data)) as img:
        img.verify()
except Exception:
    raise HTTPException(status_code=400, detail='Invalid or corrupt image data')
```

### Regression tests — 5/5 pass (3m46s, real engine load)
- `test_garbage_bytes_rejected_400` ✔
- `test_empty_file_rejected_400` ✔
- `test_truncated_png_rejected_400` ✔ (verify() catches truncation)
- `test_valid_png_not_400` ✔ (decodable image passes validation; engine result returned)
- `test_ensemble_image_garbage_rejected_400` ✔ (shared validator)

Existing suite `tests/test_api_response_security.py`: **8/8 pass** — no regression.

### Live execution evidence (uvicorn restarted, real HTTP)
```
1x1 valid PNG  → 200 {"vision_score":0.5339,"vision_risk_level":"suspicious",...}
garbage        → 400 {"detail":"Invalid or corrupt image data"}
empty          → 400 {"detail":"Invalid or corrupt image data"}
text-as-png    → 400 {"detail":"Invalid or corrupt image data"}
POST /api/analyze-ensemble/ (no image) → 200 in 7.6s   (no regression)
POST /api/analyze-ensemble/ (valid PNG) → 200           (first-run ~5min: model loads + OCR + SHAP on constrained host — pre-existing slowness, unrelated to fix)
```

### Cross-platform check
- Android does not upload images to `/api/analyze-vision/` (uses `/api/scan/`, `/api/phase2/scan/`, investigations multipart) — unaffected.
- Chrome extension posts URL/text only — unaffected.
- Web ScannerPanel image upload goes through `/api/analyze-ensemble/` — now gets a clean 400 instead of 500 on corrupt picks; error surfaces via existing ErrorBanner.

### Final status
**FIXED.** Smallest safe change; no contract change for valid inputs; invalid inputs now get an honest 4xx. No staging/commit/push.
