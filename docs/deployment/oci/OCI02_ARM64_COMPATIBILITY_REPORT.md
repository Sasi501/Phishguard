# OCI02 — Linux ARM64 Compatibility Report

Date: 2026-12-14 · Scope: `phishguard/backend` on Ubuntu LTS ARM64
(OCI VM.Standard.A1.Flex). Host used for all executable verification:
**Windows 11 x86_64, Python 3.13.7** — no Docker, no WSL, no QEMU on this
machine, so **no ARM64 execution was possible**. All ARM64 statements below
are wheel-availability/metadata evidence, NOT runtime proof.

## Verdict: CONDITIONAL PASS

Every locked dependency has a published aarch64 wheel or is pure Python;
model formats are architecture-independent; runtime code contains no
x86/Windows-specific paths. However, **no ARM64 code has executed** —
native-hardware verification remains mandatory before beta (see §7).

---

## 1. Dependency compatibility matrix (linux/aarch64, CPython 3.13)

Method: `pip download --no-deps --only-binary=:all: --platform
manylinux2014_aarch64 --python-version 3.13 --abi cp313` per pinned package
(162 packages) + PyPI JSON filename inspection for tag-strict misses.

| Class | Packages | aarch64 status |
|-------|----------|----------------|
| Heavy ML | torch 2.14.0, torchvision 0.29.0, transformers 5.17.0 (pure), catboost 1.2.10, scikit-learn 1.9.1, scipy 1.18.1, numpy 2.5.3, pandas 3.0.6, shap 0.52.0, onnxruntime 1.30.0, onnx 1.23.0, opencv-python-headless 5.1.0.95, pymupdf 1.28.2, rapidocr 3.10.0, tokenizers, safetensors, hf-xet 1.6.0, numba 0.67.0, llvmlite 0.49.0, ml_dtypes 0.6.0 | **All have cp313 manylinux_2_17–2_28 aarch64 wheels** (verified on PyPI). torch/torchvision aarch64 PyPI wheels are CPU-only builds — correct for A1 (no CUDA). |
| Native misc | pillow 13.0.0, pyarrow 25.0.1, contourpy, kiwisolver, greenlet, matplotlib, shapely, pyclipper, pymongo 4.20.3 | aarch64 wheels confirmed |
| Pure Python | fastapi, uvicorn, gunicorn, motor, redis, selenium, webdriver-manager, beautifulsoup4, lxml, python-docx, openpyxl, qrcode, pyzbar, langdetect, datasets, filetype, etc. (~120 pkgs) | arch-independent |

**Result: 162/162 packages resolvable for aarch64.** Initial 24 "failures"
were pip `--platform` tag-strictness artifacts (wheels tagged
`manylinux_2_2x` vs requested `manylinux2014`); PyPI inspection confirmed
cp313 aarch64 wheels exist for every one. glibc requirement ≤2.28 —
Ubuntu 24.04 (glibc 2.39) satisfies all.

### Native system libraries required in image

| Lib | Needed by | Status |
|-----|-----------|--------|
| `libzbar0` | pyzbar QR decode | added to Dockerfile (apt) |
| Chrome/Chromium + chromedriver | Selenium JS-redirect fallback (`redirect_unwrapper.py:430`) | **GAP** — Google Chrome has no official linux/arm64 build; path is opt-in (`use_browser=False` default, `PHISHGUARD_ADVANCED_FETCH_JS` off). P2 unless JS-rendering is required |
| tesseract | none found (RapidOCR/ONNX used instead) | n/a |

## 2. Model format & serialization compatibility

| Asset | Format | ARM64 verdict |
|-------|--------|---------------|
| `ml/models/catboost_model.cbm` | CatBoost binary | arch-independent; `model.load_model()` CPU |
| `ensemble_module` + `registry` `meta_learner.pkl` | joblib/sklearn pickle | arch-independent; version-sensitive → mitigated by lockfile pins (sklearn 1.9.1) |
| `nlp/models/model.safetensors` + tokenizer.json | safetensors + HF fast tokenizer | arch-independent; `from_pretrained(MODEL_DIR)` local path, no hub dependency for EN |
| `vision_module/models/*.pth` | `torch.save` state_dict | verified: `OrderedDict`, 574 keys, **all tensors** → loads under torch≥2.6 `weights_only=True` default; `map_location=cpu` already set |
| Extension ONNX | client-side | not in backend image |

No model architecture, feature extractor, or prediction code was altered.

## 3. Source/platform audit

- Runtime Python: **zero** Windows/arch-specific code (no `sys.platform`,
  `platform.machine`, ctypes, `.dll/.so`, `os.startfile` outside tests).
- `run.py`/`start_project.*`/`venv_win` are dev-launchers only — not imported
  by the app; unaffected on Linux.
- Line endings: repo has mixed LF/CRLF warnings; containers use LF — fine.

## 4. Changes made (minimal, reproducible)

| File | Change | Justification |
|------|--------|---------------|
| `phishguard/backend/Dockerfile` | Rewritten: `python:3.13-slim` (was 3.11 — misaligned with cp313 lock provenance), install `requirements-lock.txt` (was unpinned `requirements.txt`), add `libzbar0`, non-root user `appuser`, HEALTHCHECK on `/api/health/`, CMD → `uvicorn main:app --workers 1` (was broken `gunicorn detector.wsgi:application` — module does not exist) | P0-1/P0-5 fix; lockfile is the audited dependency set |
| `phishguard/backend/.dockerignore` | New: excludes `venv*/`, `__pycache__`, `.env*`, `nlp/results/` (767 MB training checkpoints), `catboost_info/`, `eval_data/`, `benchmarks/`, `qa_*.py`, `tests/`, `scripts/`, caches | Prevents ~1 GB+ of dev artifacts/secrets entering image; `eval_data`/`tests` verified not imported by request path |

No application source (`*.py` runtime modules) was modified. No dependency
versions changed — lockfile already pins compatible versions.

## 5. Executable verification performed (Windows x86_64 — NOT ARM64)

| Check | Result |
|-------|--------|
| `import main` | 16.1 s; all engine `*_READY=True` |
| `pytest tests/test_health_status.py tests/test_api_response_security.py` | **13 passed** |
| `pytest tests/test_feature_extractor.py` | **2 passed** |
| `pytest tests/test_fusion_engine.py` | **15 passed** (meta-learner joblib load + fusion paths exercised) |
| Live `POST /api/analyze-text/` | DistilBERT loaded, `nlp_score` returned, SHAP features present |
| Live `POST /api/analyze-ensemble/` | ensemble score + per-engine status returned |
| `.pth` deserialization | OrderedDict of tensors, weights_only-safe |

Baseline outputs captured for ARM comparison: NLP phishing sample →
`0.7143`; benign text → `0.569`; `example.com` ensemble → `71.55%` (FP
concern already logged as OCI01 P1-4).

## 6. Prediction-parity expectations for ARM64

Same wheel versions + same model bytes ⇒ inference is deterministic CPU
math. Expected drift: ≤1e-6 relative on float reductions (different SIMD
kernels: ARM NEON vs x86 AVX). CatBoost/sklearn/torch CPU kernels may differ
in last-ulp rounding — **justified tolerance: scores within ±0.5
percentage-point**; anything larger indicates a real defect. Must be
verified on-device with the fixture corpus (below).

## 7. Remaining native-hardware verification (mandatory, BLOCKED here)

No ARM64 execution was possible on this host (no Docker/WSL/QEMU). Required
on the OCI VM or any ARM64 Linux before beta sign-off:

1. `docker build` of new Dockerfile on `linux/arm64` — confirm all wheels
   resolve from lockfile (pip will pick best tags; expected clean).
2. Container boot → `/api/health/` 200, engines ready.
3. Fixture inference parity vs Windows baseline (tolerance ±0.5 pp):
   - `analyze-text` EN phishing + benign samples
   - `analyze-ensemble` on fixture URLs (no external fetch dependency:
     use controlled fixtures per directive §15)
   - `analyze-vision` with fixture image
   - document/QR analyze with fixture files
4. Cold-start timing: first NLP request (DistilBERT load) and first
   vision request — expect 1–3 min on 2 OCPU.
5. Memory ceiling: RSS with all engines resident vs 12 GB budget.
6. Concurrency: 3 parallel scans — confirm queueing behaviour, no OOM.
7. MongoDB container connectivity from backend (or Atlas reachability).
8. QR decode path with `libzbar0` present.

## 8. Known residual risks

- **P1**: XLM-R multilingual model still runtime-downloads ~2.2 GB from HF
  on first non-English scan — decide pre-bake vs cold-start (OCI03).
- **P1**: Selenium/Chrome JS-render path unavailable on arm64 Linux unless
  chromium+driver are installed — currently opt-in/off; document limitation.
- **P2**: `requirements.txt` ranges remain for local dev; deployments must
  use lockfile (now enforced by Dockerfile).
- **P2**: lockfile has no `constraints` for transitive deps beyond pins —
  acceptable; re-audit on dependency changes (pip-audit in CI recommended).
