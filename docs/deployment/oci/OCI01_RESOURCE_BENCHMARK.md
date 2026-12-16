# OCI01 — Resource Benchmark

Date: 2026-12-14 · Host: Windows 11, Python 3.13.7 (`backend/venv_win`),
local uvicorn on `127.0.0.1:8765`, no MongoDB reachable (Atlas URI in local
`.env` timed out — degraded mode exercised, which is the honest path).

**All numbers below are measured on Windows x86_64. ARM64 Linux estimates
are extrapolated, not measured — treat as planning bounds only.**

## Measured (Windows)

| Metric | Value | Method |
|--------|-------|--------|
| `import main` (all engine modules) | **16.1 s** | wall clock, cold interpreter |
| Uvicorn startup → `/api/health/` 200 | ~20 s total incl. import | health JSON returned |
| Idle RSS after import (engines loaded, models lazy) | **~433 MB** | `tasklist` WorkingSet |
| RSS after first NLP scan (DistilBERT + SHAP loaded) | **~799 MB** | `tasklist` WorkingSet |
| RSS after ensemble URL scan | ~733 MB (GC fluctuation) | `tasklist` |
| `GET /api/health/` latency | **0.22 s** warm | curl |
| `POST /api/analyze-text/` cold (first ever) | **55.6 s** (model load + SHAP) | curl |
| `POST /api/analyze-text/` warm, single | **8.3 s** | curl |
| `POST /api/analyze-ensemble/` (url=example.com) warm-ish | **10.1 s** | curl; external fetches included |
| 3× concurrent `/api/analyze-text/` | **8.2 s / 23.7 s / 23.6 s** | GIL-serialized transformer inference; queueing visible |
| Backend source tree size | 1.1 GB (incl. venvs, nlp/results) | `du` — see image-bloat note |

## Engine readiness at boot (measured `/api/health/`)

`url_ml`, `nlp`, `vision`, `domain`, `xai`, `ensemble` all `ready:true`
with models **lazy-loaded** (not resident at boot). `hitl`/`database`
`ready:false` — MongoDB unreachable → honest `degraded` persistence state;
scan path still functions (rule: never fake SAFE — degradation is reported).

## ARM64 (VM.Standard.A1.Flex, 2 OCPU / ~12 GB) estimates

| Metric | Estimate | Basis |
|--------|----------|-------|
| Import/startup | 20–40 s | ARM Neoverse cores slower per-thread; torch import dominant |
| Idle RSS | ~0.5–0.8 GB | similar; transformers/torch native libs |
| RSS with NLP+vision models resident | **~1.5–2.5 GB** | safetensors 255 MB + EfficientNet 41 MB + torch overhead; XLM-R adds ~2.5 GB+ if multilingual path used |
| Warm NLP scan | **15–35 s** | CPU-bound DistilBERT + SHAP; SHAP is the dominant cost |
| Warm ensemble URL scan | **15–30 s** | + external HTTP fetches (DNS/HTTP to arbitrary hosts) |
| Concurrency | effectively **1–2 parallel scans** | single uvicorn worker, GIL-bound inference; multiple workers multiply memory (~2 GB each) |
| Disk (backend image) | **6–10 GB** | torch+CUDA-less CPU wheels ~2 GB, transformers, opencv, onnxruntime, models ~300 MB; **must** dockerignore venvs/nlp-results or image balloons to 8+ GB |

## Sizing verdict for 2 OCPU / 12 GB

- **Fits**: single backend container + MongoDB + nginx comfortably.
- **Bottleneck is latency, not memory**: expect ~20–30 s warm scans,
  ~1–3 min cold first-scan (model load). Acceptable for beta if UI shows
  progress; the 60 s client timeout in `useAnalysis.ts` may be tight on
  ARM for ensemble scans — monitor.
- **Concurrency**: plan rate limits (`RATE_LIMIT_REQUESTS`) conservatively;
  do NOT run multiple uvicorn workers unless memory allows (~2 GB/worker).

## Not measured / unknowns

- ARM64 wheel availability & actual build time for pinned lockfile.
- MongoDB container memory footprint on ARM (~0.5–1 GB wiredTiger).
- XLM-R multilingual path memory (~2.5 GB+) — untested even on Windows.
- Throughput under sustained load — not benchmarked.
