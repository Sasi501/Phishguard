# OCI07 — Native Oracle ARM64 Performance, Capacity & Reliability

Date: 2026-12-14 · Verdict: **BLOCKED — no OCI infrastructure exists**
(OCI05 blocked: no OCI CLI/credentials; OCI06 cloud acceptance pending).

This report contains: (a) an extended **Windows baseline** for engines not
previously measured, (b) a **ready-to-run benchmark harness** for the VM,
(c) the exact native measurement plan. No ARM64 numbers are claimed.

---

## 1. Extended local baseline (Windows x86_64, Python 3.13, no MongoDB)

All values measured live this session against `uvicorn main:app`.
ARM64 estimates remain extrapolations (see OCI01 benchmark doc).

| Metric | Measured (Win) | Notes |
|--------|---------------|-------|
| `GET /api/health/` | p50 **0.28 s**, p95 0.47 s (n=20) | includes degraded-Mongo check |
| `POST /api/analyze-text/` | cold **39.9 s**, warm p50 **11.2 s**, p95 11.7 s (n=5) | DistilBERT+SHAP; cold = lazy model load |
| `POST /api/analyze-vision/` (PNG fixture) | cold **9.3 s**, warm **4.6–4.7 s** | EfficientNet-B3 lazy load is cheap vs NLP |
| `POST /api/documents/analyze/` (txt fixture) | **1.24 s** | text pipeline fast; OCR/PDF paths heavier, unmeasured |
| `POST /api/analyze-domain/` (wikipedia.org) | **18.6 s** | dominated by external WHOIS/DNS/redirect fetches — network-bound, not CPU |
| `POST /api/analyze-ensemble/` (wikipedia.org) | cold 3.95 s, warm p50 **1.52 s**, p95 2.43 s (n=5) | warm path benefits from redirect/domain caches |
| Concurrency ladder (ensemble) | n=1: 2.33 s · n=2: p50 2.97 s / p95 3.08 s, 0 errors | harness verified working; n=5/10 deferred to VM |

Idle RSS (from OCI01): ~0.43 GB engines-imported, ~0.8 GB with NLP resident.
Process RSS observed ~730–800 MB during scans.

## 2. Deliverable: on-VM benchmark harness

`phishguard/deploy/oci/benchmark.py` — stdlib-only, runs inside the backend
container or on the VM:

```bash
# after OCI05 deployment:
docker compose exec backend python /deploy/oci/benchmark.py \
    --base http://127.0.0.1:8000 --out /tmp/bench.json
docker compose cp backend:/tmp/bench.json ./bench-$(date +%s).json
```

It measures: health p50/p95/p99 (n=20), per-endpoint cold+warm latency,
concurrency ladder 1→2→5→10 with **stop conditions** (>30% errors or
p95 > 120 s halts the ladder), and writes JSON. Verified working locally
(output above). Only controlled fixtures (wikipedia.org + synthetic
phishing text) — no third-party scanning.

For RAM/CPU/disk metrics run alongside on the VM:

```bash
docker stats --no-stream            # per-container CPU/RAM
df -h /                              # disk pressure
free -m                              # host headroom
```

## 3. Native measurement plan (OCI07 on VM — all PENDING)

| Required metric | How |
|-----------------|-----|
| Cold startup / model init | `docker compose up` timing + first-request latency per engine (health `start_period` covers boot) |
| Idle/peak RAM, CPU | `docker stats` sampling during idle + benchmark run |
| Per-engine latency | benchmark.py FIXTURES + add vision/document POSTs (multipart variants) |
| p50/p95/p99 | harness computes for n≥20 health, n=5 warm engine runs; extend `--levels` and repeats for scans |
| Concurrency capacity | ladder 1/2/5/10; watch `SCAN_MAX_CONCURRENT=4` queueing — expect p95 rise, not errors, until CPU saturates |
| DB query latency | time `/api/investigations/` list calls (analyst token needed) or mongo `currentOp` |
| Storage growth | `du -sh` mongo-data/registry/hf-cache volumes weekly; mongodump sizes |
| Reliability | restart backend/mongo, VM reboot (with approval), net outage, disk-fill test on scratch volume |

## 4. Pre-registered expectations & stop conditions (to prevent over-testing)

- **Do not** exceed concurrency 10 on 2 OCPU; stop ladder on >30% errors,
  p95 > 120 s, host load > 2× OCPU sustained, or RAM < 1.5 GB free.
- No synthetic traffic patterns designed to evade Oracle idle-reclamation —
  benchmarks are short, bounded, fixture-only.
- `SCAN_MAX_CONCURRENT=4` is the current safe bound; if ladder shows headroom
  at n=4 with p95 < 30 s, cautiously test 6; never raise the semaphore
  without memory evidence (each in-flight NLP scan adds working-set pressure).

## 5. Optimization candidates (evidence-gated, not yet applied)

| Candidate | Evidence needed first |
|-----------|----------------------|
| `OMP_NUM_THREADS`/`MKL`/`TORCH` thread caps for 2 OCPU | measure CPU% during scans; torch defaults may oversubscribe |
| Warm-up request at deploy (pay model-load cost once) | cold-start measurement on VM |
| Scan response caching for identical URLs (redirect cache exists; result cache does not) | measure repeat-scan latency delta |
| `SCAN_MAX_CONCURRENT` tuning | ladder results |
| Model lifecycle (unload idle models) | RAM pressure evidence — likely unnecessary at 12 GB |

No model precision/preprocessing/detection changes are proposed.

## 6. Blockers to native acceptance

1. OCI05 infrastructure (VM, SSH, compose deployment) — **user action required**.
2. Physical Android device — optional for this milestone.
3. Approval for controlled VM reboot test.

## Verdict

**BLOCKED** for native ARM64 performance/reliability claims. Local baseline
extended and harness delivered; all native numbers must come from the VM.
