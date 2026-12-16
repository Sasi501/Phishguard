# OCI14 — Inference Concurrency, Cache Privacy and Resource Safety

**Date:** 2026-12-16 · **Scope:** hardening of the OCI04/OCI10 concurrency and
caching work · **Mode:** code + controlled-fixture verification (no OCI infra —
OCI05 remains blocked; all evidence is local Windows, Python 3.13)

**Verdict: PASS (local verification)** — every flagged defect from OCI11 is
fixed or bounded; residual items are documented, none are silent.

---

## 1. What was wrong (confirmed before fixing)

| # | Defect | Evidence |
|---|--------|----------|
| C1 | `asyncio.to_thread` cannot be cancelled — a disconnected client released the scan semaphore while the worker thread kept burning CPU. Inference was effectively **unaccounted**. | OCI11 P1-4; `main.py` pre-change |
| C2 | `calculate_ensemble_score` (async) called `predict_url`, `analyze_domain`, `analyze_image_with_vision`, `analyze_text_with_nlp` **synchronously on the event loop** — the heaviest path blocked *all* requests for tens of seconds. | `fusion_engine.py:802,836,949,1013` |
| C3 | `capture_screenshot`, `analyze_domain`, `analyze_visual_intelligence`, `expand/unwrap_url`, `sync_threat_feeds_now` also ran sync on the loop. | `main.py` pre-change |
| C4 | Model loaders (`MLPredictor`, `VisionService`, `NLPService`, `MultilingualNLPService`) used check-then-load with **no lock** — concurrent first requests could double-load ~GB-scale weights. | `ml_service.py:38`, `vision_service.py:22`, `nlp_service.py:39,133` |
| C5 | Scan cache had **no model-version awareness** — a model swap would serve stale verdicts for up to TTL. No byte bound. No sensitive-input handling. | `main.py` OCI10 block |
| C6 | Rate limiter keyed on `request.client.host` only — behind nginx/Caddy every user shared one bucket (self-DoS); X-Forwarded-For was ignored entirely. | `main.py` middleware |
| C7 | No bounded queue wait — semaphore waiters queued forever. | `bounded_scan_slot` |

## 2. Fixes implemented

### Concurrency (`backend/main.py`)

- **`_run_inference(fn, ...)`** — all heavy inference now goes through a
  dedicated `ThreadPoolExecutor(max_workers=SCAN_MAX_CONCURRENT)` with an
  explicit admission counter `_scan_pending` (cap = slots + `SCAN_QUEUE_MAX`,
  default 16). The counter is decremented **inside the worker's `finally`** —
  i.e. when inference *actually* finishes — so a cancelled HTTP request can
  never free accounting while work continues (fixes C1).
- **Bounded queue + explicit overload** — waiters get `SCAN_QUEUE_WAIT_SECONDS`
  (default 15 s) then HTTP **503 "Scan capacity exhausted"**. The executor's
  internal queue can never exceed `SCAN_QUEUE_MAX` because admission is
  counted before submission (fixes C7).
- **`bounded_scan_slot`** now wraps `asyncio.wait_for(sem.acquire(), 15 s)` →
  same explicit 503 instead of infinite queueing.
- **`atexit` shutdown** — `_scan_executor.shutdown(wait=False,
  cancel_futures=True)`: queued futures cancelled, running workers finish;
  interpreter exit is not held hostage by stuck inference.
- **Event-loop isolation extended** — `fusion_engine.py` engine calls wrapped
  in `asyncio.to_thread`; `capture_screenshot`, `analyze_domain`,
  `analyze_visual_intelligence` (×2), `expand/unwrap_url`,
  `sync_threat_feeds_now` routed through `_run_inference` (fixes C2, C3).
- **Nested scans**: `/api/scan/` and investigation paths call
  `analyze_ensemble` as a plain function — dependencies are not re-acquired,
  so there is **no re-entrant deadlock**; the whole nested scan correctly
  counts as one slot.

### Model-init thread safety

- `threading.Lock` + double-checked locking added to all four loaders:
  `MLPredictor._load_model`, `VisionService._load_model`,
  `NLPService._load_model`, `MultilingualNLPService._load` (fixes C4 —
  duplicate heavyweight loads impossible).

### Cache (`main.py`)

- **Model-version-aware keys** — every cache key now embeds
  `_model_fingerprint()` = SHA-256 over (path, mtime_ns, size) of the CatBoost
  `.cbm`, EfficientNet `.pth`, and every file in `nlp/models/`. Any weight
  swap orphans all stale entries (fixes C5a).
- **Byte bound** — `SCAN_CACHE_MAX_BYTES` (default 64 MiB) tracked via
  serialized-size accounting; LRU eviction honours **both** entry count and
  bytes. Oversized/unserializable payloads rejected (fixes C5b).
- **TTL + deepcopy retained**; expired entries deleted on read.
- **Sensitive-input bypass** — `_SENSITIVE_RE` (password/passwd/api_key/
  secret/bearer/PRIVATE KEY/SSN/credit-card/OTP patterns) skips cache get *and*
  set. Conservative: false positives only cost a recompute. Opt back in with
  `SCAN_CACHE_SENSITIVE=1` (fixes C5c).
- **Vision cache opt-out** — `SCAN_CACHE_VISION=0` disables image-result
  caching (screenshots can contain personal data).
- **No stale network verdicts** — URL/ensemble/redirect endpoints remain
  uncached by design (unchanged).
- **No cross-user disclosure** — responses are pure functions of input; the
  cache stores no IP, session or user identity. SHAP tokens derived from
  input text are retained only for non-sensitive inputs (documented).

### Rate limiting / proxy IP

- `TRUSTED_PROXIES` env (comma-separated IPs/CIDRs). X-Forwarded-For is
  honoured **only** when the direct peer is trusted, and is walked
  right-to-left past trusted hops — a client cannot prepend a spoofed address
  to escape its bucket. Untrusted peers always key on the socket IP
  (fixes C6).

### Configuration

- `deploy/oci/docker-compose.yml`, `deploy/oci/.env.example`,
  `backend/.env.example` — all new knobs documented
  (`SCAN_QUEUE_MAX`, `SCAN_QUEUE_WAIT_SECONDS`, `SCAN_CACHE_*`,
  `TRUSTED_PROXIES`).

## 3. Verification evidence

### New test suite — `tests/test_oci14_concurrency_cache.py` (12 tests, all pass)

- pending accounting released on success **and survives caller cancellation**
- worker concurrency never exceeds `SCAN_MAX_CONCURRENT` under 3× load
- semaphore dependency returns explicit 503 on queue timeout
- cache TTL expiry, byte-bound LRU eviction, oversize rejection
- sensitive-input bypass (password/api_key/PRIVATE KEY detected; benign passes)
- fingerprint stability; trusted/untrusted/spoofed XFF resolution

### Live server verification (uvicorn, local)

- 6 concurrent identical `analyze-text` requests → **all HTTP 200**, health
  endpoint answered in **0.17–0.22 s throughout cold inference** (event loop
  responsive; previously the whole loop stalled).
- Warm-cache repeat: **5.02 s → 0.0068 s** (~740×) with identical score.
- Sensitive fixture containing "password" correctly **bypassed** the cache
  (`cache_hit:false` on identical repeat) — the privacy control works live.

### Regression

- Full backend suite: **1287 passed**, 16 skipped. Failures are all
  pre-existing/environmental: `ModuleNotFoundError` for `pymupdf`/`docx`/
  OCR deps (document+email-attachment tests), the known Atlas-unreachable
  `test_hitl_submit_with_analyst_token`, `test_network_intel` cert fixture,
  and `test_visual_intel` brand-detection fixtures — none touch modified
  code paths (verified: modified files compile; fusion/ensemble tests pass;
  `test_main_redirect_response` passes in isolation — its suite-order flake
  predates this change).

## 4. Residual items (documented, not silent)

1. **`asyncio.to_thread` inside `fusion_engine`** uses the default executor —
   thread count bounded indirectly by `SCAN_MAX_CONCURRENT` outer slots, but
   a cancelled ensemble request can leave up to 4 orphaned engine threads
   finishing in background. Bounded, self-terminating; full fix would require
   plumbing `_run_inference` into the engine layer (noted for OCI15).
2. **langdetect nondeterminism observed** — identical text was classified
   `en` (DistilBERT, score 0.6458) and `af` (keyword fallback, 0.9) across
   concurrent requests. Pre-existing; affects which model scores, not
   concurrency safety. Worth pinning `DetectorFactory.seed = 0`.
3. **SHAP `PartitionExplainer` ≈ 29 s** dominates text-scan latency — the
   real bottleneck, unchanged by this milestone (candidate for OCI15
   sampling-based explanation).
4. All verification is **local**; ARM64/native behaviour remains unverified
   until OCI05 unblocks.

## 5. Files changed

- `backend/main.py` — `_run_inference`, bounded semaphore wait, executor +
  atexit shutdown, `_client_ip`/`TRUSTED_PROXIES`, cache fingerprint/bytes/
  sensitive-bypass, 8 call sites moved off the event loop
- `backend/ensemble_module/fusion_engine.py` — 4 engine calls → `to_thread`
- `backend/ml/ml_service.py`, `vision_module/vision_service.py`,
  `nlp/nlp_service.py` — load locks (×4)
- `backend/tests/test_oci14_concurrency_cache.py` — new, 12 tests
- `backend/.env.example`, `deploy/oci/.env.example`,
  `deploy/oci/docker-compose.yml` — new knobs

**No model precision, scoring, thresholds or detection behaviour changed.**
