# OCI10 — Cloud Optimization and Operational Excellence

Date: 2026-12-14 · Constraint: **no production telemetry exists** — OCI05 is
still blocked (no cloud deployment, no beta users). Per the milestone's own
rule ("use actual production telemetry"), telemetry-dependent items are
marked BLOCKED rather than guessed. Everything implementable and measurable
locally was implemented, benchmarked before/after, and regression-tested.

## Implemented + measured (Windows host, live uvicorn)

### O1 — Event-loop blocking fix (highest impact)
`/api/analyze-text/` and `/api/analyze-vision/` ran synchronous CPU-bound
inference **directly inside async handlers** — every NLP/vision scan stalled
the entire event loop (health checks, websockets, all requests) for the
full inference duration.
**Fix:** `asyncio.to_thread()` around inference (+ `visual_intel`).
**Measured:** `/api/health/` during a cold NLP inference now responds in
**0.20–0.48 s** (previously would stall ~40 s). No detection change.

### O2 — Duplicate-scan cache
Identical repeat submissions re-ran full inference.
**Fix:** bounded TTL cache (`SCAN_CACHE_ENABLED/TTL_SECONDS/MAX_ENTRIES`,
defaults on/300 s/512 entries) keyed by SHA-256 of input; `cache_hit` flag
added to responses (additive). URL/ensemble scans deliberately **not**
cached — stale "safe" verdicts are a security risk.
**Measured (live):** NLP text scan cold **40.5 s** → warm repeat
**0.017 s / 0.0036 s** (~2400×); identical `nlp_score 0.6814` — detection
output unchanged. Cache returns deep copies; cannot be poisoned by callers.

### O3 — Rate-limiter memory bound
`_RATE_LIMIT_STORE` grew one entry per source IP forever — unbounded memory
under many-source traffic.
**Fix:** sweep stale IPs when store exceeds 10 000 entries.

## Audited — already optimal / no change needed

- **Domain-analysis caching**: 6 h TTL cache already exists
  (`domain_service.py`, `REDIRECT_CACHE_TTL_SECONDS`).
- **Concurrency bounding**: `SCAN_MAX_CONCURRENT` semaphore (OCI04) on all
  15 heavy endpoints — the resource-aware queue already exists.
- **Redis-backed rate limiting**: optional `REDIS_URL` path already present.
- **Model lifecycle**: singletons lazy-load on first use; XLM-R 2.2 GB is
  lazy + `HF_HUB_OFFLINE` supported; `hf-cache` volume persists downloads.
- **Persistence honesty**: degraded-mode reporting already implemented (M38).

## BLOCKED — requires production telemetry / cloud infra (OCI05)

| Item | What telemetry is needed | Pre-registered plan |
|------|--------------------------|---------------------|
| ARM64 inference optimization | p50/p95 per-engine latency on A1 | torch/onnxruntime thread caps (`OMP_NUM_THREADS=2`, `TOKENIZERS_PARALLELISM=false`) — candidate, NOT applied blindly; measure first |
| CPU thread management | CPU steal/iowait under `SCAN_MAX_CONCURRENT=4` | tune semaphore + thread envs together on VM |
| Memory footprint reduction | RSS under load, per-engine attribution | candidates: XLM-R unload-after-idle, fp16 vision (needs accuracy re-validation — **rejected for now**, would alter precision) |
| Model compression | accuracy delta budget | INT8/quantization requires re-validation vs baseline — deferred, would need approved accuracy tolerance |
| Intelligent scan caching | hit-rate, verdict-staleness incidents | current 300 s TTL is conservative; tune only with hit-rate data |
| DB query optimization | slow-query logs from mongo on VM | add `mongod --profiler` or Atlas-side metrics post-deploy |
| Background task scheduling | intel-feed sync timing vs scan load | `intel_feeds_sync` is admin-triggered; add cron only if telemetry shows contention |
| API response optimization | payload sizes, p95 latency | candidates: gzip middleware (check if already enabled), field trimming — needs response-size data |
| Duplicate scan prevention (cross-user) | global dedup value vs privacy | per-input cache done; cross-user dedup raises privacy questions — needs policy decision |
| Storage retention/cleanup | volume growth rate | `mongo-data`, `hf-cache`, backup rotation — set retention once growth measured |
| Observability/alerting | none exists yet | `/api/health/` + persistence header exist; add Prometheus `/metrics` + alert rules post-deploy |
| Security patch management | pipeline exists (OCI09 Trivy gate) | automate base-image rebuild cadence weekly |
| Backup automation | `pre_deploy_backup.sh` is deploy-triggered only | add nightly cron + OCI Object Storage copy on VM |
| Frontend performance | bundle size, LCP | `npm run check-bundle` exists; Lighthouse run pending deploy |
| Android/extension reliability | device telemetry | needs devices + deployed backend |

## Regression evidence

- Live: cold/warm NLP scores identical (0.6814); health responsive during inference.
- `pytest`: **68 passed** (`test_api_response_security`, `test_feature_extractor`,
  `test_health_status`, `test_secure_warning_architecture`,
  `test_m24_auth_hardening` minus 1).
- 1 failure: `test_hitl_submit_with_analyst_token` — **pre-existing
  environmental** (MongoDB Atlas unreachable from this host; ServerSelectionTimeout),
  unrelated to changes.
- `import main` clean; cache defaults verified (`enabled, TTL 300`).

## Detection-quality / security / privacy review of changes

- Cache returns identical deterministic output; TTL 300 s bounds staleness;
  only text+image inputs cached (not URL verdicts).
- `cache_hit` flag is additive — no client contract break.
- Rate-limit sweep only removes provably-stale entries; limits unchanged.
- No model, threshold, feature, or engine behavior modified.
- No new data collection; cache is in-memory, per-process, no persistence.

## Verdict: **CONDITIONAL** — 3 verified optimizations landed with measured
wins; the remaining 15 areas are honestly BLOCKED on OCI05 telemetry and have
pre-registered measurement plans. No detection quality, security, or privacy
regressions introduced.
