# PhishGuard Beta — Known Limitations, Troubleshooting & Demo Checklist

## Known limitations (verified, honest list)

| # | Limitation | Impact | Status |
|---|-----------|--------|--------|
| 1 | ARM64 native performance unverified | latency/memory on A1 estimated from x86, not measured | PENDING OCI05/07 |
| 2 | First NLP/vision scan per container pays lazy model-load cost (~40–60 s NLP, ~9 s vision on x86; est. 1–3 min ARM) | slow first request | Mitigate: warm-up scan post-deploy |
| 3 | XLM-R multilingual model (~2.2 GB) downloads from HuggingFace on first non-English scan; cached on `hf-cache` volume afterwards | cold-start + egress on first multilingual use | Documented; pre-bake option exists |
| 4 | Selenium/Chrome JS-render redirect path unavailable on linux/arm64 | JS-heavy redirect chains resolve via HTTP heuristics only | Opt-in feature, off by default |
| 5 | Single uvicorn worker; inference is CPU/GIL-bound | scans serialize beyond `SCAN_MAX_CONCURRENT=4`; queueing expected under burst | By design on 2 OCPU |
| 6 | Per-IP rate limiting only (no per-user quotas); in-memory unless `REDIS_URL` set | shared-IP users share quota; limits reset on restart | P1 before public beta |
| 7 | `example.com` scored 71.55% phishing in one fixture test | possible false-positive pattern | OPEN — re-verify with corpus (OCI01 P1-4) |
| 8 | Android physical-device QA incomplete | QR live camera, permission-denial flows NOT VERIFIED | Needs device |
| 9 | Android beta APK not yet rebuilt | Gradle/Android Studio absent on build host; only stale Nov/Dec APKs exist | BLOCKED |
| 10 | HITL admin uses shared `X-ADMIN-KEY` (no per-user RBAC) | admin actions attributable to key holder only | Accepted for beta |
| 11 | Graph endpoints are public read-only aggregates | scan-derived entity data visible without auth | Documented M24 decision |
| 12 | No WAF/Cloudflare L7 filtering in front | app-level rate limit is the only edge control | Optional hardening |

## Troubleshooting quick matrix

| Symptom | Check | Action |
|---------|-------|--------|
| Backend unreachable | `curl /api/health/` on VM; `docker compose ps` | restart backend; check mongo health first |
| `persistence: degraded/memory` | mongo container + `MONGODB_URI` | `docker compose logs mongo`; verify `.env` creds; restart backend |
| All scans slow | `docker stats` CPU; concurrent load | expected on 2 OCPU; check `SCAN_MAX_CONCURRENT` queueing |
| 429 responses | rate limiter | wait 60 s window; raise `RATE_LIMIT_REQUESTS` if justified |
| 403 on admin endpoints | `X-ADMIN-KEY` header vs `.env` | verify key; unset ⇒ deny-by-default (correct) |
| TLS errors (extension/app) | Caddy logs `docker compose logs caddy`; domain DNS | renewals automatic; check 80/443 open in NSG |
| Out of disk | `df -h`; `docker system df` | prune old images; check hf-cache/mongo volumes |
| Model load failure | backend logs for `*_READY=false` | engine reports 503 honestly; check model files in image |

## Backup & recovery (summary — details in ADMIN_GUIDE)

- Nightly `mongodump --archive --gzip` → optional OCI Object Storage copy.
- Volumes: `mongo-data`, `registry-data`, `hf-cache`, `caddy-data`.
- Rollback: previous image tags + `git checkout`; DB restore via `mongorestore`.
- Disaster: `down -v` + redeploy + restore dump (models re-bake from image).

## Conference demo checklist

**Pre-flight (day before):**
- [ ] `curl https://<domain>/api/health/` → all engines `ready:true`, `persistence:mongodb`
- [ ] Warm-up: one `/api/analyze-text/` + one `/api/analyze-ensemble/` scan (pays model-load cost)
- [ ] Dashboard loads; login works; one scan end-to-end
- [ ] Extension installed on demo machine; `pg_backend_url` set; test page scan
- [ ] Android APK installed (once rebuilt) or demo via web/extension only
- [ ] mongodump backup taken
- [ ] Demo fixtures ready: benign URL, phishing-text sample, document sample, QR image
- [ ] Fallback: local backend (`run.py`) hot-standby on demo laptop

**During demo:**
- [ ] Show health endpoint engine matrix first (honest degraded states build trust)
- [ ] Run 3 scan types: URL ensemble, text NLP, document/QR
- [ ] Show XAI/SHAP explanation panel
- [ ] Mention: inconclusive ≠ safe; engine-unavailable is reported, not hidden
- [ ] Avoid: admin/HITL deep-dives, >5 concurrent scans, multilingual first-scan (2.2 GB download)

**Abort criteria:** persistence degraded, >2 engines unavailable, p95 > 60 s,
any 5xx spike — switch to local backup instance.
