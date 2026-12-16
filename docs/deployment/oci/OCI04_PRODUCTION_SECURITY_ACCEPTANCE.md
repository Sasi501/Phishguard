# OCI04 — Production Security Hardening & Container Acceptance

Date: 2026-12-14 · Scope: full API/authz surface, SSRF, uploads, sanitization,
dependencies, secrets, container posture.
**Environment caveat: no Docker on audit host — container-level tests are
documented as PENDING-ON-VM, not claimed.** Code-level verification and the
local regression suite were executed.

## Verdict: READY FOR PRIVATE CLOUD DEPLOYMENT (conditional)

Private deployment (loopback/SSH-tunnel or TLS profile, beta users only) is
supportable once the PENDING-ON-VM container checks pass. **Public
unrestricted scanning access is NOT yet accepted** — see §6 residual items.

---

## 1. Security findings matrix

| # | Area | Finding | Class | Status |
|---|------|---------|-------|--------|
| 1 | Endpoint authz | 172 routes enumerated: 17 ADMIN (`X-ADMIN-KEY`, deny-by-default), ~140 ANALYST (HMAC token via `require_analyst`/`_soc_actor`/`_ent_actor`/`require_api_key`), ~15 intended-public scan/analyze + login/register. Matches documented M24 matrix; enterprise modules added later are properly gated | — | PASS |
| 2 | Admin protection | `require_admin` denies when `ADMIN_API_KEY` unset; constant-time compare; HITL/registry/monitoring/audit-admin all gated | — | PASS |
| 3 | Rate limiting | Per-IP sliding window, 60 req/60 s default; Redis-backed optional (`REDIS_URL`); in-memory OK for single worker | P2 | PASS (note: per-IP only, no per-user quotas) |
| 4 | **Scan concurrency** | **Was UNBOUNDED** — public CPU/GIL-bound inference endpoints could be flooded → OOM/DoS | **P0→FIXED** | Remediated: `SCAN_MAX_CONCURRENT` semaphore (default 4) on 15 heavy endpoints |
| 5 | SSRF | `netsec/pinning.py` closes DNS-rebinding TOCTOU; private/loopback/link-local/CGNAT/NAT64/metadata ranges blocked; enforced on all fetch paths incl. per-redirect-hop revalidation | — | PASS (59/59 pinning tests in prior suite) |
| 6 | Redirect handling | `validate_url_for_fetch` per hop; 5 s/request, 30 s total budget, 5 MB HTML cap, 4 KB meta-refresh cap | — | PASS |
| 7 | Network isolation | Compose: backend/mongo no published ports, internal bridge; egress required for scans; OCI NSG must restrict inbound to 80/443 only | infra | PASS (config) / PENDING-ON-VM |
| 8 | Fetch limits | timeouts + size caps verified in `redirect_unwrapper.py`, `pinning.py` | — | PASS |
| 9 | Safe document/image processing | signature-verified formats, macro formats rejected, no execution, no external fetches; archive guard vs zip bombs (`archive_guard.py`); PIL `verify()` on uploads | — | PASS |
| 10 | Upload validation | images: content-type allowlist + ≤10 MB + PIL verify; documents: bounded `read(MAX_DOC_BYTES+1)` → 413; text ≤5000 chars | — | PASS |
| 11 | Temp files | document pipeline works on in-memory bytes; screenshot/tmp paths under `/tmp` (tmpfs in container) | — | PASS |
| 12–13 | Leakage/sanitization | `url_sanitizer`, `sanitize_evidence_text`, safe error codes, `_internal_error` generic 500s, `X-PhishGuard-Persistence` honest backend header; contract tests pass | — | PASS |
| 14 | User data isolation | investigations/evidence/feedback/HITL/SOC all analyst-or-admin gated; identity from token `sub`, never client-supplied | — | PASS |
| 15 | **CORS prod** | **Was localhost/extension-only — cloud domain would be rejected** | **P0→FIXED** | Remediated: `CORS_ORIGINS` env allowlist added (exact origins); localhost+extension regex retained for dev |
| 16 | Dependency vulns | `pip-audit 2.10.1` on `requirements-lock.txt` (162 pkgs): **0 known vulnerabilities** | — | PASS |
| 17 | Secret leakage | `.env` NOT tracked (`git check-ignore` confirmed), `.env.example` placeholders only; no keys in tracked files; image excludes `.env*` via `.dockerignore`; runtime secrets via env_file | — | PASS (image-layer scan PENDING-ON-VM: `dive`/`docker history`) |
| 18 | DB auth/network | mongo:8.0 with `MONGO_INITDB_ROOT_*` auth, no published port, internal network only, `mongodb://` URI injected at runtime | — | PASS (config) |
| 19 | Error handling/engine states | `*_READY` flags → honest 503s; health reports `degraded` persistence; never fakes SAFE | — | PASS (verified live: Mongo down → degraded, scans still honest) |
| 20 | Provider outages | TI feeds report `unavailable_sources` gracefully; ensemble marks engines `unavailable` with reasons; Gemini optional | — | PASS |

## 2. Changes made this milestone (minimal, security-scoped)

`phishguard/backend/main.py`:
1. `import asyncio` added.
2. CORS: added `allow_origins` from `CORS_ORIGINS` env (comma-separated exact
   origins) alongside existing localhost/extension regex.
3. Added `_scan_semaphore` (`SCAN_MAX_CONCURRENT`, default 4) +
   `bounded_scan_slot()` dependency applied to 15 heavy endpoints:
   analyze-ensemble, scan, analyze-text, analyze-vision, analyze-domain,
   unwrap-redirect, email/analyze, documents/analyze, phase2/scan,
   infra/analyze, predictive/evaluate, discovery/analyze, investigations,
   phase2/forensics, earlywarn/scan.
   Effect: excess requests queue (FastAPI dependency holds until slot free);
   combined with per-IP rate limit this bounds CPU/RAM exhaustion.
   `SCAN_MAX_CONCURRENT<=0` floors to 1 (never unbounded accidentally).

`deploy/oci/.env.example`, `backend/.env.example`: documented
`CORS_ORIGINS`, `SCAN_MAX_CONCURRENT`.

No detection logic, models, thresholds, or engine behavior changed.

## 3. Remediation evidence

- `python -c "import main"` — clean import, `SCAN_MAX_CONCURRENT=4`.
- `pytest tests/test_m24_auth_hardening.py tests/test_hitl_endpoints.py` —
  **23 passed** (auth matrix intact post-change).
- `pytest tests/test_api_response_security.py tests/test_e2e_url_sanitization.py`
  — **13 passed** (sanitization/contract intact).
- Earlier this session: health/security 13, feature_extractor 2,
  fusion_engine 15 — all pass.
- `pip-audit -r requirements-lock.txt` — **0 vulnerabilities**.
- Live server smoke (pre-change baseline): health 200 degraded-honest,
  NLP/ensemble inference real scores.

## 4. Container integration results — PENDING-ON-VM

Cannot execute without Docker. Required on the OCI VM:

```bash
docker compose up -d --build
docker compose ps                                  # all healthy
docker compose exec backend env | grep -i key     # confirm no secret leakage in env beyond intended
curl http://127.0.0.1:8080/api/health/            # persistence=mongodb, engines ready
# SSRF spot-checks (authorized targets only):
curl -X POST .../api/analyze-domain/ -d '{"url":"http://169.254.169.254/latest/meta-data"}'  # must be blocked
curl -X POST .../api/analyze-domain/ -d '{"url":"http://127.0.0.1:8000/api/health/"}'          # must be blocked
curl -X POST .../api/analyze-domain/ -d '{"url":"http://[::1]/"}'                              # must be blocked
# Concurrency: 10 parallel analyze-text → observe queueing, no OOM
# Restart: docker compose restart mongo → backend degrades honestly, recovers
dive phishguard-backend:oci03                      # layer secret scan (optional)
```

## 5. Privacy acceptance

- Analyst identity comes from signed token `sub`; client-supplied names
  rejected (M24 fix verified by tests).
- Feedback/evidence/HITL reads are analyst-or-admin only.
- Public scan payloads contain no user PII; scan results are not linked to
  anonymous callers (investigations require analyst token to persist).
- Graph endpoints are public read-only aggregates of scan-derived data —
  documented M24 decision; no analyst PII. Acceptable for beta; revisit if
  graph data proves sensitive.
- Chrome extension stores analyst token in `chrome.storage.session`
  (cleared on close); remote backend URLs forced HTTPS.

## 6. Remaining items before PUBLIC beta

| Item | Class |
|------|-------|
| On-VM container tests (§4) incl. NSG/iptables verification that only 80/443 inbound | P0-before-public |
| Per-user (not just per-IP) rate quotas for analyst endpoints | P1 |
| Redis rate limiting if scaling beyond 1 worker | P1 |
| `TRUSTED_HOSTS` + `CORS_ORIGINS` must be set to the real domain | P0-config |
| Optional: WAF/Cloudflare in front for L7 filtering | P2 |
| Selenium/Chrome JS-render path unavailable on arm64 (opt-in anyway) | P2 |
| Android physical-device QA items still NOT VERIFIED (QR camera etc.) | P1-for-Android-beta |

## 7. Final verdict

**READY FOR PRIVATE CLOUD DEPLOYMENT** — conditional on the §4 on-VM
checks passing and `CORS_ORIGINS`/`TRUSTED_HOSTS`/secrets being set.
**NOT READY for unrestricted public scanning** until on-VM verification,
per-user quotas, and domain/TLS are confirmed.
