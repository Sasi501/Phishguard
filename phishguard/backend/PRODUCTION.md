# PhishGuard Backend — Deployment Configuration (M24)

This document describes verified-safe local development and production
configurations. **Unit tests verify code behaviour only — they do not
constitute production deployment security.** A staging deployment review is
required before any production claim.

## Local development (verified default)

`python run.py` (repo root) or:

```bash
cd backend
uvicorn main:app --host 127.0.0.1 --port 8000 --reload
```

- Binds **loopback only**. Never expose `0.0.0.0`/`--host 0.0.0.0` on a
  shared or untrusted network — the API has no TLS and per-IP rate limiting
  is the only abuse control.
- CORS allows `http(s)://localhost|127.0.0.1:*` and `chrome-extension://*`
  origins only.
- If `ADMIN_API_KEY` is unset, all admin endpoints return **403**
  (deny-by-default — verified by `test_admin_key_unset_denies_by_default`).
- If `APP_SECRET_KEY`/`DJANGO_SECRET_KEY` are unset, a random per-boot key is
  generated: auth tokens invalidate on restart. Set `APP_SECRET_KEY`
  explicitly for stable sessions.

## Required environment variables (production)

| Variable | Purpose | Notes |
|---|---|---|
| `APP_SECRET_KEY` | HMAC key for analyst auth tokens | Random ≥32 bytes; rotate = invalidate all tokens |
| `ADMIN_API_KEY` | `X-ADMIN-KEY` header for admin endpoints | Unset ⇒ all admin endpoints 403 |
| `MONGODB_URI` | Evidence/HITL/campaign persistence | Use TLS (`mongodb+srv://`); in-memory fallbacks lose data on restart |
| `REDIS_URL` | Distributed rate limiting | Optional; in-memory fallback is per-process only |
| `TRUSTED_HOSTS` | FastAPI `TrustedHostMiddleware` | Comma-separated; **set in production** (e.g. `api.example.com`) |
| `RATE_LIMIT_WINDOW` / `RATE_LIMIT_REQUESTS` | Per-IP rate limit | Defaults 60 req / 60 s |
| `SCREENSHOT_ENABLED` | Page-screenshot capture | Keep `0` unless the SSRF-guarded pipeline is reviewed |
| `GEMINI_API_KEY(S)` | Optional LLM narrative | Server-side only; never shipped to clients |

## Endpoint authentication matrix (verified by `test_m24_auth_hardening.py`)

| Endpoint | Auth | Status |
|---|---|---|
| `GET /api/health/`, `/api/stats/`, `/api/ti/status/` | public | operational read-only |
| `POST /api/scan/`, `/api/analyze-ensemble/`, `/api/analyze-text/`, `/api/analyze-domain/`, `/api/analyze-vision/`, `/api/screenshot/` | public + rate-limited | intended public scanning |
| `POST /api/phase2/scan/`, campaign fingerprint/observe/match, graph queries, discovery, forensics generate/get, email/documents analyze | public + rate-limited | analysis-only, no privileged state |
| `GET /api/intel/feeds/`, `/api/intel/calibrate/` (POST, pure compute), `/api/graph/*`, `/api/phase2/campaigns*` | public | read-only aggregates; no analyst PII |
| `POST /api/ti/refresh/`, `/api/intel/feeds/sync/` | `X-ADMIN-KEY` | outbound feed sync |
| `GET /api/hitl/pending|audit-logs/`, `POST /api/hitl/claim|resolve/` | `X-ADMIN-KEY` | HITL queue administration |
| `POST /api/hitl/submit/` | analyst Bearer | queue submission (was public — fixed M24) |
| `POST /api/intel/evidence/`, `POST /api/intel/feedback/` | analyst Bearer | writes; identity = token `sub` |
| `GET /api/intel/evidence/`, `GET /api/intel/feedback/` | analyst Bearer | reads (were public — fixed M24; feedback exposes analyst usernames) |
| `POST /api/intel/feedback/{id}/review/` | `X-ADMIN-KEY` | review transition only; verdict immutable |
| `GET /api/registry/*` | public | model metadata |
| `GET /api/registry/.../artifact`, `POST /api/registry/promote` | `X-ADMIN-KEY` | model promotion |

## Transport security

- The API itself is plain HTTP — **terminate TLS at a reverse proxy**
  (nginx/Caddy/ALB) in production. Do not expose uvicorn directly.
- SSRF: all server-side fetches pass `validate_url_for_fetch`
  (per-hop scheme/credential checks + DNS resolution + private/loopback/
  link-local/metadata-IP blocking) in `domain_module/redirect_unwrapper.py`.
  Document-intelligence and email modules never fetch extracted URLs.
- Secrets: `.env` is git-ignored; `.env.example` documents placeholders.
  Never commit real values. `GEMINI_API_KEY` stays server-side.
- Error sanitization: unhandled exceptions return `{"detail":"Internal
  server error."}` via `_internal_error`; auth failures return 401/403
  without internals.
- Token model: HMAC-SHA256 signed `{sub, iat, exp}`, 1 h expiry, constant-time
  signature comparison; malformed tokens are rejected cleanly (fixed M24 —
  previously a bad base64 payload raised `binascii.Error` → HTTP 500).

## Known residual risks (not production blockers, tracked)

- In-memory rate limiter/fallback stores do not survive restarts and are
  per-process — use Redis + MongoDB in production.
- `GET /api/intel/calibrate/` POST is public (pure computation, no state) —
  acceptable, but can be moved behind analyst auth if abused.
- HITL `reviewer`/`reviewed_by` fields are self-asserted strings within the
  admin-key trust boundary (admin key is a shared secret, not per-user).
- Dashboard has no session model — analyst tokens are per-action logins.
- Chrome extension popup gates UI behind login, but background scanning is
  intentionally independent (public endpoints).

## Dependency security (M36)

- Install from the lockfile for reproducible, audited environments:
  `pip install -r requirements-lock.txt` (162 pinned packages,
  `pip-audit` clean as of 2026-11-20). `requirements.txt` carries secure
  minimum bounds; the lockfile is authoritative for deployments.
- The Django/DRF/CORS-headers/django-mongodb-backend packages were removed
  in M36 — they were installed but never imported. Do not re-add them.
- Re-run `pip-audit` in CI on every dependency change; new advisories after
  the audit date are not covered retroactively.
- Canonical test interpreter is `venv_win` on Windows dev machines;
  `backend/venv` is stale (pre-M36 packages) and should be regenerated or
  removed to avoid accidental use.
- Chrome extension: analyst token lives in `chrome.storage.session`
  (cleared on browser close) via `extension/src/authStore.js` — not
  `chrome.storage.local`. MV3 has no encrypted-storage API; treat the
  session store as sensitive.
