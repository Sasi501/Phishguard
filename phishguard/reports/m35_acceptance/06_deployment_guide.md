# M35 — Deployment Guide

The authoritative deployment doc is `backend/PRODUCTION.md` (M24) — it remains accurate for env vars, the auth matrix, and transport security. This guide adds M31–M35 deltas and audit-verified prerequisites. **Do not deploy to production until the blockers in `00_executive_summary.md` are cleared.**

## Prerequisites (audit-verified)

1. **Python 3.13 venv** with `backend/requirements.txt` — note the M30 additions are required, not optional: `pymupdf`, `python-docx`, `openpyxl`, `pyzbar`, `rapidocr`, `qrcode` (test helper), `beautifulsoup4`, `lxml`. The canonical audit env is `venv_win`.
2. **Upgrade vulnerable runtime deps first** (blocker #1): `pillow→13.x`, `aiohttp→3.14.4`, `dnspython→2.9.x`, `pymongo→4.18.3`, `djangorestframework→3.18.2`, `certifi`, `multidict`, `pyasn1`, `filelock`, `setuptools`; then re-run `pytest tests/` (expect 952+) and `pip-audit`.
3. MongoDB with TLS (`mongodb+srv://`) for persistence — the memory fallback loses all state on restart and is **not** production-safe.
4. Redis optional for distributed rate limiting (`REDIS_URL`); otherwise per-process limits only.

## Environment variables (production-critical)

| Variable | Required | Notes |
|---|---|---|
| `APP_SECRET_KEY` | Yes | ≥32 random bytes; rotating invalidates all analyst tokens |
| `ADMIN_API_KEY` | Yes | Unset ⇒ admin endpoints 403 (safe, but blocks ops) |
| `MONGODB_URI` | Yes | TLS; without it evidence/SOC/investigations are ephemeral |
| `TRUSTED_HOSTS` | Yes | e.g. `api.example.com` |
| `REDIS_URL` | Recommended | Distributed rate limit |
| `SOC_LEAD_USERS` | Recommended | Comma-separated lead usernames for adjudication/reopen |
| `PHISHGUARD_INFRA_COLLECT` | Optional | `1` enables live DNS/TLS/ASN collection per scan (+1–6 s latency) |
| `SCREENSHOT_ENABLED` | Keep `0` | SSRF-guarded but review before enabling |
| `GEMINI_API_KEY` | Optional | Server-side only |

## Run

```bash
cd backend
uvicorn main:app --host 127.0.0.1 --port 8000   # behind TLS reverse proxy in prod
```

TLS terminates at the proxy; the app is plain HTTP (documented). CORS is restricted to localhost + `chrome-extension://*`.

## Post-deploy verification checklist

- [ ] `GET /api/health/` → `database_ready: true`
- [ ] `pip-audit` clean for runtime deps; `npm audit --prefix frontend` dev-deps fixed
- [ ] Login → Bearer token → `GET /api/soc/overview/` 200; no token → 401
- [ ] `POST /api/keys/` as org_admin → raw key once; `GET /api/integrations/incidents/` with key → 200; revoked key → 401/403
- [ ] Webhook subscribe to a controlled endpoint → verify `X-PhishGuard-Signature` HMAC
- [ ] SIEM: use `GenericHttpConnector` against a real NDJSON collector; **do not claim Sentinel/Splunk until tested** (`tested:false` in status)
- [ ] Run `reports/m35_acceptance/e2e_demo.py` against staging to reproduce A–E
- [ ] Android: build release APK (`./gradlew assembleRelease`), install on device, verify scan → `unified_investigation_id` in history, document intake, share intents
- [ ] Extension: load unpacked in Chrome, scan a page, REPORT TO SOC with analyst token, verify `inv-` appears in web InvestigationsPanel

## Rollback

Stateless API + Mongo-backed persistence; rollback = redeploy previous artifact. DB schema changes are additive (Room v2 migration is client-side only). API keys/webhooks/playbooks are org data — export `/api/audit/admin/` before downgrade if M33 features are removed.
