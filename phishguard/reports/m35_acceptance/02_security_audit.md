# M35 — Security Audit Report

Scope: backend API, web dashboard, Chrome extension (MV3), Android client.
Method: code inspection + targeted test evidence + dependency scanners (`pip-audit`, `npm audit`).

## Summary

| # | Area | Status | Severity of findings |
|---|---|---|---|
| 1 | Authentication & authorization | PASS | — |
| 2 | Tenant isolation | PASS | — |
| 3 | SSRF & DNS rebinding | PASS | — |
| 4 | File upload & parser security | PASS | — |
| 5 | Sensitive data exposure | PASS | Low |
| 6 | Token storage & revocation | PARTIAL | Medium |
| 7 | Rate limiting | PASS | Low |
| 8 | Audit log integrity | PASS | — |
| 9 | Webhook security | PASS | Low |
| 10 | Error sanitization | PASS | — |
| 11 | Dependency vulnerabilities | **FAIL** | **High — production blocker** |
| 12 | Extension CSP/permissions; Android net/storage | PARTIAL | Medium |

---

## 1. Authentication & authorization — PASS

- Analyst auth: HMAC-SHA256 signed tokens (`{sub, iat, exp}`, 1 h expiry) issued by `/api/login/`/`/api/register/`; `require_analyst` validates signature + expiry and returns the **server-side** username — client-supplied identity is never trusted (`main.py:198`). Covered by `test_m24_auth_hardening.py` (15 tests).
- Admin: `require_admin` compares `X-ADMIN-KEY` to `ADMIN_API_KEY` env; **denies by default when unset** (`main.py:188`) — verified.
- API keys (M33): `pgk_` keys stored as SHA-256 hash + per-key salt; raw key shown once; constant-time verify; revoke/rotate; scope enforcement (`incidents:read`, `events:export`, `integrations:manage`, `webhooks:manage`). 39 enterprise tests.
- RBAC: org roles `org_admin|analyst|viewer`; SOC `lead` via `SOC_LEAD_USERS`; destructive playbook actions require `pending_approval` → admin decision; `block_domain` additionally requires `confirmed_malicious` adjudication — heuristic verdicts cannot trigger blocks (tested).

## 2. Tenant isolation — PASS

- `org_id` derived only from server-side `org_members` records (`enterprise_module/context.py`); `default` org preserves single-tenant behaviour.
- SOC service scopes every query by `org_id`; cross-org access returns `LookupError` → HTTP 404 (no IDOR oracle). Verified end-to-end in `test_enterprise_module.py` (org-B user → 404 on org-A incident detail/transition, empty list).
- Investigations, webhooks, keys, playbooks, audit, SIEM config all org-scoped; integration API derives org from the key record, never the request.

## 3. SSRF & DNS rebinding — PASS

- `validate_url_for_fetch` gate before any outbound fetch (scheme/host validation + resolved-IP blocklist: loopback, RFC1918, link-local, metadata `169.254.169.254`, IPv6 loopback).
- `infra_module` TLS collector connects to a **pre-validated IP literal** with `server_hostname` set to the real hostname — eliminates DNS-rebinding TOCTOU. Verified live (example.com) and in tests.
- Webhook URLs SSRF-validated **at subscribe time and re-validated on every delivery attempt**; no redirect following; 5 s timeout.
- Test matrix covers loopback, metadata IP, RFC1918, IPv6 loopback, non-http schemes.

## 4. File upload & parser security — PASS

- Hard caps: documents 10 MB (`MAX_DOC_BYTES`), decompressed zip member 200 MB, HTML body 2 MB, email 10 MB / base64 14 M chars, headers 256 KB (`document_module/limits.py`, `email_module/limits.py`).
- Signature-based format detection (`signatures.py`) — content sniffed, not trusted from extension/MIME.
- Macro-enabled formats rejected; attachments never executed; no remote content fetched; email attachments are metadata-only by design.
- Parser deps are the risky surface → see §11 (pillow/docx/openpyxl/pymupdf advisories).

## 5. Sensitive data exposure — PASS (Low)

- `sanitize_evidence_text` strips URL credentials/params; SOC `_clean` and investigation service add credential-pattern redaction (`password=`, `token=`, `api_key=`, `bearer` → `[REDACTED]`) — ported after M32 found the gap.
- Forensic reports contain evidence *references* and note *summaries*, not bodies/payloads; alerts show sanitized URLs only.
- Residual: full report payloads are stored on investigation records (`_bounded_report`) — bounded but richer than refs; documented in limitations.

## 6. Token storage & revocation — PARTIAL (Medium)

- **PASS:** API keys hashed at rest, one-time reveal, revoke/rotate, expiry — fully tested.
- **PASS:** Analyst tokens are stateless HMAC tokens (1 h); revocation = expiry only (no server-side revocation list — a leaked token is valid ≤1 h).
- **PARTIAL:** Extension stores `pg_token` in `chrome.storage.local` — plaintext within the browser profile (standard MV3 practice; no OS-keychain API exists). Token is removed on 401/expiry.
- **PASS:** Android `SettingsStore` uses `MODE_PRIVATE` SharedPreferences; `allowBackup="false"`; release build forbids cleartext.
- **NOTE:** `APP_SECRET_KEY` falls back to a per-process random secret when env unset → all tokens invalidate on restart (safe default, availability trade-off).

## 7. Rate limiting — PASS (Low)

- Per-IP sliding window, default 60 req/60 s, Redis-backed when `REDIS_URL` set else in-memory (`main.py:143-181`). Admin/analyst endpoints share the global limiter — coarse but effective against anonymous abuse; no per-endpoint buckets (limitation).
- Infra collection additionally rate-limits per domain (30 s interval) with cache + in-flight dedup.

## 8. Audit log integrity — PASS

- `soc_events` and `admin_audit` are append-only collections — record/history APIs only, **no update/delete path exists** (asserted in tests). Every SOC mutation and admin action writes actor/action/from→to/timestamp. Org-scoped reads.

## 9. Webhook security — PASS (Low)

- HMAC-SHA256 signature header `X-PhishGuard-Signature` over `timestamp.body`; deterministic `delivery_id` → idempotent dedup; bounded exponential backoff; per-org caps; delivery re-validates SSRF each attempt. Tested with injected transport (real-network path uses httpx, 5 s timeout, no redirects).

## 10. Error sanitization — PASS

- `_internal_error` returns generic `{"detail":"Internal server error."}` and logs server-side only (`main.py:25`). Validation errors are explicit 400/404/422. API responses strip internal fields (`_public` projections). `test_api_response_security.py` (8 tests) covers leakage.

## 11. Dependency vulnerabilities — **FAIL (High — BLOCKER)**

`pip-audit` on the deployment venv (`venv_win`, Python 3.13): **102 known vulnerabilities in 11 packages**:

| Package | Installed | Advisories | Fix |
|---|---|---|---|
| pillow | 12.3.0 | 45 (CVE/GHSA/PYSEC) | 13.0.0 |
| filelock | 4.0.1 | 13 | 4.2.1/4.2.9 |
| pip | 25.2 | 9 | 26.1.2+ |
| aiohttp | 3.14.3 | 18 | 3.14.4 |
| dnspython | 2.8.0 | 2 | 2.9.x |
| pymongo | 4.18.1 | 4 | 4.18.3 |
| djangorestframework | 3.18.1 | 3 | 3.18.2 |
| certifi, multidict, pyasn1, setuptools | — | 8 | minor bumps |

`npm audit`: extension has **no lockfile** (audit impossible — itself a finding); frontend shows **2 high** in dev-only `vite`/`source-map-js` (dev-server issues, not shipped).

**Impact:** pillow/dnspython/pymongo are reachable via the document/DNS/DB paths — this is the top production blocker. Remediation: upgrade to fix versions, re-run the 952-test suite, re-run `pip-audit` until clean for runtime deps.

## 12. Extension CSP/permissions; Android network/storage — PARTIAL (Medium)

**Extension (MV3):**
- CSP: `script-src 'self' 'wasm-unsafe-eval'; object-src 'self'` — reasonable for ONNX runtime; no `unsafe-eval`/`unsafe-inline` for scripts.
- Permissions: `tabs`, `activeTab`, `storage`, `webNavigation` — moderate; `host_permissions: <all_urls>` is **broad but required** for scanning arbitrary pages; content script runs `document_start` on all URLs.
- `web_accessible_resources` exposes the ONNX model + metadata to `<all_urls>` — any site can fetch the model file (integrity risk low — it's a public artifact — but noteworthy).
- Tokens/results cached per-tab in `chrome.storage.local` (`tab_*` keys) — local only.

**Android:**
- Permissions minimal: INTERNET, POST_NOTIFICATIONS (runtime), CAMERA (runtime, scanner only).
- `allowBackup="false"`; release `network_security_config` denies all cleartext; debug override limited to loopback + one LAN IP.
- SharedPreferences `MODE_PRIVATE`; scan history stores sanitized URLs + serialized DTOs (no HTML/credentials — asserted in code comments and tests).
- **Gap:** no certificate pinning; backend URL is user-configurable (documented dev feature — in production should be locked or pinned).

## Not assessed / out of scope

- MongoDB-specific security (auth, TLS) — unavailable in audit env.
- Host OS hardening, TLS termination, WAF — deployment concerns.
- Penetration testing / fuzzing beyond the existing chaos/malformed-input suites.
