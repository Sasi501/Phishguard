# PC-ONLY AUDIT 3 — Backend Security & Tenant-Isolation Verification

Independent audit of M24/M32/M33/M36 backend controls. Code paths traced directly; controls re-tested with fresh probes — prior reports not assumed correct.

## Environment & commands

- Interpreter: `venv_win/Scripts/python.exe` (canonical, post-M36 deps)
- Security suites re-run: `pytest tests/test_m24_auth_hardening.py test_soc_module.py test_enterprise_module.py test_api_response_security.py test_security_fixes_4_4_1_4_6.py test_secure_warning_architecture.py test_investigation_module.py -q` → **179 passed** (131 s)
- Ad-hoc probe: TestClient script — 10 malformed-token variants, expired token, anonymous/analyst/admin/API-key matrix, rate-limit burst, SSRF validator edge cases → **35/35 pass**
- IP-blocklist unit probe: `_is_unsafe_ip` against 16 IPv4/IPv6 edge cases
- Post-fix regression: `test_m24_auth_hardening + test_api_response_security` → 28 passed

## Endpoint authorization matrix (verified live)

| Endpoint class | Anonymous | Analyst token | Admin key | API key |
|---|---|---|---|---|
| `GET /api/health/` | 200 ✓ | 200 | 200 | n/a |
| Public scan/analyze phase2 endpoints | open + rate-limited ✓ | open | open | n/a |
| `/api/investigations/*`, `/api/soc/*`, `/api/keys/*`, `/api/webhooks/*`, `/api/audit/admin/` | **401** ✓ | 200 (org-scoped) | n/a | scope-gated |
| `/api/intel/feeds/sync/`, `/api/hitl/*`, `/api/ti/refresh/` | **403** (unset key) / 403 wrong | **403** ✓ | 200 | n/a |
| `/api/integrations/incidents/` | 401 | n/a | n/a | `incidents:read` scope required; bad key → 401 ✓ |

Analyst tokens are HMAC-SHA256 `{sub,iat,exp}` — verified: constant-time `compare_digest`, `exp` must be `int` and unexpired, malformed → `None` → 401 (never 500). 10 malformed variants + expired + forged-signature tokens all → clean 401 `{"detail":"Valid analyst auth token required"}`.

## Identity & tenant isolation

- `require_analyst` returns `sub` from the **verified token payload**; `_soc_actor`/`_ent_actor` build context via `resolve_principal` → org from `org_members` record or `default` — **never client input**.
- Client-supplied identity fields audited: `FeedbackRequest.analyst` exists in the schema but the endpoint uses the token-derived `analyst_user` (client field ignored — verified at `main.py:2197`). `MemberRequest.username` is org_admin-scoped member management, not self-identity.
- Cross-tenant IDOR: covered by `test_enterprise_module.py` (org-B user → 404 on org-A incident detail/transition, empty lists) — passed.
- API keys: SHA-256+per-key-salt hash at rest, raw shown once, prefix-indexed lookup + `compare_digest`, revoked/expired skipped, scopes enforced (`has_scope`), org_id stored server-side, all mutations audit-logged. Rotation = revoke+reissue.

## SSRF & fetch boundaries

- `validate_url_for_fetch` blocks: non-http(s) schemes, loopback, RFC1918, link-local/169.254.0.0/16, metadata IP, IPv6 loopback/link-local/private, IPv4-mapped IPv6 (`::ffff:127.0.0.1` etc. — verified blocked), `0.0.0.0`, `192.0.0.1`, `198.18.0.1`. Verified live: `127.0.0.1`, `169.254.169.254`, `localhost` (→::1), `file://`, `ftp://` all rejected.
- `unwrap_url`: `allow_redirects=False` + **manual per-hop validation** before every fetch, every redirect target, every meta-refresh target, and browser-mode final URL; loop detection, max 5 redirects, 30 s total budget, 5 s/req timeout.
- Webhooks: SSRF validation **at subscribe AND every delivery attempt** (`_attempt` re-validates); `follow_redirects=False` on transport; HMAC-SHA256 signature over `timestamp.body`; deterministic `delivery_id` → idempotent dedup; bounded backoff (1 s→4 s→16 s, max 3 attempts); 64 KB body cap; per-org cap 25 hooks.

## Upload / parser boundaries

- Documents: 10 MB cap read-bounded (`MAX_DOC_BYTES+1` → 413), magic-byte signature verification, macro formats rejected, pixel caps (40 MP / 6000 px / 1 frame), PDF caps (50 pages / 200 k chars / 200 links / OCR ≤10 pages @150 DPI), DOCX 5000 paras/100 tables, XLSX 50 k cells, OCR ≤1 image.
- Images: `MAX_IMAGE_BYTES` 10 MB + MIME allowlist.
- Email: MIME size cap → warning; attachments metadata-only by design.
- Investigations endpoint: `min(MAX_DOC_BYTES, MAX_BASE64_CHARS)` up-front cap → 413.

## Other controls verified

- **CORS**: regex allowlist = localhost/127.0.0.1:any-port + `chrome-extension://*`; credentials allowed within that set only.
- **TrustedHostMiddleware**: active only when `TRUSTED_HOSTS` env set — verified conditional mount.
- **Rate limiting**: global HTTP middleware, per-IP sliding window (Redis when `REDIS_URL`, else in-memory); live burst test observed 429. In-memory fallback is per-process (documented).
- **Error sanitization**: `_internal_error` → `{"detail":"Internal server error."}`; auth failures return bare 401/403. Audit-log writes append-only (no mutation API).
- **Evidence redaction**: `sanitize_evidence_text` strips credential params (extended M34 for `password=`/`token=`).

## Findings

| # | Severity | Finding | Status |
|---|---|---|---|
| 1 | **Low** (fixed) | `/api/registry/models/{name}/versions` returned `detail=str(e)` on 500 — raw exception text on a **public** endpoint, inconsistent with sibling endpoint's `_internal_error`. | **FIXED** — one-line change to `_internal_error(e)`; 28 tests re-passed |
| 2 | **Medium** (residual) | **DNS-rebinding TOCTOU**: `validate_url_for_fetch` resolves+checks DNS, but `requests`/`httpx` re-resolve at connect time — no IP pinning. An attacker-controlled authoritative DNS could return public IP for validation, private IP for connect. Affects `unwrap_url` and webhook delivery. Requires precise timing + hostile DNS; not exploitable against fixed-IP targets. | **Documented — NOT fixed** (proper fix = connect-time resolution pinning via custom HTTPAdapter/transport; too risky to implement unverified in audit) |
| 3 | Low | `require_admin` uses `!=` string compare — non-constant-time. Impractical to exploit over network for high-entropy keys; `hmac.compare_digest` would be best practice. | Documented |
| 4 | Low | NAT64 `64:ff9b::/96` not in blocklist — can embed private IPv4; requires NAT64 infrastructure to matter. | Documented |
| 5 | Low | Webhook signing secrets + SIEM tokens stored plaintext in DB (API keys correctly hashed). Deployment should use a secrets manager — already documented in module docstrings/PRODUCTION.md. | Documented |
| 6 | Info | In-memory rate limiter is per-process, resets on restart — Redis path exists for production. | Documented |

## M36 regression check

All controls re-verified **after** the dependency upgrades (pillow 13, aiohttp 3.14.5, pymongo 4.20.2, dnspython 2.9.2): 179 security tests + 35 probes pass on the upgraded env. No auth/tenant regression introduced.

## Per-area verdicts

| Area | Verdict |
|---|---|
| Authentication & authorization | **PASS** |
| Admin API key enforcement | **PASS** (non-constant-time compare noted) |
| Analyst Bearer validation | **PASS** |
| SOC roles / lead permissions | **PASS** (test_soc_module) |
| Tenant isolation / IDOR | **PASS** |
| API-key hash/scope/revoke/rotate | **PASS** |
| Webhook SSRF + signature + retry + idempotency | **PASS** (same TOCTOU caveat as #2) |
| Redirect per-hop validation | **PASS** (TOCTOU caveat) |
| DNS private-IP blocking | **PARTIAL** — comprehensive blocklist, but no connect-time pinning (finding #2) |
| TrustedHost / CORS | **PASS** |
| Rate limits | **PASS** (per-process fallback noted) |
| Error sanitization | **PASS** after fix #1 |
| Upload/MIME/parser limits | **PASS** |
| Evidence/audit persistence & redaction | **PASS** |
| Post-M36 effectiveness | **PASS** |

## Residual risks

DNS-rebinding TOCTOU (finding #2) is the only finding with real exploit potential — recommend connect-time IP pinning (resolve once, connect to validated IP with Host/SNI preserved) as a follow-up hardening task. Everything else is low/informational.

## Fix applied

`backend/main.py` line ~569: `detail=str(e)` → `raise _internal_error(e)` on `/api/registry/models/{name}/versions`. One line; no behavior change except sanitized 500 body. Verified by re-running auth-hardening + API-response-security suites (28 passed).
