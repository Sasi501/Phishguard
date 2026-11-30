# M37 — Outbound Request Inventory

Complete inventory of every code path in `backend/` that can open a network
connection to a remote host, classified by validation and transport used.

Legend — **Validated**: hostname DNS answers are checked against the unsafe-IP
policy before connecting. **Pinned**: the socket dials a validated literal IP
(M37 transport), so validation and connection cannot diverge.

## Protected fetch paths (all now pinned)

| Path | File | Transport | Pre-M37 state | M37 state |
|---|---|---|---|---|
| Redirect unwrapping | `domain_module/redirect_unwrapper.py` `unwrap_url` | `requests.Session` | `validate_url_for_fetch` per hop, `allow_redirects=False`, **TOCTOU** — requests re-resolved at connect | `pinned_requests_session()`; adapter re-resolves+validates every hop at connect; `UnsafeDestinationError` → `resolution_state="blocked"` |
| Webhook delivery | `enterprise_module/webhooks.py` `_default_transport` | `httpx.post` | URL validated at subscribe AND per attempt (`_attempt`), `follow_redirects=False`, **TOCTOU** | `pinned_httpx_client` (pinned `httpcore` backend); same re-validation; HMAC/idempotency untouched |
| SIEM export | `enterprise_module/siem.py` `GenericHttpConnector.export` | `httpx.post` | endpoint user-configured, `follow_redirects=False`, **unvalidated DNS + TOCTOU** | `_post_ndjson` → `pinned_httpx_client`; module-level seam kept for tests |
| External JS fetch | `advanced_module/js_analyzer.py` `_fetch_external_script` | `requests.get` | `validate_url_for_fetch`, `allow_redirects=False`, opt-in env flag, **TOCTOU** | `pinned_requests_session`; same caps/limits |
| TI feeds | `domain_module/ti_integration.py` `fetch_openphish_feed` / `fetch_urlhaus_feed` / `fetch_phishtank_csv` | `requests.get` | **no SSRF validation at all, default redirect-following** | `_pinned_get` → pinned session; every redirect hop now connect-time validated |
| Screenshot API | `vision_module/screenshot_pipeline.py` | `requests.get` → `image.thum.io` | target URL validated; API host fetch unpinned | `pinned_requests_session` |
| TLS/SSL probe | `domain_module/domain_intelligence.py` | `socket.create_connection((hostname,443))` + `ssl.wrap_socket` | **raw connect, zero validation — direct SSRF** | `_resolve_host` validates all answers; dials validated IPs in order; `server_hostname=hostname` preserved |

## Already-safe paths (verified, unchanged)

| Path | File | Why safe |
|---|---|---|
| Infra TLS collector | `infra_module/collectors.py:197` | Already resolves via `_resolve_ips` (unsafe filtered), then `socket.create_connection` to the **validated literal IP** with `server_hostname` preserved for SNI/cert — the same pattern M37 generalizes |

## Intentionally out of scope / NOT protected

| Path | File | Status |
|---|---|---|
| Selenium/Chrome unwrap (`use_browser=True`) | `redirect_unwrapper.py:430+` | Opt-in browser path; the browser performs its own DNS — **cannot be IP-pinned** without a proxy. URLs are validated before/after, but connect-time rebinding inside Chrome is NOT prevented. Marked **NOT ACCEPTED** for untrusted input; remains opt-in only. |
| Dataset downloaders | `ml/data/download_data.py` | Dev-only scripts (HuggingFace etc.), not runtime request paths. Plain `requests.get`, unvalidated — acceptable for developer tooling, documented. |
| WHOIS | `domain_module/domain_intelligence.py` | `whois` library does its own socket I/O to whois servers — third-party lib, port-43 text protocol, no HTTP fetch of attacker URLs. Out of scope. |
| MX/DNS lookups | `domain_module/domain_intelligence.py` | `dnspython` resolver queries — DNS protocol, not HTTP egress; no connection to resolved addresses. |

## Transport coverage summary

- `requests` → `PinnedHTTPAdapter` (subclass seam of `HTTPAdapter.send`)
- `httpx` (sync) → `pinned_httpx_transport` (`httpcore.ConnectionPool` +
  custom `SyncBackend.connect_tcp`)
- raw `socket` → `_resolve_host` + literal-IP `create_connection`
- `aiohttp` → **no usages found** in backend runtime code
- async `httpx` → **no usages found** (all httpx call sites are sync)
