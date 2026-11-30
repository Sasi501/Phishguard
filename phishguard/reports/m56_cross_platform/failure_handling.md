# M56 — Failure Handling & Reliability Policies

## Timeout policies (audited, all clients)

| Client | Connect | Read/Call | Notes |
|---|---|---|---|
| Web | browser default | browser default | AbortController in `useAnalysis` |
| Extension | — | `REQUEST_TIMEOUT_MS=45000` scan, `HEALTH_TIMEOUT_MS=10000`, `fetchWithTimeout` composes caller abort | campaign match failure → `null`, never blocks scan |
| Android | 15 s | read 180 s, write 30 s, call 200 s | sized for Phase II scans |

## Retry policies

| Client | Mechanism | Safety |
|---|---|---|
| Android | OkHttp `retryOnConnectionFailure(true)` | Retries **only** when connection fails before bytes sent — POSTs cannot be duplicated in transport |
| Extension | none (single attempt + timeout) | user-initiated report can be re-clicked; `client_request_id` now dedupes server-side |
| Web | none per request | SOC panel submissions carry `client_request_id` already |
| Backend | n/a | idempotency keys + `duplicate` flags on investigations/incidents |

## Unavailable-service states (standardized)

| Condition | Web | Extension | Android |
|---|---|---|---|
| Backend down | `soc-error` / ErrorBanner | "Network error. Is the server running?" | `ApiErrorKind.NETWORK` friendly message |
| Timeout | AbortError → network-error path | timeout error surfaced | `ApiErrorKind.TIMEOUT` |
| HTTP error | `detail` from body | `body.detail` shown | `HttpException` → per-code friendly text (400/404/422/503) |
| 401/expired | per-panel login gate | token purge + re-login overlay | HTTP error kind (no auto-clear — gap) |
| Partial analysis | `analysis_status=partial` surfaced | state badge | `unavailableExplanation()` — "partial — treat with caution" |
| Engine unavailable | `engines.*.ready=false` in health | health check display | health endpoint fields |

## Error contract

- All API errors: `{"detail": "<human-readable>"}` — every client
  parses `detail` first, falls back to status-code text.
- `413` file-too-large, `400` bad input, `401` auth, `404` unknown id,
  `422` parse — consistent across endpoints.

## Duplicate-submission prevention (M56 hardened)

- `client_request_id` on `/api/investigations/` → unique
  `(org_id, creator, client_request_id)`; returns `duplicate: true`
  with the original record.
- `link_incident` uses `client_request_id=f"inv-{investigation_id}"` →
  incident creation idempotent.
- Scan auto-investigations (`record_investigation=1`) have no client
  key — acceptable: each scan is a distinct user action; transport
  retry cannot duplicate (bytes-sent rule).

## Remaining gaps (documented, not hidden)

- No client-side circuit breaker — repeated failures hit backend
  each attempt (backend rate limiting exists: `_RATE_LIMIT_STORE`).
- Android lacks token-expiry UX (see auth_consistency.md).
- Extension has no retry-with-backoff; transient failures require
  manual re-scan.
- Web panels don't share a single token store — each manages its own
  (consistent UX, slight duplication).
