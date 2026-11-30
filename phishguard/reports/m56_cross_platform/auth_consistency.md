# M56 — Authentication Consistency

## Token model (backend, single source of truth)

- `POST /api/login/` & `/api/register/` issue a **signed** token:
  `base64url(payload).base64url(hmac)` where payload =
  `{sub, iat, exp}` and `exp = iat + 3600` (**1 hour TTL**).
- `_validate_auth_token` verifies signature + expiry server-side on
  every protected request. Clients never decide validity — they only
  decide *when to prompt re-login*.

## Per-client behaviour — audited

| Client | Storage | Expiry handling | 401 handling |
|---|---|---|---|
| Web | in-memory React state per panel (token in component state) | panels show login gate; fetch 401 → `setToken(null)` → gate | per-panel re-login prompt |
| Chrome ext | `chrome.storage.session` (memory-only, M36); fallback `storage.local` w/ migration | `isTokenExpired()` decodes `exp` client-side (UX only); expired/malformed purged from **all** areas | investigation submit 401 → `clearToken()` + "Session expired" |
| Android | `SettingsStore` (encrypted prefs) `analyst_token` | **none client-side** — relies on server 401 | `HttpException 401` → `ApiErrorKind.HTTP` friendly message; no auto-clear (documented gap) |

## Verified properties (tests)

- 401 responses carry `{"detail": ...}` — the shape all three clients
  parse (`test_error_shape_auth_required`).
- Tenant context is **always server-derived**: `org_id` comes from org
  membership resolution (`_ent_actor`/`_actor_ctx`), never from client
  input — `client_request_id` dedup is per `(org_id, creator, key)`;
  cross-tenant reuse of the same key does NOT dedupe
  (`test_dedup_is_tenant_scoped`).
- `client` field is telemetry, not authz — unknown values collapse to
  `"unknown"` (`test_all_declared_clients_accepted`).

## Findings & fixes applied

1. **Extension investigation submit URL bug (fixed)**: popup posted to
   `${apiBaseUrl}/api/investigations/` where `apiBaseUrl` already ends
   `/api` → `/api/api/investigations/` = guaranteed 404. Now
   `/api/investigations/`.
2. **Missing idempotency keys (fixed)**: extension and Android
   investigation submissions now send `client_request_id`
   (UUID per submission) — matching the web SOC panel and enabling the
   existing backend dedup.
3. **Android has no client-side expiry check** — acceptable (server is
   authoritative) but a UX gap: expired token yields a generic HTTP
   error rather than a re-login prompt. Documented as residual risk;
   fix requires an auth-interceptor + token-refresh flow (out of scope).

## Token expiry summary

| Surface | TTL | Refresh |
|---|---|---|
| Backend token | 3600 s | re-login only (no refresh token) |
| Extension | mirrors backend `exp` | re-login via popup |
| Android | mirrors backend `exp` | re-enter in Settings |
| Web | mirrors backend `exp` | re-login per panel |
