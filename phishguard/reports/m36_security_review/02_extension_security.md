# PC-ONLY AUDIT 2 — Chrome Extension Security Verification

Read-only audit of the M36 `authStore.js` credential hardening. No code modified; no confirmed defect requiring a fix.

## Environment & commands

- Files inspected: `extension/src/{authStore,background,popup,content,config,http,feature_extractor}.js`, `manifest.json`, `tests/*.mjs`, backend token issuer (`backend/main.py:76-95,199-211`)
- Tests: `cd extension && npm test` → **23/23 pass** (7.5 s); `node --check` on all 7 src files → clean
- Backend token format confirmed: `base64url(payload_json).base64url(hmac_sha256)` — **payload is segment [0]**, so `isTokenExpired`'s `split('.')[0]` is correct for this scheme (it is NOT a 3-part JWT).

## Token data-flow diagram

```
LOGIN (popup context, trusted)
  popup.js handleAuth → POST {apiBase}/login|register/ {username,password}
    → setToken(data.token)
        → chrome.storage.session.set({pg_token})   [primary]
        → chrome.storage.local.remove(pg_token)    [purge legacy]
        → fallback: storage.local ONLY if session API throws

TOKEN USE (background service worker + popup)
  background authHeaders() → getValidToken()
    → checks session first, then local; purges expired/malformed
    → Authorization: Bearer <token> on /api/scan/ + /api/phase2/campaign/match/
  popup report → getValidToken() → Bearer on POST /api/investigations/
  public paths (health, scan) send no token when absent → still work

LOGOUT / EXPIRY
  logout button → clearToken() → removes pg_token from BOTH areas
  report 401 → clearToken() → "Session expired — sign in again."
  getValidToken() → expired/malformed token purged on next read (both areas)
  popup init → migrateLegacyToken(): valid local token → session, local deleted
              (expired local token deleted without migrating)
```

## Trust boundaries

| Boundary | Enforcement |
|---|---|
| Page JS → extension | Content script runs in isolated world; page cannot reach `chrome.storage.session` (TRUSTED_CONTEXTS default), cannot call `chrome.runtime.sendMessage` (no `externally_connectable` in manifest) |
| Content script → credentials | `content.js` imports nothing, reads no storage, handles only `PHISHING_ALERT` render messages — **cannot access the token by any path** |
| Extension contexts → backend | Token attached only as `Authorization: Bearer`; backend validates HMAC signature + `exp` server-side (`require_analyst` → 401) |
| storage.local → content scripts | Still readable by content scripts — which is why the token was moved out; remaining local data (`tab_N` scan results, `pg_backend_url`) is non-credential |

## Message-passing threat analysis

- `background.js` `runtime.onMessage` accepts `PHISHGUARD_SCAN_ACTIVE_TAB` with **no `sender` validation**. Reachable only from extension contexts (popup, content script, extension pages) — web pages cannot send runtime messages without `externally_connectable`, which is absent. Worst case: an extension context triggers a scan of the active tab and learns its URL — data the first-party content script already legitimately processes. **Low.**
- `content.js` `runtime.onMessage` handles only `PHISHING_ALERT`; payload fields are HTML-escaped via `escapeHTML` before DOM insertion — no XSS path from backend strings. The `window.confirm` override is page-visible by design.
- No `window.postMessage`/`document.message` listeners anywhere — no webpage-message abuse surface.

## Required checks — results

| Check | Verdict | Evidence |
|---|---|---|
| Login→store→request→logout lifecycle traced | PASS | flow above; all paths verified in code |
| Migration incl. malformed/expired tokens | PASS | `migrateLegacyToken` drops expired without migrating; `getValidToken` purges expired/malformed from both areas; 4 dedicated tests |
| Content scripts cannot access credentials | PASS | no storage import/access in content.js; session area is trusted-contexts-only |
| Message listeners sender validation | PARTIAL→acceptable | no sender check, but unreachable from web pages (no externally_connectable); impact limited to triggering a scan — Low |
| Only intended contexts do privileged ops | PASS | authStore imported only by popup.js + background.js |
| Logout / 401 / 403 clearing | PASS (note) | logout + 401 clear both areas. **403 is not cleared** on the report path — but backend analyst endpoints return 401 for bad tokens; 403 is admin-key-only, which the extension never calls. authStore docstring slightly overclaims ("401/403") — cosmetic |
| Token leaks via logs/errors/UI | PASS | `console.*` statements log risk levels and error messages only; report errors use `e.message`/`body.detail` — headers never serialized; token never rendered |
| Token expiry handling | PASS | client-side `exp` decode is UX-only (unsigned parse); backend HMAC+exp is authoritative — correct trust split |
| After extension reload | PASS | session storage survives SW restart (browser-session scoped); token remains valid until browser close or `exp` |
| After full browser restart | PASS | `chrome.storage.session` is memory-backed → cleared; popup shows login overlay; public scanning continues unauthenticated |
| Public scanning without token | PASS | `authHeaders()` returns `{}` when no token; health/scan are public endpoints |
| Authenticated reporting attaches Bearer | PASS | `Authorization: Bearer ${token}` on `/api/investigations/`; gated on `getValidToken()` non-null |
| Offline ONNX without auth | PASS | `localInfer()` has zero auth/storage dependency; runs on navigation regardless of login |
| MV3 permissions/CSP | PASS | `script-src 'self' 'wasm-unsafe-eval'` (wasm requirement); permissions minimal for function; no remote code in extension_pages |

## Confirmed vulnerabilities

**None.** No defect found requiring a code change.

## Residual risks (documented, not fixed)

1. **`chrome.storage.session` is NOT encrypted at rest** — it is memory-backed and session-scoped (cleared on browser close), but a compromised browser profile or malicious extension with `storage` permission could read it during the session. Exposure window is reduced vs. `storage.local`, not eliminated. This is an MV3 platform limitation — no encrypted-storage API exists.
2. **Lazy migration window** — `migrateLegacyToken` runs only on popup init. If a pre-M36 token sits in `storage.local` and the user never opens the popup, it remains content-script-readable (though still functional via `getValidToken`'s local fallback). Shrinks to zero on first popup open; not a regression.
3. **Fallback path** — if `chrome.storage.session` API is unavailable (very old Chrome), `setToken` degrades to `storage.local` = pre-M36 exposure. Acceptable documented trade-off.
4. **`web_accessible_resources` exposes model files to `<all_urls>`** — likely unnecessary (service worker doesn't need WAR for own resources); content is non-sensitive (public model artifact). Hygiene note only.
5. **Content script injects Google Fonts `@import`** — a remote request to fonts.googleapis.com fires only when the phishing overlay renders. Not executable code; minor privacy surface on already-flagged pages.
6. **`host_permissions: <all_urls>` + `content_scripts` on `<all_urls>`** — broad but functionally required for URL scanning; standard for this extension class.

## Per-check verdicts

| Area | Verdict |
|---|---|
| Credential exposure reduction (session vs local) | **PASS** — real reduction, honestly scoped |
| Content-script isolation | **PASS** |
| Message-passing abuse resistance | **PASS** (low residual: no sender check, unreachable from web) |
| Logout/401/403 hygiene | **PASS** (403 cosmetic gap, unreachable in practice) |
| Token leak surface | **PASS** |
| Offline/public functionality preserved | **PASS** |
| MV3 compliance | **PASS** |
| Tests | **PASS** — 23/23 |
| Encryption claim | **N/A** — correctly NOT claimed; session ≠ encrypted |

## Bottom line

The M36 migration is genuine and correctly implemented: the token moved from persistent content-script-readable `storage.local` to memory-backed session storage with migration, expiry purging, dual-area clearing, and no logging. All 23 tests pass. Residuals are platform limits (no encrypted storage in MV3) and minor hygiene items — none are defects.
