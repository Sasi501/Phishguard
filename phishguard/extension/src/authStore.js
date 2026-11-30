// PhishGuard — Analyst token lifecycle (M36 credential hardening).
//
// Design
// ------
// The analyst Bearer token is stored in `chrome.storage.session`:
//   * memory-backed — never written to disk, cleared when the browser
//     session ends;
//   * NOT exposed to content scripts — the session area defaults to
//     TRUSTED_CONTEXTS access, so untrusted page contexts cannot read it
//     (unlike storage.local, which content scripts CAN read);
//   * not synced to other devices.
//
// Fallback: if `chrome.storage.session` is unavailable (very old Chrome),
// the token degrades to `chrome.storage.local` — same exposure as before,
// never worse. A legacy `pg_token` in storage.local is migrated forward
// once and removed.
//
// Rules enforced here:
//   * tokens are never logged;
//   * expired/malformed tokens are treated as absent and purged;
//   * logout/401/403 clears BOTH storage areas;
//   * only extension contexts (popup, background) ever call this module —
//     content.js does not import it and cannot reach storage.session.

const TOKEN_KEY = 'pg_token';

function defaultStore() {
  return typeof chrome !== 'undefined' ? chrome.storage : null;
}

/** Decode the JWT payload `exp` claim without verifying the signature —
 *  expiry UX only; the backend is the authoritative validator. */
export function isTokenExpired(token) {
  try {
    const payloadB64 = String(token).split('.')[0];
    const payload = JSON.parse(
      atob(payloadB64.replace(/-/g, '+').replace(/_/g, '/')));
    return typeof payload.exp !== 'number' || payload.exp * 1000 <= Date.now();
  } catch {
    return true; // malformed token -> treat as invalid
  }
}

async function read(area, key) {
  const res = await area.get(key);
  return res?.[key];
}

/**
 * Return a valid, unexpired token or null. Purges expired tokens from
 * every storage area. Safe to call from popup/background only.
 */
export async function getValidToken(store = defaultStore()) {
  if (!store) return null;
  const areas = [store.session, store.local].filter(Boolean);
  for (const area of areas) {
    try {
      const token = await read(area, TOKEN_KEY);
      if (token && !isTokenExpired(token)) return token;
      if (token) await area.remove(TOKEN_KEY); // expired — purge
    } catch {
      // area unavailable — try the next one
    }
  }
  return null;
}

/**
 * Persist a fresh token. Prefers session storage; falls back to local when
 * session storage is unavailable. Always removes any stale local copy so a
 * migrated/legacy token cannot linger in the content-script-readable area.
 */
export async function setToken(token, store = defaultStore()) {
  if (!store || !token) return;
  if (store.session) {
    try {
      await store.session.set({ [TOKEN_KEY]: token });
      if (store.local) await store.local.remove(TOKEN_KEY);
      return;
    } catch {
      // fall through to local
    }
  }
  if (store.local) await store.local.set({ [TOKEN_KEY]: token });
}

/** Clear the token from every storage area (logout / 401 / 403). */
export async function clearToken(store = defaultStore()) {
  if (!store) return;
  for (const area of [store.session, store.local]) {
    if (!area) continue;
    try { await area.remove(TOKEN_KEY); } catch { /* best effort */ }
  }
}

/**
 * One-time migration: if a legacy token exists only in storage.local,
 * move it into session storage and delete the local copy. Returns true
 * when a migration happened. Called once at startup.
 */
export async function migrateLegacyToken(store = defaultStore()) {
  if (!store?.session || !store.local) return false;
  try {
    const legacy = await read(store.local, TOKEN_KEY);
    if (!legacy) return false;
    if (!isTokenExpired(legacy)) {
      await store.session.set({ [TOKEN_KEY]: legacy });
    }
    await store.local.remove(TOKEN_KEY); // remove regardless — expired or moved
    return true;
  } catch {
    return false;
  }
}
