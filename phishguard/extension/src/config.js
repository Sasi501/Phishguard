// Backend endpoint configuration.
//
// The default targets the local development server. A deployment may override
// it via chrome.storage.local key "pg_backend_url" (e.g. set by an options
// page or enterprise policy). Validation rules:
//   - http:// is permitted ONLY for localhost/loopback backends (development).
//   - Any remote backend MUST use https:// — plaintext remote endpoints are
//     rejected and the safe default is used instead.

export const DEFAULT_BACKEND_URL = 'http://127.0.0.1:8000';
export const BACKEND_URL_STORAGE_KEY = 'pg_backend_url';

export const REQUEST_TIMEOUT_MS = 45000;
export const HEALTH_TIMEOUT_MS = 10000;

const LOCAL_HOSTNAMES = new Set(['127.0.0.1', 'localhost', '[::1]', '::1']);

export function isLocalBackendUrl(url) {
  try {
    const host = new URL(url).hostname.toLowerCase();
    return LOCAL_HOSTNAMES.has(host) || host.endsWith('.localhost');
  } catch {
    return false;
  }
}

// ─── Development-only URL exemptions ──────────────────────────────────────
// The local PhishGuard dashboard origin is exempt from phishing blocking ONLY
// when the configured backend is itself a loopback development server.
// Matching is by exact parsed origin (scheme + host + port) — never substring.
// When the backend is remote/https (production), no origin is exempt.
export const DEV_EXEMPT_ORIGINS = new Set([
  'http://localhost:5173',
  'http://127.0.0.1:5173',
  'http://[::1]:5173',
]);

export function isDevExemptUrl(url, backendBaseUrl) {
  if (!isLocalBackendUrl(backendBaseUrl)) return false;
  try {
    return DEV_EXEMPT_ORIGINS.has(new URL(url).origin);
  } catch {
    return false;
  }
}

/**
 * Normalize and validate a backend base URL.
 * @returns {string} normalized URL (no trailing slash)
 * @throws {Error} when the URL is malformed or insecure for its scope
 */
export function validateBackendUrl(raw) {
  const value = String(raw || '').trim().replace(/\/+$/, '');
  if (!value) throw new Error('Backend URL is empty.');
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error('Backend URL is not a valid URL.');
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error('Backend URL must use http:// or https://.');
  }
  if (parsed.protocol === 'http:' && !isLocalBackendUrl(value)) {
    throw new Error('Remote backend endpoints must use https://.');
  }
  if (parsed.username || parsed.password) {
    throw new Error('Backend URL must not contain credentials.');
  }
  return value;
}

/**
 * Resolve the effective backend configuration.
 * Reads the optional storage override, validates it, and falls back to the
 * local development default when absent or invalid.
 */
export async function resolveBackendConfig() {
  let baseUrl = DEFAULT_BACKEND_URL;
  try {
    const stored = await chrome.storage.local.get(BACKEND_URL_STORAGE_KEY);
    const override = stored?.[BACKEND_URL_STORAGE_KEY];
    if (override) baseUrl = validateBackendUrl(override);
  } catch {
    baseUrl = DEFAULT_BACKEND_URL;
  }
  const apiBaseUrl = `${baseUrl}/api`;
  return {
    baseUrl,
    apiBaseUrl,
    healthUrl: `${apiBaseUrl}/health/`,
    scanUrl: `${apiBaseUrl}/scan/`,
    campaignMatchUrl: `${apiBaseUrl}/phase2/campaign/match/`,
    loginUrl: `${apiBaseUrl}/login/`,
    registerUrl: `${apiBaseUrl}/register/`,
  };
}
