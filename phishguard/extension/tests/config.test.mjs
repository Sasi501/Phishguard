// M24 — extension configuration validation tests (node:test, no browser).
import test from 'node:test';
import assert from 'node:assert/strict';

// chrome.storage mock — must exist before config.js is imported.
const store = {};
globalThis.chrome = {
  storage: {
    local: {
      get: async (key) => {
        if (typeof key === 'string') return { [key]: store[key] };
        if (Array.isArray(key)) {
          const out = {};
          for (const k of key) if (k in store) out[k] = store[k];
          return out;
        }
        return { ...store };
      },
      set: async (obj) => Object.assign(store, obj),
      remove: async (key) => { delete store[key]; },
    },
  },
};

const {
  DEFAULT_BACKEND_URL,
  BACKEND_URL_STORAGE_KEY,
  DEV_EXEMPT_ORIGINS,
  validateBackendUrl,
  isLocalBackendUrl,
  isDevExemptUrl,
  resolveBackendConfig,
} = await import('../src/config.js');

test('default backend is local http loopback', () => {
  assert.equal(DEFAULT_BACKEND_URL, 'http://127.0.0.1:8000');
  assert.equal(isLocalBackendUrl(DEFAULT_BACKEND_URL), true);
});

test('remote https backend accepted', () => {
  assert.equal(validateBackendUrl('https://phishguard.example.com'),
    'https://phishguard.example.com');
  assert.equal(validateBackendUrl('https://phishguard.example.com:8443/'),
    'https://phishguard.example.com:8443');
});

test('remote http backend rejected (production must be TLS)', () => {
  assert.throws(() => validateBackendUrl('http://phishguard.example.com'), /https/);
  assert.throws(() => validateBackendUrl('http://192.168.1.10:8000'), /https/);
  assert.throws(() => validateBackendUrl('http://evil.com@127.0.0.1'), /credentials|https/);
});

test('localhost variants allowed over http for development', () => {
  for (const u of ['http://localhost:8000', 'http://127.0.0.1:8000',
                   'http://[::1]:8000', 'http://dev.localhost:9000']) {
    assert.equal(isLocalBackendUrl(u), true, u);
    assert.doesNotThrow(() => validateBackendUrl(u), u);
  }
});

test('credentials in URL rejected', () => {
  assert.throws(() => validateBackendUrl('https://user:pass@host.example.com'));
  assert.throws(() => validateBackendUrl('https://user@host.example.com'));
});

test('malformed and non-http schemes rejected', () => {
  for (const bad of ['', '   ', 'not a url', 'ftp://x.com',
                     'javascript:alert(1)', 'file:///etc/passwd']) {
    assert.throws(() => validateBackendUrl(bad), undefined, bad);
  }
});

test('resolveBackendConfig uses default when no override', async () => {
  delete store[BACKEND_URL_STORAGE_KEY];
  const cfg = await resolveBackendConfig();
  assert.equal(cfg.baseUrl, DEFAULT_BACKEND_URL);
  assert.equal(cfg.apiBaseUrl, 'http://127.0.0.1:8000/api');
  assert.ok(cfg.scanUrl.endsWith('/api/scan/'));
});

test('resolveBackendConfig honours valid override', async () => {
  store[BACKEND_URL_STORAGE_KEY] = 'https://api.example.com/';
  const cfg = await resolveBackendConfig();
  assert.equal(cfg.baseUrl, 'https://api.example.com');
  assert.equal(cfg.healthUrl, 'https://api.example.com/api/health/');
  delete store[BACKEND_URL_STORAGE_KEY];
});

test('resolveBackendConfig falls back on insecure override', async () => {
  store[BACKEND_URL_STORAGE_KEY] = 'http://remote.example.com';
  const cfg = await resolveBackendConfig();
  assert.equal(cfg.baseUrl, DEFAULT_BACKEND_URL);
  delete store[BACKEND_URL_STORAGE_KEY];
});

// ─── Development-only dashboard exemption ─────────────────────────────────

test('dev exemption applies to exact local dashboard origins only', () => {
  const localBackend = 'http://127.0.0.1:8000';
  for (const origin of DEV_EXEMPT_ORIGINS) {
    assert.equal(isDevExemptUrl(`${origin}/`, localBackend), true, origin);
    assert.equal(isDevExemptUrl(`${origin}/dashboard?x=1`, localBackend), true, origin);
  }
});

test('dev exemption never applies to remote/production backends', () => {
  for (const backend of ['https://phishguard.example.com',
                        'https://api.example.com:8443',
                        'http://192.168.1.10:8000']) {
    assert.equal(isDevExemptUrl('http://localhost:5173/', backend), false, backend);
  }
});

test('dev exemption rejects lookalike and unrelated origins', () => {
  const localBackend = 'http://127.0.0.1:8000';
  for (const url of [
    'http://localhost:5173.evil.com/',
    'http://localhost:5174/',
    'http://localhost/',
    'http://127.0.0.1:5173.evil.com/',
    'https://localhost:5173/',
    'http://localhost:5173@evil.com/',
    'http://evil.com/?q=localhost:5173',
    'http://localhost:51730/',
    'not a url',
  ]) {
    assert.equal(isDevExemptUrl(url, localBackend), false, url);
  }
});
