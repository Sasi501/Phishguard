// M36 — authStore credential-protection tests.
// Uses an in-memory fake of chrome.storage.{session,local}.

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  getValidToken,
  setToken,
  clearToken,
  migrateLegacyToken,
  isTokenExpired,
} from '../src/authStore.js';

function makeArea(fail = false) {
  const data = new Map();
  return {
    _data: data,
    async get(key) { if (fail) throw new Error('unavailable'); return { [key]: data.get(key) }; },
    async set(obj) { if (fail) throw new Error('unavailable'); for (const [k, v] of Object.entries(obj)) data.set(k, v); },
    async remove(key) { data.delete(key); },
  };
}

function makeStore({ sessionFail = false } = {}) {
  return { session: makeArea(sessionFail), local: makeArea() };
}

function jwt(expSeconds) {
  const payload = Buffer.from(JSON.stringify({ sub: 'u', exp: expSeconds }))
    .toString('base64url');
  return `${payload}.fakesig`;
}

const FUTURE = Math.floor(Date.now() / 1000) + 3600;
const PAST = Math.floor(Date.now() / 1000) - 10;

test('setToken stores in session and purges legacy local copy', async () => {
  const s = makeStore();
  s.local._data.set('pg_token', 'old');
  await setToken(jwt(FUTURE), s);
  assert.equal(s.session._data.get('pg_token'), jwt(FUTURE));
  assert.equal(s.local._data.has('pg_token'), false);
});

test('setToken falls back to local when session storage unavailable', async () => {
  const s = makeStore({ sessionFail: true });
  await setToken(jwt(FUTURE), s);
  assert.equal(s.local._data.get('pg_token'), jwt(FUTURE));
});

test('getValidToken returns unexpired token', async () => {
  const s = makeStore();
  await setToken(jwt(FUTURE), s);
  assert.equal(await getValidToken(s), jwt(FUTURE));
});

test('getValidToken rejects and purges expired token', async () => {
  const s = makeStore();
  s.session._data.set('pg_token', jwt(PAST));
  assert.equal(await getValidToken(s), null);
  assert.equal(s.session._data.has('pg_token'), false);
});

test('getValidToken rejects malformed token', async () => {
  const s = makeStore();
  s.session._data.set('pg_token', 'not-a-jwt');
  assert.equal(await getValidToken(s), null);
});

test('clearToken removes token from both areas', async () => {
  const s = makeStore();
  s.session._data.set('pg_token', jwt(FUTURE));
  s.local._data.set('pg_token', jwt(FUTURE));
  await clearToken(s);
  assert.equal(s.session._data.has('pg_token'), false);
  assert.equal(s.local._data.has('pg_token'), false);
});

test('migrateLegacyToken moves valid local token to session and deletes local', async () => {
  const s = makeStore();
  s.local._data.set('pg_token', jwt(FUTURE));
  assert.equal(await migrateLegacyToken(s), true);
  assert.equal(s.session._data.get('pg_token'), jwt(FUTURE));
  assert.equal(s.local._data.has('pg_token'), false);
});

test('migrateLegacyToken drops expired legacy token without migrating', async () => {
  const s = makeStore();
  s.local._data.set('pg_token', jwt(PAST));
  assert.equal(await migrateLegacyToken(s), true);
  assert.equal(s.session._data.has('pg_token'), false);
  assert.equal(s.local._data.has('pg_token'), false);
});

test('migrateLegacyToken is a no-op when no legacy token exists', async () => {
  const s = makeStore();
  assert.equal(await migrateLegacyToken(s), false);
});

test('isTokenExpired handles missing exp claim as expired', () => {
  const noExp = Buffer.from(JSON.stringify({ sub: 'u' })).toString('base64url');
  assert.equal(isTokenExpired(`${noExp}.sig`), true);
  assert.equal(isTokenExpired('garbage'), true);
});
