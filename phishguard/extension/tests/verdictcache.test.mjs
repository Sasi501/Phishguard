// F16 — same-URL verdict cache freshness policy.
import test from 'node:test';
import assert from 'node:assert/strict';
import { isFreshVerdict, VERDICT_TTL_MS, DEFINITIVE_STATES } from '../src/verdictCache.js';

const NOW = 1_800_000_000_000;
const URL = 'https://example.com/';
const verdict = (over = {}) => ({
  url: URL, state: 'safe', scanned_at: NOW - 1000, ...over,
});

test('fresh definitive verdict suppresses rescan', () => {
  assert.equal(isFreshVerdict(verdict(), URL, NOW), true);
});

test('all definitive states are cacheable', () => {
  for (const s of ['safe', 'suspicious', 'phishing']) {
    assert.equal(isFreshVerdict(verdict({ state: s }), URL, NOW), true);
  }
});

test('non-definitive states never suppress rescan', () => {
  for (const s of ['loading', 'error', 'offline', 'unavailable', 'unknown']) {
    assert.equal(isFreshVerdict(verdict({ state: s }), URL, NOW), false);
  }
});

test('verdict expires after TTL', () => {
  const stale = verdict({ scanned_at: NOW - VERDICT_TTL_MS - 1 });
  assert.equal(isFreshVerdict(stale, URL, NOW), false);
  const edge = verdict({ scanned_at: NOW - VERDICT_TTL_MS + 1 });
  assert.equal(isFreshVerdict(edge, URL, NOW), true);
});

test('legacy records without scanned_at are treated as stale', () => {
  const legacy = verdict(); delete legacy.scanned_at;
  assert.equal(isFreshVerdict(legacy, URL, NOW), false);
});

test('different URL never matches', () => {
  assert.equal(isFreshVerdict(verdict(), 'https://other.example/', NOW), false);
});

test('missing/garbage prev is safe', () => {
  assert.equal(isFreshVerdict(null, URL, NOW), false);
  assert.equal(isFreshVerdict(undefined, URL, NOW), false);
  assert.equal(isFreshVerdict({}, URL, NOW), false);
});

test('future timestamp (clock skew) forces rescan', () => {
  assert.equal(isFreshVerdict(verdict({ scanned_at: NOW + 60_000 }), URL, NOW), false);
});

test('DEFINITIVE_STATES matches documented verdict set', () => {
  assert.deepEqual([...DEFINITIVE_STATES].sort(), ['phishing', 'safe', 'suspicious']);
});
