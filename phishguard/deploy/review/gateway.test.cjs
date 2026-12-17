// F06 regression tests — gateway client-IP trust and rate-limit integrity.
// Run: node --test gateway.test.cjs
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { clientIp, rateLimited, rateBuckets } = require('./gateway.cjs');

function req(headers = {}, remote = '127.0.0.1') {
  return { headers, socket: { remoteAddress: remote } };
}

test('clientIp ignores spoofed X-Forwarded-For entirely', () => {
  const r = req({ 'x-forwarded-for': '6.6.6.6, 7.7.7.7' }, '10.0.0.5');
  assert.equal(clientIp(r), '10.0.0.5');
});

test('clientIp prefers valid CF-Connecting-IP', () => {
  const r = req({ 'cf-connecting-ip': '203.0.113.9', 'x-forwarded-for': '1.1.1.1' });
  assert.equal(clientIp(r), '203.0.113.9');
});

test('clientIp rejects malformed CF-Connecting-IP, falls back to socket', () => {
  const r = req({ 'cf-connecting-ip': 'not-an-ip' }, '192.168.1.20');
  assert.equal(clientIp(r), '192.168.1.20');
});

test('rate limit keys on resolved IP, not header content', () => {
  rateBuckets.clear();
  // Same socket peer, different spoofed XFF → same bucket → limited together.
  const a = req({ 'x-forwarded-for': '10.1.1.1' }, '172.16.0.9');
  const b = req({ 'x-forwarded-for': '10.2.2.2' }, '172.16.0.9');
  assert.equal(clientIp(a), clientIp(b));
  let limited = 0;
  for (let i = 0; i < 10; i++) {
    if (rateLimited(clientIp(a), 3) || rateLimited(clientIp(b), 3)) limited++;
  }
  assert.ok(limited >= 2, 'rotating XFF must not reset the bucket');
});
