// M24 — fetchWithTimeout tests: controlled delayed backend responses.
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { fetchWithTimeout } from '../src/http.js';

function withServer(handler, fn) {
  return new Promise((resolve, reject) => {
    const server = http.createServer(handler);
    server.listen(0, '127.0.0.1', async () => {
      const port = server.address().port;
      try {
        await fn(`http://127.0.0.1:${port}`);
        server.close();
        resolve();
      } catch (e) {
        server.close();
        reject(e);
      }
    });
  });
}

test('fast response resolves normally', async () => {
  await withServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end('{"ok":true}');
  }, async (base) => {
    const res = await fetchWithTimeout(`${base}/api/health/`, {}, 2000);
    assert.equal(res.status, 200);
    assert.deepEqual(await res.json(), { ok: true });
  });
});

test('delayed response times out with REQUEST_TIMEOUT', async () => {
  await withServer((req, res) => {
    setTimeout(() => { res.writeHead(200); res.end('late'); }, 5000);
  }, async (base) => {
    const start = Date.now();
    await assert.rejects(
      fetchWithTimeout(`${base}/slow`, {}, 150),
      (err) => err.code === 'REQUEST_TIMEOUT',
    );
    const elapsed = Date.now() - start;
    assert.ok(elapsed < 2000, `timeout took ${elapsed}ms — did not abort promptly`);
  });
});

test('caller abort propagates and is not mislabeled as timeout', async () => {
  await withServer((req, res) => {
    setTimeout(() => { res.writeHead(200); res.end('late'); }, 5000);
  }, async (base) => {
    const caller = new AbortController();
    setTimeout(() => caller.abort(), 100);
    await assert.rejects(
      fetchWithTimeout(`${base}/slow`, { signal: caller.signal }, 10000),
      (err) => err.code !== 'REQUEST_TIMEOUT',
    );
  });
});

test('connection refused surfaces original error', async () => {
  // Port 1 is reserved — connection refused immediately.
  await assert.rejects(
    fetchWithTimeout('http://127.0.0.1:1/nope', {}, 1000),
  );
});
