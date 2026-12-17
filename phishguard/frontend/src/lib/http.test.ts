// F09 — fetch guard unit tests (run under `node --test`, no DOM required;
// window/fetch are stubbed).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { installFetchGuard, isTimeoutError, SESSION_EXPIRED_EVENT } from './http.ts'

function stubWindow(fetchImpl) {
  const events = []
  const win = {
    fetch: fetchImpl,
    dispatchEvent: (e) => { events.push(e); return true },
    addEventListener() {},
    removeEventListener() {},
  }
  globalThis.window = win
  return { win, events }
}

test('requests without a signal get a default timeout', async () => {
  // Never-settling fetch that still honours abort, like a hung connection.
  stubWindow((_url, init) => new Promise((_resolve, reject) => {
    init.signal.addEventListener('abort', () => {
      reject(new DOMException('Aborted', 'AbortError'))
    })
  }))
  installFetchGuard(30)
  await assert.rejects(
    window.fetch('/api/slow'),
    (e) => isTimeoutError(e),
  )
})

test('caller-provided signal is composed, not replaced', async () => {
  let seenSignal
  stubWindow((_url, init) => {
    seenSignal = init.signal
    return Promise.resolve(new Response('{}', { status: 200 }))
  })
  // Fresh guard per test isn't possible (install is idempotent per window),
  // so use a new stub window object — Symbol flag is per-window.
  installFetchGuard(5_000)
  const caller = new AbortController()
  await window.fetch('/api/ok', { signal: caller.signal })
  assert.ok(seenSignal instanceof AbortSignal)
  assert.notEqual(seenSignal, caller.signal)
})

test('401 responses broadcast session-expired; login is excluded', async () => {
  stubWindow(() => Promise.resolve(new Response('{}', { status: 401 })))
  installFetchGuard(5_000)
  // dispatchEvent was stubbed on the window created above; re-stub to capture.
  const captured = []
  window.dispatchEvent = (e) => { captured.push(e); return true }
  await window.fetch('/api/soc/incidents/')
  await window.fetch('/api/login/', { method: 'POST' })
  assert.equal(captured.length, 1)
  assert.equal(captured[0].type, SESSION_EXPIRED_EVENT)
})

test('non-401 responses do not broadcast', async () => {
  stubWindow(() => Promise.resolve(new Response('{}', { status: 200 })))
  installFetchGuard(5_000)
  const captured = []
  window.dispatchEvent = (e) => { captured.push(e); return true }
  await window.fetch('/api/health/')
  assert.equal(captured.length, 0)
})
