// F09 — global fetch resilience: default timeout for every request that does
// not bring its own deadline, plus a session-expired signal on 401s.
//
// All API calls in this app are request/response JSON (no streaming/SSE), so
// wrapping window.fetch once covers every panel without touching 40+ call
// sites. Callers that pass their own AbortSignal keep control — the timeout
// is composed with it, never replaces it.

export const DEFAULT_FETCH_TIMEOUT_MS = 45_000

/** Dispatched on window when any API call returns 401. */
export const SESSION_EXPIRED_EVENT = 'pg:session-expired'

export function isTimeoutError(error: unknown): boolean {
  return (
    (error instanceof DOMException && error.name === 'TimeoutError') ||
    (error instanceof Error && error.name === 'TimeoutError')
  )
}

function composeSignal(
  callerSignal: AbortSignal | null | undefined,
  timeoutMs: number,
): { signal: AbortSignal; timedOut: () => boolean; cleanup: () => void } {
  const controller = new AbortController()
  let timedOut = false
  const timer = setTimeout(() => {
    timedOut = true
    controller.abort()
  }, timeoutMs)
  const onCallerAbort = () => controller.abort()
  if (callerSignal) {
    if (callerSignal.aborted) controller.abort()
    else callerSignal.addEventListener('abort', onCallerAbort, { once: true })
  }
  return {
    signal: controller.signal,
    timedOut: () => timedOut,
    cleanup: () => {
      clearTimeout(timer)
      callerSignal?.removeEventListener('abort', onCallerAbort)
    },
  }
}

const INSTALLED = Symbol.for('phishguard.fetchTimeoutInstalled')

/**
 * Wrap window.fetch so every call gets a default timeout and 401 responses
 * broadcast SESSION_EXPIRED_EVENT. Idempotent — safe under StrictMode.
 */
export function installFetchGuard(timeoutMs = DEFAULT_FETCH_TIMEOUT_MS): void {
  const w = window as unknown as Record<symbol, boolean> & { fetch: typeof fetch }
  if (w[INSTALLED]) return
  w[INSTALLED] = true

  const original = window.fetch.bind(window)

  window.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
    const { signal, timedOut, cleanup } = composeSignal(init?.signal, timeoutMs)
    try {
      const response = await original(input, { ...init, signal })
      // Session expiry is global: any authenticated endpoint can 401. The
      // login endpoint itself is excluded so a bad-credentials attempt does
      // not masquerade as an expired session.
      if (response.status === 401) {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
        if (!url.includes('/api/login')) {
          window.dispatchEvent(new CustomEvent(SESSION_EXPIRED_EVENT))
        }
      }
      return response
    } catch (error) {
      if (timedOut()) {
        throw new DOMException(
          `Request timed out after ${timeoutMs} ms.`,
          'TimeoutError',
        )
      }
      throw error
    } finally {
      cleanup()
    }
  }
}
