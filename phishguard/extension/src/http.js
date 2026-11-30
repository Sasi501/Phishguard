// Shared fetch helper with timeout + caller-abort composition.
// Kept dependency-free so it can be unit-tested under Node.

/**
 * fetch() with a hard timeout that also honours an external AbortSignal.
 *
 * @param {string} url
 * @param {object} options  fetch options (may include `signal`)
 * @param {number} timeoutMs
 * @returns {Promise<Response>}
 * @throws {Error} with `code === "REQUEST_TIMEOUT"` on timeout
 */
export async function fetchWithTimeout(url, options = {}, timeoutMs) {
  const controller = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);
  const callerSignal = options.signal;
  const abortFromCaller = () => controller.abort();
  callerSignal?.addEventListener("abort", abortFromCaller, { once: true });

  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } catch (error) {
    if (timedOut) {
      const timeoutError = new Error(`Request timed out after ${timeoutMs} ms.`);
      timeoutError.code = "REQUEST_TIMEOUT";
      throw timeoutError;
    }
    throw error;
  } finally {
    clearTimeout(timer);
    callerSignal?.removeEventListener("abort", abortFromCaller);
  }
}
