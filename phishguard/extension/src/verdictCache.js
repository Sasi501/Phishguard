// F16 — bounded freshness policy for same-URL verdict caching.
//
// The F04 cache skips a duplicate backend scan when a tab reloads the same
// URL with a definitive prior verdict. Without a TTL a stale "safe" verdict
// could persist for the whole tab lifetime even after the site changes or
// threat intelligence is updated. Verdicts older than VERDICT_TTL_MS are
// treated as stale and re-scanned; manual force-rescan is unaffected.
//
// Pure module — no chrome.* APIs — so node --test can exercise it.

export const VERDICT_TTL_MS = 15 * 60 * 1000; // 15 minutes

export const DEFINITIVE_STATES = new Set(['safe', 'suspicious', 'phishing']);

/**
 * @param {object|null|undefined} prev  stored tab state (may lack scanned_at)
 * @param {string} url                 URL being navigated to
 * @param {number} [now]               epoch ms (injectable for tests)
 * @returns {boolean} true when the stored verdict may suppress a rescan
 */
export function isFreshVerdict(prev, url, now = Date.now()) {
  if (!prev || prev.url !== url) return false;
  if (!DEFINITIVE_STATES.has(prev.state)) return false;
  // Records written before F16 have no scanned_at — treat as stale.
  if (typeof prev.scanned_at !== 'number') return false;
  const age = now - prev.scanned_at;
  // Clock moved backwards or timestamp in the future → rescan (safe side).
  if (age < 0) return false;
  return age < VERDICT_TTL_MS;
}
