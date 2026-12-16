# M73 Chrome Extension Acceptance — REAL BROWSER EVIDENCE

## Environment note (important)
Branded **Google Chrome 158 refuses `--load-extension`** ("not allowed in Google Chrome, ignoring" — verified in chrome_debug.log). Extension E2E was therefore run in **Playwright Chromium 159** (freshly installed) with `--load-extension` — a real Chromium browser, not a mock.

## Verified live
- **Manifest V3 loads cleanly**: SW `src/background.js` registered (`chrome-extension://gbpdncnhifmpmillkbijhpiadbogikdm/`), `chrome.runtime`/`chrome.tabs` present.
- **Popup renders** (`extension_popup.png`): auth gate (Authenticate / Initialize Account), verdict state machine (SAFE/SUSPICIOUS/THREAT/ANALYSIS UNAVAILABLE/SERVER OFFLINE), RETRY ANALYSIS, REPORT TO SOC, SIGN OUT, backend status indicator.
- **Real scan E2E**: navigated to `https://example.com` → content script + `webNavigation` triggered background `scanURL` → `POST /api/scan/` → **stored per-tab result** (`tab_<id>` in `chrome.storage.local`) with `analysis_status:"complete"`, `backend_status:"online"`, and real `engine_signals` array (url_ml 0.03, domain_intelligence, threat_intelligence NO MATCH, nlp/vision correctly `unavailable` with reasons).
- **Message contract**: `PHISHGUARD_SCAN_ACTIVE_TAB` → `{ok:true, tabId, url}` verified; popup→background→backend chain works.
- **Config safety**: `config.js` enforces https for remote backends, localhost-only http — good privacy posture; permissions minimal (`tabs, activeTab, storage, webNavigation` + `<all_urls>` host perms — broad but required for scan-any-page product).
- Popup correctly rejected scanning its own `chrome-extension://` page ("Only HTTP and HTTPS pages can be analyzed") — URL-scheme validation works.

## Unit tests
`npm test`: **23/23 pass** (authStore, config URL validation, http timeout/abort semantics).

## Not covered
- Popup auth login flow with real credentials (gate rendered; credential entry not driven).
- ONNX on-device pre-screen inference (model files present; not exercised).
- Badge/icon updates on tabs (code present; visual not asserted).
