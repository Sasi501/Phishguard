# M36 — Residual Risks

Carried forward and newly identified after remediation. None of these are claimed fixed.

## High

1. **Android never compile-verified.** No Gradle wrapper/binary on the build machine. M34 Kotlin code (investigations, document screen, DB v2 migration) is reviewed for contract correctness but has never been compiled. A compile error would block release. **Action: build on a machine with Android SDK before any release.**
2. **MongoDB production path untested.** All evidence since M24 is the in-memory `phase2_store` backend. pymongo 4.20.2 was upgraded but no live Mongo integration test exists. Tenant-scoped queries (M33) verified only against memory backend.

## Medium

3. **SIEM connectors Sentinel/Splunk `tested:false`.** Only `GenericHttpConnector` exercised (against mock). Presets exist but no live tenant validation.
4. **Extension token storage is session-scoped but unencrypted.** `chrome.storage.session` clears on browser close, but MV3 offers no encrypted-storage API — a malicious extension with `storage` permission or a compromised browser profile could still read it during the session. Residual exposure is reduced, not eliminated.
5. **No temporal validation on real phishing data.** Dataset lacks timestamps; NLP classifier effectively unbenchmarked (M35 finding, unchanged).
6. **"Email OCR" remains metadata-only for attachments.** Direct document/image OCR works; email attachment *content* analysis is deliberately out of scope — acceptance criterion remains PARTIAL.
7. **Vendored ONNX binaries lack checksum pinning.** `ort-wasm-simd-threaded.wasm` (11 MB) and `ort.min.js` are trusted via the v1.19.2 version stamp, not a pinned upstream hash. Supply-chain integrity would improve with a recorded SHA-256 + upstream verification step.

## Low

8. **`backend/venv` (Linux-style venv) diverges from `venv_win`.** Two venvs exist; `venv_win` is canonical for tests on this machine. `backend/venv` still contains the old Django stack and vulnerable packages — it is stale and should not be used; recommend deleting or regenerating to avoid confusion.
9. **Webhook retries are manual/on-demand** (`redeliver`); no background scheduler. Documented M33 limitation, unchanged.
10. **Single-membership tenant model** (M33 limitation, unchanged).

## Dependency audit residual

`pip-audit` reports **0 vulnerabilities** on venv_win post-remediation. Any *new* advisories published after 2026-11-20 (audit date) are not covered; re-run `pip-audit` in CI.
