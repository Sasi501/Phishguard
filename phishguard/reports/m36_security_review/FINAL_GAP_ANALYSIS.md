# M36 Security Review — Final Gap Analysis

Consolidates M35 acceptance, M36 remediation, and PC-only Audits 1–5. No production-readiness claim is made.

## 1. Verified and accepted

| Item | Evidence |
|---|---|
| Backend dependency vulnerabilities 102 → 0 | Audit 1: pip-audit re-run on env + lockfile, 0 vulns; 161/161 version match |
| Frontend dependencies | npm audit 0; lockfile v3 present |
| Extension credential hardening | Audit 2: `chrome.storage.session` + migration, 23/23 tests, content scripts isolated, no leaks |
| Backend security controls (M24/M32/M33) | Audit 3: 179 security tests + 35 live probes — auth matrix, tenant isolation, API keys, webhooks, SSRF, uploads, rate limits all verified post-M36 |
| Frontend build & tests | Audit 5: tsc+vite clean, 9/9 tests, contracts match backend |
| Extension unit tests & packaging | Audit 5: 23/23, syntax clean, clean 3.27 MB zip with vendored ONNX v1.19.2 |
| Cross-platform API contracts | Audit 5 Part D: endpoints, kinds, IDs, auth pattern, optional fields all aligned |
| CycloneDX SBOM | Audit 1: valid 1.6, 178 components, purls+versions |
| Pillow 13 / document-OCR pipeline | M36 regression: 952 backend tests pass post-upgrade |

## 2. Verified with limitations

| Item | Limitation |
|---|---|
| Extension session token storage | `storage.session` is memory-backed but **not encrypted** — MV3 has no encrypted-storage API; exposure window reduced, not eliminated |
| Extension real-browser behavior | Unit-tested only; branded Chrome blocks `--load-extension` — popup/report flows never executed in a live browser |
| Web analyst token | Held in React `useState` — session-scoped (cleared on reload); acceptable for prototype, no persistent session model |
| Android token storage | SharedPreferences `MODE_PRIVATE` plaintext — app-sandboxed; weaker than extension session storage, platform-typical |
| SSRF/DNS validation | Per-hop IP checks comprehensive, but **no connect-time pinning** — TOCTOU DNS-rebinding window remains (Audit 3, Medium) |
| Rate limiting | In-memory fallback is per-process; Redis path exists but unverified in deployment |
| ML evaluation metrics | Reproduced on held-out split, but dataset lacks timestamps — no temporal validation possible |

## 3. Code defects requiring remediation

| # | Defect | Severity | Status |
|---|---|---|---|
| 1 | DNS-rebinding TOCTOU: `validate_url_for_fetch` resolves+checks, `requests`/`httpx` re-resolve at connect — no IP pinning (redirect unwrapper + webhook delivery) | **Medium** | Open — needs connect-time resolution pinning |
| 2 | `require_admin` uses `!=` on API key — non-constant-time | Low | Open |
| 3 | NAT64 `64:ff9b::/96` not blocked — can embed private IPv4 | Low | Open |
| 4 | Registry `/versions` endpoint leaked `str(e)` on 500 | Low | **FIXED** (Audit 3) |
| 5 | Silent Mongo memory-fallback returns success for volatile writes; no degraded-persistence signal; split-brain on flaky connections | **Medium-High** (design) | Open — Audit 4 |
| 6 | Zero unique indexes — `users.username`, `(org_id, client_request_id)`, webhook `delivery_id` dedup, one-org-per-user all racy app-level | Medium | Open — Audit 4 |
| 7 | `hitl_service` has no `db is None` guard — AttributeError→500 when Mongo absent (inconsistent with login/register 503) | Low | Open |
| 8 | Webhook secrets + SIEM tokens plaintext at rest | Low | Open — needs secrets manager at deployment |

## 4. Environment-bound work pending (not code defects)

| Item | Blocker |
|---|---|
| Android compilation | No Gradle/AGP toolchain (empty wrapper, no binary); SDK platforms present but insufficient alone |
| Android unit/instrumented tests | Same — 20 test files exist, none runnable |
| MongoDB live persistence | No mongod/docker on machine; `.env` points at absent localhost |
| Real-browser extension E2E | Branded Chrome 158 rejects `--load-extension`; need Chrome for Testing/Chromium or manual `chrome://extensions` load |
| SIEM Sentinel/Splunk connectors | `tested:false` — need live tenant credentials |
| Web dashboard in real browser | Build-verified only; no browser session run |

## 5. Physical-device work pending

- Android camera QR scanning, ML Kit decode, share-sheet intake, POST_NOTIFICATIONS alerts, Room migration on real data, backend-URL validation on device, minSdk-26 device coverage.
- Chrome extension on a real browsing session (service-worker lifecycle, session storage across restart).

## 6. Production blockers (consolidated)

1. **Android never compiled** — Kotlin source is contract-reviewed but has zero compiler verification; any syntax/type error blocks release.
2. **MongoDB never live-tested** — all persistence evidence is the memory backend; silent fallback can mask total DB loss in production.
3. **No unique DB constraints** — integrity races unbacked.
4. **SIEM connectors unverified** against real tenants.
5. **No ops tooling** — backup/restore, retention, degraded-mode alerting all absent.
6. **DNS-rebinding TOCTOU** — SSRF guard is strong but not airtight.

## 7. Recommended next milestone — **M37: Toolchain & Staging Validation**

Scope (in priority order):

1. **Android build pipeline**: add Gradle wrapper + verify AGP 8.13/Kotlin 2.1.21/compileSdk 36 compatibility; run `gradlew assembleDebug` + unit tests; fix any compile errors (highest-risk unknown).
2. **MongoDB staging instance**: run full backend suite + SOC/investigation/enterprise flows against real Mongo; add unique indexes (`users.username`, `(org_id, client_request_id)`, `(org_id, delivery_id, hook_id)`); surface degraded-persistence flag.
3. **Chrome for Testing / Chromium harness**: enable real MV3 load + popup/report E2E (branded Chrome cannot `--load-extension`).
4. **SSRF hardening**: connect-time IP pinning for `unwrap_url` + webhook transport; add NAT64 `64:ff9b::/96` block; `compare_digest` for admin key.
5. **Ops baseline**: backup/restore runbook, TTL/retention indexes, secrets-manager guidance for webhook/SIEM credentials.
6. Re-run M35 acceptance items that were NOT TESTED once toolchains exist.

## Verdict

**NOT PRODUCTION-READY.** Considerably improved since M35 (dependencies clean, credentials hardened, contracts verified), but three acceptance pillars remain unproven: Android compilation, MongoDB persistence, and real-browser/device E2E. All are toolchain/environment gaps, not hidden code defects — except the documented SSRF TOCTOU and Mongo fallback design issues, which are real but bounded.
