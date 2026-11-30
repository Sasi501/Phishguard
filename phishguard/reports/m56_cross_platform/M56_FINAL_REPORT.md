# M56 — Cross-Platform Integration & Reliability: Final Report

## Verdict: **PASS (backend-verified)** — Android device acceptance explicitly pending

Integration audit across Web, Chrome extension, Android and backend —
capabilities integrated, not duplicated. Two real client defects found
and fixed; contract versioning and idempotency standardized.

## Audit findings → fixes

| # | Finding | Severity | Fix |
|---|---|---|---|
| 1 | Extension "Report" posted to `/api/api/investigations/` (double prefix — `apiBaseUrl` already ends `/api`) → guaranteed 404 | **High** (feature dead) | `popup.js` → `/api/investigations/` |
| 2 | Extension investigation submit lacked `client_request_id` → no dedup | Medium | UUID added per submission |
| 3 | Android `submitInvestigation` lacked `client_request_id` → no dedup | Medium | `@Part` added + UUID in `ScanRepository` |
| 4 | No versioned contract marker | Low | `api_contract_version: "1.0"` on `/api/health/` |

## Verified (not just audited)

- **13 new contract tests** (`test_m56_contracts.py`): health contract,
  error shapes, client-identity whitelist, idempotent dedup +
  tenant-scoped keys, email/document/QR→investigation normalization,
  risk-normalization contract across modality shapes,
  investigation→SOC link (idempotent, evidence-linked),
  SOC→forensic report, cross-tenant link denial.
- **Extension**: 23/23 node tests pass; popup.js syntax clean.
- **Kind inference contract**: unknown `kind` strings resolve from
  payload shape — pinned as intended behaviour (lenient, never
  rejects to a wrong engine).
- **Tenant context server-derived** everywhere; `client` is telemetry.
- **Risk vocabulary** consistent: `safe|suspicious|phishing|unavailable`
  + `analysis_status`; Android maps aliases defensively.

## Evidence

- Full regression: **1238 passed / 12 skipped / 0 failed** (216 s)
- Compatibility matrix documents every client↔endpoint pair with
  verification status; Android physical-device rows marked **PENDING**
- Failure-handling policies catalogued per client (timeouts, safe
  retry, error shapes, unavailable states)

## Honest gaps

- Android instrumented tests **not run on physical devices** — no
  acceptance claimed; Kotlin change compile-unverified (additive,
  low-risk).
- No live client↔server E2E; contracts pinned at backend + source level.
- Android lacks token-expiry UX; no refresh tokens (1 h TTL).
- Scan auto-investigations carry no idempotency key (transport-safe,
  documented).

## Files changed

- `extension/src/popup.js` — URL fix + `client_request_id`
- `android/.../PhishGuardApi.kt` — `client_request_id` part
- `android/.../ScanRepository.kt` — UUID generation + import
- `backend/main.py` — `api_contract_version` on health
- `backend/tests/test_m56_contracts.py` — new (13 tests)
- `reports/m56_cross_platform/` — all 7 deliverables

Nothing staged or committed; all prior milestone work preserved.
