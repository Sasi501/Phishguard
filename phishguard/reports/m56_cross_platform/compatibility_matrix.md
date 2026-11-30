# M56 — Cross-Platform Compatibility Matrix

Legend: ✅ verified · 🔶 partial/source-verified · ⬜ pending device test

| Capability | Web | Chrome ext | Android | Backend contract |
|---|---|---|---|---|
| Health check | ✅ `/api/health/` | ✅ 10 s timeout | ✅ Retrofit | `api_contract_version` asserted in tests |
| URL scan | ✅ `/api/analyze-ensemble/` | ✅ `/api/scan/` | ✅ `/api/scan/` multipart | same fusion payload; `ensemble_risk_level` ∈ safe/suspicious/phishing/unavailable |
| Phase II deep scan | ✅ `/api/phase2/scan/` | — (campaign match only) | ✅ `/api/phase2/scan/` | `recordInvestigation` flag consistent |
| Campaign match | ✅ observe/match endpoints | ✅ `/api/phase2/campaign/match/` | via deep scan | DNA v2 fingerprint fields |
| Email analysis | ✅ `/api/email/analyze/` | — | ✅ via `/api/investigations/` kind=email | normalized `kind=email` investigation |
| Document analysis | ✅ `/api/documents/analyze/` | — | ✅ kind=document | `kind=document` (image/qr normalize here) |
| QR analysis | — | — | ✅ kind=qr → document pipeline | `normalize_kind` accepts qr |
| Investigation submit | ✅ (SOC panel, `client_request_id`) | ✅ fixed M56 (was `/api/api/` 404 + no idem key) | ✅ added `client_request_id` M56 | dedup `(org_id, creator, client_request_id)` |
| Investigation list | ✅ | — | ✅ `GET /api/investigations/` | org-scoped |
| Investigation → SOC | ✅ `/incident/` | via investigation id shown | via investigation id | `link_incident` idempotent + evidence ref |
| SOC incident ops | ✅ full `/api/soc/*` | — | — | analyst auth, org-scoped |
| Forensic report | ✅ `/api/soc/incidents/{id}/report/` | — | — | `generate_report` verified in tests |
| Analyst auth | ✅ Bearer token | ✅ session-storage token, exp checked client-side | ✅ Bearer in SettingsStore | 1 h signed token; 401 → `detail` |
| Threat hunting | ✅ HuntPanel | — | — | `/api/hunt/*` |
| Compliance | ✅ CompliancePanel | — | — | `/api/compliance/*` |
| Early warning | ✅ EarlyWarnPanel | — | — | `/api/earlywarn/*` |
| Global dashboard | ✅ GlobalDashboard | — | — | `/api/dashboard/*` |
| Realtime events | — | — | — | `/api/realtime/*` (SSE) |

## Client-specific notes

- **Web** is the only full SOC/compliance/hunt client — other clients
  are scan+investigation surfaces by design.
- **Extension** scans passively on navigation (`/api/scan/`) and reports
  explicitly via investigations endpoint; it never auto-submits
  investigations for every page (noise control).
- **Android** records investigations automatically on user-initiated
  scans via `record_investigation=1`/`recordInvestigation=true`, plus
  manual submissions for email/document/QR/share flows.
- **QR**: Android `QrPayloadClassifier` extracts URL → standard scan
  path; QR *images* submitted as files normalize to the document
  pipeline. No dedicated QR engine — consistent with "integrate, don't
  duplicate".

## Android physical-device status

**PENDING** — instrumented tests exist
(`androidTest/.../AppLaunchTest.kt`, `NavigationTest.kt`,
`QrDecodeInstrumentedTest.kt`) but have NOT been run on physical
devices in this milestone. No Android acceptance is claimed. Unit
tests (`app/src/test/`) cover repository/gateway logic with fakes.
