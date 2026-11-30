# M35 — Feature Acceptance Matrix

Statuses: **PASS** (verified by automated test or live demonstration) · **PARTIAL** (works with documented gaps) · **FAIL** (does not meet criterion) · **NOT TESTED** (no evidence obtainable in this environment).

Test evidence references `backend/tests/` suite names; E2E references `e2e_demo_output.json`.

| # | Capability | Status | Evidence |
|---|---|---|---|
| 1 | URL scanning | **PASS** | `/api/scan/` + `/api/analyze-ensemble/`; 59+65 credential-engine tests, fusion/ensemble tests; E2E-A input path; live smoke verified in M31 |
| 2 | Email analysis | **PASS** | `email_module` (30 tests): MIME parse, auth-results, URL extract, fusion; E2E-A real `.eml` fixture → risk `suspicious` |
| 3 | Email OCR | **FAIL (capability absent)** | `attachment_analysis.py` is explicitly metadata-only: "attachment contents are never opened". OCR exists only in `document_module/image_pipeline.py` for direct uploads. Honest gap — either rename criterion or implement attachment content OCR (currently a deliberate security choice) |
| 4 | Header forensics | **PASS** | `email_module/header_forensics.py`; covered by `test_email_module.py` (Received-chain, auth header parsing, spoofing fixtures incl. `spoofed.eml`) |
| 5 | BEC detection | **PASS** | `email_module/bec_detect.py`; `bec_invoice.eml` fixture drives E2E-A; dedicated BEC tests in `test_email_module.py` |
| 6 | PDF/DOCX/XLSX analysis | **PASS** | `document_module` (35 tests): signature sniffing, PDF via PyMuPDF, DOCX/XLSX static analysis, archive-bomb guards, macro rejection; E2E-C generated PDF → evidence record |
| 7 | QR analysis | **PASS** | `document_module/qr.py` via pyzbar; E2E-B decoded 1 payload from generated QR PNG (`qr_status: completed`). Payload risk classification depends on URL analysis — a benign-looking payload scores clean (observed, honest) |
| 8 | Behaviour detection | **PASS** | `behavior_module` snapshot diff; E2E-D produced `severity: critical` with `new_credential_form`, `new_submission_destinations`, `content_changed`; 18 phase2 tests |
| 9 | Campaign intelligence | **PASS** | `campaign_module` DNA/fingerprint/match/observe (18 tests + 5 API tests); M31 infra signals integrated |
| 10 | Threat graph | **PASS** | `graph_module` (12 tests): entities, rels, investigation/campaign queries; M31 added `asn`/`tls_certificate` node types |
| 11 | Predictive intelligence | **PARTIAL** | Heuristic `assess_emerging_risk` labelled `is_prediction` everywhere; evaluation harness (`predictive_module/evaluate.py`) real and tested (temporal split, PR-AUC, ROC-AUC, calibration, drift). **No trained predictive model** — no approved time-separated labelled dataset exists (deliberate). URL CatBoost model is a separate trained component (see AI report) |
| 12 | Incident management | **PASS** | `soc_module` (29 tests): lifecycle state machine, assignment, notes, evidence refs, adjudication, reports, append-only audit, IDOR-safe scoping |
| 13 | SOC workspace (UI) | **PARTIAL** | `SocPanel.tsx` + backend verified; frontend builds clean. **No real-browser acceptance run** — visual/interaction verification outstanding |
| 14 | Webhooks & integrations | **PARTIAL** | Webhook subscribe/deliver/retry/idempotency/SSRF/HMAC all tested (39 enterprise tests). **SIEM Sentinel/Splunk presets `tested:false`** — only generic NDJSON connector verified against mock. No live tenant exercised |
| 15 | Android workflows | **PARTIAL** | Share-to-scan, QR, message, document intake, investigation history, unified IDs — all implemented in M34. **Not compiled** (no Gradle toolchain on audit machine); no device/emulator run; JVM unit tests exist but were not executed this audit |
| 16 | Chrome workflows | **PARTIAL** | Secure scanning, behaviour warnings, campaign intel, explicit report-to-SOC, token lifecycle, configurable backend, offline fallback — implemented; 13/13 node tests pass. **No real-browser E2E** (MV3 load, content-script injection on live pages unverified) |
| 17 | Unified investigation history | **PASS** | `investigation_module` (25 tests): all kinds normalized, org-scoped, idempotent, SOC-linkable; E2E-E shows web/android/extension submissions sharing one org list |
| 18 | Alerts & reports | **PASS** | Android `ScanAlertNotifier` + notification tap-through (`ScanNavIntake`), forensic reports (`soc.generate_report`), web panels; E2E-A produced `rep-` report + 7-event audit trail |

## Cross-cutting acceptance notes

- **"Same backend evidence, risk result and investigation identity across platforms"** — verified at the contract level: all clients call identical endpoints; `unified_investigation_id` is returned by `/api/scan/`, `/api/analyze-ensemble/`, `/api/email/analyze/`, `/api/documents/analyze/`, `/api/phase2/scan/` (opt-in) and `/api/investigations/` (always). Android persists the ID into local history. **Visual confirmation on real devices/browsers outstanding.**
- **Public scan preserved** — all new endpoints are analyst/admin/API-key gated; `/api/health/` and scan endpoints verified unchanged by the 952-test regression.
