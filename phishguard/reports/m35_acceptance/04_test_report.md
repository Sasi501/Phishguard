# M35 — Test Report

## Headline result

**Backend: 952 passed, 3 skipped, 0 failed** (187 s, `pytest tests/` from `backend/`)
Interpreter: `venv_win/Scripts/python.exe` (Python 3.13). The 3 skips are environment-gated (live-network / optional-native-lib tests), not failures.

## Suite inventory (test functions per file)

| Tests | Count | Milestone area |
|---|---|---|
| test_credential_risk_engine / url_analyzer / html_parser / field_detector | 71+65+59+44 | Guardian credential engine |
| test_infra_module | 48 | M31 infrastructure & predictive eval |
| test_feature_schema / secure_warning_architecture / url_sanitizer | 47+44+37 | Core analysis integrity |
| test_enterprise_module | 39 | M33 tenant isolation, keys, webhooks, SIEM, playbooks |
| test_document_module | 35 | M30 PDF/DOCX/XLSX/image/QR |
| test_advanced_module | 33 | M28 detectors |
| test_email_module | 30 | M29 email pipeline |
| test_soc_module | 29 | M32 SOC lifecycle |
| test_investigation_module | 25 | M34 unified investigations |
| Remaining 30 files | ~466 | fusion, graph, campaign, discovery, phase2, guardian, HITL, auth hardening, chaos, API security, e2e sanitization, registry, etc. |

## Per-milestone verification status

| Milestone | Targeted suite | Result |
|---|---|---|
| M28 advanced detection | benchmark + test_advanced_module | benchmark re-run clean (see AI report) |
| M29 email | test_email_module | 30/30 |
| M30 documents | test_document_module | 35/35 (required installing declared deps: pymupdf, python-docx, openpyxl, rapidocr, pyzbar, qrcode, beautifulsoup4 — all in requirements.txt) |
| M31 infra/predictive | test_infra_module | 48/48 (incl. SSRF matrix, temporal split, drift) |
| M32 SOC | test_soc_module | 29/29 |
| M33 enterprise | test_enterprise_module | 39/39 |
| M34 investigations | test_investigation_module | 25/25 |
| Regression total | all | **952 passed / 3 skipped** |

## Other platforms

| Platform | Command | Result |
|---|---|---|
| Frontend | `npm run build` (tsc -b + vite) | Clean, 348 ms |
| Extension | `npm test` (node:test) | **13/13 pass** |
| Android | — | **NOT RUN** — no Gradle wrapper/binary on audit machine; unit tests exist (`FakeGateway`, `ScanRepositoryTest` with MockWebServer) but were not executed |

## E2E demonstrations

`reports/m35_acceptance/e2e_demo.py` — 5/5 flows produced evidence (`e2e_demo_output.json`):

- **A** Email `.eml` → analysis (`suspicious`) → `inv-` investigation → `inc-` SOC incident → lifecycle to `closed` → `rep-` forensic report → 7-event audit trail.
- **B** Generated QR PNG → decode (`qr_status: completed`, 1 payload) → `inv-` → `inc-`. Payload classified clean (benign-looking test URL — honest result).
- **C** Generated PDF → `analyze_document` → immutable `ev-` evidence → `inv-` → `inc-` with evidence linked.
- **D** Two behaviour snapshots → diff `severity: critical` (`new_credential_form`, `new_submission_destinations`, `content_changed`).
- **E** Same target submitted as `chrome-extension`, `android`, `web` clients → 3 distinct `inv-` IDs, all visible in one org-scoped list (unified history).

## Environment caveats (material to interpretation)

1. **MongoDB unavailable** — every test ran on the `phase2_store` memory backend. Mongo paths use identical ops but were not exercised against a live server.
2. **Dependency installation during audit:** `venv_win` was missing declared requirements (`beautifulsoup4`, `pymupdf`, `openpyxl`, `rapidocr`, `pyzbar`, `qrcode`); installed from `requirements.txt` versions. Two other venvs on the machine (`backend/venv`, system Python) lack subsets of deps — **the canonical test interpreter is `venv_win`**.
3. Earlier in M34 a full regression run showed a transient guardian 429 — confirmed order/rate-limit dependent, not a defect; final run is clean.
4. Live-network tests are skipped by design (1 `@pytest.mark.live`, 2 others) — external feed/TLS paths verified manually during M31 but not in CI.

## Coverage gaps to disclose

- No browser-driven UI tests (web/extension) — DOM-level only.
- No Android instrumented tests run (`androidTest` exists but needs emulator).
- No load/stress test beyond chaos-failure-mode unit tests.
- SIEM/webhook delivery tested with injected transports, not live endpoints.
