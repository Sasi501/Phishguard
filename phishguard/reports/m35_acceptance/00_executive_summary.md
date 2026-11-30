# M35 — Final Research & Enterprise Acceptance: Executive Summary

**Audit date:** 2026-11-29 · **Scope:** PhishGuard Aegis full platform (backend, web, Chrome extension, Android)
**Method:** Evidence-based — every status below is backed by a test run, a live demonstration, or a code inspection cited in the companion reports. Nothing is claimed beyond what was executed.

## Verdict: **NOT PRODUCTION-READY** — conditional pass for controlled pilot

The platform is functionally broad and security-engineered, but **critical operational blockers remain** (see §Blockers). It is suitable for a **controlled pilot / internal evaluation** once the dependency upgrades in §Blockers-1 are applied; it is **not** ready for unrestricted production deployment.

## Scorecard

| Area | Verdict |
|---|---|
| Functional acceptance (18 capabilities) | 13 PASS · 4 PARTIAL · 1 FAIL-equivalent (see matrix) |
| Security acceptance (12 areas) | 9 PASS · 3 PARTIAL · 0 FAIL (1 dependency finding escalated to blocker) |
| AI research | PARTIAL→measured core — URL ML re-verified on 5,000 held-out rows (P 0.988 / R 0.969 / F1 0.979 / FPR 0.012 / ROC-AUC 0.996, well-calibrated); temporal validation, formal ablation, cross-language quality, and NLP classification remain unproven |
| E2E demonstrations (5 flows) | 5/5 demonstrated with captured evidence |
| Test evidence | **952 backend tests passing, 3 skipped**; 13/13 extension tests; frontend build clean; Android unit-test-compatible but **not compiled** |

## Production blockers

1. **Dependency vulnerabilities (HIGH).** `pip-audit` against the deployment venv reports **102 known vulnerabilities across 11 packages**, dominated by `pillow 12.3.0` (45 advisories, fix = 13.0.0), plus `aiohttp`, `dnspython`, `pymongo`, `djangorestframework`, `certifi`, `filelock`, `multidict`, `pyasn1`, `setuptools`, `pip` itself. Frontend `npm audit` shows 2 high-severity advisories in **dev-only** packages (`vite`, `source-map-js`) — not shipped to production but should be fixed. → Upgrade `pillow`, `aiohttp`, `dnspython`, `pymongo`, `djangorestframework` before any production exposure; several are reachable via the document/image parsing surface.
2. **Android client is unverified.** No Gradle toolchain exists on the audit machine; the M34 Kotlin changes (new screens, Room v2 migration, new API methods) are code-reviewed and unit-test-compatible but **never compiled or run on a device/emulator**.
3. **SIEM connectors untested against live tenants.** Sentinel/Splunk presets ship `tested: false`; only the generic NDJSON connector is verified (against a mock). Webhook delivery likewise tested via injected transport, not a live endpoint.
4. **Temporal validation absent.** The labelled URL dataset has no timestamps, so `temporal_split` leakage guarantees are exercised only on synthetic data; no approved time-separated dataset exists (deliberate gate — see AI report).

## High-priority gaps (not blockers, but must be disclosed)

- Email attachments are analysed **metadata-only** — "email OCR" as a capability does not exist; image/PDF OCR applies to direct document uploads only.
- Predictive "model" remains a documented heuristic; the only *trained* component is the URL CatBoost model and the fine-tuned NLP model (7-row local dataset — see AI report).
- Extension stores the analyst token in `chrome.storage.local` (plaintext, profile-local) — standard for MV3 but weaker than OS keychain.
- `<all_urls>` host permissions + ONNX model exposed via `web_accessible_resources` to all sites — required for scanning, but broad.
- MongoDB was unavailable during the entire audit; all persistence evidence is from the memory backend. Mongo paths share the same `phase2_store` ops but were not exercised live.

## Evidence index

| File | Contents |
|---|---|
| `01_feature_acceptance_matrix.md` | PASS/PARTIAL/FAIL/NOT TESTED for all 18 functional criteria |
| `02_security_audit.md` | 12-area security audit with findings and severity |
| `03_ai_research_report.md` | Dataset provenance, metrics, baselines, honest gaps |
| `04_test_report.md` | Suite inventory, counts, environment notes |
| `05_api_documentation.md` | 90-endpoint reference with auth model |
| `06_deployment_guide.md` | Environment, secrets, runbook pointers |
| `07_known_limitations.md` | Consolidated limitations register |
| `e2e_demo.py` / `e2e_demo_output.json` | Reproducible E2E demonstrations A–E |
| `ml_eval.py` / `ml_eval_results.json` | Reproducible held-out ML evaluation |
| `m28_advanced_benchmark_rerun.json` | Detector benchmark re-run |
