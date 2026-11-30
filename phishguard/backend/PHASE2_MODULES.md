# PhishGuard Aegis — Phase II Modules

Phase II extends the Phase I ensemble with five intelligence modules. All
modules consume a single shared scan context (`phase2_context.py`) built from
Phase I evidence — domain intelligence, redirect analysis, threat feeds, and
the Credential Submission Guardian — so each URL is fetched and analysed once.
Raw HTML and credential values are used transiently and never persisted or
returned.

Persistence goes through `phase2_store.py`: MongoDB (`phishguard` DB) when
reachable, process-local in-memory fallback otherwise. Both modes behave
identically.

## Module status

| Module | Package | Status |
|---|---|---|
| 1 Credential Submission Guardian | `credential_module/` | Complete (see `credential_module/README.md`) |
| 2 Campaign DNA Fingerprinting | `campaign_module/` | Complete (see `campaign_module/README.md`) |
| 3 Website Behaviour Change Detection | `behavior_module/` | Implemented |
| 4 Predictive Phishing Intelligence | `predictive_module/` | Implemented |
| 5 AI-Powered Phishing Forensics | `forensic_module/` | Implemented |

## Module 3 — Website Behaviour Change Detection

`behavior_module/snapshot.py` builds a privacy-safe site signature per
observation: HTML content hash, per-form structure (action host + field
categories + credential flag), redirect/form hosts, domain signals, TI hits and
Guardian risk score. Raw HTML is never stored.

`behavior_module/service.py::diff_snapshots` compares the newest snapshot with
the previous observation and classifies changes:

- `critical` — new credential-collection form, or TI hits increased
- `high` — content changed AND risk signals increased
- `medium` — content changed, or new submission destinations
- `low` — metadata-only changes (score drift, new domain signals)
- `none` — no meaningful change

Snapshots are stored in `site_snapshots` (max 50 read per domain). First
observations return `is_first_observation=true` with no diff.

## Module 4 — Predictive Phishing Intelligence

`predictive_module/service.py::assess_emerging_risk` produces a forward-looking
risk estimate from weighted signals: domain age, TLS validity, IP-literal /
punycode / high-abuse TLD hosts, redirect behaviour, credential-guardian
findings, domain signals, campaign linkage (Module 2), behaviour-change
severity (Module 3) and TI corroboration.

The response always separates:

- `prediction` — heuristic estimate (`is_prediction=true`,
  `not_confirmed_threat_intelligence=true`), with `risk_level`
  (low/moderate/high), `score`, evidence `confidence` and ranked `factors`.
- `confirmed_intelligence` — facts already established by Phase I engines
  (TI hits, domain score, redirect state).

## Module 5 — AI-Powered Phishing Forensics

`forensic_module/service.py::generate_report` assembles a structured incident
report for analysts: subject identity, redirect timeline, aggregated risk
factors (with severity and source module), per-module evidence sections,
overall assessment (`clean`/`suspicious`/`high`/`critical`) and a deterministic
templated narrative. No LLM dependency — reports are reproducible.

Reports persist to `forensic_reports` keyed by `report_id` (`fr-…`).

## API

| Endpoint | Purpose |
|---|---|
| `POST /api/phase2/scan/` | Full pipeline: context → Campaign DNA → behaviour diff → prediction → forensic report |
| `GET /api/phase2/behavior/history/?domain=` | Stored snapshots for a registrable domain |
| `GET /api/phase2/campaigns/` | List campaigns |
| `GET /api/phase2/campaigns/{id}` | Campaign detail + member observations |
| `POST /api/phase2/campaign/fingerprint/` | Fingerprint only, persist nothing |
| `POST /api/phase2/campaign/observe/` | Fingerprint + correlate (+ optional record) |
| `POST /api/phase2/campaign/match/` | Read-only similarity lookup |
| `POST /api/phase2/forensics/` | Generate + store a forensic report |
| `GET /api/phase2/forensics/{report_id}` | Retrieve a stored report |

## Consumers

- **Dashboard**: `frontend/src/components/CampaignPanel.tsx` (campaign
  intelligence + URL check) and `PhaseIIPanel.tsx` (full Phase II scan with
  behaviour diff, prediction factors and forensic narrative), both in the
  advanced-view toolbar.
- **Extension**: `extension/src/background.js` performs a read-only
  `/campaign/match/` lookup after suspicious/phishing scans;
  `popup.js` renders the association with explicit "heuristic, not
  attribution" wording.

## Testing

- `tests/test_phase2_modules.py` — 18 tests: fingerprint extraction,
  conservative matching, campaign dedupe, behaviour diffs (incl. critical
  credential-form/TI changes), prediction separation, forensic structure.
- `tests/test_campaign_module.py` — 35 tests: similarity groups, thresholds,
  false-positive prevention, persistence modes.
- `tests/test_campaign_api.py` — 5 API contract tests.
- `tests/test_phase2_integration_fixes.py` — 4 regression tests for the
  v1/v2 match-shape bridge and forensic report retrieval.

All tests use synthetic fixtures against the in-memory store; no real-world
campaign attribution is claimed.
