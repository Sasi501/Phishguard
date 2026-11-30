# M56 — API Contract Inventory

Audited every endpoint consumed by each client. Contract version marker:
`GET /api/health/` → `"api_contract_version": "1.0"` (added M56,
additive; clients may assert it to detect incompatible backends).

## Web (`frontend/src`)

| Endpoint | Auth | Purpose |
|---|---|---|
| `POST /api/login/`, `/api/register/` | none | token issuance (1 h TTL, signed) |
| `POST /api/analyze-ensemble/` | none | main scan (web UI) |
| `POST /api/analyze-text/`, `/api/analyze-vision/` | none | modality scans |
| `POST /api/screenshot/` | none | screenshot capture |
| `POST /api/analyze-domain/`, `/api/unwrap-redirect/` | none | domain/redirect intel |
| `POST /api/email/analyze/`, `/api/documents/analyze/` | none | email/document scans |
| `POST /api/phase2/scan/` | none | Phase II deep scan |
| `GET /api/phase2/behavior/history/`, `/api/phase2/campaigns/` | none | history/campaigns |
| `POST /api/phase2/campaign/{fingerprint,observe,match}/` | none | campaign DNA |
| `POST /api/graph/neighbors/`, `GET /api/graph/*` | none | threat graph |
| `GET/POST /api/intel/*` | mixed | feeds, evidence, feedback |
| `POST /api/investigations/`, `GET /api/investigations/` | analyst | unified investigations |
| `POST /api/investigations/{id}/incident/` | analyst | investigation → SOC |
| `/api/soc/*` | analyst | incidents, notes, evidence, reports, copilot |
| `/api/hunt/*` | analyst | threat hunting |
| `/api/compliance/*` | analyst/admin | posture, audit, retention, exports |
| `/api/earlywarn/*` | analyst | campaign early warning |
| `/api/dashboard/*` | analyst | global overview + export |
| `/api/realtime/*` | analyst | event bus, SSE stream |
| `/api/hitl/*` | admin | human-in-the-loop labeling |
| `/api/registry/*` | mixed | model registry |
| `GET /api/health/`, `/api/stats/`, `/api/ti/status/` | none | status surfaces |

## Chrome extension (`extension/src`)

| Endpoint | Auth | Purpose |
|---|---|---|
| `GET /api/health/` | none | liveness (10 s timeout) |
| `POST /api/scan/` | none | URL scan on navigation (45 s timeout) |
| `POST /api/phase2/campaign/match/` | none | campaign fingerprint match |
| `POST /api/login/`, `/api/register/` | none | analyst auth (popup) |
| `POST /api/investigations/` | analyst Bearer | user-initiated SOC report |

Config: `DEFAULT_BACKEND_URL=http://127.0.0.1:8000`, override via
`chrome.storage.local.pg_backend_url` with HTTPS enforcement for remote
hosts; token in `chrome.storage.session` (memory-only, M36).

## Android (`android/.../PhishGuardApi.kt`)

| Endpoint | Auth | Purpose |
|---|---|---|
| `GET /api/health/` | none | liveness |
| `POST /api/scan/` (multipart `url`, `record_investigation`) | none | URL scan; auto-records investigation |
| `POST /api/phase2/scan/` | none | deep scan (`recordInvestigation=true`) |
| `POST /api/investigations/` | analyst Bearer | manual submission (url/email/document/qr kinds) |
| `GET /api/investigations/` | analyst Bearer | history |

OkHttp: connect 15 s / read 180 s / write 30 s / call 200 s;
`retryOnConnectionFailure(true)` — replays only when no bytes were sent,
so POSTs are never duplicated in transport.

## Standardized identifiers

| Identifier | Format | Issued by |
|---|---|---|
| Investigation | `inv-<hex>` (`investigation_id`) | `investigation_module` |
| SOC incident | `inc-<hex>` (`incident_id`) | `soc_module` |
| Forensic report | `rep-<hex>` (`report_id`) | `soc_module.generate_report` |
| Earlywarn candidate | `ew-<sig16>` | `earlywarn_module` |
| Campaign | caller-supplied `campaign_id` | campaign DNA matching |
| Client identity | `web\|extension\|android\|api\|unknown` | `CLIENTS` whitelist; unknown collapses to `unknown` |
| Idempotency key | `client_request_id` (client-generated) | dedup on `(org_id, creator, client_request_id)` |

## Versioning policy

- `api_contract_version: "1.0"` on `/api/health/` — bump only on
  breaking response-shape changes; additive fields never bump.
- Compatibility tests (`test_m56_contracts.py`) pin health shape,
  investigation kinds, error `detail` shape, risk normalization, and
  the investigation→SOC→report chain.
