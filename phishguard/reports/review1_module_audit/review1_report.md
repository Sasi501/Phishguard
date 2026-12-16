# REVIEW 1 — Existing Module Inventory & Evidence-Based Audit

**Date:** 2026-12-02 · **Branch:** `main` · **Working tree:** heavily modified, uncommitted (M42–M79 work — preserved, nothing staged/committed)
**Environment:** backend `uvicorn main:app` on `0.0.0.0:8000` (MongoDB Atlas, `reachable:true`), frontend Vite dev on `:5173`, Android device **NOT CONNECTED** (`adb devices` empty).

**Method:** live execution, not code-reading alone. ~165 API calls across 5 sweep scripts (`evidence/api_sweep*.json`), Playwright DOM sweep of all 16 web panels (`evidence/web_audit.json` + 17 screenshots), extension `node --test`, Android `testDebugUnitTest`, frontend `tsc -b && vite build` + unit tests.

---

## 1. Module Inventory by Platform

### Backend (`backend/main.py` — ~178 route decorators, 27 `*_module` packages)

| Module group | Endpoints (representative) | Evidence |
|---|---|---|
| Core scan | `/api/health/`, `/api/stats/`, `/api/scan/` (GET+POST), `/api/analyze-ensemble/`, `/api/analyze-text/`, `/api/analyze-vision/`, `/api/screenshot/`, `/api/analyze-domain/`, `/api/unwrap-redirect/` | all exercised |
| Auth | `/api/login/`, `/api/register/` (signed token, hashed pw) | 200/401 verified |
| Threat intel feeds | `/api/ti/status/`, `/api/ti/refresh/` (admin) | 200 |
| Model registry | `/api/registry/models*` (+promote, artifact — admin) | 200 |
| HITL | `/api/hitl/submit|pending|claim|resolve|audit-logs` | analyst-gated 403/200 verified |
| Email intel | `/api/email/analyze/` (.eml multipart) | real .eml → 200 `eml-d86e2fd8da10` |
| Document/image | `/api/documents/analyze/` | pdf/txt/exe → 200 `doc-*` ids |
| Phase II | `/api/phase2/scan|behavior|campaigns|fingerprint|observe|match|forensics` | all 200 |
| Graph | `/api/graph/` + neighbors/investigation/campaign | 200 |
| Intel evidence | `/api/intel/calibrate|feeds|evidence|feedback*` | 200 (feeds sync admin-gated) |
| Infra | `/api/infra/analyze/` | 200 |
| Predictive | `/api/predictive/evaluate|drift` | 200 (drift analyst-gated) |
| SOC | `/api/soc/overview|incidents*|orchestration*|copilot*` | full lifecycle verified |
| Hunt | `/api/hunt/search|searches|pivot` | 200 with correct spec |
| Enterprise | `/api/orgs*|keys*|webhooks*|siem/*|playbooks*|monitoring|audit` | RBAC verified (analyst→403 on admin ops) |
| Integrations | `/api/integrations/incidents|siem/events` | 401 unauth / token path |
| Realtime | `/api/realtime/events|stream|subscriptions|deliveries|metrics` | 200; SSE not exercised |
| Early warn | `/api/earlywarn/dashboard|candidates|scan|feedback|evaluate` | 200 |
| Dashboard | `/api/dashboard/overview|export` | 200, sha256 manifest |
| Intelligence | `/api/intelligence/indicators|sources|ingestions|stale|ingest` | 200 |
| Attack surface | `/api/attack-surface/watchlists|discover|candidates|domains/*|jobs|summary` | 200 |
| Forensics | `/api/forensics/timeline|reconstruct|report|reports/*/verify` | report + hash-verify PASS |
| Compliance | `/api/compliance/posture|activity|role-history|key-lifecycle|webhook-audit|retention*|controls|exports*` | 200; admin ops 403 analyst |
| Investigations | `/api/investigations/` (POST multipart + GET + detail + incident link) | `inv-1544e1fbdb1f`, `inv-f4e199c77dd1` persisted |
| Discovery | `/api/discovery/analyze/` | 200 |
| Eval | `eval_module/` = scripts only (`dataset_prep.py`, `run_evaluation.py`) — **no API routes** | n/a |

### Web (`frontend/` — React+Vite+TS, 42 components)
Single-page app, 16 nav panels + scanner + settings. All panels rendered live via Playwright: **0 console errors, 0 page errors, 0 failed API calls** across all 16 panels. Production build (`tsc -b && vite build`) **passes**; unit tests **9/9**; oxlint clean (1 benign fast-refresh warning).

### Chrome Extension (`extension/` — MV3)
manifest v3, perms `tabs/activeTab/storage/webNavigation`, SW `background.js`, content script, ONNX model. `node --test`: **23/23 pass** (auth store, config, http timeouts/abort). Real-browser E2E proven in M73 (popup → auto-scan → `/api/scan/` → persisted verdict). Not re-loaded this review — evidence reused.

### Android (`android/` — Kotlin/Compose, ~30 files)
Screens: Home, URL Scan, Result, History, Deep Scan (Phase II), Message Scan, QR Scan, Document Scan, Investigations, Settings, Share intake, Browser. Local Room history + SharedPreferences settings/token. `testDebugUnitTest`: **174/174 pass** (incl. M78 timeout/cancellation suite). **Physical-device runtime: BLOCKED — no device connected.**

---

## 2. Execution Evidence

### Backend API sweep — ~165 calls, 5 scripts
- `evidence/api_sweep.json` (80 calls), `api_sweep2.json` (42), `api_sweep3.json` (43), `api_sweep4/5` (SOC lifecycle)
- Auth: register→JWT, bad login→401, analyst token gates HITL/investigations/earlywarn/discovery-adjacent ops; admin-only ops correctly 403 for analyst (`/api/keys/`, `/api/siem/configure/`, `/api/audit/admin/`, `/api/monitoring/run/`, `/api/compliance/retention/` POST)
- Input validation: bad URL→400 "URL must use http or https scheme"; malformed→422 schema errors; oversize→413 path exists; `.txt` to email endpoint→400; unknown investigation kind→400
- SOC lifecycle E2E: create `inc-dfc7c3967a1c` → detail → transition open→triaged → note → assign → report `rep-1d24205384a9` → audit trail (4 events) → copilot (deterministic fallback, `llm_unavailable_or_failed` — honest) → adjudicate correctly 403 (lead role)
- Investigation→incident linkage: `inv-1544e1fbdb1f` → `inc-12fa2d248251` (duplicate:false)
- Forensics report `frep-4878407bc23a` → verify `manifest_hash_ok:true`, 25 sources checked
- Realtime: subscription `sub-553d2393b0ad` created, deliveries pending=3

### Persistence (MongoDB Atlas)
- `GET /api/investigations/` count grows with each submission; detail GET returns full record (`creator`, `org_id`, `intake.content_hash`, modality refs)
- `GET /api/soc/incidents/` lists created incidents; audit/compliance webhooks log admin actions (`adm-*` records visible in `/api/compliance/webhook-audit/`)
- Evidence record `ev-8745fceb57d2460c`, feedback `fb-ef28bd9de90446ef`, hunt search `hs-c6d78aaa5967`, playbook `pb-51d2e74fc6b8`, webhook `hook-2080ac3c91ae` — all persisted and listable

### Web dashboard (Playwright, headless Chrome, 1440×900)
- All 16 panels: Command Center, Global Dashboard, Email Intelligence, Threat Intelligence, Early Warning, Investigations, SOC Incidents, Threat Hunting, Campaigns, Relation Graph, Deep Scan, Scan Analytics, Model Evaluation, Registry, HITL Review, Compliance & Audit — **all OK**, screenshots in `evidence/web_shots/`
- Real UI scan `https://example.com` → **SAFE 2.65%** (`POST /api/analyze-ensemble/ 200` in backend log) — identical to API/Android/extension verdicts

### Cross-platform consistency
`https://example.com` → **2.65% / safe** on: web UI, `/api/scan/`, `/api/analyze-ensemble/`, Android device scan (M74/M78), extension auto-scan (M73). Consistent.

---

## 3. Defects

| # | Severity | Module | Defect | Repro | Root cause |
|---|---|---|---|---|---|
| D1 | LOW | `/api/analyze-vision/` | Degenerate 1×1 PNG → **500 Internal Server Error** instead of 4xx | `POST` multipart `image`=1×1 px PNG | vision engine exception escapes `_internal_error` mapping; valid PNGs work (200, `vision_score` + `visual_intel`) |
| D2 | LOW | `/api/analyze-text/` | ~8.7s latency (SHAP explainer) | POST phishing-ish text | compute-bound explanation; works, just slow |
| D3 | INFO | `eval_module` | No HTTP API — scripts only | `GET /api/eval/` → 404 | module is offline evaluation tooling, not a service |
| D4 | BLOCKED | Android runtime | No device connected | `adb devices` empty | physical re-acceptance needed for QR camera live decode + document picker flows (M79 was mid-flight) |
| D5 | INFO | `/api/soc/incidents/{id}/evidence/` | Requires `evidence_id` or `scan_id` — generic `{kind,value}` → 400 | documented validation, not a bug | strict schema by design |

**Security posture re-verified:** auth boundaries hold (401/403 correct everywhere tested); no secrets in sweep output; admin ops properly role-gated; investigation submissions require analyst token; email/doc pipelines sanitize (no body/attachment persistence per code + evidence).

---

## 4. Classification

### READY (execution-verified this review)
- Backend: health/stats/scan/ensemble/text/vision/screenshot/domain/unwrap, auth, registry read, HITL (gated), email, documents, phase2 suite, graph, intel feeds/evidence/feedback, infra, predictive, **SOC full lifecycle + orchestration + copilot**, hunt (search/save/pivot), enterprise RBAC surface, integrations, realtime, earlywarn, dashboard, intelligence, attack-surface, forensics (+verify), compliance read, investigations (create/list/detail/incident-link), discovery
- Web: all 16 panels + scanner + production build + unit tests
- Extension: unit tests 23/23; MV3 manifest valid; M73 real-browser E2E on record
- Android: 174/174 unit tests; M74–M78 physical-device evidence on record

### NEEDS FIX
- D1: `/api/analyze-vision/` 500 on degenerate image (LOW — add input validation / map engine errors to 4xx/422)

### NOT READY / BLOCKED
- Android physical-device runtime acceptance — **BLOCKED**, needs RMX3870 (or any device) reconnected; M79 QR-camera/document-picker scenarios unfinished
- Backend pytest suite not re-run this review (API-level sweep used instead); recommend CI run before release sign-off
- Realtime SSE stream (`/api/realtime/stream/`) not exercised (long-lived connection)
- Admin-role flows (org_admin: keys, SIEM configure, retention policies, monitoring run, HITL claim/resolve, audit admin) — verified as *correctly forbidden* for analyst, but not exercised with an admin account

### REVIEW 2 (defer — nonessential/unfinished)
- `eval_module` (offline tooling, no API)
- Model registry promote/artifact admin flows
- Webhook delivery pipeline (config works; no real delivery tested)
- SIEM export (honest `no_siem_configured`)
- Playbook execution engine end-to-end (create+validate works; run blocked by active-state guard — needs admin activation)
- Orchestration approval→execute chain (recommendations list works; destructive execute intentionally gated)
- Attack-surface discover/jobs (works but returned empty — no watchlists configured)
- Early-warning candidate feedback (no candidates in window)

---

## 5. Modules Safe to Demonstrate

**Demo-safe:** URL scanning end-to-end (web+API), verdict consistency, investigations lifecycle, SOC incident workflow, threat hunting, compliance posture/exports, forensics verify, email/document analysis, extension popup scan, all 16 web panels.

**Do not demo yet:** admin/enterprise configuration flows, playbook execution, SIEM/webhook delivery, realtime streaming, Android live camera QR (device absent).

*Evidence: `evidence/api_sweep*.json`, `evidence/web_audit.json`, `evidence/web_shots/*.png` (17). Nothing staged, committed, or pushed.*
