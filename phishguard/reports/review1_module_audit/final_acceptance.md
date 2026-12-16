# REVIEW 1 — Final Cross-Platform Demonstration Acceptance

**Date:** 2026-10-02 (session continued from 2026-12-01) · **Branch:** `main` · Nothing staged/committed/pushed.
**Environment:** backend uvicorn `0.0.0.0:8000` (MongoDB Atlas `reachable:true`), frontend Vite `:5173`, **Android device NOT connected** (`adb devices` empty — physical acceptance BLOCKED).

All evidence below is from **live execution on 2026-10-02** unless explicitly citing prior-milestone runs (M73/M74–M79) which used the same code paths.

---

## Verdicts

| Platform | Verdict | Basis |
|---|---|---|
| **Web** | **PASS** | Fresh Playwright execution today: scan, invalid input, offline simulation, recovery — all verified |
| **Android** | **BLOCKED** | No device connected; cannot claim physical acceptance. Last-known-good: M74–M78 device evidence + 174/174 unit tests today |
| **Chrome Extension** | **PASS** | 23/23 unit tests today + M73 real-browser E2E + live backend contract re-verified today |
| **Cross-platform** | **PASS (URL scan path)** | Identical 2.65%/safe verdict across web, API, Android (M78), extension contract; client identification + idempotency verified live |

---

## Web — PASS (evidence: `evidence/web_accept/`)

Playwright, headless Chrome 1440×900, real backend:

| Test | Result | Evidence |
|---|---|---|
| App start + nav | PASS — HeroDashboard renders, no login gate on scan path | `t1_scan_result.png` |
| Valid scan `https://example.com` | **SAFE 2.65%** — real `POST /api/analyze-ensemble/ 200` | screenshot + backend log |
| Invalid input `notaurl` | PASS — inline validation error, no wasted API call | `t2_invalid.png` |
| Backend unavailable (API requests aborted) | PASS — "CORE STATUS UNAVAILABLE" error state, no fabricated verdict | `t3_offline.png` |
| Recovery after restore | PASS — rescan returns SAFE verdict | `t4_recovery.png` |
| Console/page errors | 0 page errors; 2 console errors only during intentional offline abort (expected network noise) | script output |
| Panels (REVIEW 1 sweep) | 16/16 render, 0 console errors, 0 failed API calls | `evidence/web_audit.json` + 17 screenshots |
| Production build | `tsc -b && vite build` PASS; unit tests 9/9 | build log |
| Persistence | Web scans are **in-memory history only** — `useAnalysis` posts to `/api/analyze-ensemble/` without `record_investigation`. Investigations persist via analyst-token flows (HITL/SOC panels). This is existing design, documented. | code + API |

## Android — BLOCKED (environmental)

- `adb devices` empty — RMX3870 not connected this session.
- **Cannot claim** launch/scan acceptance today.
- Standing evidence (same APK lineage, M78-hardened `eb3b1f32…`): M74 two live scans 2.65%/7.30% persisted; M75 full functional QA; M76/M78 reliability; M79 document scan E2E (11 investigations `doc-*`/`inv-*`).
- Today: `testDebugUnitTest` **174/174 pass** (incl. M78 timeout/cancellation regression suite).
- **To unblock:** reconnect device via USB/wireless debugging → rerun scan smoke + QR camera live decode (M79 remainder).

## Chrome Extension — PASS

| Requirement | Evidence |
|---|---|
| Loads | MV3 manifest valid (`tabs, activeTab, storage, webNavigation`; SW module) — M73 loaded in real Chromium 159, service worker registered |
| Popup + auth | M73: auth gate rendered, token flow verified; `authStore` tests pass today |
| Scan workflow | M73: navigated example.com → background auto-scan → `POST /api/scan/` → per-tab verdict persisted |
| **Live contract re-verified today** | `POST /api/scan/ -F url=https://example.com` → **200, 2.65% safe**, `total_scans` 184→185 (backend log + stats) |
| Client identification | `POST /api/investigations/` with `client=extension` + `client_request_id` → `inv-38ecfaa3bb87` persisted with `"client":"extension"`; **duplicate submit returned same ID — idempotency works** |
| Unit tests | **23/23 pass** today (authStore, config, http timeout/abort) |
| Error handling | http.js timeout/abort tests pass; M73 verified offline/backend-down popup states |

## Cross-platform consistency

| Input | Web | API `/api/scan/` | Android (M78 device) | Extension contract |
|---|---|---|---|---|
| `https://example.com` | SAFE 2.65% (today) | SAFE 2.65% (today) | SAFE 2.65% (M78) | SAFE 2.65% (today, same endpoint) |

- Same engine/API → identical verdicts. UI presentation differs per platform conventions (acceptable).
- **Client attribution**: investigations carry `client ∈ {web, extension, android, api, unknown}` — verified `extension` live; `android` verified M79 (`"client":"android"` on `inv-abe97cd0c4b2`); web does not auto-record scans (by design).
- **Idempotency**: `client_request_id` dedupe verified live (same request → same `inv-` id).

## Token / sensitive-data exposure check

- Backend uvicorn logs: request lines only, **no Authorization headers/tokens logged**.
- Web: tokens held in React state per-panel (SocPanel/HITL), **not in localStorage**, never rendered; password fields masked.
- Android: token in SharedPreferences plaintext (known LOW finding from M76 — `EncryptedSharedPreferences` recommended for release); `allowBackup=false`; zero `Log.*` calls (M76).
- Extension: token in `chrome.storage` via authStore (M73 verified); never in DOM/console.
- Sweep scripts contained a throwaway analyst JWT — it is **expired** (exp 1796127631) and belongs to test account `review1auditor`/`m79tester` on local Atlas dev DB.

---

## READY module list (demonstration-safe)

**Web:** scanner + verdict display, all 16 panels (Global Dashboard, Email Intel, Threat Intel, Early Warn, Investigations, SOC, Hunt, Campaigns, Graph, Deep Scan, Analytics, Model Eval, Registry, HITL, Compliance), session auth, error/offline states.
**Backend:** all exercised endpoints per `review1_report.md` — scan/ensemble/text/vision/screenshot/domain, auth, investigations, SOC lifecycle + orchestration + copilot, hunt, compliance, forensics (+verify), attack-surface, earlywarn, realtime (non-SSE), discovery.
**Extension:** popup scan flow, analyst-token investigation reporting, timeout/offline handling.
**Android (code-verified; device pending):** URL/Deep/Message/QR/Document scans, history, investigations, settings — per M74–M79 evidence.

## NEEDS FIX / NOT READY

- **D1 vision 500 → FIXED** this session (400 + regression tests, `defect_fixes.md`).
- **Android physical runtime: NOT READY to claim** — device absent.
- Admin-role flows (org_admin keys/SIEM/retention/monitoring/HITL-queue/audit): correctly 403 for analyst — **NOT READY to demo** without admin account.
- Realtime SSE stream, webhook delivery, SIEM export, playbook execution: NOT READY (unexercised/deferred).

## REVIEW 2 deferred

`eval_module` (offline scripts), model-registry promote/artifact admin flows, webhook delivery pipeline, SIEM integration, playbook run engine, orchestration approve→execute chain, attack-surface discover/jobs (no watchlists), earlywarn candidate feedback (empty window), Android QR live-camera remainder (M79).

## Known limitations & risks

1. Android device disconnected — physical re-verification required before demo.
2. `/api/analyze-text/` ~8.7s latency; ensemble+image first-run ~5min on this host (model loads) — warn demoers.
3. Web scans not persisted as investigations (in-memory only) — demo investigations via analyst panels instead.
4. Large uncommitted working tree (M42–M79) — demo from working tree, not a clean checkout.
5. Test accounts (`review1auditor`, `qa_analyst_m69`, `m79tester`) exist in dev Atlas DB.

## Demonstration sequence

**Web (5 min):** `npm run dev` → `localhost:5173` → Start Scan → `https://example.com` → show SAFE 2.65% + engine signals (Advanced view) → open Investigations/SOC/Hunt panels → optionally sign in via HITL/SOC panel for analyst flows.

**Extension (3 min):** load `extension/` unpacked in Chromium → open `https://example.com` → popup shows backend verdict → (optional) sign in → Report → investigation `inv-*` appears in web Investigations.

**Android (only after reconnect):** launch app → URL scan `https://example.com` → SAFE 2.65% → RECENT SCANS → Settings shows backend `192.168.1.4:8000` (update if network changed) → Document Scan with a test PDF → investigation in backend.

**Cross-platform kicker:** scan same URL on all three → identical 2.65%/safe; show `inv-38ecfaa3bb87` (`client:extension`) vs `inv-abe97cd0c4b2` (`client:android`) in `/api/investigations/`.

*Evidence: `evidence/web_accept/*.png`, `evidence/web_audit.json`, `evidence/api_sweep*.json`, `evidence/web_shots/`, live curl outputs above. Nothing staged, committed, or pushed.*
