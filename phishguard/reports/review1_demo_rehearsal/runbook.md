# REVIEW 1 — Final Demonstration Rehearsal & Runbook

**Date:** 2026-10-02 · All services verified live at rehearsal time.

## 1. Service state at rehearsal

| Service | Endpoint | Status |
|---|---|---|
| Backend (FastAPI + engines) | `http://127.0.0.1:8000` | **200** — `status:ok`, all engines ready (`url_ml`, `nlp`, `vision`), persistence `mongodb / connected / reachable`, `memory_fallback_active:false` |
| MongoDB | MongoDB Atlas cloud (`MONGODB_URI` in `backend/.env`) | connected — no local Mongo needed |
| Frontend (Vite/React) | `http://localhost:5173/` | **200** |
| Chrome Extension | `phishguard/extension/` (MV3, unpacked) | files present; 23/23 unit tests pass; M73 real-browser E2E on record — **reload the unpacked extension before demo** |
| Android | Realme RMX3870 | **NOT CONNECTED** (`adb devices` empty) — Android demo excluded |

## 2. Startup procedure

```bash
# Terminal 1 — backend (from phishguard/backend, venv_win)
cd phishguard/backend
../venv_win/Scripts/python.exe -m uvicorn main:app --host 127.0.0.1 --port 8000

# Terminal 2 — frontend (from phishguard/frontend)
cd phishguard/frontend
npm run dev          # → http://localhost:5173

# Extension — chrome://extensions → Developer mode → Load unpacked → phishguard/extension
# (if already loaded: click reload icon after any backend restart)
```

Verify before demo:
```bash
curl http://127.0.0.1:8000/api/health/   # expect "status":"ok", persistence.state:"connected"
curl -o /dev/null -w "%{http_code}" http://localhost:5173/   # 200
```

## 3. Demo sequence (all real, no fabricated data)

### Act 1 — Web URL scan (~5 s)
1. Open `http://localhost:5173/`
2. Enter `https://example.com` → Scan
3. **Expected (verified live today):** SAFE verdict, risk **2.65%**, engine status panel shows `url_ml: available/applicable`, `nlp`/`vision: unavailable (not applicable — no text/image submitted)` — honest per-engine status, not a defect.
4. Backend evidence: `POST /api/scan/` → 200 in **0.8 s**.

### Act 2 — Investigation persistence
1. In the analyst panels (Investigations), open existing records — real data on display:
   - `inv-b20c4f9a95d7` — url `https://example.com` → safe 2.65
   - `inv-abe97cd0c4b2` — document `doc_test.pdf` → clean 0
   - 16 investigations total in the default org
2. **Do NOT** present `inv-d86a4e4d0d14` (corrupt PDF) as current behavior — it was recorded **before** the fusion fix and legitimately shows the old `clean` verdict (immutable historical record). A *new* corrupt-PDF submission now returns `inconclusive` — if time permits, resubmit `test_assets/doc_corrupt.pdf` to show the fixed behavior.

### Act 3 — SOC workflow
1. Open SOC panel → incidents list (5 real incidents: `inc-a465a792f011` triaged, `inc-dfc7c3967a1c` triaged, 3 open).
2. Safe live actions as analyst: view incident, add note, transition own incident. `inc-a465a792f011` already has audit history (created→triaged→note→report→assigned).
3. **Do not click** adjudicate/assign-to-other/close — these are lead-only and will correctly 403 for the demo analyst account.

### Act 4 — Chrome Extension
1. Open any normal page (e.g. `https://example.com`) → click PhishGuard extension icon → scan.
2. **Expected:** same engine → SAFE ~2.65%; investigation submitted with `client:"extension"` (idempotency dedupe verified — repeated submits return same `inv-` id).
3. Backend evidence: `POST /api/investigations/` → `inv-*` record with `client` field.

### Act 5 — Document/QR (optional, needs prep)
- Document scan on web/backend exists via `/api/documents/analyze/` and Android app — **Android not available**; web document upload panel can show `doc_test.pdf` → clean 0 if the UI exposes it.
- QR camera decode: **NOT VERIFIED** — do not demo live camera.

## 4. Known slow operations — presenter notes

| Operation | Time | Guidance |
|---|---|---|
| URL scan (`/api/scan/`) | **~0.8 s** | safe to demo live |
| Investigation submit (url kind → ensemble) | **~13 s** | warn audience; spinner is normal |
| `/api/analyze-text/` | **~8.7 s** | SHAP explainer — expect delay |
| `/api/analyze-vision/` valid image | **~45 s** | model inference; first cold run can be minutes — warm it up before demo if used |
| Document analyze | seconds | fine |

## 5. What must NOT be presented as complete

- **Android app** — no device connected; M74–M79 evidence exists but no live demo.
- **QR live camera decode** — never physically verified.
- **Camera permission deny/recovery** — Realme blocks adb revocation; inconclusive.
- **org_admin / SOC-lead / viewer workflows** — no authorized accounts exist; admin-key (HITL) works but org-role admin paths are unverified end-to-end.
- **Release APK** — signing env vars unset; only debug builds exist.
- **`eval_module`** — offline scripts only, no API.
- Old investigation `inv-d86a4e4d0d14` shows pre-fix corrupt-PDF verdict (historical, correct as recorded).

## 6. Security / sensitive-data check

- Analyst tokens: signed, **1 h expiry**, sent as `Authorization: Bearer` only; web UI keeps token in React state (not localStorage); Android uses SharedPreferences with `allowBackup=false`.
- `X-ADMIN-KEY` / `APP_SECRET_KEY` / `MONGODB_URI` live only in `backend/.env` — **never display `.env`, `/docs` is fine but don't show env panels**.
- Demo accounts (`review1auditor`, etc.) are throwaway test users — do not show real credentials; tokens minted for testing expire within 2 h.
- No tokens/secrets appear in scan results, logs reviewed, or UI.

## 7. Recovery steps

| Failure | Action |
|---|---|
| Backend down | restart uvicorn (above); health must return `persistence.state:"connected"` |
| Mongo unreachable | check Atlas network/IP allowlist; app degrades to memory mode — **restart after fixing** and verify `memory_fallback_active:false` |
| Frontend blank | `npm run dev` restart; confirm :5173 |
| Extension errors | chrome://extensions → reload; verify backend reachable |
| Scan hangs >30 s | check backend log; retry once — do not present stale verdicts |
| 401 on analyst panels | token expired (1 h) — re-login via UI or mint fresh (dev only) |

## 8. Verdict

**Demo-ready for Web + Extension + backend APIs.** Android excluded (no device). All demonstrated outputs are live engine results persisted to MongoDB — nothing fabricated. Runbook verified against running services at rehearsal time.
