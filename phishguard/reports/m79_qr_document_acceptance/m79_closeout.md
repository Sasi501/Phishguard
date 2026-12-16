# M79 Closeout — QR & Document Scanner Verification

**Date:** 2026-10-02 · Device: Realme RMX3870 **NOT CONNECTED** this session (`adb devices` empty) · Backend live on :8000.

## Verdicts per item

| Item | Verdict | Evidence |
|---|---|---|
| Corrupt PDF → misleading "clean 0%" | **NEEDS FIX → FIXED** | Was genuine defect; backend fusion now returns `inconclusive` + detector `failed` preserved |
| ZIP "inconclusive (1200%)" | **NEEDS FIX → FIXED (Android display)** | Backend score was correct (12.0 = 12%); Android multiplied by 100 again |
| Gallery QR decode (https/http/text/long/params) | **PASS** (M79 device evidence) | Decoded payloads verified; https→SCAN→SAFE verdict; http/text correctly rejected as non-https-URL with payload shown, no auto-navigation |
| Live camera QR decode | **NOT VERIFIED** | Requires physical device — see instruction below |
| Camera permission denial/recovery | **NOT VERIFIED** | Realme blocks `pm revoke`/`appops` for shell uid; dialog-deny path inconclusive. Fresh-install flow verified: permission-required message + ENABLE CAMERA + gallery fallback |
| Document types (pdf/txt/html/png/zip/corrupt/empty/5.4MB) | **PASS** | 8 investigations persisted `inv-*`; empty → honest `status:failed, reason:empty_file` |
| Picker cancel / bg-fg during analysis | **PASS** (M79) | Clean return, no phantom submit; analysis survived backgrounding |
| Backend persistence | **PASS** | `client:"android"`, `kind:"document"`, content_hash, modality refs all stored |

## Defect 1 — Corrupt PDF labelled "clean" (backend)

**Root cause:** `document_module/pdf_analysis.analyze_pdf()` correctly returned `status:"failed"` for unparseable PDFs, but `fusion.fuse_document_risk()` only consumed `signals` — a failed detector contributes zero signals → empty factor list → `risk_level:"clean"`. Detector status was dropped before fusion.

**Fix:**
- `document_module/service.py` — pass `"status"` through to fusion input.
- `document_module/fusion.py` — when **no detector reached `completed`/`completed_empty`** and at least one is `failed`/`error`/`unavailable`, zero signals now yields `risk_level:"inconclusive"` + `inconclusive_reason:"no detector completed analysis"` instead of `clean`. Signals-bearing paths unchanged.

**Live verification (real HTTP):**
```
POST /api/documents/analyze/ doc_corrupt.pdf →
  status:completed | detected_format:pdf |
  detectors.pdf.status:failed |
  fusion.risk_level:"inconclusive" | inconclusive_reason:"no detector completed analysis"
```
Regression: `doc_test.pdf`→clean 0, `doc_unsupported.zip`→inconclusive 0.12 (unchanged), `doc_empty.txt`→`status:failed, reason:empty_file` (unchanged).

**Tests:** `tests/test_document_module.py` +3 tests (`test_corrupt_pdf_is_inconclusive_not_clean`, `test_valid_pdf_still_clean`, `test_fusion_unit_failed_detector`) — **38/38 pass** (7m48s full file).

## Defect 2 — "inconclusive (1200%)" (Android display)

**Root cause:** backend `investigation.risk.score` is **already a percentage** (`round(index*100,1)` or `ensemble_score_percent` — e.g. ZIP index 0.12 → score 12.0). `DocumentScreen.kt` rendered `s * 100` → 1200%.

**Fix:** extracted `formatInvestigationRiskScore()` — displays score directly. The similar `*100` in `ResultScreens.kt` (campaign DNA match score, which IS 0..1 similarity) verified correct and left unchanged.

**Tests:** new `DocumentRiskFormatTest` — 2/2 pass (0 failures; first run caught a wrong expectation `73` vs `72` — `%.0f` of 72.31 = "72", fixed). Full suite rerun exited 0.

## Live-camera QR — instruction for user

Device is disconnected. When reconnected:
1. Ensure backend reachable at the app's configured base URL (Settings).
2. Open **QR SCANNER** → grant camera when prompted.
3. Display `reports/m79_qr_document_acceptance/test_assets/qr_display.html` on the PC monitor (large QR for `https://example.com`) and point the phone's rear camera at it.
4. Expected: decode → "SCAN URL" prompt → PhishGuard verdict. **Never claim PASS without this evidence.**

## Camera permission denial — status

- Verified: fresh install shows "Camera permission is required" + ENABLE CAMERA + working gallery fallback.
- NOT VERIFIED: deny-then-recover cycle — Realme blocks adb permission revocation; requires manual Settings → Apps → PhishGuard → Permissions → Camera → Don't allow, then re-open scanner.

## Files changed

- `backend/document_module/fusion.py` — detector-status-aware inconclusive verdict
- `backend/document_module/service.py` — pass detector status to fusion
- `backend/tests/test_document_module.py` — +3 regression tests
- `android/.../ui/document/DocumentScreen.kt` — score formatting fix + `formatInvestigationRiskScore()`
- `android/.../ui/document/DocumentRiskFormatTest.kt` — new unit test

Nothing staged, committed, or pushed. Backend :8000 + frontend :5173 healthy.
