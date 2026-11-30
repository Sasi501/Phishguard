# M45 — Multi-Channel Threat Protection & Unified Intake: FINAL REPORT

## Verdict: **PASS (backend-verified)** — Android device acceptance pending

- **13 new tests** + 13 M56 contract tests = **26/26 pass**
- No new detection engines — every channel terminates in the same
  M34 investigation pipeline
- Frontend unchanged (existing client screens already satisfy the UX
  contract); backend contract extended additively

## What was built

**`investigation_module/intake.py`** (new, ~150 lines):

- `extract_message_urls()` — SMS/message extraction: multi-URL
  (≤3), bare-domain→https normalization, http/https-only scheme
  policy, obfuscation flags (hxxp/[dot]/shorteners), suspicious-
  language signal (metadata only), privacy-capped sanitized snippet
  (≤280 chars), content hash, truncation flag.
- `envelope()` — versioned `intake-1.0.0` envelope stamped on every
  investigation: client_type, input_type, client_request_id,
  content_hash, submitted_at + whitelisted extraction metadata.
  Client-supplied tenant/role/verdict fields are stripped.

**Pipeline wiring** (`main.py`, `service.py`):

- `record_investigation(..., intake=)` — additive; legacy callers
  unaffected (`intake: null`).
- `POST /api/investigations/` — `kind=text` without explicit `url`
  now extracts embedded URLs and records one idempotent investigation
  per URL (`client_request_id:N` suffix); all other kinds unchanged.

## Verified

- Multi-URL extraction, bare domains, scheme rejection, obfuscation/
  shortener flags, snippet privacy, URL cap, truncation
- Envelope fields + injection stripping + unknown-client normalization
- Intake persistence + idempotency + **tenant-scoped dedup**
  (same request_id across orgs NOT deduped)
- Kind inference consistency across file types
- M56 contract suite still green — no regressions

## Honest gaps

- Android physical-device acceptance still pending (no compile/device
  test this milestone)
- No new UI components — channel badges/retry UX rely on existing
  screens; SMS extraction metadata is available for clients to render
- Email/document/image/QR reuse existing pipelines unchanged
- `suspicious_language`/shortener flags are signals, not verdicts

## Files

- `backend/investigation_module/intake.py` (new)
- `backend/investigation_module/service.py` (+intake field)
- `backend/main.py` (SMS extraction path + envelope stamping)
- `backend/tests/test_m45_channels.py` (new, 13 tests)
- `reports/m45_multichannel/` (8 files)

Nothing staged or committed.
