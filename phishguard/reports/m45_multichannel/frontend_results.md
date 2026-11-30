# M45 — Frontend / Client UX

## What exists (verified, unchanged)

- Web dashboard: investigation submission + status via existing panels
- Chrome extension popup: report button (M56 URL fix + idempotency key)
- Android: share intent + QR scanner → `/api/investigations/` with
  `client_request_id` (M56)
- Email/document/image/QR: file upload path with kind inference

## M45 additions

- SMS/message text submissions now return `extraction` metadata
  (obfuscation flags, shortener list, suspicious-language bool,
  sanitized snippet) alongside per-URL investigations — clients can
  surface "why this looked suspicious" without exposing internals.
- Every investigation record now carries the `intake-1.0.0` envelope —
  channel/source is explicit (`client_type` + `input_type`) enabling
  consistent channel badges in existing UIs.

## Honest limitations

- No new UI components were added this milestone — channel indicator,
  progress and retry UX rely on existing client screens; dedicated
  SMS-source badge rendering is a follow-up.
- Android physical-device acceptance remains **pending** — Kotlin
  changes from M56 were additive but not device-verified.
- Offline extension inference is client-side heuristic; it does not
  call this pipeline and results are not persisted server-side.
