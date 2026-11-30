# M45 — Channel Inventory & Contract

## Channels → pipeline mapping (all reuse M34 `/api/investigations/`)

| Channel | client_type | input_type | Path |
|---|---|---|---|
| Web dashboard | web | url/text/email/document/image/qr | `POST /api/investigations/` multipart |
| Chrome extension | extension | url | same endpoint (`client=extension`) |
| Android share/QR | android | url/document/image/qr | same endpoint (`client=android`) |
| Email (.eml/.msg) | any app | email | filename inference → `email_analyze` (M29/M39) |
| SMS/message text | any app | sms_message | NEW: `extract_message_urls` → per-URL ensemble |
| Document/image/QR | any app | document/image/qr | `document_analyze` (M30/M49) |

## Intake envelope (`intake-1.0.0`)

`investigation_module/intake.py::envelope()` stamps every record:
`intake_version, client_type, input_type, client_request_id,
content_hash, submitted_at` + whitelisted extraction metadata
(snippet ≤280 chars sanitized, obfuscation_flags, suspicious_language,
shorteners, truncated, totals). **Client-supplied org_id/role/verdict
fields are never propagated** — auth context stays server-derived
(`_ent_actor`).

## What changed

- `investigation_module/intake.py` (new): multi-URL extraction,
  obfuscation/shortener/language *flags* (metadata, never verdicts),
  dangerous-scheme rejection, privacy-capped sanitized snippet,
  content hash, versioned envelope.
- `record_investigation(..., intake=)` — additive field; legacy
  callers get `intake: null`.
- `/api/investigations/` — kind=text without explicit `url` now
  extracts embedded URLs (≤3) and records one idempotent investigation
  per URL (`client_request_id:N` suffix preserves idempotency).

## Unchanged contracts

Risk vocabulary, error `detail` shapes, kind inference, idempotency
key `(org_id, creator, client_request_id)`, SOC linking, auth — all
preserved; M56 contract tests still pass (13/13).
