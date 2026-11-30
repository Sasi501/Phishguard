# M45 — Security Review

| Threat | Control |
|---|---|
| Client-supplied tenant/role/verdict | envelope whitelist drops unknown keys; `_ent_actor` derives org server-side; tested (`org_id`/`role` absent from envelope) |
| Dangerous schemes (javascript:, data:, ftp:) | `_scheme_ok` allows http/https only; tested |
| URL obfuscation (hxxp, [dot], shorteners) | detected → `obfuscation_flags` metadata; de-obfuscated *probe* used for extraction only — flagged, not hidden |
| SMS snippet privacy | sanitized via `sanitize_evidence_text`, capped 280 chars, stored as metadata |
| Input size abuse | text ≤20k chars (truncated flag), ≤3 URLs, file caps inherited (MAX_DOC_BYTES/BASE64) |
| Duplicate floods | per-URL idempotency suffix; `(org,creator,client_request_id)` unique index + DuplicateKeyError path preserved |
| Cross-tenant idempotency collision | dedup scoped per org — tested |
| Internal error leakage | `_internal_error` returns generic 500; extraction failures → explicit 400s |
| No bypass | every channel terminates in the same `record_investigation` + modality pipeline — no parallel engines |
