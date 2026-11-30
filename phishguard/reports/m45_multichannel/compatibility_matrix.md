# M45 — Compatibility Matrix

| Property | Web | Extension | Android | SMS/text | Email | Doc/Image/QR |
|---|---|---|---|---|---|---|
| Endpoint | /api/investigations/ | same | same | same | same | same |
| Auth | Bearer analyst | Bearer | Bearer | Bearer | Bearer | Bearer |
| Idempotency | client_request_id | ✓ (M56) | ✓ (M56) | `:N` suffix per URL | ✓ | ✓ |
| Scheme policy | http/https only | same | same | same (`_scheme_ok`) | n/a | n/a |
| Risk vocabulary | ensemble bands | same | same | same | fusion risk_level | fusion risk_level |
| Error shape | `{detail}` | same | same | same | same | same |
| Tenant context | server-derived | same | same | same | same | same |
| Intake envelope | intake-1.0.0 | same | same | same + extraction meta | same | same |

## Verification

- `test_m45_channels.py` (13 tests) + `test_m56_contracts.py` (13) =
  26 pass — normalization, scheme rejection, dedup, tenant-scoped
  idempotency, envelope whitelist, kind inference consistency.
- Real-device E2E for Android remains **pending physical testing** —
  not claimed.
