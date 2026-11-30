# M52 — Export Integrity Tests

Covered by `tests/test_compliance.py::TestExports` (5 tests, all pass).

| Test | Proves |
|---|---|
| `test_incident_export_with_notes_and_verify` | incident export embeds notes; sha256 is 64-hex; `verify` returns `intact: true` with matching recomputed hash |
| `test_tamper_detected` | mutating a stored item's `action` field → `verify` returns `intact: false` |
| `test_audit_export_category_filter` | category filter restricts exported audit events |
| `test_export_tenant_isolation` | cross-tenant list/get/verify all denied; orgB export contains only orgB events |
| `test_export_audit_record` | every export writes `compliance.export` to `admin_audit` |

## Integrity mechanism

- Items are canonicalised (`json.dumps(sort_keys=True,
  separators=(",",":"), default=str)`) then SHA-256 hashed.
- Manifest persisted in `compliance_exports` with `generated_at`,
  `actor`, `org_id`, `filters`, `item_count`, `sha256`.
- `POST /api/compliance/exports/{id}/verify/` recomputes over stored
  items and compares — detects payload tampering.
- `_scrub` strips `_`-prefixed internal fields before export.

## Limits

- Hash covers the item payload, not the manifest metadata — manifest
  fields (timestamps, filters) are trusted store records, consistent
  with the append-only audit model.
- Verification proves payload integrity *as stored*, not provenance of
  the original events (which lives in `admin_audit`/`soc_events`).
