# M42 — Adversarial / Fixture Test Report

Suite: `tests/test_intel_fusion.py` — 19 tests, in-memory store.

## Required scenarios → coverage

| Scenario | Test(s) | Result |
|---|---|---|
| Duplicate indicators across sources | `test_duplicate_across_sources_preserves_provenance` | PASS — one record, both source entries kept |
| Conflicting source verdicts | `test_conflicting_verdicts_flagged_not_merged` | PASS — `conflict:true`, both verdicts preserved |
| Stale & expired indicators | `test_expired_and_stale_status`, `test_expiry_never_deletes` | PASS — read-time status, no deletion |
| Malformed records | `test_malformed_records_rejected_counted`, normalization rejects | PASS — 4/5 rejected, counted, examples bounded |
| Shared hosting false correlation | `test_shared_hosting_no_merge` | PASS — separate indicators, no relationship link |
| Cross-tenant isolation | `test_all_indicators_shared_scope_no_tenant_fields` | PASS — shared scope only, no tenant fields |
| Feed outage & recovery | `test_ti_index_adapter_skips_unavailable` | PASS — unavailable sources skipped, never fabricated |
| Repeated ingestion / idempotency | `test_idempotent_reingest` | PASS — second run = duplicates, count stays 1 |

## Additional adversarial checks

- **Normalization attacks**: `no-dot`, `has space.com`, `a/b.com`,
  empty strings, non-dict records, unknown types, oversized values —
  all rejected before storage.
- **Case/format tricks**: `EVIL.example.` vs `evil.example`,
  uppercase SHA-256, `HTTPS://Example.COM:443` — canonicalize to one
  indicator (dedup works, attacker can't evade by case).
- **Conflict abuse**: a malicious source cannot overwrite another
  source's verdict — entries are keyed per source.
- **Score inflation attempt**: N/A by design — source count feeds no
  scoring path; verified no code path reads `len(sources)` into any
  risk value.

## Honest scope note

These are controlled fixtures on the in-memory store. They validate
ingestion/dedup/lifecycle machinery — **not** production detection
accuracy. No claim of field performance is made.
