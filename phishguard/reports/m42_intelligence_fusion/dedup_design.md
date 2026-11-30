# M42 — Deduplication & Correlation Design

## Identity

`indicator_id = <type>:<sha256(canonical_value)[:16]>` — deterministic,
stable across restarts and sources. Same canonical value + same type =
same indicator, regardless of which source reported it.

## Merge semantics

- Upsert keyed on `indicator_id`.
- Each source gets its own entry under `sources{}` — **source-specific
  identity is preserved** (source_record_id, verdict, timestamps,
  confidence, TLP, evidence_refs).
- `first_seen`/`last_seen` take min/max across sources; `expires_at`
  refreshes on each observation.
- Re-ingesting identical records is a no-op update (`duplicates`
  counter) — verified idempotent.

## Conflict handling

- Verdicts are stored **per source**, never averaged or overwritten.
- `conflict: true` is set when ≥2 sources carry *different* verdicts
  (`malicious` vs `benign`, etc.). The indicator is not resolved —
  consumers see the disagreement explicitly.

## Correlation — what does NOT happen

- Indicators are **never merged** because they share hosting, ASN, IP,
  or nameserver. Verified by `test_shared_hosting_no_merge`.
- `relationships()` only links indicators sharing explicit
  `evidence_refs` (same observation batch). Shared hosting produces no
  link — matching the M54 lesson that shared infra is weak evidence.

## Campaign/infra correlation

- `campaign`, `cert_fp`, `nameserver`, `infra_cluster` indicators give
  hunt/earlywarn/graph stable join keys. Graph edges remain owned by
  `graph_module`; this layer does not duplicate them.
