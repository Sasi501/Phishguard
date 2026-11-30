# M46 — Integrity Validation

## Report integrity

- `evidence_manifest[]`: per-source `{source_type, source_id,
  collection, sha256, present}` — every timeline source hashed
- `manifest_sha256` over canonical JSON of the manifest
- `verify_report()` recomputes manifest hash (tamper detection) and
  spot-checks ≤25 present sources: `source_missing` /
  `content_changed` drift reported
- Missing/unavailable sources recorded as `present:false` — never
  silently dropped

## Chain of custody

- Reports store `generated_by`, `generated_at`, `org_id`, scope
- Source evidence remains immutable (M19 append-only unchanged)
- Verification is repeatable: same report + same sources → same result

## Privacy

- Findings/details truncated (160 chars); no credentials, tokens, or
  personal data are pulled into manifests — only store docs hashed
- Analyst notes capped at 2000 chars, stored as data only
