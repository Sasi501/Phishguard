# M46 — Evidence & Timeline Model

## Timeline event

```
source_type, source_id, event_time, ingested_at,
timestamp_confidence (source|ingestion_only), kind, detail,
tenant_scope (org_id | "shared")
```

Sources merged: infra_observations, campaign_observations,
investigations, soc_incidents, soc_audit, soc_notes, intel_evidence,
intel_indicators (domain pivot), document_reports (hash pivot),
orch_approvals (approval events).

## Timestamp honesty

- `event_time` = source timestamp when present, else `None`
- `ingested_at` = storage clock, always recorded separately
- `timestamp_confidence="ingestion_only"` flags events where only the
  ingestion clock exists — displayed as such, never backdated
- Sort key prefers event_time; out-of-order sources preserved

## Immutability

- M19 `intel_evidence` is append-only (unchanged)
- Reports reference source IDs + SHA-256 hashes; sources are never
  modified by this module
- `forensic_reports` records are insert-only (no update/delete path)
