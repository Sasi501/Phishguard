# M46 — Timeline Schema

Endpoint: `GET /api/forensics/timeline/?domain=|incident_id=|
campaign_id=|hash=|limit=`

## Event object

| Field | Type | Meaning |
|---|---|---|
| source_type | str | infra_observation, campaign_observation, investigation, soc_incident, soc_audit, soc_note, intel_evidence, intel_indicator, document_report, orchestration_approval |
| source_id | str | stable ID in the source collection |
| event_time | float\|null | original source timestamp; null if unknown |
| ingested_at | float\|null | storage clock — NEVER used as event_time substitute |
| timestamp_confidence | str | `source` (event_time known) or `ingestion_only` |
| kind | str | event classification |
| detail | object | bounded per-kind payload (≤160-char findings) |
| tenant_scope | str | org_id or `shared` |

## Sort order

`(event_time or ingested_at, ingested_at)` ascending — out-of-order
source timestamps sort correctly without rewriting.

## Bounds

`limit ≤ 500`; per-source collection queries bounded at `limit`.
Missing stores return empty sections, never errors.
