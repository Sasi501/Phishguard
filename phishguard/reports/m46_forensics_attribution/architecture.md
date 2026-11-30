# M46 — Architecture

## Reused (read-only)

infra_observations (M48), campaign_observations + Campaign DNA,
intel_evidence (M19 append-only), investigations (M34), soc_incidents/
soc_notes/soc_audit (M32), intel_indicators (M42), orch_approvals
(M43), graph/campaign services via stored IDs.

## New: `forensic_module/service.py` (~500 lines)

- `build_timeline()` — merges 9 evidence stores chronologically.
  Every event keeps `event_time` (source clock) AND `ingested_at`;
  `timestamp_confidence` = `source` | `ingestion_only` — ingestion
  time is never substituted for event time. Out-of-order source
  timestamps are sorted, never rewritten.
- `reconstruct_campaign()` — pairwise edge builder over campaign-
  seeded domains: same_cert/same_page_hash → strong_technical;
  nameserver-set/url-pattern/sender → probable_campaign; IP/ASN/MX/
  hosting/ESP/feed-cooccurrence → **capped at hypothesis**.
- `forensic_report()` + `verify_report()` — structured report with
  SHA-256 evidence manifest; verify recomputes manifest hash and
  spot-checks ≤25 source hashes for drift/missing.

## Collections

Reads only; writes `forensic_reports` (new). No mutation of evidence.
