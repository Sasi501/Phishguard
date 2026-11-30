# M42 — Architecture Audit & Gap Analysis

## Existing surfaces audited

| Surface | Location | Role in M42 |
|---|---|---|
| TI feed fetch + in-memory index | `domain_module/ti_integration.py` | Source of URL/domain indicators; M37 pinned fetch already in place |
| Feed lifecycle telemetry | `intelligence_module/feed_manager.py` (`feed_health()`, `_classify_source`) | Source reliability input; unchanged |
| Risk calibration | `intelligence_module/calibration.py` | Explicitly NOT touched — no weight changes |
| Immutable evidence | `intelligence_module/evidence.py` (`intel_evidence`) | Evidence refs point here; records stay immutable |
| Threat graph | `graph_module/service.py` | Relationship queries reuse graph entity ids where present |
| Campaign DNA / infra / email observations | `campaign_observations`, `infra_observations`, investigations | First-party indicator sources via `ingest_from_observations()` |
| SOC evidence bundle | `soc_module` | Indicators carry `evidence_refs`; SOC linkage unchanged |

## Gaps found → how M42 addresses them

1. **No normalized cross-source indicator store.** TI index is URL/domain
   sets with a source map; observations live in three different schemas.
   → `intel_indicators` with versioned schema `intel-indicator-1.0.0`.
2. **No provenance-preserving dedup.** TI index collapses to sets —
   per-source record IDs and verdicts are lost.
   → per-source entries inside each indicator; conflicts flagged, never
   silently resolved.
3. **No freshness/TTL model for indicators.** Feed freshness exists
   (`feed_manager`), indicator-level expiry did not.
   → per-type TTL + read-time `active|stale|expired` status.
4. **No explainable source-quality stats.** Feed health reports status,
   not invalid/duplicate ratios or analyst outcomes.
   → `source_reliability()` computes ratios from ingestion records and
   honestly reports `insufficient_data` for analyst outcomes.
5. **No tenant/shared classification on intel records.**
   → every indicator carries `scope: "shared"`; no org fields exist in
   the store, verified by test.

## What was deliberately NOT built

- No new feed fetcher — ingestion reads existing indexes/observations.
- No competing threat database — `intel_indicators` is a normalized
  *view*; source-of-truth stores remain authoritative.
- No change to `FUSION_WEIGHTS`, detection thresholds, or calibration.
- No popularity→accuracy mapping anywhere.
