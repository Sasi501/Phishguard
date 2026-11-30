# M44 — Architecture

## Reused (not duplicated)

| Existing | Reused for |
|---|---|
| `discovery_module.brand_intel` | similarity primitives (`_fold`, `_edit_distance`, `_decode_idn`, `_labels`, `_registrable`, `_is_official`) — imported, not reimplemented |
| `infra_observations` (M48) | passive DNS/TLS/ASN observation corpus + change history |
| `campaign_observations` | Campaign DNA domains/brand tokens |
| `intel_indicators` (M42) | normalized indicator matches per domain |
| `infra_module.changes`/`collectors` | signature shape + M37 pinned transport (unchanged) |
| M55 `dashboard_module` + GlobalDashboard | exposure summary section added (additive) |

## New: `attack_surface_module/service.py` (~500 lines)

Collections: `as_watchlists`, `as_candidates`, `as_exposure`,
`as_relations`, `as_jobs` — all tenant-scoped except shared corpora
reads (infra/campaign/indicator stores are already global).

Flow: watchlist → `discover()` scans passive corpora → candidates
(method/confidence/evidence) → analyst confirm/dismiss →
`evaluate_domain`/`domain_timeline`/`exposure_relations` for drill-down
→ bounded `as_jobs` for scheduled re-evaluation.

## Passive-only boundary

The module performs **zero network I/O**. All "discovery" reads
already-collected stores. RDAP/WHOIS is explicitly NOT fetched —
registration/expiry fields return `null` with an honest note. Any
future active verification requires a separate authorized feature.
