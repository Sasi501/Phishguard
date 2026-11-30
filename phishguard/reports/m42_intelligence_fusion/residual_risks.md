# M42 — Residual Risks & Known Gaps

1. **URL-level feed fidelity** — TI adapter emits domain indicators
   only; `_TI_URL_INDEX` URLs are not attributable per-source without
   re-parsing payloads. Exact-URL indicator coverage is partial.
2. **Quadratic ingest on memory backend** — fine for tests/dev; Mongo
   index on `indicator_id` needed for production scale (see
   performance.md).
3. **No analyst-outcome linkage yet** — `analyst_confirmed_outcomes`
   honestly reports `insufficient_data`; wiring `analyst_feedback` /
   `earlywarn_feedback` verdicts into per-source accuracy stats is a
   follow-up requiring labelled-data volume.
4. **No email-investigation adapter** — schema supports email/
   email_domain/sender indicators; bulk ingest from investigations is
   not wired (hunt/SOC already cover investigation search).
5. **Ingestion is manual/scheduled-call only** — `POST
   /api/intelligence/ingest/` (admin) or `run_ingestion()`; no cron/
   background scheduler added in this milestone.
6. **Relationship discovery is shallow** — only shared `evidence_refs`;
   graph-module edges are not yet joined into `relationships()` output.
7. **TLP is pass-through** — stored and returned, but no enforcement
   policy consumes it yet.
8. **Synthetic-fixture scope** — dedup/conflict/lifecycle validated on
   fixtures; no production accuracy claim.
