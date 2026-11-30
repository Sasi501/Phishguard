# M51 — Threat Hunting & Advanced Search: Final Report

## Verdict: PASS

A structured, validated, tenant-scoped hunt engine now spans PhishGuard's
intelligence stores, with saved searches, pivoting, audit records and a
dashboard panel — without exposing unrestricted database queries.

## Delivered

**`backend/hunt_module/engine.py`** (~600 lines)

- **Entity registry** (`ENTITY_LEGS`): 11 searchable entities across 7
  collections — investigations, SOC incidents, campaign observations,
  campaigns, graph entities, infra observations, intel evidence.
- **Structured spec**: entity, free-text `q`, field/operator filters,
  date ranges, `or` branches (depth ≤1, ≤4), bounded limit/offset/
  timeout. Validated before any query is built.
- **Injection-proof compilation**: every leg compiles to whitelisted
  (collection, field, operator) clauses; `$`-prefixed values, dict
  operands, unknown fields and unknown operators are rejected. `contains`
  values are `re.escape`d.
- **Tenant isolation**: org-owned collections inject `org_id` from the
  resolved analyst; shared infrastructure stores expose only non-org
  data. Verified cross-tenant for search, saved searches, pivots.
- **Saved searches**: `hunt_searches` collection, org-scoped CRUD +
  run/archive, ≤200 active per org, spec re-validated on every run.
- **Pivoting**: `/api/hunt/pivot/` relates domains/IPs/campaigns/brands/
  hashes/investigations/incidents through the threat graph, infra
  observations, campaign observations and evidence→investigation links;
  ≤100 related items, all with source provenance.
- **Audit**: every executed search writes `hunt_audit` (org, actor,
  entity, filter field names, counts, partial flag) — values are not
  logged.
- **Bounded**: per-leg fetch ≤500, page ≤200, timeout 200 ms–10 s per
  leg, timed-out legs flagged `partial` rather than failing silently.

**`backend/phase2_store.py`** — memory-backend matcher extended with
dotted paths, operator dicts (`$eq/$ne/$in/$nin/$regex/$gte/$lte/$gt/$lt/
$exists`), array-contains semantics and `$or`/`$and` — parity with the
Mongo query subset the engine emits, so tests exercise real semantics.

**API** — 6 endpoints under `/api/hunt/` (search, saved-search CRUD+run,
pivot), all behind `_soc_actor` (analyst auth).

**Frontend** — `HuntPanel.tsx` + NavigationBar "Hunt" toggle: query
builder, results with per-leg status, pagination, pivot view, saved
searches. `tsc -b` + `vite build` clean.

## Evidence

- **26 new tests** (`test_hunt_module.py`) — validation/injection,
  cross-store search, tenant isolation, filters/date/`in`/`contains`,
  dotted-field IP search, hash→evidence, email scoping, pagination,
  audit records, OR branches, saved-search lifecycle, 4 pivot tests.
- Targeted: 67 passed (hunt + copilot + file_intel).
- Performance: ~2–4 ms per multi-leg search at 600 docs (in-memory).
- Full regression: see `regression_results.md`.

## Honest limitations

- Regex `contains` searches don't use indexes — fine at current scale;
  index plan documented for growth.
- Email entity covers investigation metadata only — MIME bodies aren't
  indexed for hunting.
- `soc_notes`, copilot responses and forensic reports are reachable via
  pivots, not first-class hunt entities.
- Org-less stores (graph/infra/campaigns/evidence) are shared by design;
  only org-owned collections carry `org_id` filtering.
- `hunt_audit` has no TTL index yet — recommended for production.
