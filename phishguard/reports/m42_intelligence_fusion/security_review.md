# M42 — Security Review

## Fetch & transport

- The fusion layer performs **zero network fetches**. All ingestion
  reads local stores (`ti_integration` memory index,
  `campaign_observations`, `infra_observations`). Feed fetching remains
  exclusively in `ti_integration`, which already uses M37
  `pinned_requests_session` connect-time SSRF pinning — unchanged.
- If a future adapter fetches feeds directly, it MUST reuse
  `ti_integration._pinned_get` / `pinned_requests_session`.

## Input validation

- Every indicator passes a typed normalizer before storage; unknown
  types, empty values, oversized values (>2048 chars), malformed IPs/
  CIDRs/ASNs/SHA-256/emails are rejected and counted (`invalid`).
- Ingestion batches capped at `MAX_BATCH = 5000`; list endpoints capped
  at `LIST_LIMIT = 200`.
- Feed content remains data-only — never executed, never shelled,
  never logged raw (inherited from `ti_integration` rules).

## Tenant isolation

- `intel_indicators` contains only `scope: "shared"` global
  intelligence. No `org_id`/tenant fields exist in the schema —
  verified by `test_all_indicators_shared_scope_no_tenant_fields`.
- All `/api/intelligence/` read endpoints sit behind `_ent_actor`
  (analyst auth). `POST /ingest/` additionally requires `org_admin`
  via `_comp_admin`.
- Ingestion sources are platform-global stores; no per-tenant data is
  pulled into the shared store by the built-in adapters.

## Secrets

- No API keys, provider secrets, or feed credentials are stored in
  indicators. `tlp` is preserved as an opaque label only.
- `evidence_refs` are bounded to 10 per record; findings in
  `intel_evidence` remain sanitized by `sanitize_evidence_text`.

## Integrity

- Records are upserted, not append-duplicated; `intel_ingestions`
  provides an audit trail of every run (source, stats, invalid
  examples capped at 5).
- Expiry is read-time computed — no destructive lifecycle deletes.
