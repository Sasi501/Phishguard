# M56 — Residual Risks

## Explicitly NOT claimed

- **Android physical-device acceptance** — instrumented tests exist but
  were not run on hardware; unit tests cover repository logic only.
  Android Kotlin changes (`client_request_id`) are source-verified and
  additive but not compile-verified in this environment (no Gradle run).
- **End-to-end client↔server live tests** — contract tests pin the
  backend shapes each client consumes; no live browser/extension/device
  session was exercised against a running server.

## Known gaps

1. **Android token-expiry UX** — expired analyst token surfaces as a
   generic HTTP error, not a re-login prompt. Needs an OkHttp auth
   interceptor + Settings re-auth flow.
2. **No refresh tokens** — 1 h TTL means hourly re-login on every
   client. Acceptable for analyst tooling; a refresh flow would improve
   UX (backend change, out of scope).
3. **Scan auto-investigations lack idempotency keys** —
   `record_investigation=1` records without `client_request_id`;
   transport-level duplication is prevented (bytes-sent rule) but a
   client retrying the whole scan POST after an ambiguous timeout could
   create two investigations. Low likelihood; documented.
4. **Web token storage is per-panel** — no shared session store;
   signing into one panel doesn't authenticate others. Consistent but
   inconvenient; a shared auth context is future work.
5. **`api_contract_version` is advisory** — clients don't yet assert it
  ; enforcement would need client-side version checks (extension/
   Android update cycles).
6. **Email/document investigation submits run full modality pipelines
   synchronously inside `/api/investigations/`** — large files approach
   the 180 s Android read timeout; the cap (`min(MAX_DOC_BYTES,
   MAX_BASE64_CHARS)`) bounds it but slow OCR/PDF paths could still
   time out client-side while the server completes — the investigation
   may exist server-side unbeknownst to the client (no client_request_id
   on auto-record path; manual submits now carry the key).
7. **Risk-band interpretation** — backend vocabulary
   (`safe|suspicious|phishing|unavailable` + `analysis_status`) is
   consistent; Android maps `low/medium/high` aliases defensively,
   extension uses the 3-state badge. No client invents new verdicts —
   verified by source audit, not by a shared enum (a generated client
   SDK would eliminate drift entirely).
8. **Rate limiting** exists (`_RATE_LIMIT_STORE`) but clients have no
   backoff honoring `Retry-After`.

## Threat-model notes

- `client_request_id` is client-chosen — a malicious client could
  pre-claim keys to suppress others' submissions *within its own org
  only* (dedup is org+creator scoped). Cross-tenant suppression
  impossible.
- Investigation `report` payloads are bounded (`_bounded_report`) and
  secret-sanitized (`_clean`, `_SECRET_RE`) before storage — verified
  by existing M34 tests.
- Extension token never reaches content scripts (`storage.session`
  trusted-contexts) — M36 invariant preserved; popup.js change adds no
  new token exposure.
