# M45 — Adversarial & Failure-Recovery Evidence

## Adversarial tests (test_m45_channels.py)

- `javascript:`/`ftp:`/`data:` URLs → zero extracted (scheme policy)
- `hxxp://evil[dot]example[dot]com` → obfuscation flags recorded
- `bit.ly` shortener → flagged + listed (not auto-verdicted)
- 10 URLs in one SMS → capped at 3, `dropped_over_limit` counted
- 20k+ char message → `truncated:true`, snippet ≤280 sanitized chars
- Envelope injection (`org_id`,`role` keys) → stripped by whitelist
- Same `client_request_id` across orgs → NOT deduplicated (tenant-safe)

## Failure-recovery (inherited + verified)

- Backend unavailable → clients show retry; `duplicate:true` responses
  are safe to retry (idempotent).
- Token expiry → 401 → clients re-auth (existing behavior, M56).
- Partial extraction failure → per-URL loop; one bad URL 400s only
  that submission path (each URL validated before analysis).
- Corrupt file → document pipeline handles (existing limits/guards).
- Offline extension inference → client-side heuristic only, clearly
  labelled local vs server analysis (extension popup unchanged).
- Network interruption mid-batch → each investigation is an
  independent idempotent record; resubmission dedups.

## Not silently lost

Every submission either returns an investigation record, an explicit
`duplicate`, or a structured error — no silent drop path added.
