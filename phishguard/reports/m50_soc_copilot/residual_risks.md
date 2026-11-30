# M50 — Residual Risks & Limitations

## LLM-path risks (unexercised live)

1. **Live Gemini call NOT TESTED** — `.env` keys are placeholders; the
   LLM path is code-reviewed and unit-tested at the seams
   (`_validate_citations`, `_render_items`, gating) but never ran against
   a real model. First production use may surface prompt-format or API
   issues — mitigated by automatic fallback to deterministic mode.
2. **Indirect prompt injection** — evidence findings embed sanitized
   email/web/attachment text. Wrapping + prompt rules are defence in
   depth, not a guarantee; a persuasive payload could bias LLM
   *interpretation*. It cannot cite fake evidence (stripped), exfiltrate
   (no tools), or act (read-only).
3. **Interpretation ≠ fact** — LLM prose between citations is labelled
   but not sentence-level verified. Analysts must treat non-cited text
   as advisory.

## Coverage limits

4. **Bundle is a digest** — 40 items × 600 chars; large incidents lose
   detail. The copilot reasons over summaries; it cannot "read" full
   reports on demand (no retrieval tool loop).
5. **No cross-incident memory** — each ask is independent; the copilot
   cannot correlate across incidents/orgs (by design) and has no
   conversation state.
6. **`intel_evidence` lacks org_id** — tenant isolation relies on the
   reference-graph path. Sound for this module (callers can't name
   evidence), but schema hardening is recommended.
7. **Template fallback is keyword-routed** — intents outside the six
   buckets degrade to a generic summary; still fully cited.
8. **No frontend** — API-only this milestone; SOC UI integration is a
   follow-up (existing SOC workflows untouched).

## Explicit non-capabilities (by design)

- No containment/blocking/isolation actions — `CONTAINMENT_ACTIONS` is
  empty; any future capability requires separate approval.
- No verdicts — copilot output is decision support; adjudication remains
  lead-only via existing endpoints.
- No autonomous hunting — answers only about the specified incident.
