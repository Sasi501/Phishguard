# M50 — Copilot Architecture

## Audit of existing AI/narrative generation

| Component | What it does | LLM? |
|---|---|---|
| `ensemble_module/fusion_engine.py::generate_xai_summary` | Gemini-powered XAI paragraph for end-user scan results; key pool + 15 s timeout + deterministic fallback | yes (optional) |
| `forensic_module/service.py::_build_narrative` | Deterministic 3–6 sentence incident narrative for forensic reports | no (by design) |
| `document_module/service.py::_narrative`, `email_module/service.py` | Templated summaries | no |
| SOC module | incidents/notes/evidence/reports — no AI surface | no |

**Gap:** no analyst-facing conversational assistant existed; forensic
narratives are static templates; the only LLM call is a single-sentence
XAI blurb with no grounding/citation contract.

## New component — `soc_module/copilot.py`

```
POST /api/soc/incidents/{id}/copilot/ask/     {question}
POST /api/soc/copilot/responses/{rid}/feedback/  {rating, comment}
GET  /api/soc/copilot/feedback/               ?incident_id=
```

### Ask pipeline

1. **Authorize** — `soc_service.get_incident(actor, id)` enforces the
   same org scoping as every SOC read (cross-org ⇒ LookupError ⇒ 404).
2. **Assemble bundle** (`_incident_bundle`) — incident fields, analyst
   notes, audit-timeline digest, `intel_evidence` rows reachable only via
   the incident's `evidence_refs[].scan_id`, and linked `investigations`
   filtered by `org_id`. Every item gets a stable citation id `ev-N`,
   kind, source and sanitized text (≤600 chars, ≤40 items).
3. **Answer** — two modes:
   - `llm`: only when `GEMINI_API_KEY(S)` configured; prompt wraps every
     item in `<untrusted_data>` blocks with strict grounding rules;
     response citations are validated — markers referencing non-existent
     items are stripped and counted.
   - `deterministic`: template answer over the same bundle, intent-routed
     (summary/timeline/campaign/risk/evidence/steps/report). Always
     available; used whenever the LLM is absent or fails.
4. **Persist** — `copilot_responses` record (org_id, question, mode,
   citations, bundle size) for audit + feedback linkage.
5. **Return** — answer + citations + `epistemics` legend + disclaimer +
   explicit `containment: none` statement.

### Feedback & evaluation

- `copilot_feedback` — org-scoped up/down + comment per response;
  `feedback_summary` gives count/positive-rate/per-mode breakdown for
  response-quality evaluation.
- Every response is persisted, so offline evaluation can replay
  question→answer→feedback triples.

## Security architecture

- **Read-only by construction** — the module's only writes are its own
  `copilot_responses`/`copilot_feedback` collections. `CONTAINMENT_ACTIONS`
  is an empty tuple; no transition/adjudicate/assign/block calls exist.
- **Tenant isolation** — incident via `_get_scoped`; evidence via
  authorized refs only; investigations double-filtered by org_id;
  feedback responses verified by org_id before write.
- **Injection defence** — `_safe()` strips control chars, neutralizes
  `untrusted_data` escape tags and active-content tags
  (script/iframe/object/embed/form/meta/link/base); `_render_items()`
  wraps every item; the prompt declares block content as data.
- **Honest degradation** — `mode` + `fallback_reason` are always
  reported; `epistemics` labels facts vs interpretations vs hypotheses.
