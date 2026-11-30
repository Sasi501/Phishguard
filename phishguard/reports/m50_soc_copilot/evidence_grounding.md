# M50 — Evidence Grounding

## Grounding contract

Every answer is produced from a **citation-able evidence bundle** —
there is no other data source. Bundle items:

| Kind | Source | Content |
|---|---|---|
| `incident` | `soc_incidents` | title, severity, state, priority, URL, description |
| `note` | `soc_notes` | analyst note bodies (author-attributed) |
| `timeline` | `soc_events` | compact audit digest (last 15 actions) |
| `evidence` | `intel_evidence` | finding summaries for scan_ids in `evidence_refs` |
| `investigation` | `investigations` | linked investigation kind/target/risk/narrative |

Caps: ≤40 items, ≤600 chars/item, ≤60 evidence rows, ≤10 scan ids.

## Citation enforcement

- Deterministic mode: the template only emits sentences built from
  bundle items; each carries its `[ev-N]` marker; `citations[]` lists
  kind/source/meta for every marker used.
- LLM mode: prompt mandates `[ev-N]` per factual claim;
  `_validate_citations` strips markers not present in the bundle and
  reports the removal count (`fallback_reason` field).
- Epistemics legend returned with every answer:
  - **facts** — statements ending `[ev-N]` cite stored evidence.
  - **interpretations** — model prose labelled `Interpretation:`.
  - **hypotheses** — anything labelled `Hypothesis:` is unconfirmed.
- `_DISCLAIMER` + `containment: none` on every response.

## What the copilot cannot do

- Cannot see evidence not attached to the authorized incident
  (cross-scan/cross-tenant queries impossible by construction).
- Cannot fabricate citations — deterministic mode has no free text;
  LLM mode strips invalid markers.
- Cannot act — read-only module; containment requires the existing
  human SOC workflow (transition/adjudicate endpoints, unchanged).

## Known grounding limits (see residual_risks.md)

- LLM prose between citations is interpretation, not verified fact —
  labelled as such but not machine-verified sentence-by-sentence.
- Bundle is a bounded digest (40 items/600 chars) — detail truncation
  means the model reasons over summaries, not raw payloads.
- `intel_evidence.finding` is itself sanitized stored output — the
  copilot inherits upstream sanitization, it does not re-derive facts.
