# M71 HITL Labeling Panel Redesign

## What changed
- **Stylesheet rewritten** (`HITLLabelingPanel.css`, 329 lines) into the M68/M70 navy SOC design language: grouped pending queue, evidence cards, resolution action bar, audit log timeline. All class names preserved — zero TSX contract changes.
- **Keyboard access**: pending-queue rows now `tabIndex={0}` + Enter/Space to load evidence (previously mouse-only `<tr onClick>`).
- **Layout**: pending list (left) → case evidence workspace (center) → resolution + audit log (right/below), matching the InvestigationsPanel master-detail pattern analysts already know.

## Preserved semantics (verified against backend contract)
- `X-ADMIN-KEY` header auth for `/api/hitl/pending/` and `/api/hitl/audit-logs/` — unchanged.
- Resolution buttons: `phishing` / `investigate` only — no invented labels.
- Analyst comment textarea, snapshot-vs-live evidence toggle, audit log — all retained.
- No RBAC or API changes.

## Honest note
This is a **visual + interaction redesign**, not a workflow change: the panel's data model (pending queue → evidence → resolve → audit) was already sound and is preserved exactly.
