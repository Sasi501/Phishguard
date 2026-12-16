# M71 Limitations — Honest Disclosure

1. **No pixel-level inspection by the agent.** This model cannot view images; all screenshot QA is capture + DOM/metrics based. `contact_sheets/` and `shots/` are provided for human review — see `visual_review_checklist.md`.
2. **No screen-reader pass.** ARIA was audited statically and via Playwright; NVDA/VoiceOver traversal not performed.
3. **No automated axe/Lighthouse run.** Contrast audited by design-token inspection only.
4. **XAI panel not structurally rebuilt.** Assessment showed it already met the separation-of-concerns requirement; changes were verification + screenshot coverage, not a rewrite. If the owner wants a different visual treatment, that's a follow-up.
5. **Relation Graph remains pointer-first** (canvas/SVG); keyboard exploration of nodes not implemented.
6. **DataTable not universal.** SOC incidents, HITL queue, compliance exports, hunt results, campaign members intentionally keep custom tables (documented rationale in `datatable_adoption.md`).
7. **CopyButton coverage is targeted**, not exhaustive: investigation IDs, export IDs, campaign domains, hunt pivot refs. URLs/hashes in Graph/Intel evidence lists are candidates for a follow-up pass.
8. **Dev artifacts unchanged**: `qa_analyst_m69` user, `inc-04dbccb7afa1` incident, `inv-b20c4f9a95d7` investigation remain (no safe delete APIs).
