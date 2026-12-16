# M72 Remaining Issues — Honest List

## Fixed this milestone
- axe `region` violations (all panels) — decorative canvas now `aria-hidden`
- axe `heading-order` — footer heading hierarchy corrected
- axe `color-contrast` (serious) — IntelPanel button override aligned to tokens
- GraphPanel: silent edge truncation, missing live region, no copy controls

## Open items (documented, not blocking)
1. **No screen-reader pass** — axe ≠ SR. Recommend one manual NVDA/VoiceOver session.
2. **No Lighthouse run** — performance score unmeasured.
3. **Zoom/reflow** — 200%/400% browser zoom not explicitly tested (390px viewport verified instead).
4. **XAI discoverability** — explainability panel requires Advanced view mode; Basic users see summary only. By design, but worth a product decision.
5. **Relation Graph has no visual diagram** — it is a semantic relationship list. If stakeholders expect a node-link canvas, that is a feature request, not a defect; the list is the accessible equivalent.
6. **CopyButton coverage partial** — endpoints covered in Graph/Investigations/Compliance/Campaigns/Hunt; Intel evidence URLs/hashes remain candidates.
7. **Dev data artifacts** — `qa_analyst_m69`, `inc-04dbccb7afa1`, `inv-b20c4f9a95d7` persist (no safe delete APIs).
8. **Pre-existing lint warning** — `URLAnatomy.tsx` fast-refresh warning (cosmetic, unchanged).

## Acceptance criteria check
- No critical a11y defects remain: YES (0 axe violations; SR pass pending = documented limitation)
- Relation Graph keyboard alternative: YES (it is natively a semantic list + live region + copy controls)
- Shared components consistent: YES (audit + targeted fixes)
- Main workflows end-to-end: YES (verified live)
- No regressions: YES (all builds/tests green)
- Screenshot materials organized: YES
- Limitations honestly reported: YES
