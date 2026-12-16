# M71 Accessibility Audit (WCAG 2.2 AA target)

## Automated + manual checks performed
- Playwright keyboard traversal of the live app (Tab order, Enter activation, aria-sort).
- Static audit of every interactive element in `frontend/src/components/`.
- Contrast relies on M68 tokens (navy surfaces, sky accent) — audited token pairs only; no full contrast-ratio tooling run.

## Findings & fixes applied this milestone
| Issue | Where | Fix |
|---|---|---|
| Clickable `<tr>` rows not keyboard reachable | `SocPanel.tsx` incident/evidence tables | Added `tabIndex={0}`, `role="button"`, Enter/Space `onKeyDown` |
| Clickable evidence rows in HITL pending queue | `HITLLabelingPanel.tsx` | Same keyboard pattern added |
| No visible focus indicator on custom controls | global | `:focus-visible` outline added in `index.css` (accent color, 2px) |
| Motion sensitivity | global | `prefers-reduced-motion` rules added in `index.css` |
| Copy actions absent for indicators | Investigations, Compliance, Campaigns, Hunt | New shared `CopyButton.tsx` (real `navigator.clipboard`, `role="status"` feedback, aria-label) wired into investigation ID, export ID, campaign domains, hunt pivot refs |

## Already-correct (verified, no change needed)
- `DataTable`: sortable headers are real `<button>`s; `aria-sort` on active column; filter input has `aria-label`; pager buttons are native; loading state sets `aria-busy`.
- `Modal.tsx`: focus trap, Escape close, focus restore.
- `XAIPanel`: `role="meter"` with aria-valuemin/max/now on risk score; `aria-pressed` view toggles; `role="status"` copy/availability announcements; `aria-expanded`/`aria-controls` on technical-evidence disclosure.
- `HITLLabelingPanel`: `X-ADMIN-KEY` flow unchanged; resolution buttons are native buttons; audit log is a semantic list.
- Navigation: all items are `<button>`s with `aria-label` in collapsed mode; `aria-expanded` on collapse toggle; `aria-pressed` on Basic/Advanced.

## Known remaining gaps (documented, not fixed)
- No automated axe/Lighthouse run — a manual screen-reader pass (NVDA/VoiceOver) is still recommended.
- `aria-sort` is only present on the actively sorted column (valid per ARIA, but some auditors prefer it on all sortable headers).
- Live-region announcements for async table reloads are minimal (loading skeleton has `aria-busy` only).
- Color-contrast was audited by token inspection, not measured per-component.
