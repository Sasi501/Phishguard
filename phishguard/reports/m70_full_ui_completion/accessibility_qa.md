# M70 — Accessibility QA

## Verified
- **Keyboard**: DataTable sort buttons are real `<button>`s; rows `tabIndex=0`
  + Enter activation; sort `<th>` carries `aria-sort`; evidence toggles
  `aria-expanded`; kind tabs `role=tablist`/`aria-selected`.
- **Names**: M69 fix — collapsed sidebar items now `aria-label`ed; verified
  live (nav buttons expose names in a11y tree).
- **Auth gates**: labelled inputs (`aria-label` on Username/Password/URL/File).
- **Live regions**: `role=status`/`role=alert` on messages/errors in
  InvestigationsPanel; `role=status` on IntelPanel status.
- **Reduced motion**: `SettingsPanel` toggle sets `reduced-motion` class +
  persists to localStorage (pre-existing, verified in source).
- **Colour-independence**: risk/severity always rendered as text badges
  (e.g. "SAFE 2.65%"), not colour alone.

## Gaps (honest)
- Focus-visible styles rely on global `:focus-visible` rules; not exhaustively
  tab-walked in a real browser this milestone.
- `soc-table` rows are clickable `<tr>` without `tabindex`/key handler —
  keyboard users cannot open incident detail rows (pre-existing; flagged).
- Contrast not machine-measured; palette targets WCAG AA but unverified.
- Screen-reader pass not performed.
