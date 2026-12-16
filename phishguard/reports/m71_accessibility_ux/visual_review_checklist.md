# Visual Review Checklist (for human reviewer)

Open `contact_sheets/contact_1920x1080.png` first, then spot-check other viewports.

## Per-panel checks
- [ ] Text is readable; no clipped or overlapping labels
- [ ] Tables align; severity/status colors consistent (red=high, amber=med, green/low ok)
- [ ] No empty oversized cards; loading/empty states look intentional
- [ ] Sidebar groups legible; active item clearly highlighted
- [ ] At 390px sheet: nothing overflows the viewport edge

## HITL panel (`shots/HITL_Review_desktop.png`)
- [ ] Pending queue → evidence → resolution flow reads left-to-right/top-to-bottom
- [ ] Resolution buttons (phishing / investigate) are visually distinct and clearly labeled
- [ ] Audit log timeline is scannable
- [ ] Analyst comment box is obviously an input

## XAI panel (`shots/XAI_result_desktop.png`)
- [ ] Verdict + score dominate the top of the panel
- [ ] Engine signals grid is dense but readable
- [ ] Feature-importance section labels its method (SHAP/CatBoost/Grad-CAM) honestly
- [ ] Limitations/uncertainty section is visible, not hidden
- [ ] User vs analyst view toggle state is obvious

## Keyboard/focus (manual)
- [ ] Tab through any table: focus ring visible on every stop
- [ ] Enter on a table row opens its detail
- [ ] Sort headers show focus + activate on Enter
- [ ] Modals: Escape closes, focus returns to the opener

## Sign-off
Reviewer: ____________  Date: ____________  Verdict: PASS / ISSUES (list below)
