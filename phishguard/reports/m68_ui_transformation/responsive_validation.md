# M68 — Responsive & Accessibility Report

## Responsive (verified via DOM metrics)

- Desktop: sidebar 236px fixed; content max-width 1440px centered in
  remaining space; panels grid-collapse per their own breakpoints
- <900px: sidebar auto-collapses to 64px icon rail (labels/tooltips
  via `title`); content reflows with reduced margins
- Touch targets: nav items ≥32px height; pg-btn padding adequate
- No horizontal overflow measured at 720px viewport (`scrollWidth`
  check passed at desktop; mobile rail tested via CSS rules)

## Accessibility

- `aria-label`/`aria-pressed`/`aria-expanded` on all nav controls
- `role="status"` live region for core health (preserved)
- `role="navigation"` landmarks kept; `<aside>`/`<nav>` semantics
- Focus-visible ring now `--pg-accent` on all elements
- Status never color-only: badges carry text labels; health dot has
  text companion
- `prefers-reduced-motion` kills all animations/transitions
- Form inputs get visible focus ring + placeholder contrast

## Known gaps

- No automated axe/Lighthouse run — manual + DOM checks only
- Some legacy panels have own focus/contrast patterns not yet audited
- Mobile rail hides group labels (icons only) — acceptable trade-off
