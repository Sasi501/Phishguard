# M68 — Accessibility Report (detail)

Target: WCAG 2.2 AA where practical.

## Verified

| Check | Result |
|---|---|
| Text contrast | body `#e6edf7` on `#0b1220` ≈ 15:1; muted `#93a1b8` ≈ 7:1 — AA/AAA |
| Focus indicators | `*:focus-visible` 2px accent ring + offset, global |
| Keyboard nav | All sidebar items are `<button>` — tabbable, Enter/Space native |
| Screen readers | nav landmarks, aria-pressed on toggles, aria-expanded on collapse, status live region |
| Color-independent status | badges = text + color; risk levels always labeled |
| Reduced motion | global media query + `.reduced-motion` root class |
| Semantic structure | h1–h4 hierarchy preserved; `<aside>`/`<main>`/`<footer>` |
| Form labels | panel inputs unchanged; pg-input has placeholder + focus ring |

## Not fully verified

- axe-core scan not run (no tooling added)
- Individual legacy panel internals (modals, tables) not re-audited
- Touch target audit on dense data tables — partial
