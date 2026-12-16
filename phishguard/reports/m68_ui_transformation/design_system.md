# M68 — Design System

## Tokens (`src/index.css` `:root`)

Surfaces: `--pg-bg-app #0b1220`, sidebar `#080e1a`, surface `#111a2e`,
surface-2 `#16223c`, elevated `#1b2947`. Borders `#24334f/#31456b`.
Accent `#38bdf8` (sky), danger `#ef4444`, warning `#f59e0b`,
success `#22c55e`, info `#818cf8` — each with `-soft` translucent bg.
Radius 6/10/14px; shadows restrained (no neon glow).

**Back-compat**: legacy var names (`--color-neon-cyan`, `--glass-bg`,
`--font-heading`, …) are re-pointed at enterprise values so all ~30
panel stylesheets inherit the new theme with zero per-file edits.
`theme.ts` COLORS updated to match (JS-rendered colors).

## Typography

Inter (400–700) body+headings; JetBrains Mono for hashes/IDs/metrics.
Orbitron removed from `index.html` font load.

## Shared primitives (new, in index.css)

`.pg-btn` (+`--primary/--danger/--ghost`), `.pg-input/.pg-select`,
`.pg-badge` (+semantic variants), `.pg-card` (+`__header/__title/__body`),
`.pg-table`, `.pg-empty`, `.pg-skeleton`, `.pg-page-header`,
`.pg-stat`. Focus-visible ring, thin scrollbars, reduced-motion,
`prefers-reduced-motion` honored.

## What was NOT rebuilt

Individual panel internals keep their markup; they now render on the
new surface/border/typography tokens. Deep per-panel redesign is
documented as residual work.
