# M68 — Existing UI Audit (pre-change)

## Findings

1. **Neon cyberpunk theme** — Orbitron display font, `#00e5ff` cyan,
   `#39ff14` green, heavy glassmorphism (`blur(16px)`, glow shadows),
   particle canvas. Read as "hacker aesthetic", not enterprise SOC.
2. **Navigation** — single top bar + horizontal sub-toolbar with 15
   icon/text buttons, only visible in "advanced" view mode. No grouping,
   no labels at small widths, no collapse. Poor information architecture.
3. **Inconsistent surfaces** — every panel ships its own CSS; shared
   patterns (cards, badges, tables, buttons) re-implemented per file.
4. **Panels stack additively** — multiple panels can be open at once
   with no visual containment or page-level headers.
5. **Typography** — decorative heading font unsuitable for data-dense
   SOC work; no mono font for hashes/IDs.
6. **Positives kept** — real API data everywhere (verified `/api/stats/`
   → 153 scans / 55 blocked / 5 engines live from Mongo), RBAC-gated
   panels, i18n, reduced-motion support, focus-visible rings.
