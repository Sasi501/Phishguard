# M72 Accessibility Results — axe-core 4.10.2 via Playwright

## Method
`axe-core` injected into the live app (`npm i -D axe-core@4.10.2` — dev dependency only) and run against every panel at 1920×1080 with an authenticated analyst session. Raw JSON: `axe_results.json` (before), `axe_results_after.json` (after fixes).

## Baseline violations found → fixed
| Rule | Impact | Panels | Root cause | Fix |
|---|---|---|---|---|
| `region` | moderate | all 16 | Decorative fixed `<canvas>` particle background not in a landmark | `aria-hidden="true"` on `ParticleBackground` canvas |
| `heading-order` | moderate | command center + panels | Footer `<h3 class="footer-brand">` and `<h4 class="footer-heading">` skipped levels | brand → `<p>`; column headings → `<h2>` (safe: h1 always present) |
| `color-contrast` | serious | threat_intelligence | `IntelPanel.css` `.intel-panel__controls button` overrode `.pg-btn--primary` with `#3b82f6`/white ≈ 3.7:1 at 13px | Override aligned to design tokens (`--pg-accent-strong` bg + `#06121f` text ≈ 6.5:1) |

## Final result
**0 violations across all 16 panels** (re-run after fixes). `CONSOLE_ERRORS: 0`.

## Not tested / limitations
- No screen-reader (NVDA/VoiceOver) traversal — axe is static+DOM, not SR.
- No Lighthouse CI run.
- Zoom/reflow at 200%/400% not measured (M70 verified 390px layout metrics instead).
- Automated pass ≠ full WCAG 2.2 AA conformance; manual SR pass still recommended.
