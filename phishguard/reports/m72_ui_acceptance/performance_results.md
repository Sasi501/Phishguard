# M72 Performance & Responsiveness

## Measured live (Playwright, real backend)
- **API latency**: `POST /api/analyze-ensemble/` (example.com) = **0.85s** end-to-end.
- **Console errors across full 16-panel sweep**: **0**.
- **HTTP 4xx/5xx during workflow run**: **0**.
- **Panel switching**: client-side state toggle; all 16 panels opened sequentially in the axe sweep with ~1.5s settle each — no hangs observed.
- **Scan workflow total**: ~30s budget used mostly by waiting; actual result render <30s (API 0.85s + engine pipeline).

## Code-level observations (no assumptions)
- `DataTable` paginates at 25 rows/page — large investigation lists won't render unbounded DOM.
- Relation "graph" is a capped list (25 edges/group + explicit truncation notice added in M72) — no canvas render cost.
- `ParticleBackground` runs a rAF canvas animation — fixed-position, `pointer-events:none`, `aria-hidden`; cost is one canvas, constant regardless of panel.
- No memoization red flags observed in hot paths during this review; no profiling tooling was run, so rerender claims are limited to what was observable.

## Not measured
- No Lighthouse performance score, no React Profiler traces, no large-dataset stress test (dev DB has few records). Documented as limitation rather than claimed.
