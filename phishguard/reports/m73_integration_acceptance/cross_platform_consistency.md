# M73 Cross-Platform Consistency

## Same input, same verdict — verified
`https://example.com` scanned through two independent API paths:
- Web path `POST /api/analyze-ensemble/` → `ensemble_score_percent: 2.65`, `risk_level: safe`
- Extension/Android path `POST /api/scan/` → `ensemble_score_percent: 2.65`, `risk_level: safe`, `analysis_status: complete`

**Identical ensemble score and verdict** — the two endpoints share the backend ensemble pipeline. Extension's stored engine_signals match bac
