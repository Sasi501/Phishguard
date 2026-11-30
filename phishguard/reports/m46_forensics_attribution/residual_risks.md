# M46 — Residual Risks & Known Gaps

1. **Manifest coverage bounded** — `MANIFEST_LIMIT=200` sources per
   report; very large timelines truncate the manifest (timeline itself
   capped at 500).
2. **Spot-check verification** — `verify_report` rehashes ≤25 sources;
   full-manifest re-verification is O(n) and not default.
3. **No actor attribution possible** — by design; requires external
   threat-intel partnerships not present.
4. **Campaign reconstruction is pairwise/O(n²) on seed domains** —
   capped at 50 domains per call.
5. **Email authentication timestamps** — M29 reports expose auth
   results but per-header timestamps aren't separately timeline events
   (folded into investigation records).
6. **document_reports hash pivot is substring-scan** — works but not
   indexed; fine at current scale.
7. **No report export formats beyond JSON** — human-readable rendering
   is client-side; PDF/HTML export is follow-up.
8. **Memory-store perf** — same quadratic caveat on fallback backend.
