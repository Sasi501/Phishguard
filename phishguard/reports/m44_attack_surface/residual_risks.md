# M44 — Residual Risks & Known Gaps

1. **Fixture-scale evaluation** — 6 labelled fixtures; real-world
   precision/recall needs a larger authorized corpus.
2. **No RDAP/WHOIS** — registration/expiry lifecycle intentionally
   absent; requires an authorized provider integration.
3. **Corpus bounded at 2000** — `discover()` scans newest/stored
   domains only; very large deployments need pagination or indexed
   queries.
4. **Similarity reuse limits** — brand_intel helpers target its
   built-in brand list semantics; watchlist tokens are user-defined,
   so exotic tokenization may miss some confusables.
5. **No scheduled runner** — `run_due_jobs` is caller-invoked; wiring
   it to an external cron/worker is deployment config, not built-in.
6. **No active verification** — subdomain takeover checks, HTTP
   probes etc. are out of scope pending explicit authorization design.
7. **Memory-store perf** — same quadratic caveat as M42/M43 on the
   fallback backend.
8. **Candidate→incident linkage** — candidates don't auto-create SOC
   incidents (deliberate); analysts must promote manually.
