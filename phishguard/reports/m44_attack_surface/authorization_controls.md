# M44 — Authorization & Safety Controls

| Control | Implementation |
|---|---|
| Tenant isolation | watchlists/candidates/jobs org-scoped; cross-tenant candidate decide → LookupError (tested) |
| Watchlist authorization | create requires org membership role; brand+official domains validated |
| Passive-only | module has zero network calls; reused collectors use M37 pinning |
| No brute-force | subdomain intel only from already-observed hostnames |
| No intrusive checks | no port scan/exploit/credential path exists |
| Bounded jobs | interval ≥300s, ≤50 jobs/org, dedup per domain, caller-invoked `run_due_jobs` — no background scheduler |
| Rate limiting | per-domain `next_run_at` frequency floor; corpus scan ≤2000 |
| Audit | watchlist create/disable, discovery runs, candidate decisions, job create/cancel via `enterprise_module.audit` |
| Cancellation | jobs and watchlists disable-able; candidates dismissable |
| Privacy | no WHOIS/RDAP personal data collected; only observed infra metadata retained |
| Shared-infra honesty | resolves_to/announced_by edges carry explicit CDN caveat; confidence never "high" for hosting alone |
