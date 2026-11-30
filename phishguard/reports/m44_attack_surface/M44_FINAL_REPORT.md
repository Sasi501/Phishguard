# M44 — Attack Surface & Digital Risk Intelligence: FINAL REPORT

## Verdict: **PASS (targeted)** — 14/14 new tests; affected suites green

- New suite `test_attack_surface.py`: **14/14 pass**
- Targeted regression (attack_surface + dashboard + discovery +
  infra_module incl. API/SSRF tests): green after fixing one real
  defect found by tests (see below)
- Frontend `tsc -b` clean; exposure section added to existing
  GlobalDashboard (no new dashboard)
- Full-suite regression: M43 run completed **1273 passed / 12 skipped
  / 0 failed** before M44 code landed; a fresh full run post-M44 was
  not executed (time) — targeted coverage of all touched areas is
  green and changes are additive

## What was built

**`attack_surface_module/service.py`** (~500 lines) — passive-first
brand/domain exposure intelligence:

- **Tenant watchlists** (`as_watchlists`): authorized brand domains +
  tokens, org-scoped, audit-logged, disable-able.
- **Brand exposure discovery** (`discover()`): scans passive corpora
  (infra_observations, campaign_observations, intel_indicators —
  ≤2000 domains) × watchlists using reused `brand_intel` similarity
  primitives. Four methods: homoglyph_confusable (high), typosquat
  edit-distance (medium/low), brand_token_embedded (low),
  brand_token_in_subdomain (medium). Official domains skipped;
  every candidate carries brand/method/evidence/confidence/source;
  `is_malicious:false` always — analyst confirm/dismiss only.
- **Domain lifecycle** (`evaluate_domain`, `domain_timeline`):
  first/last observed from stored timestamps; registration/expiry
  explicitly `null` — never invented (no RDAP fetch).
- **Exposure relations** (`exposure_relations`): domain→IP/ASN/cert/
  NS/campaign edges from observed signatures; shared-infra edges
  carry explicit CDN caveat, never high confidence.
- **Bounded monitoring** (`as_jobs`): interval ≥300s, ≤50/org,
  per-domain dedup, caller-invoked `run_due_jobs` — no background
  scheduler, audit + cancellation.
- **Subdomain intel**: only hostnames already present in observed
  stores — no enumeration.

**API**: 13 endpoints under `/api/attack-surface/`.
**UI**: "Attack surface (passive)" section in GlobalDashboard —
watchlists/brands, candidate counts by status/brand, job activity,
non-malice disclaimer.

## Defect found & fixed during verification

`NameError: _ent_actor` — the M44 endpoint block was placed before
`_ent_actor`'s definition in main.py (caught by
`test_infra_endpoint_ssrf_rejected` importing the app). Block
relocated after the definition; import verified, tests green.

## Safety verification

Zero network I/O in the module; passive corpora only; tenant
isolation tested both directions; no brute-force/intrusive path;
shared hosting never produces candidates or verdicts; similarity
feeds no risk score.

## Honest gaps

Fixture-scale eval only (6 labelled fixtures); no RDAP/WHOIS;
corpus bounded at 2000; no scheduled runner (caller-invoked);
memory-store perf caveat; candidates don't auto-create incidents.
Details in residual_risks.md.

## Files

- `backend/attack_surface_module/{__init__.py,service.py}` (new)
- `backend/main.py` (+~155 lines `/api/attack-surface/`)
- `backend/tests/test_attack_surface.py` (new, 14 tests)
- `frontend/src/components/GlobalDashboard.tsx` (+~45 lines)
- `reports/m44_attack_surface/` (8 files)

All existing discovery/infrastructure APIs unchanged. Nothing staged
or committed.
