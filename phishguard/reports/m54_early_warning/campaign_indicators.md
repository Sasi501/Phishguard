# M54 — Campaign Emergence Indicators

Version: `earlywarn-indicators-1.0.0` · Engine: `earlywarn_module/engine.py`

## Indicator taxonomy

Each indicator is a **cluster**: ≥ `MIN_CLUSTER = 3` distinct registrable
domains (or investigation pseudo-domains for email coordination) sharing an
attribute within the trailing `WINDOW_HOURS = 72` observation window.

| Indicator type | Source attribute | Base weight | Rationale |
|---|---|---|---|
| `cert_reuse` | `dna.certificate_fingerprint` | 0.50 | Strong — same cert across unrelated domains is rare and campaign-typical |
| `nameserver_cluster` | `dna.nameservers` (set hash) or `infra.signature.nameservers` | 0.45 | Strong — shared authoritative DNS across unrelated domains |
| `page_structure` | `dna.page_hash` (form/field shape hash) | 0.40 | Strong — identical landing-page structure |
| `brand_impersonation` | `dna.brand_tokens` | 0.35 | Strong — same impersonated brand across domains |
| `infra_reuse_ip` | `dna.resolved_ips` / `infra.signature.ips` | 0.30 | Moderate — shared hosting possible |
| `url_pattern` | `dna.path_tokens` (set hash, ≥2 tokens) | 0.25 | Moderate — similar URL structures |
| `asn_cluster` | `dna.asn` / `infra.signature.asns` | 0.25 | Weak — large ASNs host many unrelated sites |
| `mx_cluster` | `dna.mx_records` (set hash) | 0.20 | Weak — ESPs shared legitimately |
| `email_coordination` | email investigations' sender/target domains | 0.20 | Moderate — same sender infra across investigations |

Size bonus: +0.03 per domain above the minimum, capped at +0.15.

## Candidate formation rules

A **candidate** is a bundle of clusters sharing domains:

1. Clusters sorted by weight; greedy merge when domain overlap ≥2
   (or ≥1 between two already-large clusters of different types).
2. **Composite score** = noisy-or over indicator weights
   (`1 − Π(1 − wᵢ)`), +0.10 when ≥3 independent indicator *types*
   corroborate, capped at 1.0.
3. **Hard gates** (added after adversarial review):
   - `score ≥ 0.50` (`MIN_CANDIDATE_SCORE`)
   - at least one **strong** indicator
     (`cert_reuse | nameserver_cluster | page_structure | brand_impersonation`)

   Rationale: shared hosting, common CA, ESP MX records and large ASNs
   are explicitly *not* malicious. A candidate built only from
   `asn`/`mx`/`ip` clusters is suppressed — this was verified by
   `test_unrelated_domains_no_cluster`, which failed before the gate
   existed (4 unrelated domains sharing MX + IP produced a candidate).

## Required mission indicators → implementation

| Mission requirement | Implementation |
|---|---|
| Rapid domain registration clusters | Proxy: distinct `registrable_domain` count per cluster key within 72h window; `growth.domains_total` + `active_24h` track acceleration |
| Brand impersonation clusters | `brand_impersonation` indicator over `brand_tokens` |
| Reused hosting infrastructure | `infra_reuse_ip`, `asn_cluster`, `nameserver_cluster` over DNA + `infra_observations` |
| Similar landing-page structures | `page_structure` over `page_hash` |
| Related URL patterns | `url_pattern` over sorted `path_tokens` |
| Coordinated email indicators | `email_coordination` over `investigations.kind=email` sender/target domains |

## What is NOT an indicator

- Domain age alone (no reliable registration timestamp in DNA).
- Single-source signals — every candidate requires ≥3 domains AND
  (post-gate) a strong structural/identity attribute.
- Feed/TI hits — used as *context* (`ti_hits` in DNA) but not as an
  emergence trigger; TI hits describe known-bad, not emerging.
