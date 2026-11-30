# M48 — Collector Inventory

## Pre-existing (M31) — audited, reused unchanged where possible

| Collector | Location | Mechanism | Bounds |
|---|---|---|---|
| DNS A/AAAA/MX/NS/TXT | `infra_module/collectors.py::collect_dns` | dnspython, system resolver | 1.5 s lifetime, 50 answers/type, TXT capped |
| ASN (IP→ASN) | `collectors.py::collect_asn_for_ip` | Team Cymru DNS TXT (`origin.asn.cymru.com`) | 2 s, private IPs skipped, ≤3 IPs |
| TLS certificate | `collectors.py::collect_tls` | SSRF-guarded: resolve → validate every IP → connect to validated literal with `server_hostname` preserved (M37-style TOCTOU safety) | 3 s timeout |
| rDNS | `service.py::_rdns_lookup` | `socket.gethostbyaddr` on first IP | executor-bounded |
| Caching/rate-limit | `service.py` | per-registrable-domain cache (300 s TTL), 30 s min live interval, in-flight coalescing | 512-entry cache |
| Change diffing | `infra_module/changes.py` | signature diff (ips/ns/mx/asn/cert/issuer) vs previous observation | heuristic-labelled |
| Persistence | `service.py::record_infrastructure` | `infra_observations` via phase2_store (Mongo or memory) | 50-doc history window |
| Provenance | `infra_module/provenance.py` | per-field state: present/absent/confirmed/unavailable/error/blocked/skipped + source + observed_at | — |
| Feed reliability | `infra_module/reliability.py` | heuristic per-source reliability from feed telemetry | — |

## Added in M48

| Component | File | Purpose |
|---|---|---|
| `network_intel.py` | analysis layer | 6 detector groups → findings with severity/confidence/provenance + infrastructure timeline |
| `passive_dns.py` | passive DNS | `internal` provider (own `infra_observations` history) + optional `external` provider via `PHISHGUARD_PASSIVE_DNS_URL` (SSRF-pinned, 5 s timeout, 8 KB cap) |
| `hosting.py` + `hosting_asns.json` | ASN→provider map | versioned `hosting-asns-1.0.0`; classification **feature only** |

## Coverage vs M48 task list

| Required | Status |
|---|---|
| Passive DNS evidence | internal provider live; external provider interface ready, `unavailable` until `PHISHGUARD_PASSIVE_DNS_URL` set |
| ASN / hosting-provider intel | Cymru ASN + versioned provider classification (feature-only) |
| Suspicious nameserver changes | `ns_churn` (≥2 changes in last 10 obs), `ns_free_dns_provider` (info), `ns_unusually_many`, `ns_absent` |
| Certificate anomalies | `cert_newly_issued`, `cert_short_lifetime`, `cert_excessive_lifetime`, `cert_large_san`, `cert_wildcard`, `cert_self_signed_like`, `cert_not_yet_valid`, `cert_reused_across_domains`, `cert_data_unavailable` |
| Recently observed infrastructure | `passive_dns_history` finding + timeline `first_observed`/`last_observed` |
| IP reputation | **unavailable by design** — no IP-reputation provider configured; reported explicitly, never guessed. Internal reuse signals (`ip_shared_across_domains`) provided instead |
| Fast-flux-like patterns | `fast_flux_candidate` (≥4 simultaneous IPs), `ip_churn_fast_flux` (≥6 historical IPs, ≥3 churned) |
| Domain-to-IP infra reuse | `ip_shared_across_domains` (IP on 4+ unrelated domains in our history) — explicitly low/info, "NOT malicious by itself" |
| Suspicious certificate reuse | `cert_reused_across_domains` (same fingerprint on 3+ other domains in our history, CDN caveat in detail) |
| Unusual MX/SPF | `mx_absent`, `mx_esp_provider` (info), `spf_missing_with_mx`, `spf_permissive_all` (+all), `spf_neutral_all`, `spf_ptr_mechanism`, `spf_many_includes` |
| Infrastructure timelines | `timeline` block: chronological events incl. per-field changes |
| Campaign/feed correlation | `ti_feed_context` + `shared_infra_with_campaigns` (IP/ASN/cert overlap vs campaign DNA) |
| Provenance/freshness | every finding carries `provenance.observed_at`; report states block lists per-source states; passive_dns fields carry provider+observed_at |
| Confirmed vs unavailable | all collectors already emit states; analysis surfaces `*_data_unavailable` info findings instead of guessing |
| Bounded SSRF-safe collection | unchanged — DNS-only + pinned TLS connect; passive-DNS external fetch uses `validate_url_for_fetch` + `pinned_requests_session` |
| Controlled tests | `tests/test_network_intel.py` — 22 tests, zero live network |

## Deliberately NOT done

- **No port scanning / intrusive probing** — only DNS record types already
  collected plus read-only passive lookups.
- **No IP-reputation feed integration** — no provider configured; reported
  as unavailable rather than approximated.
- **No new DNS record types beyond existing scope** — DNS cookies, TLSA,
  CAA, DNSKEY not collected (documented as residual gap).
