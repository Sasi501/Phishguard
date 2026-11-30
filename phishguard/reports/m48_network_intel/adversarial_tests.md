# M48 — Adversarial & Safety Analysis

## Threat model

Inputs: attacker-controlled domain DNS/TLS data + our own stored
observations. The analyzer itself performs **zero network I/O** — all
findings derive from the already-collected report and history.

## Abuse cases considered

| Attack / edge case | Behaviour | Verified |
|---|---|---|
| Domain with huge DNS answer sets | collectors cap at 50/type, TXT 10; analyzer caps analysed IPs at 20, stored lists at 50 | collector limits (pre-existing) + `MAX_IPS_ANALYSED` |
| Crafted TXT/SPF records | `_spf_analysis` splits on whitespace, caps mechanisms at 20, no eval/regex on content | `test_spf_*` |
| Malformed cert date strings | `_parse_cert_time` double-fallback → `None` → age/lifetime findings skipped, not fabricated | implicit in cert tests |
| History poisoning (many fake observations) | history scan bounded (300 analysis / 500 passive); findings are heuristic anyway | bounded `find_many` limits |
| Private/loopback resolution | `_resolve_ips` + `_is_unsafe_ip` (M37 strict) blocks before TLS connect; DNS answers still collected as data | pre-existing, regression-tested |
| External passive-DNS SSRF | provider URL goes through `validate_url_for_fetch` + `pinned_requests_session`; 5 s timeout; 8 KB response cap | code path; unset by default |
| ASN/name injection into findings | all values pass through evidence dicts; no shell/exec; strings truncated by provenance field limits | by construction |
| "Shared hosting = malicious" pressure | `ip_shared_across_domains` capped at **low** with explicit "NOT malicious by itself" detail; `hosting_provider_identified` is **info** | `test_ip_shared_across_domains_is_low_info`, `test_hosting_provider_is_feature_only` |
| CDN cert false-positive | `cert_reused_across_domains` detail carries "CDN certs are per-customer; verify before weighting" + limitation "our history only" | `test_cert_reuse_across_domains` |

## Security constraints honoured

- **No intrusive scanning** — DNS record lookups + one TLS handshake to a
  validated IP (pre-existing); nothing new touches the network except the
  opt-in passive-DNS HTTP query.
- **No port scanning** — none added.
- **SSRF-safe** — all egress paths reuse M31/M37 guards.
- **Preserve APIs** — `collect_and_record` return dict gains keys
  (`network_analysis`, `timeline`); endpoint response gains
  `report["network_analysis"]`; campaign/graph APIs untouched.

## Test evidence

22 new tests (all synthetic fixtures) + 96 targeted regression tests —
see `evaluation_results.md` / `regression_results.md`.
