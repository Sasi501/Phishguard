# M48 — Residual Risks & Limitations

## Coverage gaps (documented, not hidden)

1. **No external IP-reputation provider.** IP reputation findings are
   reported `unavailable` — the detector does not approximate reputation
   from our small observation history. Operators can extend via a future
   provider interface (pattern exists in `passive_dns.py`).
2. **Passive DNS external provider unconfigured.** `internal` provider
   works off our own `infra_observations`; broader historical resolution
   data requires setting `PHISHGUARD_PASSIVE_DNS_URL`.
3. **DNS record types not collected:** CAA, TLSA, DNSKEY, DS, SOA, CNAME
   chains. DNS-cookie/odd-RDATA analysis absent.
4. **No DNS TTL capture** — dnspython answer TTLs are not propagated into
   the report, so TTL-based fast-flux signals are approximated by IP-count
   and churn heuristics instead.
5. **History depth bounded** — analysis scans ≤300 observations,
   passive-DNS ≤500. Domains/IPs whose reuse evidence is older than the
   window are missed (retention policy applies).
6. **WHOIS/registration data absent** — domain age comes from
   `metadata.age_days` (existing collectors), not WHOIS; registrar
   concentration analysis not possible.
7. **BGP/route data absent** — prefix hijack/announcement anomalies not
   detectable; ASN data is Team Cymru only.
8. **No JA3/JA4 or TLS fingerprinting** — certificate metadata only
   (issuer/SAN/dates/fingerprint); cipher/extension fingerprinting would
   need a TLS-client extension, out of scope.

## Heuristic risks

9. **Fast-flux/IP-churn confidence is "low" by design** — CDNs produce
   identical patterns. Findings are evidence for analysts, not alerts.
10. **Certificate-reuse caveat** — detection uses OUR history only; a
    global CT-log lookup would strengthen it (not implemented).
11. **SPF analysis is syntactic** — `+all`/`ptr`/include-count parsing does
    not evaluate SPF semantics (nested includes, redirect=, exp=).
12. **ASN→provider map is versioned but static** — `hosting-asns-1.0.0`
    covers ~27 providers; unknown ASNs count as `unknown_asn_count`, never
    as suspicious.
13. **Cross-domain reuse needs neighbour history** — `ip_shared_across_domains`
    and `cert_reused_across_domains` only see domains WE have previously
    scanned; sparse coverage under-detects.

## What is NOT claimed

- No domain is labelled malicious for hosting/CDN/free-DNS/common-CA use.
- No intrusion detection or port scanning was added.
- No claim that heuristic findings predict phishing — they are
  infrastructure evidence for the fusion/analyst layer.
