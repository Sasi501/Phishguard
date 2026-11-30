# M42 — Normalized Indicator Schema (`intel-indicator-1.0.0`)

Collection: `intel_indicators` (via `phase2_store`, Mongo→memory).

## Record shape

```
_id               ind-<rand>
indicator_id      "<type>:<sha256(canonical)[:16]>"   # stable, deterministic
schema_version    "intel-indicator-1.0.0"
scope             "shared"                            # global intel only
type              one of INDICATOR_TYPES
value             canonical string form
canonical         same as value (kept explicit for schema clarity)
sources           { <source_name>: {
                     source, kind(feed|first_party),
                     source_record_id, verdict,
                     first_seen, last_seen, published_at,
                     confidence, tlp, evidence_refs[] } }
first_seen        earliest observation across sources
last_seen         latest observation
published_at      source publication time when supplied (else absent)
expires_at        last_seen-observation + TTL (None when no TTL)
ttl_seconds       per-type TTL used
conflict          true when sources disagree on verdict
status            COMPUTED at read time: active|stale|expired
evidence_refs     cross-source evidence pointers (≤10)
created_at/updated_at
```

## Indicator types & normalizers

| type | canonicalization | default TTL |
|---|---|---|
| url | scheme-stripped, lowercased host+path | 7d |
| domain | lowercase, strip trailing dot, must contain dot | 30d |
| ip | `ipaddress.ip_address` | 14d |
| cidr | `ip_network(strict=False)` | 30d |
| asn | int, 1..2^32-1 | 90d |
| hash_sha256 | lowercase hex, exactly 64 chars | none |
| email | lowercase, ≤320 chars, requires @ | 30d |
| email_domain | domain rules | 30d |
| cert_fp | lowercase, ≤256 chars | 30d |
| nameserver | domain rules | 14d |
| infra_cluster | lowercase ≤200 chars | 14d |
| brand | lowercase token, no spaces | 30d |
| campaign | string ≤200 chars | 30d |

## Honesty guarantees

- Missing `published_at`/`confidence`/`tlp` stay absent — never
  fabricated.
- `confidence` (per-source claim) and source reliability (computed stats)
  are stored/returned as **separate fields**.
- `expired`/`stale` never delete or mutate the record.
- `conflict: true` preserves every source's original verdict.
