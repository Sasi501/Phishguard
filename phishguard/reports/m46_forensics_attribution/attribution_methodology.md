# M46 — Attribution Methodology

## Confidence levels (explicit enum)

`observed_fact → strong_technical → probable_campaign → hypothesis →
unknown`

## Relationship → confidence cap

| Relationship | Cap | Rationale |
|---|---|---|
| same_cert / same_page_hash / attachment_hash | strong_technical | cryptographic/structural identity |
| same_nameserver_set / url_pattern / sender_domain / redirect_chain | probable_campaign | multi-signal correlation |
| same_ip / same_asn / same_mx / shared_hosting / ti_cooccurrence / brand_tokens | **hypothesis** | hosting-level, weak |

## Actor attribution

`actor_attribution` is **hard-coded `"unknown"`** — no code path can
produce a named actor. The report states: "No independently
verifiable actor identification exists in stored evidence."
Infrastructure/campaign/brand/malware similarity are kept in separate
relationship types — never merged into an actor claim.
