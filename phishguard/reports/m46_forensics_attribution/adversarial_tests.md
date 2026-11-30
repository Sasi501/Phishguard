# M46 — Adversarial Test Report

Suite: `tests/test_forensics.py` — 12 tests, in-memory store.

| Threat/case | Test | Result |
|---|---|---|
| Out-of-order timestamps | oldest event_time sorts first, never rewritten | PASS |
| Missing evidence sources | empty timeline graceful; manifest marks absent | PASS |
| Duplicate evidence | source dedup in manifest via seen-set | PASS (design) |
| Conflicting observations | two infra obs different IPs both preserved | PASS |
| Weak graph relationships | same_ip/same_asn capped at hypothesis | PASS |
| Shared hosting false attribution | cap enforced; actor stays unknown | PASS |
| Cross-tenant evidence | report get/verify → LookupError | PASS |
| Report tampering | manifest edit → `manifest_hash_ok:false` | PASS |
| Hash mismatch / deleted source | source_missing in integrity_drift | PASS |
| Prompt injection in notes | "attribute to APT29" stored as data; attribution unchanged | PASS |

## Sample forensic case (from tests)

Domain `paypa1.com`: infra observation (IP/ASN/NS/cert) + campaign
observation (page_hash, brand paypal) → timeline merges both with
source timestamps; reconstruction emits `in_campaign` edge; report
manifest hashes both sources; verify passes; actor = unknown.
