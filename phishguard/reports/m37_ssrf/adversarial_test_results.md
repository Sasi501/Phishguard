# M37 — Adversarial Test Results

Suite: `backend/tests/test_ssrf_pinning.py` — **59 tests, all passing**
(9.6 s). Environment: `venv_win` (requests 2.34.2, urllib3 2.8.0, httpx
0.28.1, httpcore 1.0.9, cryptography 50.0.1).

All tests are deterministic and local-only: a `FakeDNS` `getaddrinfo`
replacement plus `ThreadingHTTPServer`/`ssl` servers bound to `127.0.0.1`.
No external hosts or real metadata endpoints are contacted.

## Coverage vs. Task 4 requirements

| Required scenario | Test(s) | Result |
|---|---|---|
| Public DNS answer followed by private answer | `test_pinned_requests_rebinding_blocked`, `test_pinned_httpx_rebinding_blocked` (scripted flip public→loopback between `validate_url_for_fetch` and connect) | PASS — `UnsafeDestinationError`, server never hit |
| Public-to-loopback rebinding | same as above + `test_resolve_rejects_loopback` | PASS |
| IPv4-mapped IPv6 | `test_unsafe_addresses_rejected[::ffff:127.0.0.1, ::ffff:10.0.0.1, ::ffff:169.254.169.254]`, `test_resolve_rejects_ipv4_mapped_ipv6`, safe case `::ffff:8.8.8.8` | PASS |
| IPv6 loopback / link-local | `test_resolve_rejects_ipv6_loopback_and_linklocal`, classifier params `::1`, `fe80::1`, `ff02::1`, `fc00::1` | PASS |
| Cloud metadata addresses | `169.254.169.254` classifier + `test_resolve_rejects_metadata` + redirect-to-metadata test | PASS |
| Mixed public/private DNS answers | `test_resolve_rejects_mixed_public_private`, `test_pinned_requests_mixed_blocked`, `test_pinned_httpx_mixed_blocked` | PASS — entire resolution rejected, never partial |
| DNS change between validation and connection | flip-script tests above (validator consumes answer #1, adapter consumes #2) | PASS |
| Redirect to private IP | `test_unwrap_redirect_hostname_rebinding_blocked` (public→`10.9.9.9` at connect) | PASS — `resolution_state="blocked"` |
| Redirect to metadata endpoint | `test_unwrap_redirect_to_metadata_blocked` (`169.254.169.254`) | PASS — `blocked` |
| Redirect hostname rebinding | same flip test — target hostname re-resolved per hop | PASS |
| TLS certificate mismatch | `test_tls_cert_hostname_mismatch_rejected` — cert for `secure.test` fetched as `other.test` → `requests.exceptions.SSLError` | PASS |
| Correct SNI preservation | `test_tls_sni_and_hostname_verification_preserved` — server `sni_callback` recorded `secure.test` while TCP peer was `127.0.0.1`; full chain verified against test CA | PASS |
| Legitimate public HTTPS fetching | loopback-relaxed classifier + fake DNS stand-in for public hosts; real fetch verified end-to-end (HTTP + HTTPS) | PASS (simulated public; no live internet dependency) |
| Webhook retries after DNS changes | `test_webhook_delivery_revalidates_flipped_dns`, `test_webhook_retry_after_dns_change_blocked` — `_attempt` re-validates every attempt; flipped/private DNS → `(0, False)`, nothing sent | PASS |
| Host header correctness | `test_pinned_requests_fetches_via_validated_ip`, `test_pinned_httpx_fetches_via_validated_ip`, `test_default_transport_uses_pinned_client` | PASS — `Host: <hostname>:<port>` |
| No cross-host pool reuse | `test_pinned_requests_no_pool_reuse_across_hosts` | PASS |
| Strict classifier breadth | 24 unsafe + 7 safe parametrized addresses | PASS |

## Notable evidence

- `validate_url_for_fetch('http://flip.test/')` **passes** on the public
  answer; the pinned adapter then **rejects** the same hostname when its
  connect-time resolution returns `127.0.0.1` — the exact TOCTOU window is
  closed at the socket layer.
- `local server hits: []` in manual verification — blocked requests never
  reach the listener.
- TLS test proves the pinned IP is dialed while SNI (`secure.test`) and
  certificate hostname verification both use the original hostname — a cert
  minted for a different name is rejected.

## Commands

```
cd backend
../venv_win/Scripts/python.exe -m pytest tests/test_ssrf_pinning.py -x -q
# 59 passed in 9.64s
```
