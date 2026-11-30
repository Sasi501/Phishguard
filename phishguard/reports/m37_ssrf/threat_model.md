# M37 — Threat Model: SSRF Connect-Time / DNS Rebinding

## The vulnerability (M36 Audit 3 finding)

`validate_url_for_fetch` resolves the hostname and rejects private/loopback/
link-local/metadata addresses. However `requests` and `httpx` perform their
**own** `getaddrinfo` when opening the socket. Between validation and connect,
an attacker-controlled authoritative DNS server can return:

1. a **public** IP to the validator → check passes, and
2. a **private/metadata** IP (e.g. `169.254.169.254`, `127.0.0.1`, `10.x`,
   `::1`) to the HTTP client → connection lands inside the trust boundary.

Classic DNS-rebinding TOCTOU. TTL=0 answers make the flip deterministic.

## Attack surfaces closed

| Surface | Before | After |
|---|---|---|
| Redirect unwrap fetch | validated URL, unpinned connect | every hop resolved+validated+ pinned at connect |
| Webhook delivery | validated at subscribe + per-attempt, unpinned connect | same validation + pinned connect per attempt |
| SIEM export | unvalidated endpoint DNS | validated + pinned |
| External JS fetch | validated, unpinned | validated + pinned |
| TI feeds | **no validation, redirect-following** | pinned transport validates every hop |
| Screenshot API | unpinned `requests.get` | pinned |
| TLS probe (`domain_intelligence`) | raw `create_connection` — **no validation at all** | validated IPs only, SNI preserved |

## Threat model details

### T1 — Validation/connect DNS divergence (rebinding)
**Closed.** The pinned transports resolve once inside the connection path and
dial the validated literal IP. There is no second resolution of the hostname;
urllib3 connects to an IP literal (its own `getaddrinfo` on a literal is a
no-op parse, not a DNS query). Attacker DNS is consulted exactly once per
attempt, and its answer is what gets validated *and* dialed.

### T2 — Mixed public/private DNS answers
**Closed.** `_resolve_host` is fail-closed: if *any* answer in the RRset is
unsafe, the entire resolution raises `UnsafeDestinationError`. We never select
the "safe-looking" subset.

### T3 — IPv6 / transition-mechanism bypasses
**Closed.** Strict classifier rejects: loopback (`::1`), link-local
(`fe80::/10`), unique-local (`fc00::/7`), multicast, unspecified, reserved,
IPv4-mapped IPv6 (`::ffff:x.x.x.x` → re-checked as IPv4), NAT64 well-known
(`64:ff9b::/96`) and local-use (`64:ff9b:1::/48`) prefixes which can embed
private IPv4. Anything `ip.is_global == False` is rejected as a catch-all.

### T4 — Redirect to private/metadata target
**Closed.** Unwrapper validates each hop before fetch *and* the pinned adapter
re-validates at connect; a post-validation flip is caught by
`UnsafeDestinationError` → `resolution_state="blocked"`. TI feeds previously
followed redirects with zero validation — now every hop is connect-time
validated. Webhook/SIEM/js_analyzer/screenshot keep `follow_redirects=False`.

### T5 — TLS downgrade / hostname-verification bypass
**Not possible by design.** SNI (`server_hostname`) and `assert_hostname` use
the *original hostname*, never the pinned IP. `cert_verify` runs unchanged.
Verified by test: cert for `secure.test` fetched via DNS→127.0.0.1 succeeds
only because verification is against `secure.test`; a cert for a different
name is rejected.

### T6 — Connection-pool reuse across hosts/IPs
**Closed.** Pinned adapter builds a fresh one-shot urllib3 pool per request —
no `PoolManager`, no keep-alive reuse across requests or hosts. httpx
`ConnectionPool` keys connections by origin; the backend always dials a
freshly-validated IP per connect. Host header is set explicitly per request.

### T7 — Proxy/env bypass
**Closed.** `pinned_httpx_client` forces `trust_env=False` on the Client so
`HTTP(S)_PROXY` env vars cannot mount an unpinned proxy transport. The pinned
backend only implements direct TCP connects.

### T8 — Timeouts
**Preserved.** requests: `urllib3.util.Timeout(connect, read)` resolved exactly
as stock `HTTPAdapter.send`. httpx: `timeout=` flows through httpcore
`connect_tcp(timeout=...)`. Unwrapper keeps its total-deadline budget.

## Residual (documented, not claimed fixed)

- **Selenium/Chrome path** (`use_browser=True`): the browser resolves DNS
  itself; cannot be pinned without an intercepting proxy. Opt-in only;
  documented NOT ACCEPTED for hostile input.
- **WHOIS / MX lookups**: third-party protocol clients, not attacker-URL HTTP
  fetches.
- **Dev dataset downloaders** (`ml/data/`): not runtime paths.
- An attacker who controls *both* DNS and a public IP can still serve malicious
  *content* — that is a content problem handled by parsers/scanners, not SSRF.
