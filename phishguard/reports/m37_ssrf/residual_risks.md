# M37 — Residual Risks

## Accepted residual risks

1. **Selenium/Chrome unwrap path (`use_browser=True`) — NOT pinned.**
   Headless Chrome performs its own DNS resolution; connect-time IP pinning
   is impossible without an intercepting proxy (e.g. a local MITM that
   resolves+pins then forwards). The path is opt-in, validates the URL
   before and after navigation, and is documented **NOT ACCEPTED** for
   untrusted input. Recommendation: keep disabled in production or front it
   with a pinning proxy in a future milestone.

2. **Dev dataset downloaders (`ml/data/download_data.py`)** use plain
   `requests.get` to fixed public hosts (HuggingFace etc.). Not runtime
   request paths; attacker cannot influence the URL. Left unchanged.

3. **WHOIS / MX / RDAP lookups** in `domain_intelligence` go through the
   `whois`/`dnspython` libraries which manage their own sockets. These are
   fixed-infrastructure queries (whois.iana.org etc.), not fetches of
   attacker-controlled URLs over HTTP. The *SSL probe* on the other hand was
   a raw connect to an attacker-influenced hostname and **is now pinned**.

4. **IPv6 privacy/temporary addresses and DNS64**: the strict classifier
   relies on `ip.is_global` plus explicit nets. A DNS64/NAT64 resolver could
   synthesize `64:ff9b::/96` answers that embed *public* IPv4 — those embed
   checks only reject the prefix unconditionally (we reject the whole
   `64:ff9b::/96` range), so no bypass, but legitimate DNS64-only networks
   may see resolution failures. Acceptable fail-closed trade-off.

5. **`allow_private` escape hatch** exists on the resolver/adapter/session
   for tests. It is never enabled by production call sites; documented in
   code. A future audit should grep for `allow_private=True` outside tests.

6. **Happy-eyeballs-lite**: on multi-IP answers we try addresses in resolver
   order rather than RFC 8305 racing. Slightly slower failover on flaky
   networks; not a security issue.

7. **TOCTOU within a single TCP connect is impossible** — the IP is dialed
   literally — but DNS answers are re-fetched per request/attempt (no
   caching). An attacker who rotates answers *per query* cannot win: every
   query's full answer set is validated and only validated IPs are dialed.

8. **Proxies are unsupported** by the pinned transports (by design — a proxy
   would re-resolve). `pinned_httpx_client` disables client `trust_env`;
   deployments requiring egress proxies must terminate them upstream or use
   a pinning-aware proxy — noted for ops docs.

9. **Async httpx (`httpx.AsyncClient`)** is not covered — no async call
   sites exist today. If one is added it must use an `AsyncNetworkBackend`
   variant (mirror of `_PinnedBackend`).

## Verification caveats

- "Legitimate public fetching" is proven against local servers with a
  loopback-relaxed classifier and fake DNS — there is no live-internet
  dependency in CI. Real-world egress was smoke-tested manually during
  development only.
- The pinned adapter bypasses `HTTPAdapter.get_connection_with_tls_context`;
  custom `SSLContext` injection via `requests` is not supported (stock
  `verify=`/`cert=` paths are preserved via `cert_verify`).
