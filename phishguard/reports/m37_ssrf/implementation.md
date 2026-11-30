# M37 — Implementation

## New module: `backend/netsec/pinning.py`

### Strict classifier — `_is_unsafe_ip_strict(ip)`

Rejects anything not globally routable:

- IPv4 explicit nets: `0.0.0.0/8`, `10/8`, `100.64/10` (CGNAT), `127/8`,
  `169.254/16` (link-local + cloud metadata), `172.16/12`, `192.0.0/24`,
  `192.0.2/24`, `192.88.99/24`, `192.168/16`, `198.18/15`, `198.51.100/24`,
  `203.0.113/24`, `224/4` (multicast), `240/4` (reserved/broadcast)
- IPv6: `::1`, `::`, `fe80::/10`, `fc00::/7`, multicast, reserved — plus the
  `ip.is_global == False` catch-all
- IPv4-mapped IPv6 (`::ffff:a.b.c.d`) → reclassified as IPv4
- NAT64 `64:ff9b::/96` and `64:ff9b:1::/48` → always rejected (can embed
  private IPv4)

`redirect_unwrapper._is_unsafe_ip` now delegates to this — one classifier for
validator and transport.

### `_resolve_host(host, port, *, allow_private=False)`

`getaddrinfo` → dedupe → validate **every** answer → raise
`UnsafeDestinationError` on any unsafe IP (mixed answers rejected) or
`DNSResolutionError` on empty/failure. Returns ordered unique IPs.
`allow_private` is a test-only escape hatch (default `False`).

### `PinnedHTTPAdapter` (requests)

- Not a monkey-patch: subclasses the public `HTTPAdapter.send` seam. A stock
  `HTTPAdapter` instance is composed for `cert_verify`, `build_response`,
  `request_url`, `add_headers`; only connection establishment is replaced.
- Per request: resolve+validate once → for each validated IP build a
  **one-shot** `urllib3.HTTP(S)ConnectionPool` → `urlopen(redirect=False,
  preload_content=False, ...)` → `build_response`.
- HTTPS pools get `server_hostname=<original host>` (SNI) and
  `assert_hostname=<original host>` (cert check) — never the IP.
- `Host` header injected explicitly (urllib3 skips auto-Host when present);
  correct `host`/`host:port`/`[v6]` formatting.
- Error mapping mirrors stock `HTTPAdapter.send` (ConnectTimeout, SSLError,
  ReadTimeout, RetryError, InvalidURL, ...).
- Iterates all validated IPs on connect failure (happy-eyeballs-lite),
  preserving multi-A-record reachability.

### `pinned_httpx_transport(...)` / `pinned_httpx_client(...)` (httpx)

- Builds an `httpx.HTTPTransport`-compatible object whose
  `httpcore.ConnectionPool` uses a custom `SyncBackend` subclass.
- `connect_tcp(host, port)` → `_resolve_host` → dials each validated IP via
  `super().connect_tcp(str(ip), ...)` — TLS SNI/ALPN and cert verification are
  handled by httpcore **above** the backend using the origin hostname, so
  they are automatically preserved.
- `pinned_httpx_client` returns `httpx.Client(transport=..., trust_env=False)`
  — env proxy vars cannot mount an unpinned transport.

### `pinned_requests_session(allow_private=False)`

`requests.Session` with `PinnedHTTPAdapter` mounted on `http://` and
`https://`.

## Wiring changes

| File | Change |
|---|---|
| `domain_module/redirect_unwrapper.py` | `_is_unsafe_ip` → strict classifier; `requests.Session()` → `pinned_requests_session()`; `UnsafeDestinationError` → `blocked` state |
| `enterprise_module/webhooks.py` | `_default_transport` → `pinned_httpx_client` (`follow_redirects=False`, `trust_env=False`) |
| `enterprise_module/siem.py` | `export` → new `_post_ndjson` seam over `pinned_httpx_client` (keeps test injection point) |
| `advanced_module/js_analyzer.py` | `_fetch_external_script` → pinned session (all caps/limits unchanged) |
| `domain_module/ti_integration.py` | new `_pinned_get`; all 3 feed fetchers use it (closes the unvalidated+redirect gap) |
| `vision_module/screenshot_pipeline.py` | thum.io fetch → pinned session; content consumed inside session scope |
| `domain_module/domain_intelligence.py` | SSL probe → `_resolve_host` + literal-IP `create_connection`, `server_hostname` preserved |

## Test-seam updates (existing tests)

- `test_enterprise_module.py`: SIEM test now patches `siem._post_ndjson`
  instead of `httpx.post` (implementation seam changed; assertions identical).
- `test_screenshot_pipeline.py`: unsafe-path test now asserts
  `pinned_requests_session` is never constructed.
