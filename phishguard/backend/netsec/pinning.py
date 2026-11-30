"""Connect-time IP pinning for outbound HTTP (M37 SSRF remediation).

The M36 audit found a DNS-rebinding TOCTOU: ``validate_url_for_fetch`` checks
resolved IPs, but ``requests``/``httpx`` resolve the hostname *again* at
connect time. An attacker-controlled DNS can answer a public IP during
validation and a private/metadata IP during the actual connection.

This module closes that window by making the HTTP transports resolve the
hostname themselves, validate **every** returned address, and then connect to
a validated literal IP — while preserving the original hostname for TLS SNI,
certificate verification, and the HTTP ``Host`` header.

Design notes:
- No monkey-patching of requests/httpx internals: we subclass the public
  adapter/transport seams (``requests.adapters.HTTPAdapter.send`` and
  ``httpcore`` ``SyncBackend.connect_tcp``).
- Every connection attempt re-resolves and re-validates — there is no
  cross-request or cross-host connection reuse (pools are per-request).
- Mixed public/private DNS answers are rejected outright (fail closed).
- TLS certificate verification is never weakened: SNI and hostname checks use
  the original hostname, never the pinned IP.
"""

from __future__ import annotations

import ipaddress
import logging
import socket
from typing import Any, Callable, Iterable, Optional
from urllib.parse import urlsplit

log = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Strict address classification
# ---------------------------------------------------------------------------

_NAT64_NETS = (
    ipaddress.IPv6Network("64:ff9b::/96"),    # well-known NAT64 prefix
    ipaddress.IPv6Network("64:ff9b:1::/48"),  # local-use NAT64 prefix
)

_UNSAFE_V4_NETS = tuple(
    ipaddress.IPv4Network(n)
    for n in (
        "0.0.0.0/8",          # "this" network
        "10.0.0.0/8",         # private
        "100.64.0.0/10",      # CGNAT
        "127.0.0.0/8",        # loopback
        "169.254.0.0/16",     # link-local (incl. cloud metadata 169.254.169.254)
        "172.16.0.0/12",      # private
        "192.0.0.0/24",       # IETF protocol assignments
        "192.0.2.0/24",       # TEST-NET-1
        "192.88.99.0/24",     # 6to4 relay anycast (deprecated)
        "192.168.0.0/16",     # private
        "198.18.0.0/15",      # benchmarking
        "198.51.100.0/24",    # TEST-NET-2
        "203.0.113.0/24",     # TEST-NET-3
        "224.0.0.0/4",        # multicast
        "240.0.0.0/4",        # reserved (incl. 255.255.255.255)
    )
)


def _is_unsafe_ip_strict(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if *ip* must never be a fetch destination.

    Stricter than the legacy ``_is_unsafe_ip`` used by the URL validator:
    anything not globally routable is rejected, plus NAT64-embedded IPv4.
    """
    if isinstance(ip, ipaddress.IPv6Address):
        mapped = ip.ipv4_mapped
        if mapped is not None:
            return _is_unsafe_ip_strict(mapped)
        if any(ip in net for net in _NAT64_NETS):
            return True
        # IPv4-compatible / 6to4 / Teredo embed IPv4 — reject non-global anyway
        # via the is_global fallback below.
        return not ip.is_global or ip.is_multicast or ip.is_reserved
    if isinstance(ip, ipaddress.IPv4Address):
        if any(ip in net for net in _UNSAFE_V4_NETS):
            return True
        return not ip.is_global or ip.is_multicast or ip.is_reserved
    return True


# ---------------------------------------------------------------------------
# Validating resolver
# ---------------------------------------------------------------------------

class UnsafeDestinationError(ValueError):
    """Raised when a hostname resolves to a disallowed address."""


class DNSResolutionError(OSError):
    """Raised when a hostname cannot be resolved to any address."""


ResolveFn = Callable[..., "list[ipaddress.IPv4Address | ipaddress.IPv6Address]"]


def _resolve_host(
    host: str,
    port: int,
    *,
    family: int = socket.AF_UNSPEC,
    allow_private: bool = False,
) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Resolve *host* and validate every returned address.

    Fail-closed semantics: if *any* answer is unsafe the whole resolution is
    rejected (mixed public/private answers are never partially trusted).
    Returns deduplicated addresses preserving resolver order.
    """
    try:
        infos = socket.getaddrinfo(host, port, family, socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise DNSResolutionError(f"cannot resolve {host!r}: {e}") from e

    ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    seen: set = set()
    for info in infos:
        sockaddr = info[4]
        raw = sockaddr[0]
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            continue
        if ip in seen:
            continue
        seen.add(ip)
        if not allow_private and _is_unsafe_ip_strict(ip):
            raise UnsafeDestinationError(
                f"{host!r} resolved to disallowed address {ip}"
            )
        ips.append(ip)
    if not ips:
        raise DNSResolutionError(f"{host!r} resolved to no usable addresses")
    return ips


def make_resolver(
    *,
    allow_private: bool = False,
    port_default: int = 443,
) -> ResolveFn:
    """Return a resolver callable ``(host, port) -> [validated IPs]``."""

    def resolve(host: str, port: Optional[int] = None) -> list:
        return _resolve_host(host, port or port_default, allow_private=allow_private)

    return resolve


# ---------------------------------------------------------------------------
# requests transport: one-shot pinned-connection pool per request
# ---------------------------------------------------------------------------

def _default_port(scheme: str) -> int:
    return 443 if scheme == "https" else 80


def _host_header(host: str, port: int, scheme: str) -> str:
    display = f"[{host}]" if ":" in host else host
    if port != _default_port(scheme):
        return f"{display}:{port}"
    return display


class PinnedHTTPAdapter:
    """Drop-in ``requests`` adapter that connects only to validated IPs.

    Mirrors ``requests.adapters.HTTPAdapter.send`` but resolves the host once,
    validates every answer, and dials a literal IP via a per-request urllib3
    pool. TLS SNI/cert checks and the ``Host`` header keep the original
    hostname. No connection pooling across requests/hosts.
    """

    def __init__(
        self,
        *,
        resolver: Optional[ResolveFn] = None,
        allow_private: bool = False,
        pool_connections: int = 10,
        pool_maxsize: int = 10,
        max_retries: int = 0,
        pool_block: bool = False,
    ) -> None:
        import requests.adapters  # local import keeps module import light

        self._resolver = resolver or make_resolver(allow_private=allow_private)
        self.pool_connections = pool_connections
        self.pool_maxsize = pool_maxsize
        self.max_retries = max_retries
        self.pool_block = pool_block
        # Reuse the stock adapter for shared helpers (cert_verify,
        # build_response, request_url, add_headers) — we only replace the
        # connection-establishment step in send().
        self._stock = requests.adapters.HTTPAdapter(
            pool_connections=pool_connections,
            pool_maxsize=pool_maxsize,
            max_retries=max_retries,
            pool_block=pool_block,
        )

    # All other HTTPAdapter helpers (cert_verify, build_response,
    # request_url, add_headers, proxy_manager_for, ...) delegate to the
    # stock adapter — only the connection-establishment step in send()
    # is replaced.
    def __getattr__(self, name: str) -> Any:
        return getattr(self._stock, name)

    def send(
        self,
        request,
        stream: bool = False,
        timeout=None,
        verify: Any = True,
        cert: Any = None,
        proxies: Optional[dict] = None,
    ):
        import urllib3
        import urllib3.exceptions as u3exc
        import requests.adapters as ra
        from requests import exceptions as req_exc

        url = request.url
        parts = urlsplit(url)
        scheme = parts.scheme or "http"
        host = parts.hostname
        if not host:
            raise req_exc.InvalidURL(f"No host supplied: {url!r}", request=request)
        try:
            port = parts.port or _default_port(scheme)
        except ValueError as e:
            raise req_exc.InvalidURL(e, request=request)

        # Resolve + validate every answer. Raises UnsafeDestinationError /
        # DNSResolutionError before any socket is opened.
        ips = self._resolver(host, port)

        if isinstance(timeout, tuple):
            try:
                connect, read = timeout
                resolved_timeout = urllib3.util.Timeout(connect=connect, read=read)
            except ValueError:
                raise ValueError(
                    f"Invalid timeout {timeout}. Pass a (connect, read) timeout "
                    "tuple, or a single float to set both timeouts."
                )
        elif isinstance(timeout, urllib3.util.Timeout):
            resolved_timeout = timeout
        else:
            resolved_timeout = urllib3.util.Timeout(connect=timeout, read=timeout)

        self._stock.add_headers(
            request,
            stream=stream,
            timeout=timeout,
            verify=verify,
            cert=cert,
            proxies=proxies,
        )

        chunked = not (request.body is None or "Content-Length" in request.headers)
        path_url = self._stock.request_url(request, proxies)
        host_header = _host_header(host, port, scheme)
        headers = dict(request.headers)
        headers["Host"] = host_header  # urllib3 skips auto-Host when present

        last_exc: Optional[BaseException] = None
        for ip in ips:
            pool = self._make_pool(scheme, str(ip), port, host)
            try:
                # cert_verify mutates pool attrs that _new_conn reads — same
                # mechanism the stock adapter relies on.
                self._stock.cert_verify(pool, url, verify, cert)
                resp = pool.urlopen(
                    method=request.method,
                    url=path_url,
                    body=request.body,
                    headers=headers,
                    redirect=False,
                    assert_same_host=False,
                    preload_content=False,
                    decode_content=False,
                    retries=self.max_retries,
                    timeout=resolved_timeout,
                    chunked=chunked,
                )
                return self._stock.build_response(request, resp)
            except UnsafeDestinationError:
                raise
            except u3exc.ConnectTimeoutError as e:
                last_exc = req_exc.ConnectTimeout(e, request=request)
            except (u3exc.NewConnectionError, u3exc.NameResolutionError) as e:
                last_exc = req_exc.ConnectionError(e, request=request)
            except u3exc.MaxRetryError as e:
                reason = e.reason
                if isinstance(reason, u3exc.ConnectTimeoutError):
                    last_exc = req_exc.ConnectTimeout(e, request=request)
                elif isinstance(reason, u3exc.ResponseError):
                    last_exc = req_exc.RetryError(e, request=request)
                elif isinstance(reason, u3exc.ProxyError):
                    last_exc = req_exc.ProxyError(e, request=request)
                elif isinstance(reason, u3exc.SSLError):
                    last_exc = req_exc.SSLError(e, request=request)
                else:
                    last_exc = req_exc.ConnectionError(e, request=request)
            except u3exc.ClosedPoolError as e:
                last_exc = req_exc.ConnectionError(e, request=request)
            except (u3exc.ProtocolError, OSError) as e:
                last_exc = req_exc.ConnectionError(e, request=request)
            except u3exc.ReadTimeoutError as e:
                raise req_exc.ReadTimeout(e, request=request)
            except (u3exc.SSLError, u3exc.HTTPError) as e:
                if isinstance(e, u3exc.SSLError):
                    raise req_exc.SSLError(e, request=request)
                raise
            except ra.LocationValueError as e:
                raise req_exc.InvalidURL(e, request=request)
        raise last_exc if last_exc is not None else req_exc.ConnectionError(
            "no validated addresses", request=request
        )

    def _make_pool(self, scheme: str, ip: str, port: int, host: str):
        import urllib3

        if scheme == "https":
            return urllib3.HTTPSConnectionPool(
                ip,
                port,
                maxsize=self.pool_maxsize,
                block=self.pool_block,
                server_hostname=host,       # TLS SNI + cert hostname = original host
                assert_hostname=host,       # cert must match original hostname
                retries=self.max_retries,
            )
        return urllib3.HTTPConnectionPool(
            ip,
            port,
            maxsize=self.pool_maxsize,
            block=self.pool_block,
            retries=self.max_retries,
        )


# ---------------------------------------------------------------------------
# httpx transport: pinned SyncBackend for httpcore
# ---------------------------------------------------------------------------

def pinned_httpx_transport(
    *,
    resolver: Optional[ResolveFn] = None,
    allow_private: bool = False,
    verify: Any = True,
    cert: Any = None,
    trust_env: bool = True,
    http1: bool = True,
    http2: bool = False,
    limits: Any = None,
    local_address: Optional[str] = None,
    retries: int = 0,
    socket_options: Optional[Iterable] = None,
):
    """Build an ``httpx.HTTPTransport`` whose TCP connects use validated IPs.

    The returned transport plugs into ``httpx.Client(transport=...)`` /
    ``httpx.AsyncClient`` is NOT supported (sync backend only).
    """
    import httpcore
    import httpx
    from httpx._config import create_ssl_context

    class _PinnedBackend(httpcore._backends.sync.SyncBackend):  # type: ignore[attr-defined]
        def connect_tcp(
            self,
            host: str,
            port: int,
            timeout: Optional[float] = None,
            local_address: Optional[str] = None,
            socket_options: Optional[Iterable] = None,
        ):
            try:
                ips = (resolver or make_resolver(allow_private=allow_private))(
                    host, port
                )
            except UnsafeDestinationError:
                raise
            except OSError:
                raise
            last_exc: Optional[BaseException] = None
            for ip in ips:
                try:
                    return super().connect_tcp(
                        str(ip),
                        port,
                        timeout=timeout,
                        local_address=local_address,
                        socket_options=socket_options,
                    )
                except (
                    OSError,
                    httpcore.ConnectError,  # type: ignore[attr-defined]
                    httpcore.ConnectTimeout,  # type: ignore[attr-defined]
                ) as e:
                    last_exc = e
            if last_exc is not None:
                raise last_exc
            raise httpcore.ConnectError(f"cannot connect to {host}:{port}")  # type: ignore[attr-defined]

        def sleep(self, seconds: float) -> None:
            import time

            time.sleep(seconds)

    if limits is None:
        limits = httpx.Limits(max_connections=100, max_keepalive_connections=20, keepalive_expiry=5.0)

    ssl_context = create_ssl_context(verify=verify, cert=cert, trust_env=trust_env)
    pool = httpcore.ConnectionPool(
        ssl_context=ssl_context,
        max_connections=limits.max_connections,
        max_keepalive_connections=limits.max_keepalive_connections,
        keepalive_expiry=limits.keepalive_expiry,
        http1=http1,
        http2=http2,
        local_address=local_address,
        retries=retries,
        socket_options=socket_options,
        network_backend=_PinnedBackend(),
    )
    transport = httpx.HTTPTransport.__new__(httpx.HTTPTransport)
    # Bypass HTTPTransport.__init__ (which would build an unpinned pool) and
    # attach our pool directly — httpx only uses transport._pool.
    transport._pool = pool  # type: ignore[attr-defined]
    return transport


def pinned_httpx_client(*args, allow_private: bool = False, **kwargs):
    """Convenience: ``httpx.Client`` wired with the pinned transport."""
    import httpx

    if "transport" not in kwargs:
        kwargs["transport"] = pinned_httpx_transport(
            allow_private=allow_private,
            verify=kwargs.pop("verify", True),
            cert=kwargs.pop("cert", None),
            trust_env=kwargs.pop("trust_env", True),
        )
    # The pinned pool cannot traverse HTTP proxies — env proxy vars would
    # silently bypass IP pinning, so client-level trust_env stays off unless
    # the caller explicitly opts back in.
    kwargs.setdefault("trust_env", False)
    return httpx.Client(*args, **kwargs)


# ---------------------------------------------------------------------------
# requests session helper
# ---------------------------------------------------------------------------

def pinned_requests_session(*, allow_private: bool = False, **session_kwargs):
    """Return a ``requests.Session`` with pinned adapters on http+https."""
    import requests

    session = requests.Session()
    adapter = PinnedHTTPAdapter(allow_private=allow_private)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    for k, v in session_kwargs.items():
        setattr(session, k, v)
    return session
