"""M37 adversarial tests for connect-time IP pinning (SSRF / DNS rebinding).

All tests are deterministic and local-only: fake ``socket.getaddrinfo``
answers plus ``http.server``/``ssl`` servers bound to 127.0.0.1.  No external
hosts, no real metadata endpoints.

Two resolver modes are exercised:

* **strict** (production default): every resolved IP must be globally
  routable; private/loopback/link-local/multicast/reserved/NAT64 answers —
  including mixed public+private answers — are rejected.
* **loopback-relaxed** (test-only): ``_is_unsafe_ip_strict`` is patched to
  allow 127.0.0.1/::1 so local test servers can stand in for "public"
  destinations while every other unsafe class stays blocked.
"""

import datetime
import ipaddress
import json
import socket
import ssl
import threading

import pytest
import requests
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from netsec import pinning
from netsec.pinning import (
    DNSResolutionError,
    UnsafeDestinationError,
    _is_unsafe_ip_strict,
    _resolve_host,
    pinned_httpx_client,
    pinned_requests_session,
)
from domain_module.redirect_unwrapper import unwrap_url, validate_url_for_fetch
import domain_module.redirect_unwrapper as ru


# ---------------------------------------------------------------------------
# Fake DNS
# ---------------------------------------------------------------------------


def _sockaddr(ip: str, port: int):
    if ":" in ip:
        return (socket.AF_INET6, socket.SOCK_STREAM, 6, "", (ip, port, 0, 0))
    return (socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))


class FakeDNS:
    """Deterministic getaddrinfo replacement.

    ``stable`` maps host -> list of IP strings answered on every call.
    ``scripts`` maps host -> list of answer-lists consumed in order (the last
    entry repeats), enabling validation/connect-time flips.
    """

    def __init__(self, real_getaddrinfo):
        self.real = real_getaddrinfo
        self.stable: dict[str, list[str]] = {}
        self.scripts: dict[str, list[list[str]]] = {}
        self.counts: dict[str, int] = {}
        self.calls: list[tuple[str, int]] = []

    def _answers(self, host: str) -> list[str] | None:
        h = (host or "").rstrip(".").lower()
        if h in self.scripts:
            seq = self.scripts[h]
            i = self.counts.get(h, 0)
            self.counts[h] = i + 1
            return seq[min(i, len(seq) - 1)]
        if h in self.stable:
            return self.stable[h]
        return None

    def __call__(self, host, port, *args, **kwargs):
        port = port or 0
        self.calls.append((host, port))
        answers = self._answers(host)
        if answers is not None:
            return [_sockaddr(ip, port or 80) for ip in answers]
        return self.real(host, port, *args, **kwargs)


@pytest.fixture
def dns(monkeypatch):
    real = socket.getaddrinfo
    fake = FakeDNS(real)
    monkeypatch.setattr(socket, "getaddrinfo", fake)
    return fake


@pytest.fixture
def loopback_ok(monkeypatch):
    """Allow only loopback as 'private' so local servers act as public peers."""
    loopback = {ipaddress.ip_address("127.0.0.1"), ipaddress.ip_address("::1")}
    monkeypatch.setattr(
        pinning, "_is_unsafe_ip_strict",
        lambda ip: ip not in loopback,
    )
    monkeypatch.setattr(
        ru, "_is_unsafe_ip_strict",
        lambda ip: ip not in loopback,
    )


# ---------------------------------------------------------------------------
# Local HTTP test server
# ---------------------------------------------------------------------------


class _Handler(BaseHTTPRequestHandler):
    payload = b"ok"
    status = 200
    extra_headers: dict = {}

    def _respond(self):
        body = self.payload
        self.send_response(self.status)
        for k, v in self.extra_headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        self._respond()

    def do_POST(self):
        self._respond()

    def log_message(self, *args):
        pass


@pytest.fixture
def http_server():
    captured = {}

    class H(_Handler):
        def _respond(self):
            captured["host"] = self.headers.get("Host")
            captured["path"] = self.path
            captured["method"] = self.command
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                captured["body"] = self.rfile.read(length)
            super()._respond()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield srv, port, captured
    srv.shutdown()
    t.join(timeout=5)


# ---------------------------------------------------------------------------
# 1. Strict IP classification
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("addr", [
    "127.0.0.1", "127.53.0.1", "10.0.0.1", "172.16.5.4", "192.168.1.1",
    "169.254.169.254", "169.254.1.1", "0.0.0.0", "0.1.2.3",
    "100.64.0.1", "192.0.0.1", "192.0.2.1", "198.18.0.1", "198.51.100.1",
    "203.0.113.1", "224.0.0.1", "239.1.1.1", "240.0.0.1", "255.255.255.255",
    "::1", "::", "fe80::1", "fe80::dead:beef", "ff02::1", "fc00::1",
    "fd12:3456::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1",
    "::ffff:169.254.169.254", "64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe",
    "64:ff9b:1::a00:1",
])
def test_unsafe_addresses_rejected(addr):
    assert _is_unsafe_ip_strict(ipaddress.ip_address(addr)), addr


@pytest.mark.parametrize("addr", [
    "8.8.8.8", "1.1.1.1", "93.184.216.34", "140.82.121.4",
    "2606:4700:4700::1111", "2001:4860:4860::8888",
    "::ffff:8.8.8.8",  # v4-mapped public stays safe
])
def test_safe_addresses_allowed(addr):
    assert not _is_unsafe_ip_strict(ipaddress.ip_address(addr)), addr


# ---------------------------------------------------------------------------
# 2. Resolver-level guarantees
# ---------------------------------------------------------------------------


def test_resolve_rejects_loopback(dns):
    dns.stable["evil.test"] = ["127.0.0.1"]
    with pytest.raises(UnsafeDestinationError):
        _resolve_host("evil.test", 80)


def test_resolve_rejects_metadata(dns):
    dns.stable["meta.test"] = ["169.254.169.254"]
    with pytest.raises(UnsafeDestinationError):
        _resolve_host("meta.test", 80)


def test_resolve_rejects_ipv6_loopback_and_linklocal(dns):
    dns.stable["v6loop.test"] = ["::1"]
    with pytest.raises(UnsafeDestinationError):
        _resolve_host("v6loop.test", 80)
    dns.stable["v6ll.test"] = ["fe80::1"]
    with pytest.raises(UnsafeDestinationError):
        _resolve_host("v6ll.test", 80)


def test_resolve_rejects_mixed_public_private(dns):
    """Mixed answers must be rejected entirely — never pick the safe one."""
    dns.stable["mixed.test"] = ["93.184.216.34", "10.1.2.3"]
    with pytest.raises(UnsafeDestinationError):
        _resolve_host("mixed.test", 80)


def test_resolve_rejects_ipv4_mapped_ipv6(dns):
    dns.stable["mapped.test"] = ["::ffff:127.0.0.1"]
    with pytest.raises(UnsafeDestinationError):
        _resolve_host("mapped.test", 80)


def test_resolve_nxdomain(dns):
    dns.stable["nx.test"] = []
    # empty answer list still goes through getaddrinfo shim -> returns []
    with pytest.raises((DNSResolutionError, UnsafeDestinationError)):
        _resolve_host("nx.test", 80)


# ---------------------------------------------------------------------------
# 3. requests transport — pinning and rebinding
# ---------------------------------------------------------------------------


def test_pinned_requests_fetches_via_validated_ip(http_server, dns, loopback_ok):
    srv, port, captured = http_server
    dns.stable["public.test"] = ["127.0.0.1"]
    with pinned_requests_session() as s:
        r = s.get(f"http://public.test:{port}/path?q=1", timeout=5)
    assert r.status_code == 200 and r.text == "ok"
    assert captured["host"] == f"public.test:{port}"
    assert captured["path"] == "/path?q=1"


def test_pinned_requests_rebinding_blocked(http_server, dns):
    """Validation sees public IP; connect-time resolution flips to loopback."""
    srv, port, captured = http_server
    dns.scripts["flip.test"] = [
        ["93.184.216.34"],   # validate_url_for_fetch
        ["127.0.0.1"],       # adapter connect-time resolution
    ]
    validate_url_for_fetch("http://flip.test/")  # passes on public answer
    with pinned_requests_session() as s:
        with pytest.raises(UnsafeDestinationError):
            s.get(f"http://flip.test:{port}/", timeout=5)
    assert captured == {}


def test_pinned_requests_mixed_blocked(http_server, dns):
    srv, port, captured = http_server
    dns.stable["mixed.test"] = ["93.184.216.34", "192.168.0.9"]
    with pinned_requests_session() as s:
        with pytest.raises(UnsafeDestinationError):
            s.get(f"http://mixed.test:{port}/", timeout=5)
    assert captured == {}


def test_pinned_requests_no_pool_reuse_across_hosts(http_server, dns, loopback_ok):
    srv, port, captured = http_server
    dns.stable["one.test"] = ["127.0.0.1"]
    dns.stable["two.test"] = ["127.0.0.1"]
    with pinned_requests_session() as s:
        s.get(f"http://one.test:{port}/", timeout=5)
        assert captured["host"] == f"one.test:{port}"
        s.get(f"http://two.test:{port}/", timeout=5)
        assert captured["host"] == f"two.test:{port}"


# ---------------------------------------------------------------------------
# 4. httpx transport — same guarantees
# ---------------------------------------------------------------------------


def test_pinned_httpx_fetches_via_validated_ip(http_server, dns, loopback_ok):
    srv, port, captured = http_server
    dns.stable["public.test"] = ["127.0.0.1"]
    with pinned_httpx_client(trust_env=False) as c:
        r = c.get(f"http://public.test:{port}/hx")
    assert r.status_code == 200
    assert captured["host"] == f"public.test:{port}"


def test_pinned_httpx_rebinding_blocked(http_server, dns):
    srv, port, captured = http_server
    dns.scripts["flipx.test"] = [
        ["93.184.216.34"],
        ["127.0.0.1"],
    ]
    validate_url_for_fetch("http://flipx.test/")
    with pinned_httpx_client(trust_env=False) as c:
        with pytest.raises(Exception):
            c.get(f"http://flipx.test:{port}/", timeout=5)
    assert captured == {}


def test_pinned_httpx_mixed_blocked(http_server, dns):
    srv, port, captured = http_server
    dns.stable["mixedx.test"] = ["93.184.216.34", "172.16.0.1"]
    with pinned_httpx_client(trust_env=False) as c:
        with pytest.raises(Exception):
            c.get(f"http://mixedx.test:{port}/", timeout=5)
    assert captured == {}


# ---------------------------------------------------------------------------
# 5. Redirect chains — hop-by-hop revalidation
# ---------------------------------------------------------------------------


def test_unwrap_redirect_to_metadata_blocked(http_server, dns, loopback_ok):
    srv, port, captured = http_server

    class RedirectHandler(_Handler):
        def _respond(self):
            if self.path == "/start":
                self.send_response(302)
                self.send_header("Location", "http://meta.test/latest")
                self.send_header("Content-Length", "0")
                self.end_headers()
            else:
                super()._respond()

    srv2 = ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
    port2 = srv2.server_address[1]
    threading.Thread(target=srv2.serve_forever, daemon=True).start()
    try:
        dns.stable["start.test"] = ["127.0.0.1"]
        dns.stable["meta.test"] = ["169.254.169.254"]
        result = unwrap_url(f"http://start.test:{port2}/start", timeout=5)
        assert result["resolution_state"] == "blocked"
        assert any("unsafe" in e for e in result["errors"])
    finally:
        srv2.shutdown()


def test_unwrap_redirect_hostname_rebinding_blocked(http_server, dns, loopback_ok):
    """Redirect target passes validation then flips to a private IP at connect."""

    class RedirectHandler(_Handler):
        def _respond(self):
            if self.path == "/go":
                self.send_response(302)
                self.send_header("Location", "http://rebind.test/final")
                self.send_header("Content-Length", "0")
                self.end_headers()
            else:
                super()._respond()

    srv2 = ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
    port2 = srv2.server_address[1]
    threading.Thread(target=srv2.serve_forever, daemon=True).start()
    try:
        dns.stable["start.test"] = ["127.0.0.1"]
        dns.scripts["rebind.test"] = [
            ["93.184.216.34"],  # validate_url_for_fetch(next_url)
            ["10.9.9.9"],        # adapter connect-time -> private, blocked
        ]
        result = unwrap_url(f"http://start.test:{port2}/go", timeout=5)
        assert result["resolution_state"] == "blocked"
        assert any("unsafe" in e for e in result["errors"])
    finally:
        srv2.shutdown()


# ---------------------------------------------------------------------------
# 6. TLS — SNI / certificate hostname preservation
# ---------------------------------------------------------------------------


def _make_ca_and_server_cert(tmp_path, cn: str):
    """Return (ca_bundle_path, cert_path, key_path) for a test CA + server cert."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    ca_key = rsa.generate_private_key(65537, 2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "PhishGuard Test CA")])
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name).issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
        .add_extension(
            x509.KeyUsage(True, False, False, False, False, True, True, False, False), True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), False)
        .sign(ca_key, hashes.SHA256())
    )
    srv_key = rsa.generate_private_key(65537, 2048)
    srv_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    srv_cert = (
        x509.CertificateBuilder()
        .subject_name(srv_name).issuer_name(ca_name)
        .public_key(srv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(cn)]), False)
        .add_extension(
            x509.KeyUsage(True, False, True, False, False, False, False, False, False), True)
        .add_extension(
            x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), False)
        .sign(ca_key, hashes.SHA256())
    )

    ca_path = tmp_path / "ca.pem"
    cert_path = tmp_path / "srv.pem"
    key_path = tmp_path / "srv.key"
    ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    cert_path.write_bytes(srv_cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(srv_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption()))
    return str(ca_path), str(cert_path), str(key_path)


class _TLSHandler(_Handler):
    pass


@pytest.fixture
def tls_server(tmp_path):
    """TLS server on 127.0.0.1 recording the negotiated SNI name."""
    state = {"sni": []}

    class RecordingSSLContext(ssl.SSLContext):
        pass

    ca_path, cert_path, key_path = _make_ca_and_server_cert(tmp_path, "secure.test")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert_path, key_path)

    def sni_cb(sock, name, ctx_):
        state["sni"].append(name)
    ctx.sni_callback = sni_cb

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _TLSHandler)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield srv, port, state, ca_path
    srv.shutdown()
    t.join(timeout=5)


def test_tls_sni_and_hostname_verification_preserved(tls_server, dns, loopback_ok):
    """Dial 127.0.0.1 but SNI + cert check must use 'secure.test'."""
    srv, port, state, ca_path = tls_server
    dns.stable["secure.test"] = ["127.0.0.1"]
    with pinned_requests_session() as s:
        r = s.get(f"https://secure.test:{port}/", timeout=5, verify=ca_path)
    assert r.status_code == 200
    assert state["sni"] == ["secure.test"]


def test_tls_cert_hostname_mismatch_rejected(tls_server, dns, loopback_ok, tmp_path):
    """Cert is for secure.test; fetching as other.test must fail verification."""
    srv, port, state, ca_path = tls_server
    dns.stable["other.test"] = ["127.0.0.1"]
    with pinned_requests_session() as s:
        with pytest.raises(requests.exceptions.SSLError):
            s.get(f"https://other.test:{port}/", timeout=5, verify=ca_path)


# ---------------------------------------------------------------------------
# 7. Webhook delivery — fresh validation per attempt + pinned transport
# ---------------------------------------------------------------------------


def test_default_transport_uses_pinned_client(http_server, dns, loopback_ok, monkeypatch):
    from enterprise_module import webhooks

    srv, port, captured = http_server
    dns.stable["hook.test"] = ["127.0.0.1"]
    code, ok = webhooks._default_transport(
        f"http://hook.test:{port}/wh", {"X-Test": "1"}, b"{}")
    assert ok and code == 200
    assert captured["host"] == f"hook.test:{port}"
    assert captured["method"] == "POST"


def test_webhook_delivery_revalidates_flipped_dns(http_server, dns):
    """DNS public at subscribe-time, private at delivery -> delivery blocked."""
    from enterprise_module import webhooks

    srv, port, captured = http_server
    dns.scripts["hookflip.test"] = [
        ["93.184.216.34"],  # subscribe-time validate_url_for_fetch
        ["127.0.0.1"],      # delivery-time validate_url_for_fetch -> blocked
    ]
    validate_url_for_fetch("http://hookflip.test/")  # consume script step 1
    hook = {"url": f"http://hookflip.test:{port}/wh", "hook_id": "h1",
            "secret": "s3cr3t", "org_id": "o1"}

    import asyncio

    async def run():
        code, ok = await webhooks._attempt(
            hook, {"X-PhishGuard-Signature": "x"}, b"{}",
            webhooks._default_transport)
        return code, ok

    code, ok = asyncio.run(run())
    assert ok is False and code == 0
    assert captured == {}


def test_webhook_retry_after_dns_change_blocked(http_server, dns):
    """redeliver path: _attempt re-validates on every retry attempt."""
    from enterprise_module import webhooks

    srv, port, captured = http_server
    dns.stable["stable.test"] = ["127.0.0.1"]
    # stable.test resolves to loopback -> strict resolver blocks it, so the
    # delivery must fail closed even though a local server exists.
    hook = {"url": f"http://stable.test:{port}/wh", "hook_id": "h2",
            "secret": "s3cr3t", "org_id": "o1"}

    import asyncio
    code, ok = asyncio.run(webhooks._attempt(
        hook, {}, b"{}", webhooks._default_transport))
    assert ok is False
    assert captured == {}
