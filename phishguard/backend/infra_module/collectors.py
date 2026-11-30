"""Infrastructure collectors — DNS, ASN and TLS certificate fingerprinting.

Security posture
----------------
* DNS queries go through dnspython with a short resolver lifetime; they are
  read-only record lookups against the system resolver (no HTTP fetch of the
  target, no rebinding surface beyond normal resolution).
* TLS collection resolves the hostname, rejects private/loopback/link-local
  and metadata addresses, then connects **to the validated IP literal** with
  ``server_hostname`` set to the original hostname — the TLS stack therefore
  verifies the certificate for the real hostname while the TCP peer cannot be
  rebound between check and connect (TOCTOU-safe).
* ASN lookups query the fixed ``origin.asn.cymru.com`` zone via DNS TXT —
  no HTTP egress, private IPs are skipped rather than queried.
* Every function returns provenance fields; failures degrade to
  ``unavailable``/``error`` states, never exceptions or fabricated values.
"""

import hashlib
import ipaddress
import logging
import re
import socket
import ssl
import time
from typing import Any, Optional
from urllib.parse import urlparse

from .limits import (ASN_LIFETIME, DNS_LIFETIME, MAX_DNS_ANSWER_CHARS,
                     MAX_SAN_COUNT, MAX_TXT_ANSWERS, TLS_TIMEOUT)
from .provenance import (ABSENT, BLOCKED, CONFIRMED, ERROR, PRESENT,
                         SKIPPED, UNAVAILABLE, field)

logger = logging.getLogger("phishguard.infra")

_CYMRU_ZONE = "origin.asn.cymru.com"
_DNS_TYPES = ("A", "AAAA", "MX", "NS", "TXT")
_MAX_LABEL = 253
_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?)*$")


def is_valid_hostname(hostname: str) -> bool:
    """Cheap syntactic check before any network I/O."""
    h = (hostname or "").strip().lower().rstrip(".")
    if not h or len(h) > _MAX_LABEL or h.startswith(".") or h.endswith("."):
        return False
    # Literal IPs are not DNS/TLS collection targets here.
    try:
        ipaddress.ip_address(h)
        return False
    except ValueError:
        pass
    return bool(_HOST_RE.match(h))


def _resolve_ips(hostname: str, port: int = 443) -> tuple[list[str], Optional[str]]:
    """Resolve hostname → (safe_ip_literals, block_reason).

    Returns only IPs that pass the SSRF guard.  ``block_reason`` is set when
    resolution produced *only* unsafe addresses (caller reports ``blocked``).
    """
    from domain_module.redirect_unwrapper import _is_unsafe_ip

    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        return [], f"resolution_failed:{exc}"
    except Exception as exc:
        return [], f"resolution_error:{exc}"

    safe, unsafe = [], 0
    for _, _, _, _, sockaddr in infos:
        ip_text = sockaddr[0]
        try:
            ip_obj = ipaddress.ip_address(ip_text)
        except ValueError:
            continue
        if _is_unsafe_ip(ip_obj):
            unsafe += 1
            continue
        if ip_text not in safe:
            safe.append(ip_text)
    if not safe and unsafe:
        return [], "all_resolved_ips_blocked"
    return safe, None


def collect_dns(hostname: str) -> dict[str, dict]:
    """Query A/AAAA/MX/NS/TXT.  Returns one provenance field per record type."""
    out: dict[str, dict] = {}
    try:
        import dns.resolver  # dnspython — optional dependency
    except ImportError:
        for t in _DNS_TYPES:
            out[t.lower()] = field(None, UNAVAILABLE, f"dns:{t}",
                                   detail="dnspython not installed")
        return out

    resolver = dns.resolver.Resolver()
    resolver.lifetime = DNS_LIFETIME
    resolver.timeout = DNS_LIFETIME

    for rtype in _DNS_TYPES:
        key = rtype.lower()
        try:
            answers = resolver.resolve(hostname, rtype)
            vals = []
            for r in answers:
                s = str(r).rstrip(".")[:MAX_DNS_ANSWER_CHARS]
                if s and s not in vals:
                    vals.append(s)
                if len(vals) >= (MAX_TXT_ANSWERS if rtype == "TXT" else 50):
                    break
            out[key] = field(vals, PRESENT if vals else ABSENT,
                             f"dns:{rtype}", detail=f"{len(vals)} answer(s)")
        except Exception as exc:
            name = type(exc).__name__
            if name in ("NXDOMAIN", "NoAnswer", "NoNameservers"):
                # NXDOMAIN/NoAnswer → authoritative negative.  NoNameservers
                # is treated as absent only when the domain itself resolved
                # for other types; conservative: mark absent with detail.
                state = ABSENT
            else:
                state = ERROR
            out[key] = field(None, state, f"dns:{rtype}", detail=name)
    return out


def collect_asn_for_ip(ip_text: str) -> dict:
    """Team Cymru IP→ASN via DNS TXT.  Private/loopback IPs are skipped."""
    try:
        ip_obj = ipaddress.ip_address(ip_text)
    except ValueError:
        return field(None, ERROR, "asn:cymru", detail="invalid_ip")
    if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local \
            or ip_obj.is_multicast or ip_obj.is_reserved \
            or ip_obj.is_unspecified:
        return field(None, SKIPPED, "asn:cymru",
                     detail="non-public address — ASN lookup not applicable")

    try:
        import dns.resolver
    except ImportError:
        return field(None, UNAVAILABLE, "asn:cymru",
                     detail="dnspython not installed")

    if isinstance(ip_obj, ipaddress.IPv4Address):
        rev = ".".join(reversed(ip_text.split(".")))
    else:
        # IPv6 Cymru uses nibble-reversed form.
        rev = ".".join(reversed(ip_text.replace(":", "")))

    resolver = dns.resolver.Resolver()
    resolver.lifetime = ASN_LIFETIME
    resolver.timeout = ASN_LIFETIME
    try:
        answers = resolver.resolve(f"{rev}.{_CYMRU_ZONE}", "TXT")
        raw = "".join(s.decode() if isinstance(s, bytes) else str(s)
                      for r in answers for s in (r.strings or [r]))
        # Format: "ASN | BGP prefix | CC | registry | allocated"
        parts = [p.strip() for p in raw.split("|")]
        if parts and parts[0].isdigit():
            return field({
                "asn": int(parts[0]),
                "prefix": parts[1] if len(parts) > 1 else None,
                "country": parts[2] if len(parts) > 2 else None,
                "registry": parts[3] if len(parts) > 3 else None,
                "ip": ip_text,
            }, CONFIRMED, "asn:cymru", detail="team-cymru-dns")
        return field(None, ERROR, "asn:cymru", detail="unparseable_response")
    except Exception as exc:
        name = type(exc).__name__
        if name in ("NXDOMAIN", "NoAnswer"):
            return field(None, ABSENT, "asn:cymru", detail=name)
        return field(None, ERROR, "asn:cymru", detail=name)


def collect_tls(hostname: str) -> dict:
    """TLS certificate fingerprint via SSRF-guarded connect to a validated IP.

    Returns a dict of provenance fields under ``tls``.
    """
    out: dict[str, Any] = {"state": UNAVAILABLE}
    safe_ips, block_reason = _resolve_ips(hostname, 443)
    if not safe_ips:
        state = BLOCKED if block_reason == "all_resolved_ips_blocked" else ERROR
        out.update({"state": state, "detail": block_reason})
        return out

    target_ip = safe_ips[0]
    try:
        import certifi
        ctx = ssl.create_default_context(cafile=certifi.where())
    except Exception:
        ctx = ssl.create_default_context()
    try:
        raw = socket.create_connection((target_ip, 443), timeout=TLS_TIMEOUT)
    except Exception as exc:
        out.update({"state": UNAVAILABLE, "detail": f"connect:{type(exc).__name__}"})
        return out

    try:
        with raw:
            with ctx.wrap_socket(raw, server_hostname=hostname) as ssock:
                der = ssock.getpeercert(binary_form=True)
                cert = ssock.getpeercert() or {}
        fp = hashlib.sha256(der).hexdigest() if der else None
        issuer_map = dict(x[0] for x in (cert.get("issuer") or []))
        subject_map = dict(x[0] for x in (cert.get("subject") or []))
        san = cert.get("subjectAltName") or []
        not_before = cert.get("notBefore")
        not_after = cert.get("notAfter")
        out.update({
            "state": CONFIRMED,
            "certificate_fingerprint": fp,
            "fingerprint_algorithm": "sha256",
            "issuer": issuer_map.get("organizationName")
                      or issuer_map.get("commonName"),
            "subject_cn": subject_map.get("commonName"),
            "not_before": not_before,
            "not_after": not_after,
            "san_count": min(len(san), MAX_SAN_COUNT),
            "tls_version": getattr(ssock, "version", lambda: None)(),
            "connected_ip": target_ip,
            "verified_hostname": hostname,
        })
        return out
    except ssl.SSLCertVerificationError as exc:
        out.update({"state": ERROR, "detail": f"cert_verify:{exc.verify_message or exc}"})
        return out
    except Exception as exc:
        out.update({"state": UNAVAILABLE, "detail": f"tls:{type(exc).__name__}"})
        return out


def hostname_from_url(url: str) -> tuple[Optional[str], Optional[str]]:
    """Return (hostname, registrable_domain_or_hostname)."""
    try:
        host = (urlparse(url).hostname or "").lower()
    except Exception:
        return None, None
    if not host:
        return None, None
    reg = host
    try:
        from domain_module.domain_intelligence import _get_registrable_domain
        reg, _ = _get_registrable_domain(url)
    except Exception:
        pass
    return host, (reg or host).lower()


def now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
