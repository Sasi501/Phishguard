"""Passive DNS evidence integration (M48).

Two providers:

* ``internal`` — our own ``infra_observations`` history. Every previously
  collected DNS signature for a domain/IP is passive-DNS evidence with full
  provenance (observed_at, collector). Always available when the store is.
* ``external`` — optional operator-configured passive-DNS API via
  ``PHISHGUARD_PASSIVE_DNS_URL`` template (e.g. ``https://pdns.example/
  query?domain={q}``). Fetched through the M37 pinned SSRF-safe session.
  Unset → explicit ``unavailable`` state, never fabricated.

Passive DNS answers describe *historical* resolution — they are context
evidence, not current state and not verdicts.
"""

import os
import time
from typing import Any, Optional
from urllib.parse import quote

from .provenance import CONFIRMED, PRESENT, UNAVAILABLE, field

INTERNAL_PROVIDER = "internal-observations"


def passive_dns_status() -> dict[str, Any]:
    """Which passive-DNS providers are configured/available."""
    ext = os.environ.get("PHISHGUARD_PASSIVE_DNS_URL", "").strip()
    return {
        "internal": {"status": "available",
                     "source": INTERNAL_PROVIDER,
                     "note": "Own infra_observations history"},
        "external": {"status": "available" if ext else "unavailable",
                     "configured": bool(ext),
                     "note": ("Operator-configured endpoint"
                              if ext else
                              "PHISHGUARD_PASSIVE_DNS_URL not set")},
    }


def _internal_history(domain: str, ip: Optional[str] = None,
                      limit: int = 50) -> dict[str, Any]:
    """Build a passive-DNS view from stored infra_observations.

    For a domain: all recorded IP sets + first/last seen.
    For an IP: all domains observed resolving to it (reverse index built
    by scanning recent observations — bounded).
    """
    from phase2_store import find_many
    import asyncio

    async def _run():
        # Recent observations are the working set; bounded scan.
        docs = await find_many("infra_observations", {}, limit=500)
        return docs

    try:
        docs = asyncio.run(_run())
    except RuntimeError:
        # Already inside an event loop — run in a thread.
        import concurrent.futures
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as ex:
            docs = ex.submit(asyncio.run, _run()).result()

    domain_l = (domain or "").lower()
    ip_l = (ip or "").lower()
    matches = []
    for d in docs:
        sig = d.get("signature") or {}
        ips = [str(x) for x in (sig.get("ips") or [])]
        reg = (d.get("registrable_domain") or "").lower()
        if domain_l and reg == domain_l:
            matches.append(d)
        elif ip_l and ip_l in [x.lower() for x in ips]:
            matches.append(d)

    matches.sort(key=lambda d: d.get("observed_at") or 0)
    seen_ips: set[str] = set()
    first_seen = last_seen = None
    domains_for_ip: set[str] = set()
    for d in matches:
        ts = d.get("observed_at")
        if ts:
            first_seen = ts if first_seen is None else min(first_seen, ts)
            last_seen = ts if last_seen is None else max(last_seen, ts)
        sig = d.get("signature") or {}
        for x in sig.get("ips") or []:
            seen_ips.add(str(x))
            if ip_l and str(x).lower() == ip_l:
                domains_for_ip.add((d.get("registrable_domain") or "").lower())

    return {
        "provider": INTERNAL_PROVIDER,
        "observations": len(matches),
        "distinct_ips": sorted(seen_ips)[:50],
        "first_seen": first_seen,
        "last_seen": last_seen,
        "domains_sharing_ip" if ip_l else "domains_observed":
            sorted(domains_for_ip if ip_l else
                   {(d.get("registrable_domain") or "").lower()
                    for d in matches})[:50],
    }


def query_passive_dns(domain: str = "", ip: Optional[str] = None,
                      limit: int = 50) -> dict:
    """Query configured passive-DNS providers.

    Returns ``{"internal": field(...), "external": field(...)}`` — each a
    provenance field. External is ``unavailable`` unless configured.
    """
    out = {}
    if domain or ip:
        try:
            data = _internal_history(domain, ip, limit)
            out["internal"] = field(
                data, CONFIRMED if data["observations"] else PRESENT,
                INTERNAL_PROVIDER,
                detail=f"{data['observations']} observation(s)")
        except Exception as exc:
            out["internal"] = field(None, UNAVAILABLE, INTERNAL_PROVIDER,
                                    detail=f"store_error:{type(exc).__name__}")
    else:
        out["internal"] = field(None, UNAVAILABLE, INTERNAL_PROVIDER,
                                detail="no_query")

    ext_tpl = os.environ.get("PHISHGUARD_PASSIVE_DNS_URL", "").strip()
    if not ext_tpl:
        out["external"] = field(None, UNAVAILABLE, "passive-dns:external",
                                detail="PHISHGUARD_PASSIVE_DNS_URL not configured")
    else:
        out["external"] = _query_external(ext_tpl, domain, ip)
    return out


def _query_external(template: str, domain: str, ip: Optional[str]) -> dict:
    """Bounded, SSRF-pinned external passive-DNS query."""
    q = domain or ip or ""
    if not q:
        return field(None, UNAVAILABLE, "passive-dns:external",
                     detail="empty_query")
    url = template.replace("{q}", quote(q, safe=""))
    try:
        from domain_module.redirect_unwrapper import validate_url_for_fetch
        from netsec.pinning import pinned_requests_session
        safe = validate_url_for_fetch(url)
        with pinned_requests_session() as s:
            r = s.get(safe, timeout=5.0, headers={
                "User-Agent": "PhishGuard-PassiveDNS/1.0"})
        if r.status_code != 200:
            return field(None, UNAVAILABLE, "passive-dns:external",
                         detail=f"http_{r.status_code}")
        return field({"raw": r.text[:8000], "queried": q}, CONFIRMED,
                     "passive-dns:external", detail="operator_endpoint")
    except Exception as exc:
        return field(None, UNAVAILABLE, "passive-dns:external",
                     detail=f"{type(exc).__name__}")
