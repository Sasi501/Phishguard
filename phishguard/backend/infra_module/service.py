"""Infrastructure intelligence service — orchestration, caching,
rate-limiting and change-monitoring persistence.

Collection guarantees
---------------------
* SSRF-guarded: ``validate_url_for_fetch`` rejects private/loopback targets
  before any packet leaves; TLS connects only to pre-validated IP literals.
* Rate-limited: at most one *live* collection per registrable domain per
  ``MIN_COLLECT_INTERVAL`` seconds; fresh results are served from cache.
* Honest states: DNS/TLS/ASN fields carry present/absent/unavailable/error/
  blocked/skipped — nothing is fabricated when a collector fails.
* Provenance: every field records its source and ``observed_at``.
"""

import asyncio
import logging
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Optional
from urllib.parse import urlparse

from . import collectors
from .changes import diff_infrastructure, infra_signature
from .limits import (CACHE_TTL, MIN_COLLECT_INTERVAL, MAX_IPS_FOR_ASN,
                     TOTAL_BUDGET)
from .provenance import UNAVAILABLE, field
from domain_module.url_sanitizer import sanitize_url

logger = logging.getLogger("phishguard.infra")

OBSERVATIONS_COLLECTION = "infra_observations"

# Process-local cache: registrable_domain → {"report":..., "stored_at":...}
_CACHE: dict[str, dict] = {}
# Last *live* collection time per key (rate-limit window is independent of
# cache freshness so expired-cache domains are still rate-limited).
_LAST_LIVE: dict[str, float] = {}
# In-flight guard so concurrent requests for the same domain coalesce.
_INFLIGHT: set[str] = set()

_executor = ThreadPoolExecutor(max_workers=6, thread_name_prefix="infra")


def _cache_key(hostname: str, reg: str) -> str:
    return reg or hostname


def _fresh_entry(key: str) -> Optional[dict]:
    e = _CACHE.get(key)
    if e and (time.time() - e["stored_at"]) < CACHE_TTL:
        return e
    return None


def _last_live(key: str) -> float:
    return _LAST_LIVE.get(key, 0.0)


def _public_report(report: dict, *, cache_hit: bool = False,
                   stale: bool = False) -> dict:
    out = dict(report)
    out["cache"] = {"hit": cache_hit, "stale": stale}
    return out


def collect_infrastructure(url: str) -> dict[str, Any]:
    """Collect DNS/ASN/TLS infrastructure evidence for *url*.

    Synchronous, bounded by TOTAL_BUDGET; safe to call via ``asyncio.to_thread``.
    Returns a report dict — never raises for collection failures.
    """
    started = time.time()
    limitations: list[str] = []

    # ── SSRF validation ────────────────────────────────────────────────────
    try:
        from domain_module.redirect_unwrapper import validate_url_for_fetch
        validate_url_for_fetch(url)
    except ValueError as exc:
        return {
            "status": "rejected", "url": url, "observed_at": time.time(),
            "error": str(exc), "limitations": ["SSRF guard rejected target"],
        }
    except Exception as exc:
        return {
            "status": "failed", "url": url, "observed_at": time.time(),
            "error": f"validation_error:{exc}",
            "limitations": ["URL validation failed"],
        }

    hostname, reg = collectors.hostname_from_url(url)
    if not hostname or not collectors.is_valid_hostname(hostname):
        return {
            "status": "failed", "url": url, "observed_at": time.time(),
            "error": "invalid_or_missing_hostname",
            "limitations": ["URL has no usable DNS hostname"],
        }

    key = _cache_key(hostname, reg)

    # ── Cache / rate-limit ─────────────────────────────────────────────────
    fresh = _fresh_entry(key)
    if fresh:
        return _public_report(fresh["report"], cache_hit=True)

    now = time.time()
    last_live = _last_live(key)
    if now - last_live < MIN_COLLECT_INTERVAL:
        # Within the rate-limit window: serve the stale cache if we have one.
        stale_entry = _CACHE.get(key)
        if stale_entry:
            return _public_report(stale_entry["report"], cache_hit=True,
                                  stale=True)
        retry = round(MIN_COLLECT_INTERVAL - (now - last_live), 1)
        return {
            "status": "rate_limited", "url": url,
            "hostname": hostname, "registrable_domain": reg,
            "observed_at": now,
            "retry_after_seconds": retry,
            "limitations": ["Per-domain collection rate limit applied"],
        }

    if key in _INFLIGHT:
        return {
            "status": "rate_limited", "url": url, "hostname": hostname,
            "registrable_domain": reg, "observed_at": now,
            "retry_after_seconds": 2,
            "limitations": ["Collection already in progress for this domain"],
        }

    _INFLIGHT.add(key)
    try:
        report = _collect_uncached(url, hostname, reg, started, limitations)
        _CACHE[key] = {"report": report, "stored_at": time.time()}
        _LAST_LIVE[key] = time.time()
        # Bound cache size.
        if len(_CACHE) > 512:
            oldest = min(_CACHE, key=lambda k: _CACHE[k]["stored_at"])
            _CACHE.pop(oldest, None)
        if len(_LAST_LIVE) > 1024:
            cutoff = time.time() - CACHE_TTL * 4
            for k in [k for k, v in _LAST_LIVE.items() if v < cutoff]:
                _LAST_LIVE.pop(k, None)
        return _public_report(report)
    finally:
        _INFLIGHT.discard(key)


def _collect_uncached(url: str, hostname: str, reg: str,
                      started: float, limitations: list) -> dict:
    """Run the bounded collector set.  Individual failures degrade to field
    states; the report is still returned."""
    deadline = started + TOTAL_BUDGET

    # Phase 1 — parallel: DNS record set + TLS handshake.
    dns_future = _executor.submit(collectors.collect_dns, hostname)
    tls_future = _executor.submit(collectors.collect_tls, hostname)

    dns = {}
    try:
        remaining = max(0.5, deadline - time.time())
        dns = dns_future.result(timeout=remaining)
    except Exception as exc:
        dns = {t: field(None, UNAVAILABLE, f"dns:{t}",
                        detail=f"collector_timeout:{type(exc).__name__}")
               for t in ("a", "aaaa", "mx", "ns", "txt")}
        limitations.append("DNS collection exceeded budget or failed")

    tls = {}
    try:
        remaining = max(0.5, deadline - time.time())
        tls = tls_future.result(timeout=remaining)
    except Exception as exc:
        tls = {"state": UNAVAILABLE,
               "detail": f"collector_timeout:{type(exc).__name__}"}
        limitations.append("TLS collection exceeded budget or failed")

    # Phase 2 — ASN for up to MAX_IPS_FOR_ASN resolved addresses.
    ips = []
    for k in ("a", "aaaa"):
        v = (dns.get(k) or {}).get("value") or []
        ips.extend(v if isinstance(v, list) else [v])
    ips = sorted(set(ips))[:MAX_IPS_FOR_ASN]

    asn_results = []
    for ip in ips:
        try:
            remaining = max(0.5, deadline - time.time())
            asn_results.append(
                _executor.submit(collectors.collect_asn_for_ip, ip)
                .result(timeout=remaining))
        except Exception as exc:
            asn_results.append(field(None, UNAVAILABLE, "asn:cymru",
                                     detail=f"timeout:{type(exc).__name__}"))
    if not ips:
        asn_results.append(field(None, UNAVAILABLE, "asn:cymru",
                                 detail="no resolved IP addresses"))

    # rdns best-effort for first IP (bounded by executor, no extra socket wait)
    rdns = field(None, UNAVAILABLE, "dns:ptr", detail="not_collected")
    if ips:
        try:
            remaining = max(0.5, deadline - time.time())
            rdns = _executor.submit(_rdns_lookup, ips[0]).result(
                timeout=remaining)
        except Exception:
            pass

    states = {
        "dns": {k: (dns.get(k) or {}).get("state", UNAVAILABLE)
                for k in ("a", "aaaa", "mx", "ns", "txt")},
        "tls": tls.get("state", UNAVAILABLE),
        "asn": [a.get("state", UNAVAILABLE) for a in asn_results],
        "rdns": rdns.get("state", UNAVAILABLE),
    }

    any_confirmed = (tls.get("state") == "confirmed"
                     or any(s == "present" for s in states["dns"].values())
                     or any(s == "confirmed" for s in states["asn"]))
    status = "completed" if any_confirmed else "failed"
    if not any_confirmed:
        limitations.append("No infrastructure data could be collected")

    return {
        "status": status,
        "url": url,
        "hostname": hostname,
        "registrable_domain": reg,
        "observed_at": time.time(),
        "collected_at_iso": collectors.now_iso(),
        "dns": dns,
        "tls": tls,
        "asn": asn_results,
        "rdns": rdns,
        "states": states,
        "provenance": {
            "collector": "infra_module",
            "version": 1,
            "sources": ["system-resolver", "team-cymru-dns", "tls-direct"],
            "note": ("All values carry state+observed_at; unavailable data "
                     "is reported, never fabricated."),
        },
        "limitations": limitations,
        "collection": {
            "duration_ms": round((time.time() - started) * 1000, 1),
            "budget_seconds": TOTAL_BUDGET,
        },
    }


def _rdns_lookup(ip: str) -> dict:
    try:
        name = socket_gethostbyaddr(ip)
        return field(name, "present", "dns:ptr")
    except Exception as exc:
        return field(None, UNAVAILABLE, "dns:ptr",
                     detail=type(exc).__name__)


def socket_gethostbyaddr(ip: str) -> str:
    import socket as _s
    return _s.gethostbyaddr(ip)[0]


async def collect_and_record(url: str, ti_details: Optional[dict] = None,
                             campaign_matches: Optional[list] = None) -> dict[str, Any]:
    """Async wrapper: collect + persist signature + diff vs previous.

    Returns ``{"report":..., "signature":..., "diff":..., "stored":bool,
    "network_analysis":..., "timeline":...}`` (M48 additions are additive;
    analysis failures degrade to an explicit unavailable block).
    """
    # OCI29 — route through the shared bounded inference pool so infra
    # collection is admission-controlled and drained on shutdown like every
    # other engine worker (was unbounded asyncio.to_thread).
    from . import inference_pool
    report = await inference_pool.run_inference(collect_infrastructure, url)
    if report.get("status") in ("rejected", "rate_limited"):
        return {"report": report, "signature": None, "diff": None,
                "stored": False, "network_analysis": None}

    signature = infra_signature(report)
    diff = None
    stored = False
    history: list = []
    try:
        diff, stored = await record_infrastructure(report, signature)
    except Exception as exc:
        logger.warning("infra record failed for %s: %s",
                       sanitize_url(url), exc)
        report.setdefault("limitations", []).append(
            f"change_monitoring_unavailable:{type(exc).__name__}")

    # M48 — network threat-intelligence analysis over report + history.
    network_analysis = None
    try:
        from phase2_store import find_many
        history = await find_many(OBSERVATIONS_COLLECTION, {}, limit=300)
        from .network_intel import analyze_network_intelligence
        network_analysis = analyze_network_intelligence(
            report, history=history, ti_details=ti_details,
            campaign_matches=campaign_matches)
    except Exception as exc:
        logger.warning("infra network analysis failed for %s: %s",
                       sanitize_url(url), exc)
        network_analysis = {
            "analyzer": "infra_module.network_intel", "version": "1.0.0",
            "status": "unavailable",
            "reason": f"analysis_error:{type(exc).__name__}",
            "findings": [], "timeline": {"events": []},
        }

    return {"report": report, "signature": signature, "diff": diff,
            "stored": stored, "network_analysis": network_analysis,
            "timeline": (network_analysis or {}).get("timeline")}


async def record_infrastructure(report: dict,
                                signature: Optional[dict] = None) -> tuple[Optional[dict], bool]:
    """Persist an infra signature and diff against the previous observation.

    Returns ``(diff, stored)``.  Uses the shared phase2 store so it works with
    or without MongoDB (memory backend in tests/dev).
    """
    from phase2_store import find_many, insert_doc

    reg = (report.get("registrable_domain")
           or report.get("hostname") or "").lower()
    if not reg:
        return None, False

    sig = signature or infra_signature(report)
    import uuid
    doc = {
        "_id": f"infra-{uuid.uuid4().hex[:12]}-{reg[:40]}",
        "registrable_domain": reg,
        "hostname": report.get("hostname"),
        "observed_at": report.get("observed_at") or time.time(),
        "signature": sig,
        "collection_status": report.get("status"),
        "source": "infra_module",
    }
    await insert_doc(OBSERVATIONS_COLLECTION, doc)

    history = await find_many(OBSERVATIONS_COLLECTION,
                              {"registrable_domain": reg}, limit=50)
    history = [h for h in history if h.get("_id") != doc["_id"]]
    history.sort(key=lambda h: h.get("observed_at") or 0)
    previous = history[-1].get("signature") if history else None
    diff = diff_infrastructure(previous, sig)

    # M53 — infrastructure observation/change events (global/broadcast:
    # infra data is shared infrastructure, not tenant-owned).
    try:
        from realtime_module.bus import emit_safe
        changes = (diff or {}).get("changes") or []
        etype = "infra.changed" if changes else "infra.observation"
        await emit_safe("*", etype, reg,
                        {"hostname": doc.get("hostname"),
                         "changes": [str(c)[:200] for c in changes[:20]],
                         "status": doc.get("collection_status")},
                        source="infra_module",
                        dedup_window_s=60)
    except Exception:
        pass
    return diff, True
