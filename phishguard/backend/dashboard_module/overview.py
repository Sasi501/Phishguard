"""M55 — Unified enterprise intelligence overview.

Aggregates REAL data from existing modules into one tenant-scoped
payload.  Contract:

* Every number is counted from stored documents — nothing is mocked,
  extrapolated, or presented as live when it is not.
* ``range`` selects a look-back window (24h / 7d / 30d); all range
  counts share one ``cutoff`` so sections are comparable.
* Org-owned collections (``investigations``, ``soc_incidents``) are
  filtered by the caller's ``org_id``.  Shared/global collections
  (campaign observations, infra observations, early-warning candidates,
  platform events) are visible to all tenants — consistent with the
  shared-threat-surface model used by hunt/earlywarn/realtime.
* Sections that cannot be computed report ``available: false`` with a
  reason — never a fabricated zero presented as data.
* Geography reports ASN-*registration* country only (inferred hosting
  geography).  No observed-location data exists in the platform; the
  ``observed`` block says so explicitly.
"""

import hashlib
import json
import time
from typing import Any, Optional

from phase2_store import find_many

RANGES = {"24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400}
DEFAULT_RANGE = "7d"
MAX_DOCS = 2000
TOP_N = 5

LEVEL_BANDS = [(0, 39, "low"), (40, 69, "medium"), (70, 89, "high"),
               (90, 101, "critical")]


def _band(score: Any) -> Optional[str]:
    if not isinstance(score, (int, float)):
        return None
    for lo, hi, name in LEVEL_BANDS:
        if lo <= score < hi:
            return name
    return None


def _in_range(ts: Any, cutoff: float) -> bool:
    return isinstance(ts, (int, float)) and ts >= cutoff


async def _investigations(org_id: str, cutoff: float) -> dict:
    docs = await find_many(
        "investigations",
        {"org_id": org_id, "created_at": {"$gte": cutoff}},
        limit=MAX_DOCS)
    by_kind: dict[str, int] = {}
    by_level: dict[str, int] = {}
    scores = []
    email_high = 0
    for d in docs:
        kind = d.get("kind") or "unknown"
        by_kind[kind] = by_kind.get(kind, 0) + 1
        risk = d.get("risk") or {}
        lvl = risk.get("level") or _band(risk.get("score"))
        if lvl:
            by_level[str(lvl).lower()] = \
                by_level.get(str(lvl).lower(), 0) + 1
        if isinstance(risk.get("score"), (int, float)):
            scores.append(risk["score"])
        if kind == "email" and (risk.get("score") or 0) >= 70:
            email_high += 1
    # Volume series: per-day buckets across the window.
    span = max(1, int((time.time() - cutoff) / 86400) + 1)
    bucket = max(1, span // 30)
    series = [0] * ((span + bucket - 1) // bucket)
    for d in docs:
        ts = d.get("created_at") or cutoff
        idx = min(len(series) - 1,
                  max(0, int((ts - cutoff) / (86400 * bucket))))
        series[idx] += 1
    return {
        "available": True,
        "total": len(docs),
        "by_kind": by_kind,
        "risk_distribution": by_level,
        "avg_risk_score": (round(sum(scores) / len(scores), 1)
                           if scores else None),
        "scored_count": len(scores),
        "email_high_risk": email_high,
        "volume_series": {"bucket_days": bucket, "counts": series},
    }


async def _incidents(org_id: str, cutoff: float) -> dict:
    docs = await find_many(
        "soc_incidents",
        {"org_id": org_id, "created_at": {"$gte": cutoff}},
        limit=MAX_DOCS)
    by_state: dict[str, int] = {}
    by_sev: dict[str, int] = {}
    for d in docs:
        by_state[d.get("state", "open")] = \
            by_state.get(d.get("state", "open"), 0) + 1
        by_sev[d.get("severity", "medium")] = \
            by_sev.get(d.get("severity", "medium"), 0) + 1
    # All-time open backlog (separate cheap count).
    all_docs = await find_many("soc_incidents",
                               {"org_id": org_id}, limit=MAX_DOCS)
    open_states = {"open", "triaged", "investigating", "contained"}
    open_count = sum(1 for d in all_docs
                     if d.get("state") in open_states)
    return {
        "available": True,
        "in_range": len(docs),
        "by_state": by_state,
        "by_severity": by_sev,
        "open_backlog": open_count,
        "recent": [{
            "incident_id": d.get("incident_id"),
            "title": d.get("title"),
            "state": d.get("state"),
            "severity": d.get("severity"),
        } for d in sorted(docs, key=lambda x: x.get("created_at") or 0,
                          reverse=True)[:TOP_N]],
    }


async def _campaigns(cutoff: float) -> dict:
    docs = await find_many(
        "campaign_observations",
        {"recorded_at": {"$gte": cutoff}}, limit=MAX_DOCS)
    by_campaign: dict[str, int] = {}
    domains = set()
    for d in docs:
        cid = d.get("campaign_id") or "unattributed"
        by_campaign[cid] = by_campaign.get(cid, 0) + 1
        dom = ((d.get("dna") or {}).get("registrable_domain")
               or d.get("domain") or "").lower()
        if dom:
            domains.add(dom)
    top = sorted(by_campaign.items(), key=lambda kv: kv[1],
                 reverse=True)[:TOP_N]
    return {
        "available": True,
        "observations": len(docs),
        "distinct_domains": len(domains),
        "distinct_campaigns": len(by_campaign),
        "top_campaigns": [{"campaign_id": c, "observations": n}
                          for c, n in top],
    }


async def _emerging() -> dict:
    docs = await find_many("earlywarn_candidates", {},
                           limit=100)
    by_label: dict[str, int] = {}
    for d in docs:
        by_label[d.get("label") or "emerging_suspicion"] = \
            by_label.get(d.get("label") or "emerging_suspicion", 0) + 1
    top = sorted(docs, key=lambda d: d.get("score") or 0,
                 reverse=True)[:TOP_N]
    return {
        "available": True,
        "total": len(docs),
        "by_label": by_label,
        "top": [{
            "candidate_id": d.get("candidate_id"),
            "score": d.get("score"),
            "label": d.get("label"),
            "domains": len(d.get("member_domains") or []),
            "trajectory": (d.get("growth") or {}).get("trajectory"),
        } for d in top],
        "disclaimer": "Emerging suspicion only — not verified threats.",
    }


async def _infra(cutoff: float) -> dict:
    docs = await find_many(
        "infra_observations",
        {"observed_at": {"$gte": cutoff}}, limit=MAX_DOCS)
    by_status: dict[str, int] = {}
    domains = set()
    for d in docs:
        by_status[d.get("collection_status") or "unknown"] = \
            by_status.get(d.get("collection_status") or "unknown", 0) + 1
        if d.get("registrable_domain"):
            domains.add(d["registrable_domain"])
    # Infrastructure *changes* are best measured from the realtime
    # event log (diffs are computed at record time, not persisted on
    # the observation doc).
    events = await find_many(
        "platform_events",
        {"type": "infra.changed", "ts": {"$gte": cutoff}},
        limit=MAX_DOCS)
    # Geography: ASN-registration countries (INFERRED hosting
    # geography — Team Cymru data, not observed location).
    geo: dict[str, int] = {}
    for d in docs:
        for cc in ((d.get("signature") or {}).get("asn_countries") or []):
            geo[cc] = geo.get(cc, 0) + 1
    geo_top = sorted(geo.items(), key=lambda kv: kv[1],
                     reverse=True)[:10]
    return {
        "available": True,
        "observations": len(docs),
        "distinct_domains": len(domains),
        "by_collection_status": by_status,
        "change_events": len(events),
        "geography": {
            "available": bool(geo_top),
            "basis": "asn_registration_country",
            "inferred": True,
            "observed_location_available": False,
            "note": ("Country codes derive from ASN registration data "
                     "(Team Cymru). They indicate likely hosting/"
                     "registration geography — NOT observed location."),
            "by_country": [{"country": c, "observations": n}
                           for c, n in geo_top],
        },
    }


async def _feeds() -> dict:
    try:
        from intelligence_module import feed_manager
        health = feed_manager.feed_health()
        return {"available": True, **health}
    except Exception as exc:
        return {"available": False,
                "reason": f"feed_health_unavailable:{type(exc).__name__}"}


async def overview(actor: dict, range_key: str = DEFAULT_RANGE) -> dict:
    """Tenant-scoped unified overview.  ``actor`` carries org_id."""
    range_key = range_key if range_key in RANGES else DEFAULT_RANGE
    window_s = RANGES[range_key]
    now = time.time()
    cutoff = now - window_s
    org_id = actor.get("org_id") or "default"

    inv, inc, camp, em, infra, feeds = await _gather(
        _investigations(org_id, cutoff),
        _incidents(org_id, cutoff),
        _campaigns(cutoff),
        _emerging(),
        _infra(cutoff),
        _feeds(),
    )
    return {
        "generated_at": now,
        "range": range_key,
        "range_seconds": window_s,
        "org_id": org_id,
        "detections": inv,
        "incidents": inc,
        "campaigns": camp,
        "emerging": em,
        "infrastructure": infra,
        "feeds": feeds,
        "provenance": {
            "collections": ["investigations", "soc_incidents",
                            "campaign_observations", "earlywarn_candidates",
                            "infra_observations", "platform_events"],
            "org_scoped": ["investigations", "soc_incidents"],
            "shared_global": ["campaign_observations",
                              "earlywarn_candidates",
                              "infra_observations", "platform_events"],
            "note": ("Counts are computed from stored documents at "
                     "request time. Unavailable sections report "
                     "available=false with a reason — never mocked."),
        },
    }


async def _gather(*aws):
    import asyncio
    return await asyncio.gather(*aws)


async def export_report(actor: dict, range_key: str = DEFAULT_RANGE
                        ) -> dict:
    """Exportable overview: canonical JSON + SHA-256 integrity hash."""
    data = await overview(actor, range_key)
    canonical = json.dumps(data, sort_keys=True, default=str)
    digest = hashlib.sha256(canonical.encode()).hexdigest()
    return {
        "export": "phishguard-global-dashboard",
        "version": "1.0.0",
        "generated_at": data["generated_at"],
        "range": data["range"],
        "org_id": data["org_id"],
        "sha256": digest,
        "payload": data,
        "integrity": "sha256 over canonical JSON (sorted keys) of payload",
    }
