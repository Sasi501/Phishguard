"""Threat-source reliability scoring (M31).

Derives a per-feed reliability assessment from feed_manager telemetry:
sync success, freshness class, indexed-entry count and consecutive failures.
Scores are *heuristic* — they describe observed collector behaviour, not the
intrinsic quality of the feed's threat data.
"""

import time
from typing import Any

from intelligence_module import feed_manager

# Freshness → reliability contribution.  Stale/empty feeds carry far less
# trust than fresh ones — their indexed entries are old.
_FRESHNESS_SCORE = {"fresh": 1.0, "aging": 0.7, "stale": 0.2,
                    "empty": 0.1, "never_synced": 0.0, "unavailable": 0.0}


def _source_reliability(name: str, health_entry: dict,
                        tel: dict) -> dict[str, Any]:
    freshness = health_entry.get("freshness", "unavailable")
    status = health_entry.get("status", "unavailable")
    entries = tel.get("entries_indexed")
    consec_fail = int(tel.get("consecutive_failures") or 0)
    sync_count = int(tel.get("sync_count") or 0)

    # A source reporting "available" while its data is stale/empty is only
    # half-available for reliability purposes.
    if status != "available":
        available = 0.0
    elif freshness in ("stale", "empty"):
        available = 0.5
    else:
        available = 1.0
    fresh = _FRESHNESS_SCORE.get(freshness, 0.0)
    has_entries = 1.0 if (entries or 0) > 0 else 0.0
    # Each consecutive failure erodes reliability; floor at 0.  Sources that
    # have never completed a sync attempt earn no stability credit.
    failure_penalty = (max(0.0, 1.0 - 0.25 * consec_fail)
                       if sync_count > 0 else 0.0)

    score = round(0.30 * available + 0.35 * fresh + 0.20 * has_entries
                  + 0.15 * failure_penalty, 3)

    if score >= 0.75:
        grade = "high"
    elif score >= 0.45:
        grade = "moderate"
    elif score > 0:
        grade = "low"
    else:
        grade = "unreliable"

    return {
        "source": name,
        "reliability_score": score,
        "grade": grade,
        "heuristic": True,
        "components": {
            "availability": available,
            "freshness": fresh,
            "has_entries": has_entries,
            "failure_penalty": round(failure_penalty, 3),
        },
        "observed": {
            "status": status,
            "freshness": freshness,
            "entries_indexed": entries,
            "sync_count": sync_count,
            "consecutive_failures": consec_fail,
            "last_success": tel.get("last_success"),
            "last_error": tel.get("last_error"),
        },
    }


def reliability_report() -> dict[str, Any]:
    """Aggregate per-source reliability + fleet summary.

    Read-only; safe when feeds have never synced (all sources report
    ``unavailable``/``never_synced`` honestly).
    """
    health = feed_manager.feed_health()
    sources = health.get("sources") or {}
    telemetry = getattr(feed_manager, "_TELEMETRY", {}) or {}

    per_source = []
    for name in feed_manager.FEED_SOURCES:
        entry = sources.get(name) or {}
        tel = telemetry.get(name) or {}
        per_source.append(_source_reliability(name, entry, tel))

    scores = [s["reliability_score"] for s in per_source]
    usable = [s for s in per_source if s["grade"] in ("high", "moderate")]

    return {
        "generated_at": time.time(),
        "sources": per_source,
        "summary": {
            "total_sources": len(per_source),
            "usable_sources": len(usable),
            "mean_reliability": (round(sum(scores) / len(scores), 3)
                                 if scores else None),
            "grades": {g: sum(1 for s in per_source if s["grade"] == g)
                       for g in ("high", "moderate", "low", "unreliable")},
        },
        "feed_health": health.get("summary"),
        "caveat": ("Reliability scores are heuristic descriptions of feed "
                   "collector behaviour. A reliable feed is not a complete "
                   "feed; an unreliable feed does not make its hits false."),
    }
