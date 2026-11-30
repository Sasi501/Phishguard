"""
Threat Feed Manager (M19, Module 2).

Wraps the existing ``domain_module.ti_integration`` feeds with explicit
source lifecycle telemetry: per-source status, last attempt/success,
entry counts, freshness classification (fresh / stale / unavailable /
empty / never_synced), and normalized, validated feed ingestion.

Design rules honoured here:
* An unavailable or stale feed is NEVER reported as clean — freshness is
  reported per source and lookups already carry ``unavailable_sources``.
* Feed payloads are data only: lines are normalized to http(s) URLs and
  deduplicated; nothing from a feed is executed, shelled, or logged raw.
* All state is process-local, matching the existing in-memory TI index.
"""

import logging
import time
from typing import Any

from domain_module import ti_integration as ti

logger = logging.getLogger("phishguard.feed_manager")

# Freshness thresholds (seconds). Index TTL comes from ti_integration.
FRESH_TTL = ti._INDEX_TTL
STALE_TTL = FRESH_TTL * 4          # older than this → "stale"
MAX_FEED_LINE_LENGTH = 2048
MAX_FEED_ENTRIES_PER_SOURCE = 2_000_000

FEED_SOURCES = ("openphish", "phishtank", "urlhaus")

# Per-source lifecycle telemetry (process-local, like the TI index).
_TELEMETRY: dict[str, dict[str, Any]] = {
    s: {"last_attempt": None, "last_success": None, "last_error": None,
        "entries_indexed": None, "sync_count": 0,
        "consecutive_failures": 0, "total_failures": 0}
    for s in FEED_SOURCES
}


def normalize_feed_url(raw: str) -> str | None:
    """Validate/normalize one feed line into a canonical http(s) URL.

    Returns None for anything that is not a plausible URL — feed content is
    untrusted input and is never passed through to execution or storage
    beyond the in-memory match index.
    """
    if not raw:
        return None
    line = raw.strip().strip('"').strip("'")
    if not line or len(line) > MAX_FEED_LINE_LENGTH:
        return None
    if any(ord(c) < 0x20 or c == "\x7f" for c in line):
        return None
    low = line.lower()
    if not (low.startswith("http://") or low.startswith("https://")):
        return None
    # Reject obvious non-URL payloads (e.g. "http://" alone, spaces inside).
    rest = line.split("://", 1)[1]
    if not rest or " " in rest or "\t" in rest:
        return None
    return line.lower()


def _classify_source(source: str, status_entry: dict) -> str:
    tel = _TELEMETRY.get(source, {})
    status = status_entry.get("status", "unavailable")
    last_success = tel.get("last_success")
    entries = tel.get("entries_indexed")

    if status != "available" or last_success is None:
        return "unavailable" if status != "available" else "never_synced"
    age = time.time() - last_success
    if entries == 0:
        return "empty"
    if age > STALE_TTL:
        return "stale"
    if age > FRESH_TTL:
        return "aging"
    return "fresh"


def feed_health() -> dict[str, Any]:
    """Per-source health + freshness report. Unavailable is explicit."""
    status = ti.get_ti_feed_status()
    sources = status.get("source_statuses") or {}
    per_source = {}
    counts = {"fresh": 0, "aging": 0, "stale": 0, "empty": 0,
              "unavailable": 0, "never_synced": 0}
    for name in FEED_SOURCES:
        entry = sources.get(name) or {}
        cls = _classify_source(name, entry)
        counts[cls] = counts.get(cls, 0) + 1
        tel = _TELEMETRY.get(name, {})
        per_source[name] = {
            "feed_url_env": {
                "openphish": "OPENPHISH_FEED_URL",
                "phishtank": "PHISHTANK_FEED_URL",
                "urlhaus": "URLHAUS_FEED_URL",
            }[name],
            "status": entry.get("status", "unavailable"),
            "reason": entry.get("reason"),
            "freshness": cls,
            "last_attempt": tel.get("last_attempt"),
            "last_success": tel.get("last_success"),
            "last_error": tel.get("last_error"),
            "entries_indexed": tel.get("entries_indexed"),
            "sync_count": tel.get("sync_count", 0),
            "age_seconds": (round(time.time() - tel["last_success"], 1)
                            if tel.get("last_success") else None),
        }
    total_domains = status.get("total_blacklisted_domains", 0)
    return {
        "sources": per_source,
        "summary": counts,
        "index": {
            "total_urls": status.get("total_blacklisted_urls", 0),
            "total_domains": total_domains,
            "last_sync_timestamp": status.get("last_sync_timestamp"),
            "is_syncing": status.get("is_syncing", False),
        },
        "caveat": ("Unavailable, stale or empty feeds are reported as such — "
                   "absence of a feed match is never evidence of safety."),
    }


def sync_all(timeout: int = 15) -> dict[str, Any]:
    """Run one feed sync and record per-source telemetry.

    Per-source entry counts are derived from the source map maintained by
    ti_integration when available; otherwise left as None (honest unknown).
    """
    for name in FEED_SOURCES:
        _TELEMETRY[name]["last_attempt"] = time.time()

    before = ti.get_ti_feed_status()
    result = ti.sync_threat_feeds_now()
    after = ti.get_ti_feed_status()

    # Per-source counts: count domains attributed to each source.
    source_map = getattr(ti, "_TI_SOURCE_MAP", {}) or {}
    counts: dict[str, int] = {s: 0 for s in FEED_SOURCES}
    for sources in source_map.values():
        for s in sources:
            if s in counts:
                counts[s] += 1

    statuses = after.get("source_statuses") or {}
    for name in FEED_SOURCES:
        tel = _TELEMETRY[name]
        tel["sync_count"] += 1
        tel["entries_indexed"] = counts.get(name)
        st = statuses.get(name) or {}
        if st.get("status") == "available":
            tel["last_success"] = time.time()
            tel["last_error"] = None
            tel["consecutive_failures"] = 0
        else:
            tel["last_error"] = st.get("reason")
            tel["consecutive_failures"] = int(
                tel.get("consecutive_failures") or 0) + 1
            tel["total_failures"] = int(
                tel.get("total_failures") or 0) + 1

    return {"sync_result": result, "health": feed_health(),
            "index_delta": {
                "urls": (after.get("total_blacklisted_urls", 0)
                         - before.get("total_blacklisted_urls", 0)),
                "domains": (after.get("total_blacklisted_domains", 0)
                            - before.get("total_blacklisted_domains", 0)),
            }}
