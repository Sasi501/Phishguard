"""Scheduled monitoring cycles (M33).

``run_cycle`` produces an on-demand monitoring snapshot covering:

* threat-feed reliability/freshness (M31 feed_manager telemetry)
* SOC incident aging (oldest open incident, counts by state/severity)
* webhook delivery health (failed deliveries in window)
* SIEM export failures

Snapshots are stored in ``monitoring_snapshots`` for trend review.  The
cycle is invoked via the admin-gated endpoint — scheduling is the
deployment's responsibility (cron/systemd timer hitting the endpoint);
no in-process background thread is spawned, keeping behaviour deterministic
and testable.
"""

import time
import uuid
from typing import Optional

from phase2_store import find_many, insert_doc

SNAPSHOTS = "monitoring_snapshots"
WEBHOOK_DELIVERIES = "webhook_deliveries"
SIEM_EXPORTS = "siem_exports"
MAX_SNAPSHOTS = 100


async def run_cycle(org_id: str = "") -> dict:
    from intelligence_module.feed_manager import feed_health
    from infra_module.reliability import reliability_report
    from soc_module import service as soc_service
    from soc_module import states as soc_states

    started = time.time()
    report: dict = {"cycle_id": f"mon-{uuid.uuid4().hex[:10]}",
                    "org_id": org_id or None, "started_at": started}

    # Feed health (process-global, not org-scoped)
    try:
        health = feed_health()
        report["feeds"] = {
            "summary": health.get("summary"),
            "index": health.get("index"),
        }
    except Exception as exc:
        report["feeds"] = {"error": type(exc).__name__}

    try:
        rel = reliability_report()
        report["feed_reliability"] = rel.get("summary")
    except Exception as exc:
        report["feed_reliability"] = {"error": type(exc).__name__}

    # SOC queue aging — org-scoped when org_id given.
    try:
        query = {"org_id": org_id} if org_id else {}
        docs = await find_many(soc_service.INCIDENTS, query, limit=500)
        now = time.time()
        open_docs = [d for d in docs
                     if d.get("state") not in soc_states.TERMINAL_STATES]
        by_state: dict[str, int] = {}
        for d in docs:
            s = d.get("state", "open")
            by_state[s] = by_state.get(s, 0) + 1
        ages = [now - (d.get("created_at") or now) for d in open_docs]
        report["soc"] = {
            "total": len(docs), "open": len(open_docs),
            "by_state": by_state,
            "oldest_open_age_seconds": round(max(ages), 1) if ages else None,
            "mean_open_age_seconds": (round(sum(ages) / len(ages), 1)
                                      if ages else None),
        }
    except Exception as exc:
        report["soc"] = {"error": type(exc).__name__}

    # Webhook delivery failures (org-scoped when given).
    try:
        query = {"org_id": org_id} if org_id else {}
        dlv = await find_many(WEBHOOK_DELIVERIES, query, limit=1000)
        failed = [d for d in dlv if d.get("status") == "failed"]
        report["webhooks"] = {"tracked": len(dlv), "failed": len(failed)}
    except Exception as exc:
        report["webhooks"] = {"error": type(exc).__name__}

    # SIEM export failures (org-scoped when given).
    try:
        query = {"org_id": org_id} if org_id else {}
        exps = await find_many(SIEM_EXPORTS, query, limit=1000)
        failed_exp = [e for e in exps if not e.get("ok")]
        report["siem_exports"] = {"tracked": len(exps),
                                  "failed": len(failed_exp)}
    except Exception as exc:
        report["siem_exports"] = {"error": type(exc).__name__}

    report["duration_ms"] = round((time.time() - started) * 1000, 1)
    report["completed_at"] = time.time()

    doc = {"_id": report["cycle_id"], **report}
    await insert_doc(SNAPSHOTS, doc)
    # Bound snapshot history.
    snaps = await find_many(SNAPSHOTS, {}, limit=MAX_SNAPSHOTS + 50)
    if len(snaps) > MAX_SNAPSHOTS:
        snaps.sort(key=lambda s: s.get("started_at") or 0)
        from phase2_store import delete_many
        for old in snaps[:len(snaps) - MAX_SNAPSHOTS]:
            await delete_many(SNAPSHOTS, {"_id": old["_id"]})
    return report


async def latest(ctx: Optional[dict] = None, limit: int = 20) -> dict:
    if ctx is None:
        query: dict = {}
    else:
        org_id = ctx.get("org_id") or "default"
        query = {"$or": [{"org_id": org_id}, {"org_id": None},
                         {"org_id": {"$exists": False}}]}
    docs = await find_many(SNAPSHOTS, query, limit=limit,
                           sort=[("started_at", -1)])
    docs.sort(key=lambda d: d.get("started_at") or 0, reverse=True)
    return {"count": len(docs), "snapshots": docs}
