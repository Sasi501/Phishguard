"""M52 — Organization security posture aggregation.

Produces an evidence-based posture snapshot for the caller's org:
identity/RBAC coverage, credential lifecycle, integration health,
incident load, audit activity and monitoring freshness.

This is a *visibility* surface — it reports implemented controls and
observed state.  It does not compute a compliance score and makes no
certification claim.
"""

import time

from phase2_store import find_many

DAY = 86400


async def posture(ctx: dict) -> dict:
    org_id = ctx.get("org_id") or "default"
    now = time.time()

    members = await find_many("org_members", {"org_id": org_id}, limit=500)
    role_counts: dict[str, int] = {}
    for m in members:
        role_counts[m.get("role") or "unknown"] = \
            role_counts.get(m.get("role") or "unknown", 0) + 1

    keys = await find_many("api_keys", {"org_id": org_id}, limit=200)
    key_states = {"active": 0, "expired": 0, "revoked": 0}
    for k in keys:
        if k.get("revoked_at"):
            key_states["revoked"] += 1
        elif k.get("expires_at") and k["expires_at"] < now:
            key_states["expired"] += 1
        else:
            key_states["active"] += 1

    hooks = await find_many("webhook_subscriptions", {"org_id": org_id},
                            limit=200)
    active_hooks = [h for h in hooks if h.get("active", True)]

    incidents = await find_many("soc_incidents", {"org_id": org_id},
                                limit=500)
    open_inc = [i for i in incidents
                if i.get("state") not in ("closed", "resolved", "false_positive")]
    sev_counts: dict[str, int] = {}
    for i in open_inc:
        sev_counts[i.get("severity") or "unknown"] = \
            sev_counts.get(i.get("severity") or "unknown", 0) + 1

    audit = await find_many("admin_audit", {"org_id": org_id}, limit=500)
    recent_audit = [a for a in audit if (a.get("ts") or 0) > now - 30 * DAY]
    actions: dict[str, int] = {}
    for a in recent_audit:
        actions[a.get("action") or "unknown"] = \
            actions.get(a.get("action") or "unknown", 0) + 1

    snaps = await find_many("monitoring_snapshots",
                            {"org_id": org_id}, limit=20)
    snaps.sort(key=lambda s: s.get("started_at") or 0, reverse=True)
    last_snap = snaps[0] if snaps else None

    playbooks = await find_many("response_playbooks", {"org_id": org_id},
                                limit=200)
    pb_states: dict[str, int] = {}
    for p in playbooks:
        pb_states[p.get("status") or "unknown"] = \
            pb_states.get(p.get("status") or "unknown", 0) + 1

    siem_cfgs = await find_many("siem_configs", {"org_id": org_id}, limit=10)

    return {
        "org_id": org_id,
        "generated_at": now,
        "disclaimer": "Observed-state visibility only — not a compliance "
                      "certification or audit opinion.",
        "identity": {
            "members": len(members), "roles": role_counts,
            "admin_count": role_counts.get("org_admin", 0),
        },
        "credentials": {"api_keys": key_states},
        "integrations": {
            "webhooks_active": len(active_hooks),
            "webhooks_total": len(hooks),
            "siem_configured": bool(siem_cfgs),
            "siem_providers": [c.get("provider") for c in siem_cfgs],
        },
        "incidents": {
            "total": len(incidents), "open": len(open_inc),
            "open_by_severity": sev_counts,
        },
        "audit": {
            "records_total": len(audit),
            "records_30d": len(recent_audit),
            "actions_30d": actions,
        },
        "monitoring": {
            "snapshots": len(snaps),
            "last_snapshot_at": (last_snap or {}).get("started_at"),
            "last_snapshot_id": (last_snap or {}).get("cycle_id"),
        },
        "playbooks": {"total": len(playbooks), "by_status": pb_states},
    }
