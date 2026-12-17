"""M52 — Administrator, role, credential and webhook audit history views.

All views read the append-only ``admin_audit`` collection filtered by
action category.  Records are org-scoped; cross-tenant reads are
impossible because the org filter is injected from the resolved actor.
"""

import time

from phase2_store import find_many

from enterprise_module.audit import AUDIT_COLLECTION, MAX_AUDIT_READ

DAY = 86400

# action prefix → category
CATEGORIES = {
    "member": ("member.", "org."),
    "role": ("member.role_changed", "member.added", "member.removed"),
    "api_key": ("api_key.",),
    "webhook": ("webhook.",),
    "playbook": ("playbook.",),
    "siem": ("siem.",),
    "monitoring": ("monitoring.",),
    "org": ("org.",),
}


def _matches(record: dict, category: str | None,
             actor: str | None, since: float | None) -> bool:
    if category and category != "all":
        prefixes = CATEGORIES.get(category)
        if prefixes is None:
            return False
        if not any((record.get("action") or "").startswith(p)
                   for p in prefixes):
            return False
    if actor and (record.get("actor") or "") != actor:
        return False
    if since and (record.get("ts") or 0) < since:
        return False
    return True


def _public(rec: dict) -> dict:
    return {k: v for k, v in rec.items() if k != "_id" or k == "_id"}


async def admin_activity(ctx: dict, category: str | None = None,
                         actor: str | None = None,
                         days: int = 90, limit: int = 200) -> dict:
    org_id = ctx.get("org_id") or "default"
    limit = max(1, min(int(limit or 200), MAX_AUDIT_READ))
    days = max(1, min(int(days or 90), 3650))
    since = time.time() - days * DAY
    docs = await find_many(AUDIT_COLLECTION, {"org_id": org_id},
                           limit=MAX_AUDIT_READ, sort=[("ts", -1)])
    docs = [d for d in docs
            if _matches(d, category, actor, since)]
    docs.sort(key=lambda d: d.get("ts") or 0, reverse=True)
    page = docs[:limit]
    return {
        "org_id": org_id, "category": category or "all",
        "days": days, "count": len(page), "total_matched": len(docs),
        "records": [_public(d) for d in page],
    }


async def role_history(ctx: dict, limit: int = 200) -> dict:
    """Membership & role-change timeline for the org."""
    org_id = ctx.get("org_id") or "default"
    docs = await find_many(AUDIT_COLLECTION, {"org_id": org_id},
                           limit=MAX_AUDIT_READ, sort=[("ts", -1)])
    docs = [d for d in docs
            if (d.get("action") or "").startswith("member.")]
    docs.sort(key=lambda d: d.get("ts") or 0)
    return {"org_id": org_id, "count": len(docs[:limit]),
            "history": [_public(d) for d in docs[:limit]]}


async def key_lifecycle(ctx: dict, limit: int = 200) -> dict:
    """API-key lifecycle: audit events joined with current key state."""
    org_id = ctx.get("org_id") or "default"
    events = await find_many(AUDIT_COLLECTION, {"org_id": org_id},
                             limit=MAX_AUDIT_READ, sort=[("ts", -1)])
    events = [e for e in events
              if (e.get("action") or "").startswith("api_key.")]
    events.sort(key=lambda d: d.get("ts") or 0, reverse=True)
    events = events[:limit]

    keys = await find_many("api_keys", {"org_id": org_id}, limit=200)
    by_id = {k.get("key_id"): k for k in keys}
    now = time.time()
    enriched = []
    for e in events:
        kid = e.get("target") or ""
        k = by_id.get(kid) or {}
        enriched.append({**_public(e), "key_state": {
            "name": k.get("name"),
            "revoked": bool(k.get("revoked_at")),
            "expired": bool(k.get("expires_at")
                            and k["expires_at"] < now),
            "last_used_at": k.get("last_used_at"),
            "scopes": k.get("scopes"),
        }})
    return {"org_id": org_id, "count": len(enriched),
            "events": enriched}


async def webhook_audit(ctx: dict, limit: int = 200) -> dict:
    """Webhook configuration change history + delivery health summary."""
    org_id = ctx.get("org_id") or "default"
    events = await find_many(AUDIT_COLLECTION, {"org_id": org_id},
                             limit=MAX_AUDIT_READ, sort=[("ts", -1)])
    events = [e for e in events
              if (e.get("action") or "").startswith("webhook.")]
    events.sort(key=lambda d: d.get("ts") or 0, reverse=True)

    deliveries = await find_many("webhook_deliveries",
                                 {"org_id": org_id}, limit=500)
    failed = [d for d in deliveries if d.get("status") == "failed"]

    return {"org_id": org_id,
            "config_events": [_public(e) for e in events[:limit]],
            "config_event_count": len(events),
            "deliveries": {"total": len(deliveries),
                           "failed": len(failed)}}
