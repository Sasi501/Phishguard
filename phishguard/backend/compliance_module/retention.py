"""M52 — Configurable audit/data retention policies.

Design contract
---------------
* Policies are **org-scoped configuration**, not silent deletion.
* ``apply`` performs *archival*: eligible records are copied into
  ``<collection>_archive`` and flagged ``retention_state="archived"`` on
  the original.  **No record is ever deleted by this module.**
* Immutable/evidence collections are hard-blocked at policy creation —
  ``IMMUTABLE_COLLECTIONS`` cannot be targeted at all.
* Every policy create/apply writes an ``admin_audit`` record.
"""

import time
import uuid

from phase2_store import find_many, find_one, insert_doc, update_one

from enterprise_module.audit import record as audit_record

POLICIES = "retention_policies"
ARCHIVE_SUFFIX = "_archive"
MAX_POLICIES_PER_ORG = 50
MAX_ARCHIVE_BATCH = 1000

# Collections that may NEVER be retention-targeted: audit trails,
# evidence stores and security-relevant history are immutable by policy.
IMMUTABLE_COLLECTIONS = frozenset({
    "admin_audit", "hunt_audit", "intel_evidence", "forensic_reports",
    "graph_entities", "graph_edges", "soc_incidents", "soc_notes",
    "investigations", "org_members", "orgs", "api_keys",
    "webhook_subscriptions", "siem_configs", "response_playbooks",
    "playbook_executions", "copilot_responses", "copilot_feedback",
    "analyst_feedback", "campaigns", "infra_observations",
})

# Whitelisted volatile collections that MAY be archived.
ARCHIVABLE_COLLECTIONS = frozenset({
    "webhook_deliveries", "siem_exports", "monitoring_snapshots",
    "hunt_searches",
})

DATE_FIELDS = {
    "webhook_deliveries": "created_at",
    "siem_exports": "ts",
    "monitoring_snapshots": "started_at",
    "hunt_searches": "updated_at",
}


def _uid() -> str:
    return f"rp-{uuid.uuid4().hex[:12]}"


async def create_policy(ctx: dict, collection: str, retain_days: int,
                        enabled: bool = True) -> dict:
    org_id = ctx.get("org_id") or "default"
    collection = (collection or "").strip()
    if collection in IMMUTABLE_COLLECTIONS:
        raise ValueError(
            f"collection '{collection}' is immutable/audit-relevant and "
            "cannot be retention-targeted")
    if collection not in ARCHIVABLE_COLLECTIONS:
        raise ValueError(
            f"collection '{collection}' is not in the archivable whitelist "
            f"{sorted(ARCHIVABLE_COLLECTIONS)}")
    try:
        retain_days = int(retain_days)
    except (TypeError, ValueError):
        raise ValueError("retain_days must be an integer")
    if not (1 <= retain_days <= 3650):
        raise ValueError("retain_days must be 1–3650")

    existing = await find_many(POLICIES, {"org_id": org_id},
                               limit=MAX_POLICIES_PER_ORG)
    active = [p for p in existing
              if p.get("collection") == collection and not p.get("archived")]
    if active:
        raise ValueError(f"a policy for '{collection}' already exists — "
                         "update or archive it first")
    if len([p for p in existing if not p.get("archived")]) >= \
            MAX_POLICIES_PER_ORG:
        raise ValueError("retention policy limit reached")

    doc = {
        "_id": _uid(), "policy_id": _uid(), "org_id": org_id,
        "collection": collection, "retain_days": retain_days,
        "mode": "archive", "enabled": bool(enabled),
        "created_by": ctx.get("username"), "created_at": time.time(),
        "last_run_at": None, "last_run_count": 0, "archived": False,
    }
    await insert_doc(POLICIES, doc)
    await audit_record(ctx.get("username") or "unknown",
                       "retention.policy_created", doc["policy_id"],
                       {"collection": collection, "retain_days": retain_days},
                       org_id=org_id)
    return {"policy": doc}


async def list_policies(ctx: dict) -> dict:
    org_id = ctx.get("org_id") or "default"
    docs = await find_many(POLICIES, {"org_id": org_id},
                           limit=MAX_POLICIES_PER_ORG)
    docs = [d for d in docs if not d.get("archived")]
    return {"org_id": org_id, "count": len(docs), "policies": docs}


async def archive_policy(ctx: dict, policy_id: str) -> dict:
    org_id = ctx.get("org_id") or "default"
    doc = await find_one(POLICIES, {"policy_id": policy_id})
    if not doc or doc.get("org_id") != org_id:
        raise LookupError("retention policy not found")
    await update_one(POLICIES, {"policy_id": policy_id},
                     {"$set": {"archived": True, "enabled": False,
                               "updated_at": time.time()}})
    await audit_record(ctx.get("username") or "unknown",
                       "retention.policy_archived", policy_id,
                       {"collection": doc.get("collection")}, org_id=org_id)
    return {"policy_id": policy_id, "archived": True}


async def evaluate(ctx: dict, policy_id: str | None = None) -> dict:
    """Report what WOULD be archived — read-only, no mutation."""
    org_id = ctx.get("org_id") or "default"
    if policy_id:
        pol = await find_one(POLICIES, {"policy_id": policy_id})
        policies = [pol] if pol and pol.get("org_id") == org_id else []
    else:
        policies = [p for p in await find_many(
            POLICIES, {"org_id": org_id}, limit=MAX_POLICIES_PER_ORG)
            if not p.get("archived") and p.get("enabled")]
    out = []
    now = time.time()
    for p in policies:
        coll = p["collection"]
        df = DATE_FIELDS.get(coll)
        docs = await find_many(coll, {"org_id": org_id},
                               limit=MAX_ARCHIVE_BATCH + 1)
        eligible = []
        if df:
            cutoff = now - p["retain_days"] * 86400
            eligible = [d for d in docs
                        if (d.get(df) or 0) < cutoff
                        and d.get("retention_state") != "archived"]
        out.append({
            "policy_id": p["policy_id"], "collection": coll,
            "retain_days": p["retain_days"], "enabled": p.get("enabled"),
            "scanned": len(docs), "eligible": len(eligible),
            "truncated": len(docs) > MAX_ARCHIVE_BATCH,
            "sample_ids": [d.get("_id") for d in eligible[:10]],
        })
    return {"org_id": org_id, "evaluated": len(out), "policies": out,
            "note": "Archival copies records to <collection>_archive and "
                    "flags originals; nothing is deleted."}


async def apply(ctx: dict, policy_id: str) -> dict:
    """Archive eligible records for one policy.  Never deletes."""
    org_id = ctx.get("org_id") or "default"
    pol = await find_one(POLICIES, {"policy_id": policy_id})
    if not pol or pol.get("org_id") != org_id:
        raise LookupError("retention policy not found")
    if not pol.get("enabled"):
        raise ValueError("policy is disabled")
    coll = pol["collection"]
    if coll not in ARCHIVABLE_COLLECTIONS:
        raise ValueError("collection is not archivable")
    df = DATE_FIELDS.get(coll)
    if not df:
        raise ValueError(f"no date field known for {coll}")

    now = time.time()
    cutoff = now - pol["retain_days"] * 86400
    docs = await find_many(coll, {"org_id": org_id},
                           limit=MAX_ARCHIVE_BATCH)
    eligible = [d for d in docs
                if (d.get(df) or 0) < cutoff
                and d.get("retention_state") != "archived"]

    archive_coll = coll + ARCHIVE_SUFFIX
    archived = 0
    for d in eligible:
        rec = {k: v for k, v in d.items() if not k.startswith("_")}
        rec["_id"] = f"arc-{uuid.uuid4().hex[:16]}"
        rec["archive_of"] = d.get("_id")
        rec["archived_from_collection"] = coll
        rec["archived_at"] = now
        rec["policy_id"] = policy_id
        rec["org_id"] = d.get("org_id") or org_id
        await insert_doc(archive_coll, rec)
        await update_one(coll, {"_id": d.get("_id")},
                         {"$set": {"retention_state": "archived",
                                   "archived_at": now,
                                   "archive_collection": archive_coll}})
        archived += 1

    await update_one(POLICIES, {"policy_id": policy_id},
                     {"$set": {"last_run_at": now,
                               "last_run_count": archived}})
    await audit_record(ctx.get("username") or "unknown",
                       "retention.applied", policy_id,
                       {"collection": coll, "archived": archived,
                        "retain_days": pol["retain_days"]}, org_id=org_id)
    return {"policy_id": policy_id, "collection": coll,
            "archived": archived, "archive_collection": archive_coll,
            "deleted": 0}
