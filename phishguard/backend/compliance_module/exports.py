"""M52 — Exportable incident & audit reports with integrity verification.

Every export produces a canonical JSON document:

    {export_id, kind, org_id, actor, generated_at, filters,
     items: [...], item_count, sha256}

``sha256`` is computed over the canonical JSON of ``items`` (sorted keys,
compact separators) — tamper-evident for the item payload.  The export
manifest is persisted in ``compliance_exports`` and an ``admin_audit``
record is written.  ``verify`` recomputes the hash from stored items.
"""

import hashlib
import json
import time
import uuid

from phase2_store import find_many, find_one, insert_doc

from enterprise_module.audit import record as audit_record

EXPORTS = "compliance_exports"
MAX_EXPORT_ITEMS = 500


def _uid() -> str:
    return f"exp-{uuid.uuid4().hex[:12]}"


def _canonical_items(items: list[dict]) -> bytes:
    return json.dumps(items, sort_keys=True, separators=(",", ":"),
                      default=str).encode()


def _hash_items(items: list[dict]) -> str:
    return hashlib.sha256(_canonical_items(items)).hexdigest()


def _scrub(doc: dict) -> dict:
    """Strip internal fields that shouldn't leave the boundary."""
    return {k: v for k, v in doc.items() if not k.startswith("_")}


async def _incident_items(ctx: dict, incident_id: str | None,
                          state: str | None, limit: int) -> list[dict]:
    org_id = ctx.get("org_id") or "default"
    limit = max(1, min(int(limit or 100), MAX_EXPORT_ITEMS))
    if incident_id:
        docs = await find_many("soc_incidents",
                               {"org_id": org_id, "incident_id": incident_id},
                               limit=1)
    else:
        q: dict = {"org_id": org_id}
        if state:
            q["state"] = state
        docs = await find_many("soc_incidents", q, limit=limit)
    # Attach notes + linked investigations refs (bounded).
    out = []
    for d in docs[:limit]:
        item = _scrub(d)
        notes = await find_many(
            "soc_notes", {"incident_id": d.get("incident_id")}, limit=100,
            sort=[("created_at", 1)])
        item["notes"] = [_scrub(n) for n in notes]
        out.append(item)
    return out


async def _audit_items(ctx: dict, category: str | None,
                       days: int, limit: int) -> list[dict]:
    org_id = ctx.get("org_id") or "default"
    limit = max(1, min(int(limit or 200), MAX_EXPORT_ITEMS))
    docs = await find_many("admin_audit", {"org_id": org_id},
                           limit=MAX_EXPORT_ITEMS, sort=[("ts", -1)])
    if days:
        cutoff = time.time() - max(1, min(int(days), 3650)) * 86400
        docs = [d for d in docs if (d.get("ts") or 0) >= cutoff]
    if category and category != "all":
        prefixes = {
            "member": ("member.", "org."), "role": ("member.",),
            "api_key": ("api_key.",), "webhook": ("webhook.",),
            "playbook": ("playbook.",), "siem": ("siem.",),
            "monitoring": ("monitoring.",),
        }.get(category)
        if prefixes:
            docs = [d for d in docs
                    if any((d.get("action") or "").startswith(p)
                           for p in prefixes)]
    docs.sort(key=lambda d: d.get("ts") or 0, reverse=True)
    return [_scrub(d) for d in docs[:limit]]


async def create_export(ctx: dict, kind: str, *, incident_id=None,
                        state=None, category=None, days=None,
                        limit=100) -> dict:
    if kind not in ("incidents", "audit"):
        raise ValueError("kind must be 'incidents' or 'audit'")
    org_id = ctx.get("org_id") or "default"
    if kind == "incidents":
        items = await _incident_items(ctx, incident_id, state, limit)
        filters = {"incident_id": incident_id, "state": state}
    else:
        items = await _audit_items(ctx, category, days or 90, limit)
        filters = {"category": category, "days": days}

    doc = {
        "_id": _uid(), "export_id": _uid(), "kind": kind,
        "org_id": org_id, "actor": ctx.get("username"),
        "generated_at": time.time(), "filters": filters,
        "items": items, "item_count": len(items),
        "sha256": _hash_items(items),
    }
    await insert_doc(EXPORTS, doc)
    await audit_record(ctx.get("username") or "unknown",
                       "compliance.export", doc["export_id"],
                       {"kind": kind, "items": len(items)}, org_id=org_id)
    return {"export": _scrub(doc)}


async def list_exports(ctx: dict, limit: int = 100) -> dict:
    org_id = ctx.get("org_id") or "default"
    docs = await find_many(EXPORTS, {"org_id": org_id}, limit=limit,
                           sort=[("generated_at", -1)])
    docs.sort(key=lambda d: d.get("generated_at") or 0, reverse=True)
    return {"org_id": org_id, "count": len(docs),
            "exports": [{k: v for k, v in _scrub(d).items()
                         if k != "items"} for d in docs]}


async def get_export(ctx: dict, export_id: str) -> dict:
    org_id = ctx.get("org_id") or "default"
    doc = await find_one(EXPORTS, {"export_id": export_id})
    if not doc or doc.get("org_id") != org_id:
        raise LookupError("export not found")
    return {"export": _scrub(doc)}


async def verify_export(ctx: dict, export_id: str) -> dict:
    """Recompute the item hash and compare with the stored manifest."""
    org_id = ctx.get("org_id") or "default"
    doc = await find_one(EXPORTS, {"export_id": export_id})
    if not doc or doc.get("org_id") != org_id:
        raise LookupError("export not found")
    recomputed = _hash_items(doc.get("items") or [])
    stored = doc.get("sha256")
    intact = recomputed == stored
    return {
        "export_id": export_id, "kind": doc.get("kind"),
        "org_id": org_id, "item_count": doc.get("item_count"),
        "generated_at": doc.get("generated_at"),
        "stored_sha256": stored, "recomputed_sha256": recomputed,
        "intact": intact,
        "verified_at": time.time(),
    }
