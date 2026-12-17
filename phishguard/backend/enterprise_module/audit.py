"""Append-only administrative audit log (M33).

Every administrative action — org/member changes, API-key lifecycle,
webhook changes, playbook approvals, SIEM config, monitoring runs — is
recorded here.  There is deliberately no update/delete path.
"""

import time
import uuid
from typing import Any, Optional

from phase2_store import find_many, insert_doc

AUDIT_COLLECTION = "admin_audit"
MAX_AUDIT_READ = 500


def _uid() -> str:
    return f"adm-{uuid.uuid4().hex[:12]}"


async def record(actor: str, action: str, target: str = "",
                 detail: Optional[dict] = None,
                 org_id: Optional[str] = None) -> dict:
    """Append an administrative audit record.  Never raises on storage
    failure — audit is best-effort but failures are logged by the store."""
    doc = {
        "_id": _uid(),
        "audit_id": _uid(),
        "ts": time.time(),
        "actor": actor,
        "action": action,
        "target": target,
        "org_id": org_id,
        "detail": detail or {},
    }
    await insert_doc(AUDIT_COLLECTION, doc)
    return doc


async def history(org_id: Optional[str] = None,
                  limit: int = 100) -> dict:
    limit = max(1, min(int(limit or 100), MAX_AUDIT_READ))
    query = {"org_id": org_id} if org_id else {}
    docs = await find_many(AUDIT_COLLECTION, query, limit=limit,
                           sort=[("ts", -1)])
    docs.sort(key=lambda d: d.get("ts") or 0, reverse=True)
    return {"count": len(docs),
            "records": [{k: v for k, v in d.items() if not k.startswith("_")
                         or k == "_id"} for d in docs]}
