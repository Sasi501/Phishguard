"""Tenant context & RBAC resolution (M33).

The tenant (``org_id``) is *always* derived server-side from the authenticated
principal — a user's org membership record — never from client-supplied
parameters.  Callers must pass the resolved context into every scoped query.

Roles
-----
Org membership roles (``org_members`` collection):
    ``org_admin`` — manage members/keys/webhooks/playbooks in own org
    ``analyst``   — operational access (SOC work, read integrations)
    ``viewer``    — read-only

SOC lead status remains governed by ``SOC_LEAD_USERS`` (M32) and is reported
alongside — it does not grant cross-tenant access.

Default tenant
--------------
Principals without a membership record resolve to the ``default`` org so
pre-M33 single-tenant behaviour is preserved.  All M33 orgs are explicit.
"""

import time
import uuid
from typing import Any, Optional

from phase2_store import find_many, find_one, insert_doc, update_one

ORGS = "orgs"
MEMBERS = "org_members"
DEFAULT_ORG = "default"

MEMBER_ROLES = ("org_admin", "analyst", "viewer")


def _uid(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:12]}"


async def get_org(org_id: str) -> Optional[dict]:
    return await find_one(ORGS, {"org_id": org_id})


async def ensure_default_org() -> dict:
    org = await get_org(DEFAULT_ORG)
    if not org:
        org = {"_id": _uid("org"), "org_id": DEFAULT_ORG, "name": "Default",
               "created_at": time.time(), "status": "active"}
        await insert_doc(ORGS, org)
    return org


async def create_org(name: str, creator: str) -> dict:
    name = (name or "").strip()
    if not name:
        raise ValueError("org name is required")
    existing = await find_one(ORGS, {"name": name})
    if existing:
        raise ValueError(f"org '{name}' already exists")
    org = {"_id": _uid("org"), "org_id": _uid("org"), "name": name,
           "created_at": time.time(), "status": "active",
           "created_by": creator}
    await insert_doc(ORGS, org)
    return org


async def membership(username: str) -> Optional[dict]:
    return await find_one(MEMBERS, {"username": (username or "").lower()})


async def resolve_principal(username: str) -> dict:
    """Resolve authenticated username → tenant context.  The org_id comes
    ONLY from the membership record (or the default org) — never from input."""
    uname = (username or "").lower()
    m = await membership(uname)
    org_id = (m or {}).get("org_id") or DEFAULT_ORG
    org_role = (m or {}).get("role") or "analyst"
    from soc_module.states import role_for
    return {
        "username": uname,
        "org_id": org_id,
        "org_role": org_role,
        "soc_role": role_for(uname),
        "member_id": (m or {}).get("member_id"),
    }


async def add_member(org_id: str, username: str, role: str,
                     added_by: str) -> dict:
    role = (role or "analyst").strip().lower()
    if role not in MEMBER_ROLES:
        raise ValueError(f"role must be one of {MEMBER_ROLES}")
    uname = (username or "").strip().lower()
    if not uname:
        raise ValueError("username is required")
    if not await get_org(org_id):
        raise LookupError(f"org {org_id} not found")
    existing = await membership(uname)
    if existing:
        if existing.get("org_id") == org_id:
            return {"member": existing, "duplicate": True}
        raise ValueError(f"{uname} already belongs to org "
                         f"{existing.get('org_id')}")
    member = {"_id": _uid("mem"), "member_id": _uid("mem"),
              "org_id": org_id, "username": uname, "role": role,
              "added_by": added_by, "added_at": time.time()}
    await insert_doc(MEMBERS, member)
    return {"member": member, "duplicate": False}


async def list_members(org_id: str) -> dict:
    docs = await find_many(MEMBERS, {"org_id": org_id}, limit=500)
    return {"org_id": org_id, "count": len(docs),
            "members": [{k: v for k, v in d.items()
                         if not k.startswith("_")} for d in docs]}


async def set_member_role(org_id: str, username: str, role: str,
                          actor: str) -> dict:
    role = (role or "").strip().lower()
    if role not in MEMBER_ROLES:
        raise ValueError(f"role must be one of {MEMBER_ROLES}")
    m = await membership((username or "").lower())
    if not m or m.get("org_id") != org_id:
        raise LookupError("member not found in this org")
    await update_one(MEMBERS, {"member_id": m["member_id"]},
                     {"$set": {"role": role}})
    return {"member_id": m["member_id"], "role": role}


async def remove_member(org_id: str, username: str, actor: str) -> dict:
    m = await membership((username or "").lower())
    if not m or m.get("org_id") != org_id:
        raise LookupError("member not found in this org")
    # phase2_store has delete_many
    from phase2_store import delete_many
    await delete_many(MEMBERS, {"member_id": m["member_id"]})
    return {"removed": m["username"]}


def require_org_role(ctx: dict, allowed: tuple[str, ...]) -> None:
    """Raise PermissionError unless the principal holds an allowed org role."""
    if ctx.get("org_role") not in allowed:
        raise PermissionError(
            f"requires org role in {allowed}, have "
            f"{ctx.get('org_role')}")
