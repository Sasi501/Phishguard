"""Approval-controlled response playbooks (M33).

Playbooks are org-scoped lists of response steps.  Steps flagged
``destructive`` (e.g. block_domain, disable_account, isolate_host) can NEVER
execute without recorded approval — and domain-blocking steps additionally
require the linked incident's adjudication to be ``confirmed_malicious``.
A heuristic/unadjudicated verdict can never trigger an automatic block.

Flow: draft → active → run → execution (pending_approval | executed).
Approvals/rejections are recorded in the admin audit log.
"""

import time
import uuid
from typing import Any, Optional

from phase2_store import find_many, find_one, insert_doc, update_one
from .audit import record as audit_record

PLAYBOOKS = "response_playbooks"
EXECUTIONS = "playbook_executions"

DESTRUCTIVE_ACTIONS = {"block_domain", "disable_account", "isolate_host",
                       "reset_credentials", "revoke_sessions"}
ALLOWED_ACTIONS = DESTRUCTIVE_ACTIONS | {
    "notify_analyst", "enrich_iocs", "collect_evidence", "tag_incident",
    "create_ticket"}

MAX_STEPS = 20


def _uid(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:12]}"


async def create_playbook(ctx: dict, name: str, steps: list[dict],
                          description: str = "") -> dict:
    name = (name or "").strip()
    if not name:
        raise ValueError("playbook name is required")
    if not isinstance(steps, list) or not steps:
        raise ValueError("at least one step is required")
    if len(steps) > MAX_STEPS:
        raise ValueError(f"max {MAX_STEPS} steps")
    clean_steps = []
    for s in steps:
        action = (s.get("action") or "").strip()
        if action not in ALLOWED_ACTIONS:
            raise ValueError(f"unknown action '{action}'")
        clean_steps.append({
            "action": action,
            "target": str(s.get("target") or "")[:300],
            "params": {k: str(v)[:300] for k, v in
                       (s.get("params") or {}).items()},
            "destructive": action in DESTRUCTIVE_ACTIONS
                          or bool(s.get("destructive")),
        })
    pb = {
        "_id": _uid("pb"), "playbook_id": _uid("pb"),
        "org_id": ctx["org_id"], "name": name,
        "description": (description or "")[:1000],
        "steps": clean_steps, "status": "draft",
        "created_by": ctx["username"], "created_at": time.time(),
    }
    await insert_doc(PLAYBOOKS, pb)
    await audit_record(ctx["username"], "playbook.created", pb["playbook_id"],
                       {"name": name, "steps": len(clean_steps)},
                       org_id=ctx["org_id"])
    return {"playbook": pb}


async def list_playbooks(ctx: dict) -> dict:
    docs = await find_many(PLAYBOOKS, {"org_id": ctx["org_id"]}, limit=200)
    return {"count": len(docs), "playbooks": docs}


async def _get_playbook(ctx: dict, playbook_id: str) -> dict:
    pb = await find_one(PLAYBOOKS, {"playbook_id": playbook_id})
    if not pb or pb.get("org_id") != ctx["org_id"]:
        raise LookupError("playbook not found")
    return pb


async def set_status(ctx: dict, playbook_id: str, status: str) -> dict:
    if status not in ("draft", "active", "disabled"):
        raise ValueError("status must be draft|active|disabled")
    pb = await _get_playbook(ctx, playbook_id)
    await update_one(PLAYBOOKS, {"playbook_id": playbook_id},
                     {"$set": {"status": status}})
    await audit_record(ctx["username"], f"playbook.{status}", playbook_id,
                       org_id=ctx["org_id"])
    return {"playbook_id": playbook_id, "status": status}


async def run_playbook(ctx: dict, playbook_id: str, incident_id: str,
                       params: Optional[dict] = None) -> dict:
    """Execute a playbook against an incident.

    Non-destructive playbooks execute immediately (steps recorded).
    Playbooks containing destructive steps → ``pending_approval`` until a
    lead/org_admin approves.  ``block_domain`` additionally requires the
    incident adjudication ``confirmed_malicious``.
    """
    pb = await _get_playbook(ctx, playbook_id)
    if pb.get("status") != "active":
        raise ValueError("playbook is not active")

    # Verify incident exists and belongs to this org.
    from soc_module.service import _get_or_404
    try:
        incident = await _get_or_404(incident_id)
    except LookupError:
        raise LookupError("incident not found")
    inc_org = incident.get("org_id") or "default"
    if inc_org != ctx["org_id"]:
        raise PermissionError("incident belongs to a different org")

    adjudication = (incident.get("adjudication") or {}).get("verdict")
    has_destructive = any(s.get("destructive") for s in pb["steps"])
    needs_block_guard = any(s["action"] == "block_domain"
                            for s in pb["steps"])

    if needs_block_guard and adjudication != "confirmed_malicious":
        raise PermissionError(
            "block_domain requires incident adjudication "
            "'confirmed_malicious' — heuristic verdicts cannot auto-block")

    execution = {
        "_id": _uid("exec"), "execution_id": _uid("exec"),
        "playbook_id": playbook_id, "incident_id": incident_id,
        "org_id": ctx["org_id"], "requested_by": ctx["username"],
        "params": params or {}, "status": "pending_approval" if has_destructive
                  else "executed",
        "steps": [{**s, "result": ("pending_approval" if has_destructive
                                   else "recorded")}
                  for s in pb["steps"]],
        "created_at": time.time(), "decided_by": None, "decided_at": None,
    }
    await insert_doc(EXECUTIONS, execution)
    await audit_record(ctx["username"],
                       "playbook.execution_requested", execution["execution_id"],
                       {"playbook": playbook_id, "incident": incident_id,
                        "destructive": has_destructive},
                       org_id=ctx["org_id"])
    return {"execution": execution}


async def decide_execution(ctx: dict, execution_id: str, approve: bool,
                           note: str = "") -> dict:
    """Approve or reject a pending execution.  Lead or org_admin only."""
    if ctx.get("org_role") != "org_admin" and ctx.get("soc_role") != "lead":
        raise PermissionError("approval requires org_admin or SOC lead")
    ex = await find_one(EXECUTIONS, {"execution_id": execution_id})
    if not ex or ex.get("org_id") != ctx["org_id"]:
        raise LookupError("execution not found")
    if ex.get("status") != "pending_approval":
        raise ValueError(f"execution already {ex.get('status')}")
    new_status = "executed" if approve else "rejected"
    steps = ex.get("steps") or []
    if approve:
        steps = [{**s, "result": "recorded"} for s in steps]
    await update_one(EXECUTIONS, {"execution_id": execution_id},
                     {"$set": {"status": new_status, "steps": steps,
                               "decided_by": ctx["username"],
                               "decided_at": time.time(),
                               "decision_note": (note or "")[:500]}})
    await audit_record(ctx["username"],
                       f"playbook.execution_{'approved' if approve else 'rejected'}",
                       execution_id,
                       {"playbook": ex.get("playbook_id"),
                        "incident": ex.get("incident_id")},
                       org_id=ctx["org_id"])
    return {"execution_id": execution_id, "status": new_status}


async def list_executions(ctx: dict, incident_id: Optional[str] = None) -> dict:
    query: dict[str, Any] = {"org_id": ctx["org_id"]}
    if incident_id:
        query["incident_id"] = incident_id
    docs = await find_many(EXECUTIONS, query, limit=200)
    docs.sort(key=lambda d: d.get("created_at") or 0, reverse=True)
    return {"count": len(docs), "executions": docs}
