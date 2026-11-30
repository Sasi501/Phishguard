"""M43 — Autonomous SOC Investigation & Approval-Based Response Orchestrator.

Bounded, auditable investigation workflows over existing SOC/intel
stores.  HARD RULE: workflows are read-only analyzers — they collect
evidence, build timelines, and *recommend*.  Every state-changing
recommendation requires a verified human approval before execution,
and execution only performs recorded, reversible side-effects
(watchlist entries, tickets, SOC notifications).  There is NO code
path here that blocks domains, disables accounts, or sends external
notifications.

Safety properties
-----------------
* Tenant isolation: runs/approvals/recommendations are org-scoped;
  cross-org access is indistinguishable from 404.
* Idempotency: ``client_request_id`` dedups run starts; executions are
  single-shot via an ``executed`` flag + unique execution id.
* Budgets: max tasks, wall-clock timeout, max active runs per org,
  no recursive event subscription (M53 events are emit-only).
* Approvals: role-gated, expiring, replay-protected, requester≠approver
  by default, immutable decision records, precondition revalidation
  immediately before execution.
* Audit: every mutation writes ``admin_audit`` + SOC audit trail.
"""

import hashlib
import json
import time
import uuid
from typing import Any, Optional

from phase2_store import find_many, find_one, insert_doc, update_one

RUNS = "orch_runs"
RECS = "orch_recommendations"
APPROVALS = "orch_approvals"
WATCHLIST = "soc_watchlist"

MAX_TASKS = 12
RUN_TIMEOUT = 30.0
MAX_ACTIVE_RUNS = 5
APPROVAL_TTL = 3600.0
MAX_RECS_PER_RUN = 10
MAX_FINDINGS = 25

# Executable action types — deliberately excludes every destructive op.
# Each maps to a recorded, reversible side-effect only.
EXECUTABLE_ACTIONS = {
    "add_watchlist",        # upsert into soc_watchlist (reversible)
    "create_followup",      # recorded ticket stub (no external send)
    "notify_soc_channel",   # M53 event emit only — internal notification
    "escalate_review",      # recommendation record; analyst acts manually
}
RECOMMENDATION_KINDS = EXECUTABLE_ACTIONS | {"investigate_further",
                                             "no_action"}

WORKFLOW_DEFS = {
    "investigation_triage": {
        "version": "1.0.0",
        "scope": "global",
        "description": "Read-only triage of an incident/investigation: "
                       "collect evidence, related indicators, timeline, "
                       "findings and recommendations.",
        "trigger": "manual",
        "max_tasks": MAX_TASKS,
        "timeout_seconds": RUN_TIMEOUT,
        "separate_approver": True,
        "required_approver_role": "org_admin",
        "read_only_tasks": [
            "collect_evidence", "gather_indicators", "related_incidents",
            "build_timeline", "generate_findings", "recommend"],
        "evidence_requirements": ["incident_record"],
        "completion": "findings_and_recommendations_recorded",
    },
}


def _uid(p: str) -> str:
    return f"{p}-{uuid.uuid4().hex[:12]}"


def _now() -> float:
    return time.time()


async def _audit(ctx: dict, action: str, subject: str, detail: dict) -> None:
    try:
        from enterprise_module.audit import record as audit_record
        await audit_record(ctx.get("username", "system"), action, subject,
                           detail, org_id=ctx.get("org_id"))
    except Exception:
        pass


async def _emit(org_id: str, event_type: str, subject: str,
                payload: dict) -> None:
    try:
        from realtime_module.bus import emit_safe
        await emit_safe(org_id, event_type, subject, payload)
    except Exception:
        pass


# ── Workflow definitions ─────────────────────────────────────────────────────

async def list_workflows(ctx: dict) -> dict:
    """Built-in (global) + org-custom definitions."""
    custom = await find_many("orch_workflow_defs", {"org_id": ctx["org_id"]},
                             limit=100)
    builtins = [{"workflow_id": k, **v} for k, v in WORKFLOW_DEFS.items()]
    return {"workflows": builtins + custom}


async def register_workflow(ctx: dict, workflow_id: str, definition: dict) -> dict:
    """Register an org-scoped custom definition.  Only read-only task
    names from the built-in vocabulary are accepted — no arbitrary code,
    no destructive steps can be defined."""
    if ctx.get("org_role") != "org_admin":
        raise PermissionError("workflow registration requires org_admin")
    wid = (workflow_id or "").strip()
    if not wid or len(wid) > 80:
        raise ValueError("invalid workflow_id")
    allowed = set(WORKFLOW_DEFS["investigation_triage"]["read_only_tasks"])
    tasks = definition.get("read_only_tasks") or []
    if not tasks or not set(tasks) <= allowed:
        raise ValueError("tasks must be a subset of read-only vocabulary")
    doc = {
        "_id": _uid("wfd"), "workflow_id": wid, "org_id": ctx["org_id"],
        "version": str(definition.get("version") or "1.0.0")[:20],
        "scope": "org", "description": str(
            definition.get("description") or "")[:500],
        "trigger": "manual",
        "max_tasks": min(int(definition.get("max_tasks") or MAX_TASKS),
                         MAX_TASKS),
        "timeout_seconds": min(float(definition.get("timeout_seconds")
                                     or RUN_TIMEOUT), RUN_TIMEOUT),
        "separate_approver": bool(definition.get("separate_approver", True)),
        "required_approver_role": "org_admin",
        "read_only_tasks": tasks,
        "created_by": ctx["username"], "created_at": _now(),
    }
    await insert_doc("orch_workflow_defs", doc)
    await _audit(ctx, "orchestration.workflow_registered", wid,
                 {"tasks": tasks})
    return {"workflow": doc}


def _def_for(workflow_id: str, org_id: str, custom: list[dict]) -> dict:
    for d in custom:
        if d.get("workflow_id") == workflow_id:
            return {"workflow_id": workflow_id, **d}
    if workflow_id in WORKFLOW_DEFS:
        return {"workflow_id": workflow_id, **WORKFLOW_DEFS[workflow_id]}
    raise LookupError(f"workflow {workflow_id} not found")


# ── Read-only investigation pipeline ─────────────────────────────────────────

async def _step_collect_evidence(ctx: dict, run: dict,
                                 incident: Optional[dict]) -> dict:
    refs = []
    if incident:
        refs.append({"kind": "incident", "id": incident.get("incident_id"),
                     "state": incident.get("state"),
                     "severity": incident.get("severity")})
        for ev in (incident.get("evidence") or [])[:10]:
            refs.append({"kind": "evidence", "id": ev.get("evidence_id")
                         or ev.get("_id"), "type": ev.get("type")})
    inv_id = run.get("input", {}).get("investigation_id")
    if inv_id:
        inv = await find_one("investigations", {"_id": inv_id})
        if inv:
            refs.append({"kind": "investigation", "id": inv_id,
                         "kind_field": inv.get("kind")})
    return {"evidence_refs": refs[:MAX_FINDINGS]}


async def _step_gather_indicators(ctx: dict, run: dict,
                                  incident: Optional[dict]) -> dict:
    """Look up incident-related values in the M42 indicator store.
    Read-only; missing fusion module/store → honest empty result."""
    found = []
    try:
        from intelligence_module import fusion
        candidates = []
        if incident:
            for f in ("url", "domain", "campaign_id"):
                v = incident.get(f)
                if v:
                    candidates.append(("domain" if f != "url" else "url", v))
        for itype, val in candidates[:6]:
            try:
                res = await fusion.lookup(indicator_type=itype, value=val)
                ind = res.get("indicator")
                if ind:
                    found.append({"type": ind["type"], "value": ind["value"],
                                  "indicator_id": ind["indicator_id"],
                                  "status": ind.get("status"),
                                  "sources": sorted(
                                      (ind.get("sources") or {}).keys())})
            except Exception:
                continue
    except Exception:
        pass
    return {"indicators": found[:10]}


async def _step_related_incidents(ctx: dict, run: dict,
                                  incident: Optional[dict]) -> dict:
    docs = await find_many("soc_incidents",
                           {"org_id": ctx["org_id"]}, limit=100)
    related = []
    keys = set()
    if incident:
        for f in ("campaign_id", "url", "domain"):
            if incident.get(f):
                keys.add(str(incident[f]).lower())
    for d in docs:
        if d.get("incident_id") == (incident or {}).get("incident_id"):
            continue
        blob = " ".join(str(d.get(k) or "") for k in
                        ("title", "description", "url", "campaign_id",
                         "domain")).lower()
        if any(k and k in blob for k in keys):
            related.append({"incident_id": d.get("incident_id"),
                            "state": d.get("state"),
                            "severity": d.get("severity")})
    return {"related_incidents": related[:10]}


async def _step_build_timeline(ctx: dict, run: dict,
                               incident: Optional[dict]) -> dict:
    events = []
    if incident:
        events.append({"ts": incident.get("created_at"),
                       "type": "incident_created",
                       "detail": incident.get("title", "")[:120]})
        for n in await find_many("soc_notes",
                                 {"incident_id":
                                  incident.get("incident_id")}, limit=50):
            events.append({"ts": n.get("created_at"),
                           "type": "note", "actor": n.get("author"),
                           "detail": str(n.get("body") or "")[:120]})
    events.sort(key=lambda e: e.get("ts") or 0)
    return {"timeline": events[:50], "timeline_count": len(events)}


async def _step_findings(ctx: dict, run: dict, steps_out: dict) -> dict:
    findings = []
    inds = (steps_out.get("gather_indicators") or {}).get("indicators") or []
    rel = (steps_out.get("related_incidents") or {}).get(
        "related_incidents") or []
    if inds:
        findings.append({
            "finding": f"{len(inds)} known threat indicator(s) match "
                       "incident context",
            "confidence": "medium",
            "evidence": [i["indicator_id"] for i in inds[:5]],
        })
    if rel:
        findings.append({
            "finding": f"{len(rel)} related incident(s) share context "
                       "terms",
            "confidence": "low",
            "evidence": [r["incident_id"] for r in rel[:5]],
        })
    inc = run.get("_incident")
    if inc and (inc.get("severity") in ("critical", "high")):
        findings.append({
            "finding": f"incident severity is {inc.get('severity')}",
            "confidence": "high",
            "evidence": [inc.get("incident_id")],
        })
    return {"findings": findings[:MAX_FINDINGS]}


async def _step_recommend(ctx: dict, run: dict, steps_out: dict) -> dict:
    recs = []
    inds = (steps_out.get("gather_indicators") or {}).get("indicators") or []
    inc = run.get("_incident") or {}
    if inds:
        recs.append({
            "kind": "add_watchlist",
            "reason": "Incident context matches known threat indicators",
            "evidence": [i["indicator_id"] for i in inds[:5]],
            "confidence": "medium",
            "expected_impact": "Earlier detection of related attacks",
            "reversible": True,
            "required_role": "org_admin",
        })
    if inc.get("severity") in ("critical", "high"):
        recs.append({
            "kind": "escalate_review",
            "reason": f"High-severity incident ({inc.get('severity')}) "
                      "warrants lead review",
            "evidence": [inc.get("incident_id")],
            "confidence": "high",
            "expected_impact": "Faster analyst attention",
            "reversible": True,
            "required_role": "org_admin",
        })
    if not recs:
        recs.append({
            "kind": "investigate_further",
            "reason": "Insufficient corroborating evidence for action",
            "evidence": [], "confidence": "low",
            "expected_impact": "None — manual review suggested",
            "reversible": True, "required_role": "analyst",
        })
    return {"recommendations": recs[:MAX_RECS_PER_RUN]}


_STEPS = {
    "collect_evidence": _step_collect_evidence,
    "gather_indicators": _step_gather_indicators,
    "related_incidents": _step_related_incidents,
    "build_timeline": _step_build_timeline,
    "generate_findings": _step_findings,
    "recommend": _step_recommend,
}


# ── Run lifecycle ────────────────────────────────────────────────────────────

async def start_run(ctx: dict, workflow_id: str, incident_id: Optional[str],
                    investigation_id: Optional[str] = None,
                    client_request_id: Optional[str] = None) -> dict:
    """Start a bounded read-only workflow run.  Idempotent on
    (org, actor, client_request_id); one active run per
    (org, workflow, incident)."""
    custom = await find_many("orch_workflow_defs", {"org_id": ctx["org_id"]},
                             limit=100)
    wf = _def_for(workflow_id, ctx["org_id"], custom)

    if client_request_id:
        existing = await find_one(
            RUNS, {"org_id": ctx["org_id"], "actor": ctx["username"],
                   "client_request_id": client_request_id})
        if existing:
            return {"run": existing, "duplicate": True}

    incident = None
    if incident_id:
        from soc_module.service import _get_scoped
        incident = await _get_scoped(ctx, incident_id)  # tenant-enforced

    # Prevent duplicate active runs for the same subject.
    active = await find_many(RUNS, {
        "org_id": ctx["org_id"], "workflow_id": workflow_id,
        "status": "running",
        "$or": [{"incident_id": incident_id or ""},
                {"investigation_id": investigation_id or ""}],
    }, limit=10)
    if active:
        raise ValueError("an active run already exists for this subject")

    running = await find_many(RUNS, {"org_id": ctx["org_id"],
                                     "status": "running"}, limit=50)
    if len(running) >= MAX_ACTIVE_RUNS:
        raise ValueError("too many active runs — try again later")

    run = {
        "_id": _uid("run"), "run_id": _uid("run"),
        "workflow_id": workflow_id, "workflow_version": wf.get("version"),
        "org_id": ctx["org_id"], "actor": ctx["username"],
        "actor_role": ctx.get("org_role") or ctx.get("role"),
        "incident_id": incident_id, "investigation_id": investigation_id,
        "client_request_id": client_request_id,
        "input": {"incident_id": incident_id,
                  "investigation_id": investigation_id},
        "status": "running", "failure_reason": None,
        "tasks_completed": 0, "budget": {
            "max_tasks": wf.get("max_tasks", MAX_TASKS),
            "timeout_seconds": wf.get("timeout_seconds", RUN_TIMEOUT)},
        "started_at": _now(), "ended_at": None,
        "steps_out": {}, "findings": [], "recommendation_ids": [],
        "_incident": incident,  # stripped before persist
        "created_at": _now(),
    }
    await insert_doc(RUNS, {**run, "_incident": None})

    # Execute read-only pipeline synchronously (bounded by task count;
    # each step is a bounded store read — no network, no waits).
    deadline = run["started_at"] + wf.get("timeout_seconds", RUN_TIMEOUT)
    try:
        for task in wf["read_only_tasks"][: wf.get("max_tasks", MAX_TASKS)]:
            if _now() > deadline:
                raise TimeoutError("workflow timeout")
            fn = _STEPS.get(task)
            if not fn:
                continue
            if task == "generate_findings":
                out = await fn(ctx, run, run["steps_out"])
            elif task == "recommend":
                out = await fn(ctx, run, run["steps_out"])
            else:
                out = await fn(ctx, run, incident)
            run["steps_out"][task] = out
            run["tasks_completed"] += 1

        run["findings"] = (run["steps_out"].get("generate_findings") or {}
                           ).get("findings", [])
        recs = (run["steps_out"].get("recommend") or {}
                ).get("recommendations", [])
        for r in recs:
            kind = r.get("kind")
            if kind not in RECOMMENDATION_KINDS:
                continue
            doc = {
                "_id": _uid("rec"), "recommendation_id": _uid("rec"),
                "run_id": run["run_id"], "org_id": ctx["org_id"],
                "incident_id": incident_id,
                "kind": kind, "action": kind if kind in EXECUTABLE_ACTIONS
                        else None,
                "reason": str(r.get("reason") or "")[:500],
                "evidence": (r.get("evidence") or [])[:10],
                "confidence": r.get("confidence"),
                "expected_impact": str(r.get("expected_impact") or "")[:300],
                "reversible": bool(r.get("reversible", True)),
                "required_role": r.get("required_role") or "org_admin",
                "approval_status": ("not_required" if kind not in
                                    EXECUTABLE_ACTIONS else "pending"),
                "status": "pending",
                "created_at": _now(),
            }
            await insert_doc(RECS, doc)
            run["recommendation_ids"].append(doc["recommendation_id"])

        run["status"] = "completed"
        run["ended_at"] = _now()
        await _emit(ctx["org_id"], "soc.orchestration.completed",
                    run["run_id"], {"workflow": workflow_id,
                                    "incident_id": incident_id})
    except TimeoutError:
        run["status"] = "failed"
        run["failure_reason"] = "timeout"
        run["ended_at"] = _now()
    except Exception as exc:
        run["status"] = "failed"
        run["failure_reason"] = str(exc)[:300]
        run["ended_at"] = _now()

    await update_one(RUNS, {"run_id": run["run_id"]},
                     {"$set": {k: v for k, v in run.items()
                               if k != "_incident"}})
    await _audit(ctx, "orchestration.run_completed" if run["status"] ==
                 "completed" else "orchestration.run_failed",
                 run["run_id"], {"workflow": workflow_id,
                                 "status": run["status"],
                                 "reason": run["failure_reason"]})
    public = {k: v for k, v in run.items() if k != "_incident"}
    return {"run": public}


async def get_run(ctx: dict, run_id: str) -> dict:
    run = await find_one(RUNS, {"run_id": run_id})
    if not run or run.get("org_id") != ctx["org_id"]:
        raise LookupError("run not found")
    return {"run": run}


async def list_runs(ctx: dict, incident_id: Optional[str] = None,
                    status: Optional[str] = None) -> dict:
    q: dict[str, Any] = {"org_id": ctx["org_id"]}
    if incident_id:
        q["incident_id"] = incident_id
    if status:
        q["status"] = status
    docs = await find_many(RUNS, q, limit=100)
    docs.sort(key=lambda d: d.get("started_at") or 0, reverse=True)
    return {"count": len(docs), "runs": docs}


async def cancel_run(ctx: dict, run_id: str) -> dict:
    run = await find_one(RUNS, {"run_id": run_id})
    if not run or run.get("org_id") != ctx["org_id"]:
        raise LookupError("run not found")
    if run.get("status") != "running":
        raise ValueError(f"run already {run.get('status')}")
    await update_one(RUNS, {"run_id": run_id},
                     {"$set": {"status": "cancelled",
                               "ended_at": _now(),
                               "failure_reason": "cancelled by analyst"}})
    await _audit(ctx, "orchestration.run_cancelled", run_id, {})
    return {"run_id": run_id, "status": "cancelled"}


# ── Recommendations & approval-gated execution ───────────────────────────────

async def list_recommendations(ctx: dict, run_id: Optional[str] = None,
                               status: Optional[str] = None) -> dict:
    q: dict[str, Any] = {"org_id": ctx["org_id"]}
    if run_id:
        q["run_id"] = run_id
    if status:
        q["status"] = status
    docs = await find_many(RECS, q, limit=200)
    docs.sort(key=lambda d: d.get("created_at") or 0, reverse=True)
    return {"count": len(docs), "recommendations": docs}


async def _get_rec(ctx: dict, rec_id: str) -> dict:
    rec = await find_one(RECS, {"recommendation_id": rec_id})
    if not rec or rec.get("org_id") != ctx["org_id"]:
        raise LookupError("recommendation not found")
    return rec


async def request_approval(ctx: dict, recommendation_id: str) -> dict:
    """Create an approval request for an executable recommendation."""
    rec = await _get_rec(ctx, recommendation_id)
    if rec.get("status") != "pending":
        raise ValueError(f"recommendation already {rec.get('status')}")
    if not rec.get("action"):
        raise ValueError("recommendation is not executable")
    existing = await find_one(APPROVALS, {
        "recommendation_id": recommendation_id, "status": "pending"})
    if existing:
        return {"approval": existing, "duplicate": True}
    wf = await find_one(RUNS, {"run_id": rec.get("run_id")})
    separate = True
    if wf:
        custom = await find_many("orch_workflow_defs",
                                 {"org_id": ctx["org_id"]}, limit=100)
        try:
            d = _def_for(wf.get("workflow_id"), ctx["org_id"], custom)
            separate = bool(d.get("separate_approver", True))
        except LookupError:
            pass
    ap = {
        "_id": _uid("appr"), "approval_id": _uid("appr"),
        "recommendation_id": recommendation_id,
        "run_id": rec.get("run_id"), "org_id": ctx["org_id"],
        "action": rec.get("action"),
        "requested_by": ctx["username"],
        "required_role": rec.get("required_role") or "org_admin",
        "separate_approver": separate,
        "status": "pending",
        "expires_at": _now() + APPROVAL_TTL,
        "precondition": {
            "incident_id": rec.get("incident_id"),
            "incident_org": ctx["org_id"],
            "rec_status": rec.get("status"),
        },
        "created_at": _now(), "decided_by": None, "decided_at": None,
        "decision": None, "decision_note": None,
        "executed": False, "execution_id": None,
    }
    await insert_doc(APPROVALS, ap)
    await update_one(RECS, {"recommendation_id": recommendation_id},
                     {"$set": {"approval_status": "requested"}})
    await _audit(ctx, "orchestration.approval_requested", ap["approval_id"],
                 {"action": ap["action"]})
    return {"approval": ap}


async def list_approvals(ctx: dict, status: Optional[str] = None) -> dict:
    q: dict[str, Any] = {"org_id": ctx["org_id"]}
    if status:
        q["status"] = status
    docs = await find_many(APPROVALS, q, limit=200)
    docs.sort(key=lambda d: d.get("created_at") or 0, reverse=True)
    return {"count": len(docs), "approvals": docs}


def _role_ok(ctx: dict, required: str) -> bool:
    role = ctx.get("org_role") or ctx.get("soc_role") or ctx.get("role")
    if required == "org_admin":
        return role in ("org_admin",) or ctx.get("org_role") == "org_admin"
    if required == "soc_lead":
        return role in ("soc_lead", "lead", "org_admin")
    return True  # analyst-level requirements pass for any member


async def decide_approval(ctx: dict, approval_id: str, approve: bool,
                          note: str = "") -> dict:
    """Approve/reject.  Enforces: org scope, pending+unexpired, role,
    requester≠approver when configured.  Decision is immutable —
    a second decision attempt fails."""
    ap = await find_one(APPROVALS, {"approval_id": approval_id})
    if not ap or ap.get("org_id") != ctx["org_id"]:
        raise LookupError("approval not found")
    if ap.get("status") != "pending":
        raise ValueError(f"approval already {ap.get('status')}")
    if ap.get("expires_at") and ap["expires_at"] < _now():
        await update_one(APPROVALS, {"approval_id": approval_id},
                         {"$set": {"status": "expired"}})
        raise ValueError("approval expired")
    if not _role_ok(ctx, ap.get("required_role") or "org_admin"):
        raise PermissionError(
            f"approval requires role {ap.get('required_role')}")
    if approve and ap.get("separate_approver") and \
            ap.get("requested_by") == ctx.get("username"):
        raise PermissionError(
            "separation of duties: requester cannot approve own request")
    new = "approved" if approve else "rejected"
    await update_one(APPROVALS, {"approval_id": approval_id},
                     {"$set": {"status": new, "decision": new,
                               "decided_by": ctx["username"],
                               "decided_at": _now(),
                               "decision_note": (note or "")[:500]}})
    await update_one(RECS, {"recommendation_id": ap["recommendation_id"]},
                     {"$set": {"approval_status": new}})
    await _audit(ctx, f"orchestration.approval_{new}", approval_id,
                 {"action": ap.get("action")})
    return {"approval_id": approval_id, "status": new}


async def _revalidate(ctx: dict, ap: dict, rec: dict) -> None:
    """Immediately-before-execution checks: incident still exists,
    same org, recommendation still pending."""
    inc_id = ap.get("precondition", {}).get("incident_id")
    if inc_id:
        from soc_module.service import _get_scoped
        inc = await _get_scoped(ctx, inc_id)  # raises LookupError cross-org
        if (inc.get("org_id") or "default") != ctx["org_id"]:
            raise PermissionError("incident tenant changed")
    if rec.get("status") != "pending":
        raise ValueError(f"recommendation already {rec.get('status')}")
    if rec.get("action") != ap.get("action"):
        raise ValueError("recommendation action changed since approval")


async def execute_recommendation(ctx: dict, recommendation_id: str) -> dict:
    """Execute an approved recommendation — idempotent, revalidated.

    Only reaches here with a live approved approval.  Side-effects are
    recorded/reversible; no destructive or external action exists.
    """
    rec = await _get_rec(ctx, recommendation_id)
    if rec.get("status") == "executed":
        return {"recommendation": rec, "duplicate": True}
    ap = await find_one(APPROVALS, {"recommendation_id": recommendation_id,
                                    "status": "approved"})
    if not ap:
        raise PermissionError("no approved approval for this recommendation")
    if ap.get("expires_at") and ap["expires_at"] < _now():
        raise PermissionError("approval expired before execution")
    if ap.get("executed"):
        return {"recommendation": rec, "duplicate": True}

    await _revalidate(ctx, ap, rec)

    action = rec.get("action")
    exec_id = _uid("exec")
    result = {"action": action, "executed_at": _now(),
              "details": {}}
    if action == "add_watchlist":
        inc_id = rec.get("incident_id")
        dedup = f"{ctx['org_id']}|{inc_id}|watchlist"
        existing = await find_one(WATCHLIST, {"dedup_key": dedup})
        if not existing:
            await insert_doc(WATCHLIST, {
                "_id": _uid("wl"), "dedup_key": dedup,
                "org_id": ctx["org_id"], "incident_id": inc_id,
                "run_id": rec.get("run_id"),
                "reason": rec.get("reason"),
                "added_by": ctx["username"], "created_at": _now(),
                "active": True})
        result["details"]["watchlist"] = "added"
    elif action == "create_followup":
        result["details"]["ticket"] = _uid("tkt")
    elif action == "notify_soc_channel":
        await _emit(ctx["org_id"], "soc.orchestration.recommendation",
                    recommendation_id,
                    {"action": action, "incident_id": rec.get("incident_id")})
        result["details"]["notified"] = True
    elif action == "escalate_review":
        result["details"]["escalated"] = "flagged_for_lead_review"
    else:
        raise ValueError(f"unexecutable action {action}")

    await update_one(APPROVALS, {"approval_id": ap["approval_id"]},
                     {"$set": {"executed": True, "execution_id": exec_id,
                               "executed_at": _now(),
                               "executed_by": ctx["username"]}})
    await update_one(RECS, {"recommendation_id": recommendation_id},
                     {"$set": {"status": "executed",
                               "executed_at": _now(),
                               "execution_id": exec_id,
                               "execution_result": result["details"]}})
    await _audit(ctx, "orchestration.recommendation_executed",
                 recommendation_id, {"action": action})
    return {"recommendation": await _get_rec(ctx, recommendation_id),
            "execution": result}


async def execution_history(ctx: dict) -> dict:
    aps = await find_many(APPROVALS, {"org_id": ctx["org_id"],
                                      "executed": True}, limit=100)
    aps.sort(key=lambda d: d.get("executed_at") or 0, reverse=True)
    return {"count": len(aps), "executions": [{
        "approval_id": a["approval_id"], "action": a.get("action"),
        "recommendation_id": a.get("recommendation_id"),
        "executed_by": a.get("executed_by"),
        "executed_at": a.get("executed_at"),
        "decided_by": a.get("decided_by"),
    } for a in aps]}


# ── Copilot-safe explanation (evidence-grounded, read-only) ──────────────────

async def explain_run(ctx: dict, run_id: str) -> dict:
    """Produce an evidence-grounded textual summary for the M50 Copilot.
    Copilot may EXPLAIN this output — it can never approve or execute.
    Every claim cites run/finding/recommendation IDs."""
    run = await find_one(RUNS, {"run_id": run_id})
    if not run or run.get("org_id") != ctx["org_id"]:
        raise LookupError("run not found")
    findings = run.get("findings") or []
    lines = [f"Workflow {run.get('workflow_id')} v"
             f"{run.get('workflow_version')} run {run_id} "
             f"status={run.get('status')}."]
    for f in findings[:10]:
        lines.append(f"- Finding ({f.get('confidence')} confidence): "
                     f"{f.get('finding')} [evidence: "
                     f"{', '.join(str(e) for e in (f.get('evidence') or [])[:3])}]")
    recs = await find_many(RECS, {"run_id": run_id,
                                  "org_id": ctx["org_id"]}, limit=20)
    for r in recs[:10]:
        lines.append(f"- Recommendation {r.get('kind')}: "
                     f"{r.get('reason')} [approval: "
                     f"{r.get('approval_status')}]")
    lines.append("All recommendations require verified human approval "
                 "before any recorded action; no destructive or external "
                 "action is available through this workflow.")
    return {"run_id": run_id, "explanation": "\n".join(lines),
            "evidence_grounded": True,
            "copilot_may_approve": False}
