"""Incident lifecycle state machine and role permissions (M32).

States
------
``open`` → ``triaged`` → ``investigating`` → ``contained`` → ``closed``

``false_positive`` is a terminal adjudication state reachable from any
non-terminal state.  ``closed`` may be reopened to ``investigating`` by a lead
(the reopen is itself an audited transition, never a silent edit).

Roles
-----
``analyst`` — authenticated portal user.  May create incidents, work on
incidents they created or are assigned to, add notes/evidence, and perform
standard lifecycle transitions.

``lead`` — analyst whose username appears in ``SOC_LEAD_USERS`` (comma-
separated env).  May perform every analyst action on any incident, plus
adjudication (false-positive), reassignment of others' incidents, and reopen.

Every mutating action writes an append-only audit event; there is no update
or delete path for events.
"""

import os
from typing import Any

STATES = ("open", "triaged", "investigating", "contained", "closed",
          "false_positive")
TERMINAL_STATES = ("closed", "false_positive")

# Explicit allowed transitions.  Anything not listed is rejected.
TRANSITIONS: dict[str, tuple[str, ...]] = {
    "open": ("triaged", "false_positive"),
    "triaged": ("investigating", "false_positive"),
    "investigating": ("contained", "false_positive"),
    "contained": ("closed", "investigating", "false_positive"),
    "closed": ("investigating",),          # reopen — audited
    "false_positive": (),                  # terminal
}

SEVERITIES = ("critical", "high", "medium", "low")
PRIORITIES = ("p1", "p2", "p3", "p4")

ADJUDICATIONS = ("confirmed_malicious", "false_positive", "inconclusive")

# Actions that only a lead may perform.
LEAD_ONLY_ACTIONS = {"adjudicate", "reopen", "assign_any", "close_any"}


def lead_users() -> set[str]:
    raw = os.environ.get("SOC_LEAD_USERS", "")
    return {u.strip().lower() for u in raw.split(",") if u.strip()}


def role_for(username: str) -> str:
    return "lead" if (username or "").lower() in lead_users() else "analyst"


def can_transition(frm: str, to: str) -> bool:
    return to in TRANSITIONS.get(frm, ())


def can_act(actor: dict, incident: dict, action: str) -> tuple[bool, str]:
    """Role + involvement check.  Returns (allowed, reason)."""
    role = actor.get("role", "analyst")
    involved = actor["username"] in {
        (incident.get("creator") or "").lower(),
        (incident.get("assignee") or "").lower(),
    }
    if role == "lead":
        return True, "lead"
    if action in LEAD_ONLY_ACTIONS:
        return False, "lead_role_required"
    if involved:
        return True, "assignee_or_creator"
    return False, "not_involved"


def validate_severity(severity: str) -> str:
    s = (severity or "medium").strip().lower()
    if s not in SEVERITIES:
        raise ValueError(f"severity must be one of {SEVERITIES}")
    return s


def validate_priority(priority: str) -> str:
    p = (priority or "p3").strip().lower()
    if p not in PRIORITIES:
        raise ValueError(f"priority must be one of {PRIORITIES}")
    return p
