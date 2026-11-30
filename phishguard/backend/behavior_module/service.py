"""
Website Behaviour Change Detection — diff engine and snapshot store.

Compares the newest snapshot of a site against its previous observation and
classifies meaningful changes: new/removed credential forms, changed
submission destinations, content changes, new domain-intelligence signals,
TI hits, and Guardian risk movement.

Severity model
--------------
* ``critical`` — new credential-collection form, or a new threat-intel hit.
* ``high``     — page content changed AND risk signals increased.
* ``medium``   — content changed, or form destinations changed.
* ``low``      — metadata-only changes (score drift, signal additions).
* ``none``     — no meaningful change.
"""

import time
import uuid
from typing import Any, Optional

from phase2_store import find_many, insert_doc

SNAPSHOTS_COLLECTION = "site_snapshots"
MAX_HISTORY = 50


def _form_key(form: dict[str, Any]) -> str:
    cats = ",".join(form.get("field_categories") or [])
    return f"{form.get('action_host') or ''}|{cats}|{int(bool(form.get('has_credentials')))}"


def diff_snapshots(previous: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    """Compare two snapshots and return a structured change report."""
    changes: list[dict[str, Any]] = []

    # ── Content change ────────────────────────────────────────────────────
    content_changed = False
    if previous.get("html_hash") and current.get("html_hash"):
        content_changed = previous["html_hash"] != current["html_hash"]
        if content_changed:
            changes.append({
                "type": "content_changed",
                "detail": "Page HTML content hash differs from previous observation.",
            })

    # ── Form structure changes ────────────────────────────────────────────
    prev_forms = {_form_key(f): f for f in previous.get("forms") or []}
    curr_forms = {_form_key(f): f for f in current.get("forms") or []}
    added = [curr_forms[k] for k in curr_forms.keys() - prev_forms.keys()]
    removed = [prev_forms[k] for k in prev_forms.keys() - curr_forms.keys()]

    new_credential_forms = [f for f in added if f.get("has_credentials")]
    if new_credential_forms:
        changes.append({
            "type": "new_credential_form",
            "severity": "critical",
            "detail": f"{len(new_credential_forms)} new credential-collection form(s) appeared.",
            "forms": new_credential_forms,
        })
    elif added:
        changes.append({
            "type": "forms_added",
            "detail": f"{len(added)} new form(s) appeared.",
        })
    if removed:
        changes.append({
            "type": "forms_removed",
            "detail": f"{len(removed)} form(s) disappeared.",
        })

    # Action-host movement on surviving forms
    prev_action_hosts = {f.get("action_host") for f in prev_forms.values() if f.get("action_host")}
    curr_action_hosts = {f.get("action_host") for f in curr_forms.values() if f.get("action_host")}
    new_destinations = sorted(curr_action_hosts - prev_action_hosts)
    if new_destinations:
        changes.append({
            "type": "new_submission_destinations",
            "detail": f"Form submission destinations changed: {', '.join(new_destinations)}.",
            "destinations": new_destinations,
        })

    # ── Redirect / infrastructure movement ────────────────────────────────
    prev_redir = set(previous.get("redirect_hosts") or [])
    curr_redir = set(current.get("redirect_hosts") or [])
    redir_delta = sorted(curr_redir - prev_redir)
    if redir_delta:
        changes.append({
            "type": "redirect_hosts_changed",
            "detail": f"New hosts in redirect chain: {', '.join(redir_delta)}.",
        })

    # ── Infrastructure movement (M31) ─────────────────────────────────────
    prev_infra = previous.get("infrastructure") or {}
    curr_infra = current.get("infrastructure") or {}
    if prev_infra and curr_infra:
        for field_name, label in (("ips", "resolved IPs"),
                                  ("nameservers", "nameservers"),
                                  ("mx", "MX records"),
                                  ("asns", "ASNs"),
                                  ("cert_fingerprint", "TLS certificate")):
            p = set(prev_infra.get(field_name) or [])
            c = set(curr_infra.get(field_name) or [])
            if isinstance(prev_infra.get(field_name), str) \
                    or isinstance(curr_infra.get(field_name), str):
                p = {prev_infra.get(field_name)} - {None}
                c = {curr_infra.get(field_name)} - {None}
            added = sorted(x for x in c - p if x)
            removed = sorted(x for x in p - c if x)
            if added or removed:
                detail = f"{label} changed: +{len(added)} -{len(removed)}."
                if field_name == "cert_fingerprint":
                    detail = "TLS certificate fingerprint changed."
                changes.append({
                    "type": f"infra_{field_name}_changed",
                    "severity": "medium" if field_name in (
                        "ips", "nameservers", "cert_fingerprint") else None,
                    "detail": detail,
                    "heuristic": True,
                })

    # ── Threat intelligence ───────────────────────────────────────────────
    prev_ti = int(previous.get("ti_hits") or 0)
    curr_ti = int(current.get("ti_hits") or 0)
    if curr_ti > prev_ti:
        changes.append({
            "type": "new_ti_hits",
            "severity": "critical",
            "detail": f"Threat-intelligence hits increased from {prev_ti} to {curr_ti}.",
        })

    # ── Domain intelligence signals ──────────────────────────────────────
    prev_signals = set(previous.get("domain_signals") or [])
    curr_signals = set(current.get("domain_signals") or [])
    new_signals = sorted(curr_signals - prev_signals)
    if new_signals:
        changes.append({
            "type": "new_domain_signals",
            "detail": f"New domain signals: {', '.join(new_signals)}.",
            "signals": new_signals,
        })

    # ── Guardian risk movement ────────────────────────────────────────────
    prev_risk = previous.get("guardian_risk_score")
    curr_risk = current.get("guardian_risk_score")
    risk_delta = None
    if isinstance(prev_risk, (int, float)) and isinstance(curr_risk, (int, float)):
        risk_delta = round(curr_risk - prev_risk, 4)
        if risk_delta >= 0.2:
            changes.append({
                "type": "guardian_risk_increased",
                "detail": f"Credential-submission risk rose by {risk_delta:.2f}.",
            })
        elif risk_delta <= -0.2:
            changes.append({
                "type": "guardian_risk_decreased",
                "detail": f"Credential-submission risk fell by {abs(risk_delta):.2f}.",
            })

    # ── Severity rollup ───────────────────────────────────────────────────
    severity = "none"
    explicit = [c.get("severity") for c in changes if c.get("severity")]
    if "critical" in explicit:
        severity = "critical"
    elif content_changed and (new_signals or risk_delta is not None and risk_delta > 0):
        severity = "high"
    elif content_changed or new_destinations:
        severity = "medium"
    elif changes:
        severity = "low"

    return {
        "changed": bool(changes),
        "severity": severity,
        "content_changed": content_changed,
        "changes": changes,
        "risk_delta": risk_delta,
        "compared_against": previous.get("observed_at"),
    }


async def record_snapshot(ctx: dict[str, Any]) -> dict[str, Any]:
    """Store a new snapshot for the site and diff against the previous one.

    Returns ``{"snapshot": ..., "diff": ..., "history_depth": n,
    "is_first_observation": bool}``.
    """
    from behavior_module.snapshot import build_snapshot

    domain = ctx.get("registrable_domain") or ctx.get("hostname") or ctx.get("url")
    current = build_snapshot(ctx)
    current["_id"] = f"snap-{uuid.uuid4().hex[:12]}"

    history = await find_many(
        SNAPSHOTS_COLLECTION, {"registrable_domain": domain}, limit=MAX_HISTORY
    )
    history.sort(key=lambda s: s.get("observed_at") or 0)

    if not history:
        await insert_doc(SNAPSHOTS_COLLECTION, current)
        return {
            "snapshot": _public_snapshot(current),
            "diff": {"changed": False, "severity": "none", "changes": [],
                     "is_first_observation": True},
            "history_depth": 1,
            "is_first_observation": True,
        }

    previous = history[-1]
    diff = diff_snapshots(previous, current)
    diff["is_first_observation"] = False

    await insert_doc(SNAPSHOTS_COLLECTION, current)

    # Bound history growth: drop oldest beyond MAX_HISTORY (memory backend
    # only needs the flag; Mongo TTL/cleanup is handled lazily).
    if len(history) >= MAX_HISTORY:
        try:
            from phase2_store import delete_many
            # Keep it simple: no deletion on mongo for prototype; cap reads only.
        except Exception:
            pass

    return {
        "snapshot": _public_snapshot(current),
        "diff": diff,
        "history_depth": len(history) + 1,
        "is_first_observation": False,
    }


async def get_history(domain: str, limit: int = 20) -> list[dict]:
    snaps = await find_many(
        SNAPSHOTS_COLLECTION, {"registrable_domain": domain}, limit=limit
    )
    snaps.sort(key=lambda s: s.get("observed_at") or 0, reverse=True)
    return [_public_snapshot(s) for s in snaps]


def _public_snapshot(snap: dict[str, Any]) -> dict[str, Any]:
    """Snapshot fields safe to return to API clients (no sensitive content)."""
    return {k: v for k, v in snap.items() if not k.startswith("_") or k == "_id"}
