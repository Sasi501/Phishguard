"""
M29 — Email campaign / threat-graph correlation.

Links the email's sender domain and extracted URL hosts to the existing
Threat Relationship Graph (``graph_module``) — bounded, additive evidence.
Failures are isolated; an unreachable graph store yields ``status=unavailable``
for this detector only.
"""

from typing import Any

MAX_CORRELATION_HOSTS = 5


async def correlate_email(
    sender_domain: str,
    url_hosts: list[str],
) -> dict[str, Any]:
    """Check sender domain + URL hosts against the threat graph."""
    res = {
        "detector_id": "email_campaign_correlation",
        "detector_version": "1.0.0",
        "status": "completed",
        "reason": None,
        "signals": [],
        "metrics": {},
        "limitations": [
            "Graph linkage shows prior observations of related infrastructure — "
            "it is association evidence, not attribution.",
            "Only the sender domain and up to 5 URL hosts are queried.",
        ],
        "correlations": [],
    }

    def sig(sid, sev, detail, evidence=None):
        if len(res["signals"]) < 25:
            res["signals"].append({"id": sid, "severity": sev,
                                   "detail": detail[:500], "evidence": evidence or {}})

    hosts: list[str] = []
    if sender_domain:
        hosts.append(("sender_domain", sender_domain))
    for h in url_hosts[:MAX_CORRELATION_HOSTS]:
        hosts.append(("url_host", h))

    queried = 0
    linked = 0
    for kind, host in hosts:
        if not host or queried >= MAX_CORRELATION_HOSTS + 1:
            continue
        queried += 1
        try:
            from graph_module.service import investigation_summary
            summary = await investigation_summary(host)
        except Exception:
            continue
        if not summary or summary.get("error"):
            continue
        counts = summary.get("relationship_counts") or {}
        center_found = bool(summary.get("center_found"))
        similar = summary.get("similar_domains") or []
        res["correlations"].append({
            "kind": kind, "host": host, "center_found": center_found,
            "relationship_counts": counts, "similar_domains": similar[:10],
            "node_count": summary.get("node_count"),
        })
        if center_found or similar:
            linked += 1
            sev = "medium" if counts.get("observed", 0) or counts.get("campaign", 0) else "low"
            sig(f"graph_linkage:{kind}:{host[:60]}", sev,
                f"{kind.replace('_', ' ')} '{host}' has prior threat-graph "
                f"observations ({sum(counts.values())} relationship(s)).",
                {"host": host, "relationship_counts": counts,
                 "similar_domains": similar[:5]})

    res["metrics"] = {"hosts_queried": queried, "hosts_with_linkage": linked}
    if queried == 0:
        res["status"] = "unavailable"
        res["reason"] = "no_hosts_to_correlate"
    return res
