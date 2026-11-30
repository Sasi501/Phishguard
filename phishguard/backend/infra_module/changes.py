"""Infrastructure change detection — diff two collected signatures.

Heuristic only: a change in resolved IPs, nameservers, MX, ASN or the TLS
certificate fingerprint is *observed infrastructure movement*, not evidence of
maliciousness by itself.  Every diff entry is labelled ``heuristic``.
"""

from typing import Any, Optional

# Fields compared between observations.  Each maps to (change_type, severity).
_COMPARED = {
    "ips": ("ip_set_changed", "medium"),
    "nameservers": ("nameserver_changed", "medium"),
    "mx": ("mx_changed", "low"),
    "asns": ("asn_changed", "medium"),
    "cert_fingerprint": ("certificate_changed", "medium"),
    "tls_issuer": ("tls_issuer_changed", "low"),
}


def infra_signature(report: dict[str, Any]) -> dict[str, Any]:
    """Compact comparable signature extracted from a collection report."""
    dns = (report or {}).get("dns") or {}
    tls = (report or {}).get("tls") or {}

    def vals(key):
        f = dns.get(key) or {}
        v = f.get("value")
        return sorted(v) if isinstance(v, list) else []

    ips = vals("a") + vals("aaaa")
    asns = sorted({
        (a.get("value") or {}).get("asn")
        for a in ((report or {}).get("asn") or [])
        if isinstance(a, dict) and isinstance(a.get("value"), dict)
        and a["value"].get("asn") is not None
    })
    # M55 — ASN-registration country codes (Team Cymru).  This is
    # INFERRED hosting/registration geography, never an observed
    # location; consumers must label it accordingly.
    asn_countries = sorted({
        str((a.get("value") or {}).get("country")).upper()
        for a in ((report or {}).get("asn") or [])
        if isinstance(a, dict) and isinstance(a.get("value"), dict)
        and (a["value"].get("country") or "").strip()
    })
    return {
        "ips": sorted(set(ips)),
        "nameservers": vals("ns"),
        "mx": vals("mx"),
        "asns": asns,
        "asn_countries": asn_countries,
        "cert_fingerprint": tls.get("certificate_fingerprint"),
        "tls_issuer": (tls.get("issuer") or "").lower() or None,
        "observed_at": (report or {}).get("observed_at"),
    }


def _set_changes(field_name: str, prev: list, curr: list) -> Optional[dict]:
    added = sorted(set(curr) - set(prev))
    removed = sorted(set(prev) - set(curr))
    if not added and not removed:
        return None
    return {
        "field": field_name,
        "added": added[:20],
        "removed": removed[:20],
        "added_count": len(added),
        "removed_count": len(removed),
    }


def _scalar_change(field_name: str, prev: Any, curr: Any) -> Optional[dict]:
    if prev == curr:
        return None
    return {"field": field_name, "previous": prev, "current": curr}


def diff_infrastructure(previous: Optional[dict],
                        current: dict[str, Any]) -> dict[str, Any]:
    """Compare two infrastructure signatures → structured change report.

    ``previous``/``current`` are signatures from :func:`infra_signature`.
    Unavailable fields (None/empty on *either* side where the other has data)
    are reported as ``coverage`` notes rather than fabricated changes.
    """
    if not previous:
        return {"changed": False, "is_first_observation": True,
                "severity": "none", "changes": [],
                "note": "First infrastructure observation — no baseline."}

    changes: list[dict] = []
    coverage_notes: list[str] = []

    for key, (ctype, sev) in _COMPARED.items():
        prev_v, curr_v = previous.get(key), current.get(key)
        prev_empty = prev_v in (None, [], "")
        curr_empty = curr_v in (None, [], "")

        if key in ("ips", "nameservers", "mx", "asns"):
            if prev_empty and curr_empty:
                continue
            if prev_empty or curr_empty:
                coverage_notes.append(
                    f"{key}: {'previous' if prev_empty else 'current'} "
                    f"observation lacks data — change not asserted.")
                continue
            delta = _set_changes(key, prev_v, curr_v)
        else:
            if prev_empty and curr_empty:
                continue
            if prev_empty or curr_empty:
                coverage_notes.append(
                    f"{key}: {'previous' if prev_empty else 'current'} "
                    f"observation lacks data — change not asserted.")
                continue
            delta = _scalar_change(key, prev_v, curr_v)

        if delta:
            delta["type"] = ctype
            delta["severity"] = sev
            delta["heuristic"] = True
            changes.append(delta)

    severities = [c["severity"] for c in changes]
    severity = ("high" if "high" in severities
                else "medium" if "medium" in severities
                else "low" if severities else "none")

    return {
        "changed": bool(changes),
        "is_first_observation": False,
        "severity": severity,
        "changes": changes,
        "coverage_notes": coverage_notes,
        "compared_against": previous.get("observed_at"),
        "note": ("Infrastructure changes are observed facts about hosting "
                 "movement; they are heuristic risk signals, not attribution."),
    }
