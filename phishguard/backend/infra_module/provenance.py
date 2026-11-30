"""Provenance helpers — every collected field is wrapped with source,
state and observation timestamp so consumers can distinguish
confirmed / missing / unavailable / stale evidence."""

import time
from typing import Any, Optional

# Canonical evidence states.
PRESENT = "present"          # data was collected
ABSENT = "absent"            # authoritative negative answer (NXDOMAIN/NoAnswer)
CONFIRMED = "confirmed"      # verified by an authoritative check (e.g. TLS chain)
UNAVAILABLE = "unavailable"  # collector could not obtain data (timeout, no dep)
ERROR = "error"              # lookup failed unexpectedly
BLOCKED = "blocked"          # target rejected by SSRF guard — never contacted
SKIPPED = "skipped"          # not applicable (e.g. ASN of a private IP)


def field(value: Any, state: str, source: str,
          observed_at: Optional[float] = None,
          detail: Optional[str] = None,
          limitations: Optional[list] = None) -> dict:
    """Wrap a collected value with provenance metadata."""
    out = {
        "value": value,
        "state": state,
        "source": source,
        "observed_at": observed_at if observed_at is not None else time.time(),
    }
    if detail:
        out["detail"] = detail
    if limitations:
        out["limitations"] = limitations
    return out


def state_of(f: dict) -> str:
    return (f or {}).get("state") or UNAVAILABLE
