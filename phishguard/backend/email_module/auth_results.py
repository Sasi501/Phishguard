"""
M29 — SPF / DKIM / DMARC evaluation.

Two evidence layers, kept strictly separate:

1. ``Authentication-Results`` header parsing — the receiving MTA's verdicts.
   States: ``pass``, ``fail``, ``softfail``, ``neutral``, ``none``,
   ``temperror``/``permerror`` → mapped to ``unavailable``.
2. Optional live DNS checks (``do_dns=True``) — record *presence* only:
   whether SPF/DMARC records exist and the DMARC policy. DNS can NEVER
   produce pass/fail verdicts because sender IP and DKIM signatures are
   not reliably available to a passive analyzer.

IMPORTANT: an authentication failure alone is NOT proof of phishing —
bulk senders, forwarding and misconfiguration produce failures legitimately.
Consumers must corroborate (see ``fusion``).
"""

import re
from typing import Any, Optional

from .limits import DNS_TIMEOUT, MAX_DNS_QUERIES

_AUTH_RE = re.compile(
    r"\b(spf|dkim|dmarc|iprev|auth|compauth|arc)\s*=\s*"
    r"(pass|fail|softfail|neutral|none|temperror|permerror|bestguesspass|unknown)\b",
    re.I)
_DKIM_SIG_RE = re.compile(r"dkim\s*=\s*pass[^;]*?header\.[isd]\s*=\s*([^\s;]+)", re.I)
_DKIM_D_RE = re.compile(r"\bd\s*=\s*([^\s;]+)", re.I)
_SPF_ID_RE = re.compile(r"(?:smtp\.mailfrom|smtp\.ehlo|helo|identity)\s*=\s*([^\s;]+)", re.I)

_RESULT_MAP = {
    "pass": "pass", "bestguesspass": "pass",
    "fail": "fail", "permerror": "fail",
    "softfail": "softfail",
    "neutral": "neutral", "none": "none",
    "temperror": "unavailable", "unknown": "unavailable",
}


def _parse_auth_results(headers: list[str]) -> dict[str, Any]:
    """Extract per-mechanism results from Authentication-Results headers."""
    found: dict[str, dict] = {}
    for header in headers or []:
        for m in _AUTH_RE.finditer(header):
            mech, raw = m.group(1).lower(), m.group(2).lower()
            if mech not in ("spf", "dkim", "dmarc"):
                continue
            state = _RESULT_MAP.get(raw, "unavailable")
            # Keep the "worst" result seen (fail > softfail > neutral > none > pass)
            rank = {"fail": 5, "unavailable": 4, "softfail": 3, "neutral": 2,
                    "none": 1, "pass": 0}
            prev = found.get(mech)
            if prev is None or rank.get(state, 0) > rank.get(prev["state"], 0):
                entry = {"state": state, "raw_result": raw,
                         "source_header": header[:300]}
                if mech == "dkim":
                    dm = _DKIM_D_RE.search(header)
                    if dm:
                        entry["signing_domain"] = dm.group(1).strip().rstrip(">").lower()
                if mech == "spf":
                    sm = _SPF_ID_RE.search(header)
                    if sm:
                        entry["identity"] = sm.group(1).strip().rstrip(">").lower()
                found[mech] = entry
    return found


def _dns_txt(name: str) -> Optional[list[str]]:
    """Resolve TXT records; returns None on any failure/timeout."""
    try:
        import dns.resolver
        resolver = dns.resolver.Resolver()
        resolver.timeout = DNS_TIMEOUT
        resolver.lifetime = DNS_TIMEOUT
        ans = resolver.resolve(name, "TXT", lifetime=DNS_TIMEOUT)
        return [b"".join(r.strings).decode("utf-8", "ignore") for r in ans]
    except Exception:
        return None


def _live_dns_checks(from_domain: str, queries_left: list[int]) -> dict[str, Any]:
    """Record-presence checks only — never verdicts."""
    out: dict[str, Any] = {"checked": False, "spf_record": None,
                           "dmarc_record": None, "dmarc_policy": None}
    if not from_domain or queries_left[0] <= 0:
        return out
    try:
        queries_left[0] -= 1
        txts = _dns_txt(from_domain) or []
        out["spf_record"] = any(t.lower().startswith("v=spf1") for t in txts)
        queries_left[0] -= 1
        if queries_left[0] <= 0:
            out["checked"] = True
            return out
        dmarc_txts = _dns_txt(f"_dmarc.{from_domain}") or []
        out["dmarc_record"] = bool(dmarc_txts)
        for t in dmarc_txts:
            m = re.search(r"p\s*=\s*(none|quarantine|reject)", t, re.I)
            if m:
                out["dmarc_policy"] = m.group(1).lower()
                break
        out["checked"] = True
    except Exception:
        pass
    return out


def evaluate_authentication(
    parsed: dict,
    from_domain: str = "",
    do_dns: bool = True,
) -> dict[str, Any]:
    """Evaluate SPF/DKIM/DMARC evidence for a parsed message."""
    res = {
        "detector_id": "email_authentication",
        "detector_version": "1.0.0",
        "status": "completed",
        "reason": None,
        "signals": [],
        "metrics": {},
        "limitations": [
            "Verdicts come from Authentication-Results headers written by the "
            "receiving MTA; a missing header means the MTA did not evaluate.",
            "Live DNS checks confirm record presence only — they cannot produce "
            "pass/fail verdicts without the sending IP and DKIM signature.",
            "Authentication failure alone is not proof of phishing.",
        ],
        "methods": {},
        "dns": {"checked": False},
    }

    def sig(sid, sev, detail, evidence=None):
        if len(res["signals"]) < 25:
            res["signals"].append({"id": sid, "severity": sev,
                                   "detail": detail[:500], "evidence": evidence or {}})

    auth_headers = parsed.get("authentication_results") or []
    methods = _parse_auth_results(auth_headers)
    res["methods"] = methods

    if not auth_headers:
        res["reason"] = "no_authentication_results_header"
        sig("auth_results_missing", "low",
            "No Authentication-Results header — the receiving system did not "
            "record SPF/DKIM/DMARC verdicts (or the message bypassed checks).")
    else:
        for mech in ("spf", "dkim", "dmarc"):
            entry = methods.get(mech)
            if entry is None:
                sig(f"{mech}_not_evaluated", "info",
                    f"{mech.upper()} was not evaluated by the receiving MTA.")
                continue
            state = entry["state"]
            if state == "fail":
                sig(f"{mech}_fail", "medium",
                    f"{mech.upper()} authentication FAILED "
                    f"({entry.get('raw_result')}). Corroboration required — failures "
                    "also occur for forwarded mail and misconfiguration.",
                    {"identity": entry.get("identity"),
                     "signing_domain": entry.get("signing_domain")})
            elif state == "softfail":
                sig(f"{mech}_softfail", "low",
                    f"{mech.upper()} softfail — suspicious but inconclusive.")
            elif state in ("neutral", "none"):
                sig(f"{mech}_{state}", "info",
                    f"{mech.upper()} result: {state} (explicitly inconclusive).")
            elif state == "pass":
                sig(f"{mech}_pass", "info",
                    f"{mech.upper()} passed.",
                    {"identity": entry.get("identity"),
                     "signing_domain": entry.get("signing_domain")})

    # Alignment: does the authenticated domain match the From domain?
    if from_domain and methods:
        aligned_spf = methods.get("spf", {}).get("identity")
        aligned_dkim = methods.get("dkim", {}).get("signing_domain")
        res["metrics"]["spf_identity"] = aligned_spf
        res["metrics"]["dkim_signing_domain"] = aligned_dkim
        for mech, dom in (("spf", aligned_spf), ("dkim", aligned_dkim)):
            if dom and from_domain:
                d = dom.lower().strip().rstrip(">")
                ok = d == from_domain or d.endswith("." + from_domain) or \
                     from_domain.endswith("." + d)
                res["metrics"][f"{mech}_aligned"] = ok
                if not ok:
                    sig(f"{mech}_domain_misaligned", "medium",
                        f"{mech.upper()} authenticated domain '{d}' does not align "
                        f"with From domain '{from_domain}'.",
                        {"authenticated_domain": d, "from_domain": from_domain})

    # Optional bounded live DNS (record presence only).
    if do_dns:
        queries_left = [MAX_DNS_QUERIES]
        res["dns"] = _live_dns_checks(from_domain, queries_left)
        if res["dns"].get("checked"):
            res["metrics"]["dns_spf_record"] = res["dns"]["spf_record"]
            res["metrics"]["dns_dmarc_record"] = res["dns"]["dmarc_record"]
            res["metrics"]["dns_dmarc_policy"] = res["dns"]["dmarc_policy"]
            if res["dns"]["dmarc_record"] is False:
                sig("dmarc_record_absent", "low",
                    "No DMARC record found for sender domain — receivers cannot "
                    "enforce alignment policies for it.")

    res["metrics"]["methods_evaluated"] = sorted(methods.keys())
    return res
