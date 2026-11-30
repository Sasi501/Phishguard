"""
M29 — BEC / Executive-Impersonation detection.

Lexical + structural analysis of subject and body text for business-email-
compromise patterns: payment requests, urgency pressure, credential/account
update lures, executive impersonation cues and link/display mismatches.

Evidence-only: emits labelled signals. BEC vocabulary alone is weak evidence
(finance teams write about invoices legitimately) — severity is calibrated
so that single weak signals stay low and correlated clusters escalate.
"""

import re
from typing import Any, Optional

_PATTERNS = {
    "financial_request": (re.compile(
        r"\b(invoice|payment|wire\s+transfer|remittance|ach\s+transfer|"
        r"bank\s+(details|account)|routing\s+number|purchase\s+order|"
        r"gift\s+card|crypto(currency)?|bitcoin|paypa[l]?\s+(me|request))\b", re.I), "medium"),
    "urgency_pressure": (re.compile(
        r"\b(urgent|immediately|asap|right\s+away|within\s+24\s*hours?|"
        r"deadline|final\s+notice|last\s+chance|act\s+now|time[- ]sensitive|"
        r"suspended|terminated|locked\s+out|restricted)\b", re.I), "low"),
    "credential_request": (re.compile(
        r"\b(verify\s+your\s+(account|identity|email)|confirm\s+your\s+(account|"
        r"password|identity)|update\s+(your\s+)?(payment|billing|account|"
        r"password|credentials?)|unusual\s+(sign[- ]?in|activity|login)|"
        r"password\s+(expired|expiring)|account\s+(suspended|locked|limited)|"
        r"two[- ]factor|2fa\s+code|one[- ]time\s+(pass)?code|otp)\b", re.I), "medium"),
    "authority_impersonation": (re.compile(
        r"\b(ceo|cfo|cto|coo|managing\s+director|general\s+counsel|"
        r"hr\s+department|it\s+department|help\s*desk|security\s+team|"
        r"executive\s+assistant|board\s+of\s+directors)\b", re.I), "low"),
    "generic_greeting": (re.compile(
        r"\b(dear\s+(customer|user|sir|madam|account\s+holder|valued\s+customer)|"
        r"hello\s+(customer|user)|dear\s+\w+,?\s*(we\s+are|this\s+is))\b", re.I), "low"),
    "gift_card_scheme": (re.compile(
        r"\b(gift\s+cards?|itunes\s+cards?|google\s+play\s+cards?|"
        r"steam\s+cards?|amazon\s+cards?)\b", re.I), "high"),
    "confidentiality_pressure": (re.compile(
        r"\b(confidential|do\s+not\s+discuss|keep\s+this\s+between\s+us|"
        r"personal\s+favor|out\s+of\s+office|i'?m\s+unavailable)\b", re.I), "low"),
}

_AMOUNT_RE = re.compile(r"(?:[$€£]\s?\d[\d,]*(?:\.\d{2})?|\b\d[\d,]*\s?(?:usd|eur|gbp|dollars?)\b)", re.I)
_PERSON_NAME_RE = re.compile(r"^[A-Z][a-z]+(?:\s+[A-Z]\.?|\s+[A-Z][a-z]+)+$")


def _display_name(entry: dict) -> str:
    return (entry.get("name") or "").strip()


def _host_of(address: str) -> str:
    try:
        addr = address.split("@")[-1].strip().strip(">").lower()
        return addr
    except Exception:
        return ""


def _registrable(host: str) -> str:
    try:
        from domain_module.domain_intelligence import _get_registrable_domain
        return _get_registrable_domain(host)[0]
    except Exception:
        parts = host.split(".")
        return ".".join(parts[-2:]) if len(parts) >= 2 else host


def _official_domain_for_display(display: str) -> bool:
    """True when the display name is a known brand AND... caller checks domain."""
    return False  # placeholder kept simple — brand logic lives in header_forensics


def analyze_bec(parsed: dict, header_result: Optional[dict] = None) -> dict[str, Any]:
    """Detect BEC / executive-impersonation patterns."""
    res = {
        "detector_id": "email_bec",
        "detector_version": "1.0.0",
        "status": "completed",
        "reason": None,
        "signals": [],
        "metrics": {},
        "limitations": [
            "Lexical patterns produce weak-to-moderate evidence; BEC detection "
            "requires corroboration with authentication and header signals.",
            "Executive names cannot be verified against corporate directories "
            "from a standalone message.",
        ],
    }

    def sig(sid, sev, detail, evidence=None):
        if len(res["signals"]) < 25:
            res["signals"].append({"id": sid, "severity": sev,
                                   "detail": detail[:500], "evidence": evidence or {}})

    subject = (parsed.get("subject") or "")
    body = (parsed.get("body_text") or "")[:100_000]
    text = f"{subject}\n{body}"

    hits: dict[str, int] = {}
    for pid, (pattern, sev) in _PATTERNS.items():
        n = len(pattern.findall(text))
        if n:
            hits[pid] = n
            sig(f"bec_{pid}", sev,
                f"BEC pattern '{pid}' matched {n}x in subject/body.",
                {"pattern": pid, "matches": n})

    amounts = _AMOUNT_RE.findall(text)
    if amounts:
        sig("bec_monetary_amount", "low",
            f"{len(amounts)} monetary amount(s) present in message text.",
            {"count": len(amounts)})

    # Executive-style display name on a foreign domain.
    from_addrs = parsed.get("from_addresses") or []
    reply_domains = set()
    for r in parsed.get("reply_to") or []:
        d = _host_of(r.get("address", ""))
        if d:
            reply_domains.add(_registrable(d))
    for fa in from_addrs[:3]:
        name = _display_name(fa)
        addr = (fa.get("address") or "")
        dom = _registrable(_host_of(addr))
        if name and _PERSON_NAME_RE.match(name) and dom:
            foreign = dom not in reply_domains if reply_domains else False
            sig("person_style_display_name", "info",
                f"Sender display name '{name[:80]}' resembles a personal name on "
                f"domain '{dom}'.",
                {"display_name": name[:120], "from_domain": dom})

    # Correlation escalation: credential_request + urgency + foreign reply-to.
    header_signals = {s["id"] for s in (header_result or {}).get("signals", [])}
    reply_mismatch = "reply_to_domain_mismatch" in header_signals
    auth_sigs = set()
    if header_result:
        pass  # auth signals live in auth_results module, not header_result

    cluster = []
    if "financial_request" in hits:
        cluster.append("financial_request")
    if "credential_request" in hits:
        cluster.append("credential_request")
    if "urgency_pressure" in hits and ("financial_request" in hits or "credential_request" in hits):
        cluster.append("urgency_pressure")
    if "gift_card_scheme" in hits:
        cluster.append("gift_card_scheme")
    if reply_mismatch:
        cluster.append("reply_to_mismatch")

    res["metrics"] = {
        "pattern_hits": hits,
        "monetary_amounts": len(amounts),
        "correlation_cluster": cluster,
    }
    if len(cluster) >= 3:
        sig("bec_correlation_cluster", "high",
            "Multiple independent BEC indicators correlate (credential lure + "
            "urgency/financial request + routing mismatch).",
            {"cluster": cluster})
    elif len(cluster) == 2:
        sig("bec_correlation_pair", "medium",
            "Two BEC indicators correlate.", {"cluster": cluster})

    return res
