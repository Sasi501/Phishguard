"""
M29 — Header forensics.

Analyses email headers already extracted by ``mime_parser`` — pure function,
no I/O. Produces labelled evidence signals; never a verdict.

Signals cover: From/Reply-To/Return-Path domain relationships, display-name
brand impersonation, lookalike sender domains, subject spoofing cues,
missing/anomalous Date and Message-ID, and originating-client metadata.
"""

import re
from typing import Any
from urllib.parse import urlparse


def _registrable(host: str) -> str:
    try:
        from domain_module.domain_intelligence import _get_registrable_domain
        return _get_registrable_domain(host)[0]
    except Exception:
        parts = host.split(".")
        return ".".join(parts[-2:]) if len(parts) >= 2 else host


def _host_of(address: str) -> str:
    try:
        return (urlparse("//" + address).hostname or address.split("@")[-1]).lower()
    except Exception:
        return ""


def _domain_of(address: str) -> str:
    host = _host_of(address)
    return _registrable(host) if host else ""


def _display_name(entry: dict) -> str:
    return (entry.get("name") or "").strip()


def _addr(entry: dict) -> str:
    return (entry.get("address") or "").strip().lower()


def _brand_tokens() -> list[str]:
    try:
        from discovery_module.brand_intel import BRANDS
        toks = []
        for b in BRANDS:
            for t in b.get("tokens", [b.get("name", "")]):
                if len(str(t)) >= 4:
                    toks.append(str(t).lower())
        return toks
    except Exception:
        return []


def _official_domains() -> dict[str, set]:
    try:
        from discovery_module.brand_intel import BRANDS
        return {b["name"]: {d.lower() for d in b.get("domains", [])} for b in BRANDS}
    except Exception:
        return {}


def _contains_token(text: str, tokens: list[str]) -> list[str]:
    low = text.lower()
    return [t for t in tokens if re.search(r"(?<![a-z0-9])" + re.escape(t) + r"(?![a-z0-9])", low)]


def _is_bulk(parsed: dict) -> bool:
    prec = (parsed.get("precedence") or "").lower()
    return prec in ("bulk", "list", "junk") or bool(parsed.get("list_unsubscribe"))


def analyze_headers(parsed: dict) -> dict[str, Any]:
    """Run header forensics over a ParsedEmail dict."""
    res = {
        "detector_id": "email_header_forensics",
        "detector_version": "1.0.0",
        "status": "completed",
        "reason": None,
        "signals": [],
        "metrics": {},
        "limitations": [
            "Header analysis is lexical/structural; display names and domains are "
            "attacker-controlled and prove intent only in combination.",
            "Received-chain IPs are not independently verified.",
        ],
    }

    def sig(sid, sev, detail, evidence=None):
        if len(res["signals"]) >= 25:
            return
        res["signals"].append({"id": sid, "severity": sev,
                               "detail": detail[:500], "evidence": evidence or {}})

    from_addrs = parsed.get("from_addresses") or []
    reply_addrs = parsed.get("reply_to") or []
    return_path = parsed.get("return_path") or ""
    subject = parsed.get("subject") or ""
    bulk = _is_bulk(parsed)

    from_domains = {_domain_of(a.get("address", "")) for a in from_addrs} - {""}
    reply_domains = {_domain_of(a.get("address", "")) for a in reply_addrs} - {""}
    rp_domain = _domain_of(return_path.replace("<", " ").replace(">", " ").split()[-1]) if return_path else ""

    metrics = {
        "from_count": len(from_addrs),
        "reply_to_count": len(reply_addrs),
        "has_return_path": bool(return_path),
        "bulk_or_list": bulk,
        "received_hops": parsed.get("received_count") or 0,
    }
    res["metrics"] = metrics

    if not from_addrs:
        sig("missing_from_header", "medium", "Message has no parseable From address.")
        return _finish(res)

    primary_from = from_addrs[0]
    from_addr = _addr(primary_from)
    from_domain = _domain_of(from_addr)
    from_display = _display_name(primary_from)

    # ── Reply-To mismatch ────────────────────────────────────────────────
    if reply_domains and from_domains and not (reply_domains & from_domains):
        sev = "low" if bulk else "high"
        sig("reply_to_domain_mismatch", sev,
            "Reply-To domain differs from From domain — replies may route to a different "
            "organisation than the apparent sender.",
            {"from_domain": sorted(from_domains), "reply_to_domains": sorted(reply_domains)})

    # ── Return-Path mismatch ─────────────────────────────────────────────
    if rp_domain and from_domain and rp_domain != from_domain:
        sev = "low" if bulk else "medium"
        sig("return_path_domain_mismatch", sev,
            "Return-Path (envelope sender) domain differs from the From domain.",
            {"return_path_domain": rp_domain, "from_domain": from_domain})

    # ── Display-name brand impersonation ─────────────────────────────────
    tokens = _brand_tokens()
    official = _official_domains()
    display_hits = _contains_token(from_display, tokens)
    if display_hits:
        # Is the From domain official for any matched brand?
        is_official = False
        for t in display_hits:
            for b in _brands_with_token(t):
                doms = [d.lower() for d in b.get("domains", [])]
                if from_domain in doms or any(
                        from_domain.endswith("." + d) for d in doms):
                    is_official = True
        if not is_official:
            sig("display_name_brand_impersonation", "high",
                f"Sender display name references brand token(s) {display_hits} but the "
                f"From domain '{from_domain}' is not an official domain for that brand.",
                {"display_name": from_display[:200], "from_domain": from_domain,
                 "brand_tokens": display_hits})

    # ── From-domain lookalike (reuse brand_intel) ────────────────────────
    try:
        from discovery_module.brand_intel import analyze_brand_impersonation
        bi = analyze_brand_impersonation(f"https://{from_domain}/") if from_domain else {"matches": []}
        for m in (bi.get("matches") or [])[:3]:
            conf = str(m.get("confidence") or "low").lower()
            sev = {"high": "high", "medium": "medium"}.get(conf, "low")
            sig("sender_domain_brand_impersonation", sev,
                f"Sender domain shows brand-impersonation indicators for '{m.get('brand')}'.",
                {"brand": m.get("brand"), "confidence": conf,
                 "indicators": m.get("indicators") or []})
    except Exception:
        pass

    # Subject brand spoofing cue
    subj_hits = _contains_token(subject, tokens)
    if subj_hits and from_domain:
        subj_official = any(
            from_domain == d.lower() or from_domain.endswith("." + d.lower())
            for doms in official.values() for d in doms)
        if not subj_official:
            sig("subject_brand_on_foreign_domain", "low",
                f"Subject references brand token(s) {subj_hits} sent from non-brand domain "
                f"'{from_domain}'. Informational — subjects are trivially spoofed.",
                {"brand_tokens": subj_hits, "from_domain": from_domain})

    # ── Date / Message-ID sanity ─────────────────────────────────────────
    if not parsed.get("date"):
        sig("missing_date_header", "low", "Message has no Date header.")
    if not parsed.get("message_id"):
        sig("missing_message_id", "low", "Message has no Message-ID header.")
    else:
        mid_domain = ""
        m = re.search(r"@([A-Za-z0-9.\-]+)>", parsed["message_id"] or "")
        if m:
            mid_domain = _registrable(m.group(1).lower())
        if mid_domain and from_domain and mid_domain != from_domain and not bulk:
            sig("message_id_domain_mismatch", "low",
                "Message-ID domain differs from From domain.",
                {"message_id_domain": mid_domain, "from_domain": from_domain})

    # ── Originating-client metadata ──────────────────────────────────────
    if parsed.get("x_mailer"):
        sig("x_mailer_present", "info",
            f"X-Mailer header present: {str(parsed['x_mailer'])[:120]}",
            {"x_mailer": str(parsed["x_mailer"])[:200]})
    if parsed.get("x_originating_ip"):
        sig("x_originating_ip", "info",
            "X-Originating-IP header present (client-supplied, unauthenticated).",
            {"x_originating_ip": str(parsed["x_originating_ip"])[:80]})
    if parsed.get("received_count", 0) >= 4:
        sig("long_received_chain", "info",
            f"{parsed['received_count']} Received hops — long chains are common in "
            "forwarded/phished mail but also in mailing lists.",
            {"received_hops": parsed["received_count"]})

    return _finish(res)


def _brands_with_token(token: str):
    try:
        from discovery_module.brand_intel import BRANDS
        return [b for b in BRANDS
                if token in [str(t).lower() for t in b.get("tokens", [b.get("name", "")])]]
    except Exception:
        return []


def _finish(res: dict) -> dict:
    order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    res["signals"].sort(key=lambda s: -order.get(s["severity"], 0))
    res["metrics"]["signal_count"] = len(res["signals"])
    return res
