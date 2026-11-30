"""
Predictive Phishing Intelligence (Phase II Module 4).

Produces a forward-looking *prediction* of emerging phishing risk for a URL.
This is explicitly NOT confirmed threat intelligence:

* ``prediction`` — a heuristic estimate of near-term risk built from domain
  age, SSL, infrastructure reuse, campaign linkage, behavioural change,
  credential-guardian findings and lexical signals.
* ``confirmed_intelligence`` — facts already established by Phase I engines
  (threat-feed hits, domain score, redirect outcome).

The two blocks are always returned separately so consumers cannot confuse a
prediction with a confirmed detection.
"""

import ipaddress
import logging
import re
from typing import Any, Optional
from urllib.parse import urlparse

logger = logging.getLogger("phishguard.predictive")

MODEL_ID = "predictive-heuristic-v1"

_PUNYCODE_RE = re.compile(r"xn--", re.IGNORECASE)
_SUSPICIOUS_TLDS = {".zip", ".mov", ".top", ".xyz", ".club", ".live", ".quest", ".buzz"}


def _is_ip_host(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def _collect_features(ctx: dict[str, Any],
                      campaign_matches: Optional[list] = None,
                      behavior_diff: Optional[dict] = None) -> list[dict[str, Any]]:
    """Extract weighted predictive signals. Each factor: (id, weight, detail)."""
    factors: list[dict[str, Any]] = []
    metadata = ctx.get("metadata") or {}
    signals = set(ctx.get("domain_signals") or [])
    guardian = ctx.get("guardian") or {}
    ti = ctx.get("ti_details") or {}

    def add(fid, weight, detail):
        factors.append({"signal": fid, "weight": round(weight, 3), "detail": detail})

    # ── Domain age ────────────────────────────────────────────────────────
    age = metadata.get("age_days")
    if age is not None:
        if age < 30:
            add("very_new_domain", 0.22, f"Domain registered {age} days ago.")
        elif age < 180:
            add("recently_registered_domain", 0.10, f"Domain registered {age} days ago.")
    else:
        add("domain_age_unknown", 0.04, "Domain age could not be determined.")

    # ── TLS ───────────────────────────────────────────────────────────────
    if metadata.get("ssl_valid") is False:
        add("invalid_or_missing_ssl", 0.08, "No valid SSL certificate observed.")

    # ── Host structure ────────────────────────────────────────────────────
    hostname = (ctx.get("hostname") or "").lower()
    final_host = ""
    try:
        final_host = urlparse(ctx.get("final_url") or "").netloc.split(":")[0].lower()
    except Exception:
        pass
    for host in {hostname, final_host}:
        if not host:
            continue
        if _is_ip_host(host):
            add("ip_literal_host", 0.15, f"Host {host} is a raw IP address.")
        if _PUNYCODE_RE.search(host):
            add("punycode_host", 0.15, f"Host {host} uses punycode encoding.")
        try:
            tld = "." + host.rsplit(".", 1)[-1]
            if tld in _SUSPICIOUS_TLDS:
                add("high_abuse_tld", 0.06, f"Top-level domain {tld} has elevated abuse rates.")
        except Exception:
            pass

    # ── Redirect behaviour ────────────────────────────────────────────────
    ra = ctx.get("redirect_analysis") or {}
    if ra.get("suspicious_redirects"):
        add("suspicious_redirect_chain", 0.08, "Redirect chain flagged as suspicious by Phase I heuristics.")
    if ra.get("num_redirects", 0) and ra.get("num_redirects", 0) >= 3:
        add("long_redirect_chain", 0.05, f"{ra['num_redirects']} redirects observed.")

    # ── Credential Guardian ───────────────────────────────────────────────
    gr = guardian.get("overall_risk_score")
    if isinstance(gr, (int, float)) and gr > 0:
        add("credential_submission_risk", round(min(0.25, gr * 0.3), 3),
            f"Credential forms present with risk score {gr:.2f}.")
    if (guardian.get("credential_forms") or 0) > 0:
        add("credential_forms_present", 0.05, "Page collects credentials.")

    # ── Domain signals already computed by Phase I ────────────────────────
    for sig in signals:
        # Age signals are already scored directly above; do not double-count.
        mapping = {
            "no_valid_ssl": (0.04, "Domain intelligence reported no valid SSL."),
            "suspicious_redirect_chain": (0.05, "Domain intelligence reported a suspicious redirect chain."),
        }
        if sig in mapping:
            w, d = mapping[sig]
            add(f"domain_signal_{sig}", w, d)

    # ── Campaign linkage (from Module 2, if provided) ─────────────────────
    for match in (campaign_matches or [])[:5]:
        # Accept both the v1 comparison shape (confidence/matched_dimensions)
        # and the v2 record_observation shape (classification/dimension_groups).
        classification = match.get("classification") or match.get("confidence") or "low"
        weight = {"strong_candidate": 0.10, "high": 0.10,
                  "possible": 0.07, "medium": 0.07,
                  "weak": 0.04, "low": 0.04}.get(classification, 0.03)
        dims = (match.get("dimension_groups") or match.get("matched_dimensions")
                or ([str(match.get("dimensions_matched"))] if match.get("dimensions_matched") else []))
        add("campaign_linkage", weight,
            f"Possible campaign link to {match.get('domain')} "
            f"(score {match.get('score')}, {len(dims)} dimensions, {classification}).")

    # ── Behavioural change (from Module 3, if provided) ───────────────────
    diff = behavior_diff or {}
    sev = diff.get("severity")
    if sev == "critical":
        add("critical_behavior_change", 0.15, "Site behaviour changed critically since last observation.")
    elif sev == "high":
        add("high_behavior_change", 0.08, "Site behaviour changed materially since last observation.")
    elif sev == "medium":
        add("medium_behavior_change", 0.04, "Site behaviour changed since last observation.")

    # ── Infrastructure change (M31 — heuristic signal only) ───────────────
    infra_diff = ctx.get("infra_changes") or {}
    infra_sev = infra_diff.get("severity")
    if infra_sev in ("medium", "high"):
        n_changes = len(infra_diff.get("changes") or [])
        add("infrastructure_change", 0.08,
            f"Infrastructure changed since last observation "
            f"({n_changes} field(s), heuristic signal).")

    # ── Threat-intel corroboration (counted as prediction input, reported
    #    separately under confirmed_intelligence as well) ──────────────────
    ti_hits = int(ti.get("ti_hits") or 0)
    if ti_hits > 0:
        add("ti_corroboration", 0.10, f"{ti_hits} threat-feed hit(s) corroborate risk.")

    return factors


def _confidence(factors: list[dict[str, Any]], ctx: dict[str, Any]) -> str:
    """Evidence-completeness confidence label (not a calibrated probability)."""
    available = 0
    total = 0
    checks = [
        (ctx.get("metadata") or {}).get("age_days") is not None,
        bool((ctx.get("metadata") or {}).get("ssl_valid")),
        bool((ctx.get("metadata") or {}).get("resolved_ips")),
        ctx.get("guardian") is not None,
        ctx.get("domain_score") is not None,
        bool(ctx.get("ti_details")),
    ]
    total = len(checks)
    available = sum(1 for c in checks if c)
    ratio = available / total if total else 0
    if ratio >= 0.8:
        return "moderate"
    if ratio >= 0.5:
        return "preliminary"
    return "low"


def assess_emerging_risk(ctx: dict[str, Any],
                         campaign_matches: Optional[list] = None,
                         behavior_diff: Optional[dict] = None) -> dict[str, Any]:
    """Produce the predictive assessment for a scan context."""
    factors = _collect_features(ctx, campaign_matches, behavior_diff)
    raw = sum(f["weight"] for f in factors)
    score = round(min(raw, 1.0), 4)

    if score >= 0.55:
        level = "high"
    elif score >= 0.30:
        level = "moderate"
    else:
        level = "low"

    ti = ctx.get("ti_details") or {}
    confirmed = {
        "threat_intel_hits": int(ti.get("ti_hits") or 0),
        "threat_intel_sources": ti.get("ti_sources") or [],
        "domain_score": ctx.get("domain_score"),
        "domain_risk_signals": ctx.get("domain_signals") or [],
        "redirect_resolution": (ctx.get("redirect_analysis") or {}).get("resolution_state"),
    }

    return {
        "prediction": {
            "is_prediction": True,
            "not_confirmed_threat_intelligence": True,
            "model": MODEL_ID,
            "horizon": "emerging_risk",
            "risk_level": level,
            "score": score,
            "confidence": _confidence(factors, ctx),
            "factors": sorted(factors, key=lambda f: f["weight"], reverse=True),
        },
        "confirmed_intelligence": confirmed,
        "campaign_matches_considered": len(campaign_matches or []),
        "behavior_change_considered": bool(behavior_diff and behavior_diff.get("changed")),
    }
