"""
PhishGuard — Unknown Threat Discovery.

Assesses whether a URL/domain is suspicious *even when absent from known
threat feeds*, by fusing weak signals into an evidence-based verdict.

Verdicts
--------
* ``confirmed_phishing`` — only when existing authoritative evidence already
  exists (exact TI feed hit or the Phase I domain engine already scored the
  destination as phishing). Discovery NEVER upgrades a weak heuristic to
  "confirmed".
* ``suspicious`` — two or more *independent* signal categories agree.
* ``unknown`` — insufficient data or weak/conflicting signals. Uncertainty is
  preserved deliberately; missing WHOIS/DNS data is a data gap, not guilt.

Every verdict lists supporting evidence, contradictory evidence and the data
gaps that limit confidence.
"""

from discovery_module.brand_intel import analyze_brand_impersonation

# Independent signal categories — suspicion requires ≥2 of these.
CATEGORIES = {"infrastructure", "redirects", "credentials", "brand", "threat_intel"}


def _num(v):
    return v if isinstance(v, (int, float)) else None


def assess_discovery(context: dict) -> dict:
    """
    Assess a scan context for unknown-threat indicators.

    ``context`` mirrors the Phase II scan-context shape (see
    ``phase2_context.build_scan_context``) but only the fields below are
    required — the function is pure and safe to unit test with fixtures::

        {
          "final_url"/"url": str,
          "metadata": {age_days, ssl_valid, resolved_ips, mx_records, rdns},
          "domain_score": float|None, "domain_risk_level": str|None,
          "domain_signals": [str],
          "redirect_analysis": {num_redirects, suspicious_redirects,
                                resolution_state},
          "guardian": {credential_forms: int, ...} | None,
          "ti_details": {ti_hits, is_exact_url_match, ...} | None,
        }
    """
    signals: list[dict] = []
    categories_hit: set[str] = set()

    def add(category, signal, weight, detail, supporting=True):
        signals.append({
            "category": category,
            "signal": signal,
            "weight": weight,
            "detail": detail,
            "direction": "supporting" if supporting else "contradictory",
        })
        if supporting:
            categories_hit.add(category)

    metadata = context.get("metadata") or {}
    redirect = context.get("redirect_analysis") or {}
    guardian = context.get("guardian") or {}
    ti = context.get("ti_details") or {}
    domain_signals = context.get("domain_signals") or []

    # ── Infrastructure signals ────────────────────────────────────────────
    age = _num(metadata.get("age_days"))
    if age is not None:
        if age < 30:
            add("infrastructure", "domain_very_new", 0.35,
                f"Domain registered {age} days ago")
        elif age < 180:
            add("infrastructure", "domain_new", 0.15,
                f"Domain registered {age} days ago")
    else:
        # Missing WHOIS is a data gap — recorded, never scored as guilt.
        add("infrastructure", "domain_age_unknown", 0.0,
            "WHOIS/registration data unavailable", supporting=False)

    if metadata.get("ssl_valid") is False:
        add("infrastructure", "no_valid_ssl", 0.15,
            "No valid TLS certificate on port 443")
    ips = metadata.get("resolved_ips") or []
    if metadata.get("resolved_ips") is not None and not ips:
        add("infrastructure", "no_dns_resolution", 0.2,
            "Hostname does not resolve to any IP address")

    # ── Redirect signals ──────────────────────────────────────────────────
    n_redir = _num(redirect.get("num_redirects")) or 0
    if redirect.get("suspicious_redirects"):
        add("redirects", "suspicious_redirect_chain", 0.3,
            "Redirect chain flagged suspicious by the unwrapper")
    if n_redir >= 3:
        add("redirects", "long_redirect_chain", 0.15,
            f"{n_redir} redirects before final destination")
    if redirect.get("resolution_state") == "blocked":
        add("redirects", "destination_blocked", 0.4,
            "Final destination blocked by URL safety validation")

    # ── Credential-submission signals (Credential Guardian) ───────────────
    forms = _num(guardian.get("credential_forms"))
    if forms and forms > 0:
        add("credentials", "credential_form_present", 0.3,
            f"Page contains {int(forms)} credential-entry form(s)")
    if guardian.get("overall_risk_score") is not None:
        ors = float(guardian["overall_risk_score"])
        if ors >= 0.6:
            add("credentials", "guardian_high_risk", 0.25,
                f"Credential Guardian overall risk {ors:.2f}")

    # ── Brand impersonation signals ───────────────────────────────────────
    host = context.get("hostname") or ""
    brand = analyze_brand_impersonation(context.get("final_url") or context.get("url") or host)
    top_brand = None
    for m in brand.get("matches", []):
        w = float(m.get("risk_contribution") or 0)
        if w <= 0:
            continue
        add("brand", f"brand_{m['brand']}_{'_'.join(m['indicators'][:2])}",
            min(w, 0.4),
            f"Possible {m['brand']} impersonation ({m['confidence']} confidence): "
            + "; ".join(m["evidence"][:2]))
        if top_brand is None or w > top_brand["risk_contribution"]:
            top_brand = m

    # ── Threat-intelligence signals ───────────────────────────────────────
    ti_hits = _num(ti.get("ti_hits")) or 0
    if ti_hits > 0:
        exact = bool(ti.get("is_exact_url_match"))
        add("threat_intel", "ti_exact_match" if exact else "ti_domain_match",
            0.5 if exact else 0.3,
            f"{ti_hits} threat-feed hit(s){' (exact URL)' if exact else ' (domain-level)'}")

    # ── Contradictory evidence ─────────────────────────────────────────────
    domain_level = (context.get("domain_risk_level") or "").lower()
    if domain_level in ("safe", "low"):
        add("infrastructure", "existing_engines_low_risk", 0.0,
            f"Existing domain engine rates destination '{domain_level}'",
            supporting=False)
    if age is not None and age > 730:
        add("infrastructure", "domain_established", 0.0,
            f"Domain is {age} days old — well-established", supporting=False)
    if not ips and not metadata.get("ssl_valid"):
        pass  # already captured as data gaps above

    # ── Verdict ───────────────────────────────────────────────────────────
    score = round(min(sum(s["weight"] for s in signals if s["direction"] == "supporting"), 1.0), 3)
    n_supporting_categories = len(categories_hit)

    exact_ti = ti_hits > 0 and bool(ti.get("is_exact_url_match"))
    engine_phishing = domain_level in ("phishing", "high") or (
        context.get("domain_score") is not None
        and float(context["domain_score"]) >= 0.7
    )

    if exact_ti or engine_phishing:
        verdict = "confirmed_phishing"
        confidence = "high" if exact_ti else "medium"
    elif score >= 0.35 and n_supporting_categories >= 2:
        verdict = "suspicious"
        confidence = "medium" if score >= 0.55 else "low"
    else:
        verdict = "unknown"
        confidence = "low"

    data_gaps = [s["detail"] for s in signals
                 if s["direction"] == "contradictory" and s["weight"] == 0.0]

    return {
        "verdict": verdict,
        "confidence": confidence,
        "score": score,
        "supporting_categories": sorted(categories_hit),
        "signals": signals,
        "brand_intelligence": brand,
        "explanation": _explain(verdict, score, signals, top_brand, data_gaps),
        "data_gaps": data_gaps,
        "note": (
            "Discovery verdict is evidence fusion, not a confirmed threat "
            "classification. 'confirmed_phishing' requires authoritative "
            "evidence from threat feeds or the existing domain engine."
        ),
    }


def _explain(verdict, score, signals, top_brand, gaps) -> str:
    supporting = [s for s in signals if s["direction"] == "supporting" and s["weight"] > 0]
    if verdict == "confirmed_phishing":
        return ("Authoritative evidence already associates this destination "
                "with phishing (threat feed or domain engine).")
    if verdict == "suspicious":
        cats = sorted({s["category"] for s in supporting})
        base = (f"Suspicious: {len(cats)} independent signal categories agree "
                f"({', '.join(cats)}), combined score {score}.")
        if top_brand:
            base += f" Strongest brand signal: {top_brand['brand']}."
        if gaps:
            base += " Data gaps limit confidence."
        return base
    if not supporting:
        return "No meaningful suspicious signals; destination is unknown to threat feeds."
    return (f"Weak or single-category signals only (score {score}); "
            f"verdict remains 'unknown' rather than inflating to suspicious.")
