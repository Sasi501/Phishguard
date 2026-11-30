"""M48 — Network threat-intelligence analysis layer.

Analyses an ``infra_module`` collection report plus stored observation
history into *findings* — heuristic evidence signals with provenance,
confidence and explicit limitations. NEVER labels a domain malicious for
using shared hosting, CDN, free DNS or a common CA (M48 rule).

Finding shape::

    {"id", "category", "severity", "confidence", "detail",
     "evidence": {...}, "provenance": {...}, "limitations": [...]}

Everything degrades honestly: missing DNS/TLS/history data produces
``unavailable``/``info`` states, never fabricated conclusions.
"""

import time
from datetime import datetime, timezone
from typing import Any, Optional

from . import hosting
from .provenance import CONFIRMED, PRESENT

ANALYZER_VERSION = "1.0.0"

# Thresholds (heuristic, documented).
FAST_FLUX_MIN_IPS = 4          # simultaneous A/AAAA answers
FAST_FLUX_CHURN_IPS = 6        # distinct IPs across recent history
IP_REUSE_MIN_DOMAINS = 4       # domains sharing one IP in our history
CERT_REUSE_MIN_DOMAINS = 3     # unrelated registrable domains, same cert
NEW_CERT_DAYS = 14             # certificate issued within N days
SHORT_CERT_DAYS = 45           # unusually short cert lifetime
LARGE_SAN_COUNT = 50
MAX_IPS_ANALYSED = 20

_SEV_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _finding(fid, category, severity, confidence, detail, evidence=None,
             limitations=None):
    return {
        "id": fid,
        "category": category,
        "severity": severity,
        "confidence": confidence,
        "detail": detail,
        "evidence": evidence or {},
        "provenance": {"analyzer": "infra_module.network_intel",
                       "version": ANALYZER_VERSION,
                       "observed_at": time.time()},
        "limitations": limitations or [],
        "heuristic": True,
    }


def _dns_vals(report: dict, key: str) -> list:
    f = ((report or {}).get("dns") or {}).get(key) or {}
    v = f.get("value")
    return sorted(v) if isinstance(v, list) else []


def _dns_state(report: dict, key: str) -> str:
    f = ((report or {}).get("dns") or {}).get(key) or {}
    return f.get("state") or "unavailable"


def _all_ips(report: dict) -> list[str]:
    return sorted(set(_dns_vals(report, "a") + _dns_vals(report, "aaaa")))


def _asn_numbers(report: dict) -> list[int]:
    out = []
    for a in (report or {}).get("asn") or []:
        v = (a or {}).get("value") or {}
        if isinstance(v, dict) and v.get("asn") is not None:
            try:
                out.append(int(v["asn"]))
            except (TypeError, ValueError):
                pass
    return sorted(set(out))


def _parse_cert_time(s: Optional[str]) -> Optional[datetime]:
    """Parse ssl.getpeercert() date strings ('Nov 30 00:00:00 2025 GMT')."""
    if not s:
        return None
    try:
        return datetime.strptime(str(s).strip(),
                                 "%b %d %H:%M:%S %Y %Z").replace(
                                     tzinfo=timezone.utc)
    except Exception:
        try:
            return datetime.strptime(str(s).strip().replace("GMT", ""),
                                     "%b %d %H:%M:%S %Y").replace(
                                         tzinfo=timezone.utc)
        except Exception:
            return None


def _spf_analysis(txt_values: list) -> dict:
    """Parse SPF records from TXT answers."""
    spf = []
    for t in txt_values or []:
        s = "".join(t) if isinstance(t, (list, tuple)) else str(t)
        if s.lower().startswith("v=spf1"):
            spf.append(s)
    if not spf:
        return {"spf_present": False}
    rec = spf[0]
    mechanisms = [m for m in rec.split() if m and not m.startswith("v=")]
    all_mech = [m for m in mechanisms if m.lstrip("+-~?") == "all"]
    return {
        "spf_present": True,
        "record_count": len(spf),
        "mechanisms": mechanisms[:20],
        "all_mechanism": all_mech[0] if all_mech else None,
        "has_ptr": any(m.lstrip("+-~?") == "ptr" for m in mechanisms),
        "include_count": sum(1 for m in mechanisms
                             if m.lstrip("+-~?").startswith("include:")),
        "redirect": any(m.lstrip("+-~?").startswith("redirect=")
                        for m in mechanisms),
    }


def _mx_analysis(mx_values: list) -> dict:
    hosts = []
    for m in mx_values or []:
        s = str(m).strip().rstrip(".")
        # MX rdata may look like "10 mail.example.com" or just hostname
        parts = s.split(None, 1)
        hosts.append(parts[-1].lower() if parts else s.lower())
    return {"mx_hosts": sorted(set(hosts)), "mx_count": len(set(hosts))}


# ─── individual detectors ──────────────────────────────────────────────────

def _det_nameservers(report, history, reg):
    out = []
    ns = _dns_vals(report, "ns")
    if _dns_state(report, "ns") in ("absent", "error", "unavailable"):
        out.append(_finding(
            "ns_data_unavailable", "nameserver", "info", "high",
            "Nameserver data unavailable — NS analysis skipped.",
            {"state": _dns_state(report, "ns")}))
        return out
    # Free-DNS providers are a *feature*, never malicious.
    free_hits = [n for n in ns
                 if any(k in n for k in
                        ("cloudflare", "google", "awsdns", "azure-dns",
                         "digitalocean", "he.net", "afraid"))]
    if free_hits:
        out.append(_finding(
            "ns_free_dns_provider", "nameserver", "info", "high",
            "Nameservers belong to a free/managed DNS provider — common on "
            "both legitimate and abusive domains; context only.",
            {"nameservers": free_hits}))
    # NS churn across history.
    prev_ns_sets = []
    for h in (history or [])[-10:]:
        sig = h.get("signature") or {}
        prev_ns_sets.append(set(sig.get("nameservers") or []))
    if len(prev_ns_sets) >= 2:
        changes = sum(1 for i in range(1, len(prev_ns_sets))
                      if prev_ns_sets[i] != prev_ns_sets[i - 1])
        if changes >= 2:
            out.append(_finding(
                "ns_churn", "nameserver", "low", "medium",
                f"Nameserver set changed {changes}x across recent "
                "observations — possible bulletproof-DNS or fast-flux "
                "behaviour (heuristic).",
                {"changes": changes, "observations": len(prev_ns_sets)}))
    if len(ns) == 0:
        out.append(_finding(
            "ns_absent", "nameserver", "low", "medium",
            "No NS records observed for the domain.",
            {"state": _dns_state(report, "ns")}))
    elif len(ns) > 6:
        out.append(_finding(
            "ns_unusually_many", "nameserver", "low", "low",
            f"{len(ns)} nameservers — unusual delegation breadth.",
            {"count": len(ns)}))
    return out


def _det_certificates(report, history, reg):
    out = []
    tls = report.get("tls") or {}
    state = tls.get("state")
    if state != CONFIRMED:
        out.append(_finding(
            "cert_data_unavailable", "certificate", "info", "high",
            f"TLS certificate data state='{state}' — cert analysis limited.",
            {"tls_state": state, "detail": tls.get("detail")}))
        return out

    fp = tls.get("certificate_fingerprint")
    issuer = tls.get("issuer")
    san_count = tls.get("san_count") or 0
    cn = tls.get("subject_cn") or ""
    nb = _parse_cert_time(tls.get("not_before"))
    na = _parse_cert_time(tls.get("not_after"))
    now = datetime.now(timezone.utc)
    age_days = (now - nb).days if nb else None
    lifetime = (na - nb).days if (nb and na) else None

    ev = {"fingerprint": (fp or "")[:16] + "…" if fp else None,
          "issuer": issuer, "san_count": san_count, "subject_cn": cn}

    if age_days is not None and age_days < 0:
        out.append(_finding("cert_not_yet_valid", "certificate", "medium",
                            "high", "Certificate notBefore is in the future.",
                            ev))
    elif age_days is not None and age_days <= NEW_CERT_DAYS:
        out.append(_finding(
            "cert_newly_issued", "certificate", "low", "medium",
            f"Certificate issued {age_days} day(s) ago — fresh infra is "
            "common for new phishing but also for new legit sites.",
            {**ev, "age_days": age_days}))
    if lifetime is not None and lifetime < SHORT_CERT_DAYS:
        out.append(_finding(
            "cert_short_lifetime", "certificate", "low", "low",
            f"Certificate lifetime {lifetime} days — shorter than typical "
            "public CA issuance.", {**ev, "lifetime_days": lifetime}))
    if lifetime is not None and lifetime > 398:
        out.append(_finding(
            "cert_excessive_lifetime", "certificate", "info", "medium",
            f"Certificate lifetime {lifetime} days exceeds public-CA "
            "norms (~398d max) — possible internal/self-managed CA.",
            {**ev, "lifetime_days": lifetime}))
    if san_count > LARGE_SAN_COUNT:
        out.append(_finding(
            "cert_large_san", "certificate", "info", "medium",
            f"Certificate covers {san_count}+ SANs — shared/multi-tenant "
            "certificate (CDN-style) orSAN-stuffing.",
            {**ev, "san_count": san_count}))
    if "*" in cn:
        out.append(_finding(
            "cert_wildcard", "certificate", "info", "low",
            "Wildcard certificate subject.", ev))
    # Self-signed heuristic: issuer==subject.
    if issuer and cn and issuer.lower() == cn.lower():
        out.append(_finding(
            "cert_self_signed_like", "certificate", "medium", "medium",
            "Issuer and subject are identical — possible self-signed cert.",
            ev))

    # Certificate reuse across domains (from our own history).
    if fp and history:
        other_domains = set()
        for h in history:
            hreg = (h.get("registrable_domain") or "").lower()
            if hreg == reg:
                continue
            hsig = h.get("signature") or {}
            if hsig.get("cert_fingerprint") == fp:
                other_domains.add(hreg)
        if len(other_domains) >= CERT_REUSE_MIN_DOMAINS:
            out.append(_finding(
                "cert_reused_across_domains", "certificate", "medium",
                "medium",
                f"Same certificate fingerprint observed on "
                f"{len(other_domains)}+ other domains in our history — "
                "possible shared phishing infrastructure (CDN certs are "
                "per-customer; verify before weighting).",
                {**ev, "other_domains": sorted(other_domains)[:20],
                 "count": len(other_domains)},
                ["Reuse in OUR observation history only — not a global "
                 "certificate-transparency lookup."]))
    return out


def _det_ips(report, history, reg):
    out = []
    ips = _all_ips(report)[:MAX_IPS_ANALYSED]
    if _dns_state(report, "a") in ("absent", "error", "unavailable") and \
       _dns_state(report, "aaaa") in ("absent", "error", "unavailable"):
        out.append(_finding(
            "ip_data_unavailable", "ip", "info", "high",
            "No IP resolution data — IP analysis skipped.",
            {"a_state": _dns_state(report, "a"),
             "aaaa_state": _dns_state(report, "aaaa")}))
        return out

    # Fast-flux: many simultaneous answers OR high churn in history.
    if len(ips) >= FAST_FLUX_MIN_IPS:
        out.append(_finding(
            "fast_flux_candidate", "ip", "medium", "low",
            f"{len(ips)} distinct IPs currently resolve for this domain — "
            "fast-flux-like round-robin pattern (CDNs also produce many "
            "answers; heuristic).",
            {"ip_count": len(ips), "ips": ips[:10]}))
    hist_ips = set()
    for h in (history or [])[-20:]:
        for x in ((h.get("signature") or {}).get("ips") or []):
            hist_ips.add(str(x))
    churn = len(hist_ips - set(ips))
    if len(hist_ips) >= FAST_FLUX_CHURN_IPS and churn >= 3:
        out.append(_finding(
            "ip_churn_fast_flux", "ip", "medium", "low",
            f"{len(hist_ips)} distinct IPs across recent observations with "
            f"{churn} no longer current — fast-flux-like IP rotation.",
            {"historical_ips": len(hist_ips), "churned": churn}))

    # IP reuse across domains (our history = weak passive-DNS proxy).
    if ips and history:
        ip_to_domains: dict[str, set] = {}
        for h in history:
            hreg = (h.get("registrable_domain") or "").lower()
            if hreg == reg:
                continue
            for x in ((h.get("signature") or {}).get("ips") or []):
                ip_to_domains.setdefault(str(x), set()).add(hreg)
        shared = {ip: sorted(ds)[:10] for ip, ds in ip_to_domains.items()
                  if ip in ips and len(ds) >= IP_REUSE_MIN_DOMAINS}
        if shared:
            out.append(_finding(
                "ip_shared_across_domains", "ip", "low", "medium",
                f"{len(shared)} IP(s) shared by 4+ unrelated domains in our "
                "history — shared hosting/VPS indicator (NOT malicious by "
                "itself).",
                {"shared_ips": {k: {"domains": v,
                                    "domain_count": len(v)}
                                for k, v in list(shared.items())[:10]}},
                ["Shared hosting is explicitly not evidence of "
                 "maliciousness."]))
    return out


def _det_asn(report):
    out = []
    asns = _asn_numbers(report)
    if not asns:
        states = [a.get("state") for a in (report.get("asn") or [])]
        out.append(_finding(
            "asn_data_unavailable", "asn", "info", "high",
            "ASN data unavailable — hosting classification skipped.",
            {"asn_states": states}))
        return out
    cls = hosting.classify_asns(
        [{"asn": n} for n in asns])
    if cls["providers"]:
        out.append(_finding(
            "hosting_provider_identified", "asn", "info", "high",
            f"IP(s) hosted on known provider(s): "
            f"{', '.join(cls['providers'])} — contextual feature only, "
            "shared/cloud hosting is not malicious evidence.",
            {"providers": cls["providers"],
             "asns": asns,
             "dataset_version": cls["dataset_version"]}))
    # Free-DNS ASN note on NS side is in _det_nameservers; here flag ASN
    # diversity (bulletproof-ish spread) as weak heuristic.
    if len(asns) >= 4:
        out.append(_finding(
            "asn_diversity_high", "asn", "low", "low",
            f"{len(asns)} distinct ASNs across resolved IPs — possible "
            "bulletproof-hosting spread (also normal for CDN-fronted sites).",
            {"asns": asns}))
    return out


def _det_mx_spf(report):
    out = []
    mx = _dns_vals(report, "mx")
    txt = _dns_vals(report, "txt")
    mx_info = _mx_analysis(mx)
    if _dns_state(report, "mx") == "absent":
        out.append(_finding(
            "mx_absent", "mx_spf", "info", "medium",
            "No MX records — domain accepts no mail (common for phishing "
            "infra; also common for brochure sites).",
            {"mx_state": _dns_state(report, "mx")}))
    elif mx_info["mx_count"]:
        # Free/ESP mail providers = feature only.
        esp = [h for h in mx_info["mx_hosts"] if any(
            k in h for k in ("google", "outlook", "protection", "mimecast",
                             "proofpoint", "pphosted", "messagelabs",
                             "secureserver", "registrar-servers"))]
        if esp:
            out.append(_finding(
                "mx_esp_provider", "mx_spf", "info", "medium",
                "MX points to a known mail provider/ESP — standard "
                "configuration, context only.",
                {"mx_hosts": mx_info["mx_hosts"][:10]}))
    spf = _spf_analysis(txt)
    if not spf.get("spf_present"):
        # Only noteworthy if MX exists (domain sends mail without SPF).
        if mx_info["mx_count"]:
            out.append(_finding(
                "spf_missing_with_mx", "mx_spf", "low", "medium",
                "Domain has MX but no SPF record — weak sender "
                "authentication posture.", {}))
    else:
        allm = spf.get("all_mechanism")
        if allm == "+all":
            out.append(_finding(
                "spf_permissive_all", "mx_spf", "medium", "high",
                "SPF ends in '+all' — any host may send as this domain.",
                {"spf": spf["mechanisms"][:10]}))
        elif allm in ("?all", "~all"):
            out.append(_finding(
                "spf_neutral_all", "mx_spf", "low", "medium",
                f"SPF all-mechanism is '{allm}' — weak enforcement.",
                {"all_mechanism": allm}))
        if spf.get("has_ptr"):
            out.append(_finding(
                "spf_ptr_mechanism", "mx_spf", "low", "high",
                "SPF uses 'ptr' mechanism — deprecated, unreliable.", {}))
        if spf.get("include_count", 0) > 8:
            out.append(_finding(
                "spf_many_includes", "mx_spf", "info", "low",
                f"SPF has {spf['include_count']} include: mechanisms — "
                "complex sender policy.",
                {"include_count": spf["include_count"]}))
    return out


def _det_timeline(history, reg):
    """Build a compact infrastructure relationship timeline from stored
    observations (oldest→newest)."""
    events = []
    obs = [h for h in (history or [])
           if (h.get("registrable_domain") or "").lower() == reg]
    obs.sort(key=lambda h: h.get("observed_at") or 0)
    if not obs:
        return {"events": [], "observation_count": 0,
                "first_seen": None, "last_seen": None}
    first = obs[0].get("observed_at")
    last = obs[-1].get("observed_at")
    events.append({"ts": first, "type": "first_observed",
                   "detail": "First infrastructure observation on record."})
    # Field-level first/last + change counts.
    fields = ("ips", "nameservers", "mx", "asns",
              "cert_fingerprint", "tls_issuer")
    prev_sig = None
    for h in obs:
        sig = h.get("signature") or {}
        if prev_sig is not None:
            for f in fields:
                a, b = prev_sig.get(f), sig.get(f)
                if a and b and a != b:
                    events.append({
                        "ts": h.get("observed_at"),
                        "type": f"{f}_changed",
                        "detail": f"{f} changed between observations.",
                        "heuristic": True})
        prev_sig = sig
    events.append({"ts": last, "type": "last_observed",
                   "detail": "Most recent observation on record."})
    return {"events": events, "observation_count": len(obs),
            "first_seen": first, "last_seen": last}


# ─── public API ─────────────────────────────────────────────────────────────

def analyze_network_intelligence(
    report: dict,
    history: Optional[list] = None,
    passive_dns: Optional[dict] = None,
    ti_details: Optional[dict] = None,
    campaign_matches: Optional[list] = None,
) -> dict[str, Any]:
    """Run all M48 network-intel detectors over a collection report.

    ``history``: prior ``infra_observations`` docs for this registrable
    domain (and ideally neighbours, for reuse detection).
    ``passive_dns``: optional pre-fetched passive_dns.query_passive_dns()
    result; fetched internally when None and a domain exists.
    """
    started = time.time()
    reg = (report or {}).get("registrable_domain") or \
        (report or {}).get("hostname") or ""
    findings: list[dict] = []
    limitations = [
        "All findings are heuristic evidence — infrastructure features "
        "(shared hosting, CDN, free DNS, common CA) are never malicious "
        "by themselves.",
        "Reuse/churn analysis uses OUR observation history only, not global "
        "passive-DNS or certificate-transparency data unless an external "
        "provider is configured.",
        "IP reputation requires an external provider; none is configured "
        "by default — reported as unavailable, not guessed.",
    ]

    findings += _det_nameservers(report, history, reg)
    findings += _det_certificates(report, history, reg)
    findings += _det_ips(report, history, reg)
    findings += _det_asn(report)
    findings += _det_mx_spf(report)

    # Passive DNS context.
    pdns = passive_dns
    if pdns is None and reg:
        try:
            from .passive_dns import query_passive_dns
            pdns = query_passive_dns(domain=reg)
        except Exception:
            pdns = None
    pdns_summary = {}
    if pdns:
        internal = (pdns.get("internal") or {}).get("value") or {}
        pdns_summary = {
            "internal_observations": internal.get("observations"),
            "first_seen": internal.get("first_seen"),
            "last_seen": internal.get("last_seen"),
            "distinct_ips": len(internal.get("distinct_ips") or []),
        }
        if internal.get("observations"):
            findings.append(_finding(
                "passive_dns_history", "passive_dns", "info", "high",
                f"Internal passive-DNS history: {internal['observations']} "
                "prior observation(s) for this domain.",
                pdns_summary))

    # Threat-feed correlation.
    ti_hits = int((ti_details or {}).get("ti_hits") or 0)
    if ti_hits:
        findings.append(_finding(
            "ti_feed_context", "correlation", "info", "high",
            f"Domain/URL has {ti_hits} threat-feed hit(s) — infrastructure "
            "features below should be read in that context.",
            {"ti_hits": ti_hits,
             "ti_sources": (ti_details or {}).get("ti_sources")}))

    # Campaign correlation (shared infra fingerprints).
    if campaign_matches:
        shared = []
        cur_ips = set(_all_ips(report))
        cur_asns = set(_asn_numbers(report))
        tls = report.get("tls") or {}
        cur_fp = tls.get("certificate_fingerprint")
        for c in campaign_matches[:10]:
            dna = c.get("dna") or c
            c_ips = set(dna.get("resolved_ips") or
                        dna.get("infrastructure_ips") or [])
            c_asns = set()
            for a in (dna.get("asn") or []):
                if isinstance(a, dict) and a.get("asn") is not None:
                    c_asns.add(int(a["asn"]))
                elif isinstance(a, int):
                    c_asns.add(a)
            overlap_ips = cur_ips & c_ips
            overlap_asns = cur_asns & c_asns
            same_cert = bool(cur_fp and
                             dna.get("certificate_fingerprint") == cur_fp)
            if overlap_ips or same_cert:
                shared.append({
                    "campaign_id": c.get("campaign_id") or c.get("_id"),
                    "shared_ips": sorted(overlap_ips)[:10],
                    "shared_asns": sorted(overlap_asns),
                    "same_cert": same_cert,
                })
        if shared:
            findings.append(_finding(
                "shared_infra_with_campaigns", "correlation", "medium",
                "medium",
                f"Infrastructure fingerprints overlap with "
                f"{len(shared)} known campaign(s) — possible campaign "
                "infrastructure reuse.",
                {"matches": shared}))

    timeline = _det_timeline(history, reg)

    # Sort by severity desc.
    findings.sort(key=lambda f: -_SEV_ORDER.get(f["severity"], 0))

    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    return {
        "analyzer": "infra_module.network_intel",
        "version": ANALYZER_VERSION,
        "generated_at": time.time(),
        "registrable_domain": reg,
        "findings": findings,
        "finding_counts": counts,
        "timeline": timeline,
        "passive_dns": pdns_summary,
        "hosting_dataset": hosting.dataset_version(),
        "provenance": {
            "inputs": {
                "report_status": (report or {}).get("status"),
                "history_observations": len(history or []),
                "ti_hits": ti_hits,
                "campaign_matches": len(campaign_matches or []),
            },
            "states": {
                "dns": {k: _dns_state(report, k)
                        for k in ("a", "aaaa", "mx", "ns", "txt")},
                "tls": (report.get("tls") or {}).get("state"),
            },
        },
        "limitations": limitations,
        "elapsed_ms": round((time.time() - started) * 1000, 2),
    }
