"""
PhishGuard — Brand Impersonation Intelligence (pure analysis, no network).

Detects domains that impersonate known brands via typosquatting, homoglyph
confusion, brand-keyword abuse and suspicious subdomain patterns.

Design rules
------------
* Keyword presence alone NEVER proves impersonation — a brand token inside an
  unrelated domain is a *signal*, weighted by how the token is used.
* Official brand domains are protective evidence, not suspicious.
* Every match reports indicators, supporting evidence and contradictory
  evidence so downstream explainability can show uncertainty.
* Unicode/punycode is normalised before comparison so Cyrillic/Greek lookalike
  domains are evaluated on their decoded form.
"""

from urllib.parse import urlparse

import tldextract

# ─── Maintainable brand dataset ──────────────────────────────────────────────
# Each entry: canonical brand name, official registrable domains (protective
# evidence — a match on these is skipped entirely), and label tokens used for
# similarity checks.
BRANDS: list[dict] = [
    {"name": "paypal", "domains": ["paypal.com"], "tokens": ["paypal"]},
    {"name": "microsoft", "domains": ["microsoft.com", "live.com", "outlook.com", "office.com", "office365.com", "msn.com"], "tokens": ["microsoft", "outlook", "office365"]},
    {"name": "google", "domains": ["google.com", "gmail.com", "youtube.com", "googlemail.com"], "tokens": ["google", "gmail", "youtube"]},
    {"name": "apple", "domains": ["apple.com", "icloud.com"], "tokens": ["apple", "icloud"]},
    {"name": "amazon", "domains": ["amazon.com", "amazon.co.uk", "amazon.de", "amazon.in"], "tokens": ["amazon", "aws", "prime"]},
    {"name": "netflix", "domains": ["netflix.com"], "tokens": ["netflix"]},
    {"name": "meta", "domains": ["facebook.com", "meta.com", "instagram.com"], "tokens": ["facebook", "instagram", "meta"]},
    {"name": "whatsapp", "domains": ["whatsapp.com"], "tokens": ["whatsapp"]},
    {"name": "binance", "domains": ["binance.com"], "tokens": ["binance"]},
    {"name": "coinbase", "domains": ["coinbase.com"], "tokens": ["coinbase"]},
    {"name": "chase", "domains": ["chase.com"], "tokens": ["chase"]},
    {"name": "wellsfargo", "domains": ["wellsfargo.com"], "tokens": ["wellsfargo"]},
    {"name": "bankofamerica", "domains": ["bankofamerica.com"], "tokens": ["bankofamerica"]},
    {"name": "dhl", "domains": ["dhl.com"], "tokens": ["dhl"]},
    {"name": "fedex", "domains": ["fedex.com"], "tokens": ["fedex"]},
    {"name": "usps", "domains": ["usps.com"], "tokens": ["usps"]},
    {"name": "dropbox", "domains": ["dropbox.com"], "tokens": ["dropbox"]},
    {"name": "adobe", "domains": ["adobe.com"], "tokens": ["adobe"]},
    {"name": "spotify", "domains": ["spotify.com"], "tokens": ["spotify"]},
    {"name": "roblox", "domains": ["roblox.com"], "tokens": ["roblox"]},
    {"name": "telegram", "domains": ["telegram.org", "t.me"], "tokens": ["telegram"]},
]

# Confusable-character folding: visually similar characters map to a canonical
# ASCII base so homoglyph domains collapse onto their brand token.
# Keys are written as explicit escapes so the table survives any encoding.
_EXTRA_CONFUSABLES = {
    # Cyrillic homoglyphs (escapes: encoding-safe)
    "а": "a", "е": "e", "о": "o", "р": "p",
    "с": "c", "х": "x", "у": "y", "і": "i",
    "ј": "j", "ѕ": "s", "һ": "h", "к": "k",
    "м": "m", "н": "n", "т": "t", "в": "b",
    "д": "d", "є": "u", "ӏ": "w",
    # Greek homoglyphs
    "α": "a", "ε": "e", "η": "n", "ι": "i",
    "κ": "k", "ν": "v", "ο": "o", "ρ": "p",
    "τ": "t", "υ": "u", "χ": "x",
}
_CONFUSABLE_PAIRS = {
    # ASCII leetspeak
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t",
    "8": "b", "9": "g", "@": "a", "$": "s", "!": "i", "|": "l",
    "+": "t",
    **_EXTRA_CONFUSABLES,
}
_CONFUSABLES = str.maketrans(_CONFUSABLE_PAIRS)

# Subdomain labels phishers abuse to fake a brand/credential context.
_SUSPICIOUS_SUBDOMAIN_TOKENS = {
    "login", "secure", "security", "verify", "verification", "account",
    "update", "billing", "support", "confirm", "signin", "auth",
    "wallet", "recover", "unlock",
}

_RISKY_TLDS = {"xyz", "top", "click", "link", "live", "online", "site", "icu", "cam", "rest"}


def _host_of(url_or_host: str) -> str:
    s = (url_or_host or "").strip()
    if "://" in s:
        try:
            s = urlparse(s).hostname or s
        except Exception:
            pass
    return (s or "").lower().split(":")[0]


def _registrable(host: str) -> str:
    try:
        ext = tldextract.extract(host)
        if ext.domain and ext.suffix:
            return f"{ext.domain}.{ext.suffix}"
    except Exception:
        pass
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def _decode_idn(label: str) -> str:
    """Decode punycode (xn--) labels to unicode; return original on failure."""
    if label.lower().startswith("xn--"):
        try:
            return label.encode("ascii").decode("idna")
        except Exception:
            return label
    return label


def _fold(label: str) -> str:
    """Lowercase + strip hyphens + fold confusables for comparison."""
    return _decode_idn(label).lower().replace("-", "").translate(_CONFUSABLES)


def _edit_distance(a: str, b: str, max_d: int = 2) -> int:
    """Bounded Levenshtein distance; returns max_d+1 when beyond bound."""
    if abs(len(a) - len(b)) > max_d:
        return max_d + 1
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        row_min = i
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            v = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            cur.append(v)
            row_min = min(row_min, v)
        if row_min > max_d:
            return max_d + 1
        prev = cur
    return prev[-1]


def _labels(host: str) -> list[str]:
    return [l for l in host.split(".") if l]


def _is_official(host: str, reg: str, official: set[str]) -> bool:
    """True when host is an official brand domain or a subdomain of one."""
    if reg in official:
        return True
    return any(host == d or host.endswith("." + d) for d in official)


def analyze_brand_impersonation(url_or_host: str) -> dict:
    """
    Analyse *url_or_host* for brand-impersonation signals.

    Returns::

        {
          "hostname": str,
          "registrable_domain": str,
          "matches": [ {brand, confidence, indicators, evidence,
                        contradictory_evidence, risk_contribution} ],
          "summary": str,
        }

    ``matches`` is empty for unrelated domains. Confidence is a qualitative
    band ("low"/"medium"/"high") — never a claim of ownership.
    """
    host = _host_of(url_or_host)
    if not host:
        return {"hostname": "", "registrable_domain": "", "matches": [], "summary": "No hostname."}

    reg = _registrable(host)
    host_labels = _labels(host)
    tld = host_labels[-1] if host_labels else ""
    # Core label = registrable domain's leftmost label (e.g. "paypal" of
    # paypal.com, or "secure-login" of secure-login.xyz).
    reg_labels = _labels(reg)
    reg_core = reg_labels[0] if reg_labels else ""
    folded_core = _fold(reg_core)
    folded_labels = [_fold(l) for l in host_labels]

    matches: list[dict] = []

    for brand in BRANDS:
        official = {d.lower() for d in brand["domains"]}
        if _is_official(host, reg, official):
            continue  # official domains are protective, never impersonation

        tokens = [t.lower() for t in brand.get("tokens", [brand["name"]])]
        indicators: list[str] = []
        evidence: list[str] = []
        contradictory: list[str] = []
        weight = 0.0

        # ── Signal 1: brand token as subdomain label on a foreign domain ──
        # e.g. paypal.evil-example.com — strong impersonation pattern.
        sub_labels = host_labels[:-2] if len(host_labels) > 2 else []
        folded_subs = folded_labels[:-2] if len(folded_labels) > 2 else []
        for lbl, folded in zip(sub_labels, folded_subs):
            for tok in tokens:
                ft = _fold(tok)
                if folded == ft or (len(ft) >= 4 and ft in folded):
                    indicators.append("brand_token_in_subdomain")
                    evidence.append(
                        f"subdomain label '{lbl}' matches brand token '{tok}' "
                        f"on non-brand domain '{reg}'"
                    )
                    weight += 0.45
                    break
            else:
                continue
            break  # one subdomain hit per brand is enough

        # ── Signal 2: homoglyph / typosquat / embedded token on core ─────
        for tok in tokens:
            ft = _fold(tok)
            if not ft:
                continue
            # homoglyph: raw core differs but folds exactly onto the token
            if folded_core == ft and reg_core.lower().replace("-", "") != tok:
                indicators.append("homoglyph_confusable")
                evidence.append(
                    f"registrable label '{reg_core}' folds to brand token '{tok}' "
                    f"via confusable-character mapping"
                )
                weight += 0.5
            # typosquat: edit distance 1–2 on sufficiently long tokens
            elif len(ft) >= 4:
                d = _edit_distance(folded_core, ft, max_d=2)
                if 1 <= d <= 2 and abs(len(folded_core) - len(ft)) <= 2:
                    indicators.append("typosquat_edit_distance")
                    evidence.append(
                        f"registrable label '{reg_core}' is edit-distance {d} "
                        f"from brand token '{tok}'"
                    )
                    weight += 0.35 if d == 1 else 0.25
            # brand token embedded inside an unrelated label
            if ft in folded_core and folded_core != ft and "homoglyph_confusable" not in indicators:
                indicators.append("brand_keyword_embedded")
                evidence.append(
                    f"brand token '{tok}' embedded in registrable label '{reg_core}'"
                )
                weight += 0.2

        # ── Signal 3: risky TLD amplifies existing brand proximity ────────
        if weight > 0 and tld in _RISKY_TLDS:
            indicators.append("risky_tld")
            evidence.append(f"top-level domain '.{tld}' is commonly abused")
            weight += 0.1

        # ── Signal 4: credential-style subdomain keyword — only amplifies
        #    an existing brand-proximity match; alone it is not brand evidence.
        if weight > 0 and any(
            tok in lbl for lbl in sub_labels for tok in _SUSPICIOUS_SUBDOMAIN_TOKENS
        ):
            indicators.append("suspicious_subdomain_keyword")
            evidence.append("subdomain uses credential/login-style keywords")
            weight += 0.1

        if not indicators:
            continue

        # Contradictory evidence dampens confidence — never hidden.
        if reg_core.replace("-", "").isdigit():
            contradictory.append("numeric registrable label weakens brand signal")
        if len(reg_core) <= 3:
            contradictory.append("very short label — similarity evidence is weak")
        if not sub_labels and tld not in _RISKY_TLDS and weight < 0.5:
            contradictory.append("no structural brand context (subdomain/TLD)")

        confidence = "high" if weight >= 0.6 else ("medium" if weight >= 0.35 else "low")
        matches.append({
            "brand": brand["name"],
            "confidence": confidence,
            "indicators": sorted(set(indicators)),
            "evidence": evidence,
            "contradictory_evidence": contradictory,
            "risk_contribution": round(min(weight, 1.0), 3),
        })

    matches.sort(key=lambda m: -m["risk_contribution"])
    if not matches:
        summary = f"No brand-impersonation signals for '{host}'."
    else:
        top = matches[0]
        summary = (
            f"{len(matches)} brand(s) implicated; strongest: {top['brand']} "
            f"({top['confidence']} confidence, contribution "
            f"{top['risk_contribution']}). Keyword similarity is a signal, "
            f"not proof of impersonation."
        )
    return {
        "hostname": host,
        "registrable_domain": reg,
        "matches": matches,
        "summary": summary,
    }
