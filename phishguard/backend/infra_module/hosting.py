"""Versioned hosting/cloud ASN classification (M48).

Maps ASNs to hosting-provider names for *feature* extraction only.
Shared hosting, CDN, cloud and free-DNS usage is NEVER treated as malicious
evidence by itself — per M48 rules these are context features, not verdicts.
"""

import json
import os
from typing import Any, Optional

_DIR = os.path.dirname(os.path.abspath(__file__))
_DATA_PATH = os.path.join(_DIR, "hosting_asns.json")

_DATA: Optional[dict] = None


def _load() -> dict:
    global _DATA
    if _DATA is None:
        try:
            with open(_DATA_PATH, encoding="utf-8") as f:
                _DATA = json.load(f)
        except Exception:
            _DATA = {"dataset_version": "unavailable",
                     "providers": {}, "free_dns_providers": {}}
    return _DATA


def dataset_version() -> str:
    return _load().get("dataset_version", "unknown")


def provider_for_asn(asn: Optional[int]) -> Optional[str]:
    """Return hosting/cloud provider name for an ASN, or None."""
    if asn is None:
        return None
    try:
        n = int(asn)
    except (TypeError, ValueError):
        return None
    for provider, asns in (_load().get("providers") or {}).items():
        if n in asns:
            return provider
    return None


def classify_asns(asns: list) -> dict[str, Any]:
    """Classify a list of ASNs → provider names + hosting features.

    Returns dict with provider names found and counts — always framed as
    ``feature`` evidence, never a verdict.
    """
    providers = []
    unknown = 0
    for a in asns or []:
        n = a.get("asn") if isinstance(a, dict) else a
        name = provider_for_asn(n)
        if name:
            providers.append(name)
        elif n is not None:
            unknown += 1
    return {
        "providers": sorted(set(providers)),
        "provider_count": len(set(providers)),
        "unknown_asn_count": unknown,
        "hosting_context": bool(providers),
        "note": ("Hosting/CDN/cloud classification is contextual evidence "
                 "only — shared infrastructure is not malicious."),
        "dataset_version": dataset_version(),
    }


def is_free_dns_asn(asn: Optional[int]) -> bool:
    if asn is None:
        return False
    try:
        n = int(asn)
    except (TypeError, ValueError):
        return False
    for asns in (_load().get("free_dns_providers") or {}).values():
        if n in asns:
            return True
    return False
