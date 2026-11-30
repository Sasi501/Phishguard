"""
PhishGuard Aegis — Campaign DNA Fingerprinting (Phase II Module 2)

Identifies relationships between phishing websites using infrastructure,
URL, domain, brand, page-structure and threat-intelligence evidence.
Matching is conservative and explainable: results are classified as
``strong_candidate`` / ``possible`` / ``weak`` / ``insufficient`` and are
association evidence, never attacker attribution. URL similarity alone is
insufficient.
"""

from .dna import build_dna
from .service import (
    compare_fingerprints,
    compare_dna,
    record_observation,
    find_similar,
    get_campaign,
    list_campaigns,
    LINKABLE,
)

__all__ = [
    "build_dna",
    "compare_fingerprints",
    "compare_dna",
    "record_observation",
    "find_similar",
    "get_campaign",
    "list_campaigns",
    "LINKABLE",
]
