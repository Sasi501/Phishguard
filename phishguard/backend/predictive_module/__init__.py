"""
PhishGuard Aegis — Predictive Phishing Intelligence (Phase II Module 4)

Forward-looking emerging-risk estimation, clearly separated from confirmed
threat intelligence. Heuristic model ``predictive-heuristic-v1``.
"""

from .service import assess_emerging_risk, MODEL_ID

__all__ = ["assess_emerging_risk", "MODEL_ID"]
