"""
PhishGuard Aegis — AI-Powered Phishing Forensics (Phase II Module 5)

Structured incident evidence, signal correlation, and analyst-facing
investigation summaries assembled from all Phase II modules.
"""

from .service import generate_report, store_report

__all__ = ["generate_report", "store_report"]
