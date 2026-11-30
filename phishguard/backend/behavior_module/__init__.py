"""
PhishGuard Aegis — Website Behaviour Change Detection (Phase II Module 3)

Detects meaningful changes in previously observed websites: new credential
forms, changed submission destinations, content changes, new domain signals,
TI hits and Guardian risk movement. Snapshots store structural signatures
only — never raw HTML or field values.
"""

from .snapshot import build_snapshot
from .service import diff_snapshots, record_snapshot, get_history

__all__ = ["build_snapshot", "diff_snapshots", "record_snapshot", "get_history"]
