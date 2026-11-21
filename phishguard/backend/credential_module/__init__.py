"""
PhishGuard Aegis — Credential Submission Guardian (Phase II Module 1)

Static HTML analysis module that detects credential phishing by analyzing
form structures, password fields, and submission destinations.

SECURITY CONSTRAINTS:
- Static HTML analysis only (no JavaScript execution)
- Never collects, logs, or stores password values
- Never submits forms or requests form action URLs
- All URLs validated against SSRF policies
- HTML size limits enforced (5 MB max)

LIMITATIONS:
- Cannot detect JavaScript-injected forms
- Cannot analyze dynamic form manipulation
- Cannot detect forms behind authentication
- Cannot verify form submission behavior
- Cannot detect obfuscated actions set via JavaScript

VERSION: 1.0.0
"""

__version__ = "1.0.0"

from .html_parser import (
    parse_html_safely,
    extract_forms,
    validate_html_size,
    HTMLParseError,
    HTMLSizeLimitError
)

__all__ = [
    'parse_html_safely',
    'extract_forms',
    'validate_html_size',
    'HTMLParseError',
    'HTMLSizeLimitError',
]
