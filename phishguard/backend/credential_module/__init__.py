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

VERSION: 1.3.0 (Task 4: Credential Risk Engine)
"""

__version__ = "1.3.0"

from .html_parser import (
    parse_html_safely,
    extract_forms,
    validate_html_size,
    HTMLParseError,
    HTMLSizeLimitError
)

from .field_detector import (
    detect_field_purpose,
    analyze_form_fields,
    analyze_all_forms,
    CATEGORY_PASSWORD,
    CATEGORY_USERNAME,
    CATEGORY_EMAIL,
    CATEGORY_OTP,
    CATEGORY_PHONE,
    CATEGORY_RECOVERY,
    CATEGORY_HIDDEN_CREDENTIAL,
    CATEGORY_UNKNOWN,
    SENSITIVITY_HIGH,
    SENSITIVITY_MEDIUM,
    SENSITIVITY_LOW
)

from .url_analyzer import (
    extract_action_url,
    extract_submit_button_overrides,
    compare_origins,
    detect_suspicious_indicators,
    detect_brand_mismatch,
    analyze_form_destination,
    analyze_all_form_destinations
)

from .risk_engine import (
    CredentialRiskEngine,
    ENGINE_VERSION,
    RECOGNIZED_PROVIDERS
)

__all__ = [
    # HTML Parser
    'parse_html_safely',
    'extract_forms',
    'validate_html_size',
    'HTMLParseError',
    'HTMLSizeLimitError',
    # Field Detector
    'detect_field_purpose',
    'analyze_form_fields',
    'analyze_all_forms',
    'CATEGORY_PASSWORD',
    'CATEGORY_USERNAME',
    'CATEGORY_EMAIL',
    'CATEGORY_OTP',
    'CATEGORY_PHONE',
    'CATEGORY_RECOVERY',
    'CATEGORY_HIDDEN_CREDENTIAL',
    'CATEGORY_UNKNOWN',
    'SENSITIVITY_HIGH',
    'SENSITIVITY_MEDIUM',
    'SENSITIVITY_LOW',
    # URL Analyzer
    'extract_action_url',
    'extract_submit_button_overrides',
    'compare_origins',
    'detect_suspicious_indicators',
    'detect_brand_mismatch',
    'analyze_form_destination',
    'analyze_all_form_destinations',
    # Risk Engine
    'CredentialRiskEngine',
    'ENGINE_VERSION',
    'RECOGNIZED_PROVIDERS',
]
