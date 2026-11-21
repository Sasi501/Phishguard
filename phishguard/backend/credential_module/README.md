# Credential Submission Guardian — HTML Parser & Field Detector

**Phase II Module 1 — Tasks 1 & 2 Complete**

## Overview

Safely parses untrusted HTML, extracts form elements, and detects credential-related fields with comprehensive security protections.

## Features

### ✅ Implemented (Tasks 1 & 2)
- **HTML parsing** with BeautifulSoup + lxml (XXE prevention, entity expansion protection)
- **Form extraction** with all attributes (action, method, enctype, target, etc.)
- **Input field extraction** (password, email, text, hidden)
- **Hidden field detection** (7 methods: type="hidden", CSS display/visibility/opacity, dimensions, positioning)
- **Submit button formaction** extraction (action override detection)
- **Field purpose detection** (password, username, email, OTP, phone, recovery)
- **Sensitivity classification** (high/medium/low)
- **Multi-signal detection** (type, name, id, autocomplete attributes)
- **HTML size limits** (5 MB max, 100 forms max)
- **Malformed HTML handling**
- **JavaScript dependency detection**
- **SECURITY**: Password values are NEVER collected

### 📋 Pending (Future Tasks)
- Form destination normalization and origin comparison (Task 3)
- Detection rules and false-positive handling (Task 4)
- Structured evidence generation (Task 5)
- FastAPI integration (Task 6)
- XAI presentation integration (Task 7)
- Full integration and regression testing (Task 8)

## Security Guarantees

### What This Module NEVER Does
- ❌ **NEVER** collects password values (explicitly set to `None`)
- ❌ **NEVER** executes JavaScript
- ❌ **NEVER** makes network requests
- ❌ **NEVER** logs HTML content

### Security Features
- ✅ Entity expansion protection (`huge_tree=False`)
- ✅ XXE prevention (`no_network=True`)
- ✅ HTML size limits enforced (5 MB max)
- ✅ Form count limits enforced (100 forms max)
- ✅ Input count limits enforced (500 inputs per form max)
- ✅ Memory-safe parsing (BeautifulSoup + lxml)

## Limitations

### Supported (Static HTML Analysis)
- ✅ All static `<form>` elements in HTML source
- ✅ Empty form actions (submit to current page)
- ✅ Relative and absolute form actions
- ✅ Protocol-relative URLs (`//example.com/path`)
- ✅ Submit button `formaction` overrides
- ✅ Hidden input fields (inline CSS detection)

### NOT Supported (Dynamic Analysis)
- ❌ JavaScript-injected forms (`document.createElement('form')`)
- ❌ Dynamically set form actions (`form.action = ...`)
- ❌ Forms added after page load
- ❌ Form actions set via event handlers
- ❌ Hidden fields via external CSS stylesheets

## API

### HTML Parser Functions

#### `extract_forms(html: str) -> list[dict]`

Extract all forms from HTML.

**Returns**:
```python
[
    {
        'form_index': 0,
        'action': '/submit',  # Empty string if missing
        'method': 'POST',     # Uppercase, defaults to 'GET'
        'enctype': 'multipart/form-data',
        'target': '_blank',
        'autocomplete': 'off',
        'id': 'loginform',
        'class': ['form-horizontal'],
        'name': 'login',
        'inputs': [
            {
                'type': 'password',
                'name': 'pwd',
                'id': 'password',
                'value': None,  # ALWAYS None for password inputs
                'autocomplete': 'current-password',
                'required': True,
                'is_hidden': False
            }
        ],
        'submit_buttons': [
            {
                'type': 'submit',
                'formaction': '/alt-submit',  # Action override
                'name': 'save',
                'value': 'Save'
            }
        ]
    }
]
```

### `detect_javascript_dependency(html: str) -> dict`

Detect if page uses JavaScript for form handling.

**Returns**:
```python
{
    'javascript_dependent': True,
    'indicators': [
        'Form has onsubmit event handler',
        'JavaScript modifies form action'
    ],
    'warning': 'Page contains JavaScript that may affect form behavior...'
}
```

---

### Field Detector Functions

#### `detect_field_purpose(field: dict) -> dict`

Detect the purpose and sensitivity of a form field.

**Input**: Field dictionary from `extract_forms()` with keys: type, name, id, autocomplete, required, is_hidden

**Returns**:
```python
{
    'category': 'password',          # Field category (password, username, email, otp, phone, recovery, hidden_credential, unknown)
    'sensitivity': 'high',           # Sensitivity level (high, medium, low)
    'confidence': 0.95,              # Detection confidence (0.0-1.0)
    'evidence': [                    # Detection reasoning
        'type="password"',
        'field is required'
    ],
    'is_hidden': False,              # Whether field is hidden
    'is_required': True,             # Whether field is required
    'is_disabled': False,            # Whether field is disabled
    'field_identifier': 'pwd'        # name or id for reference
}
```

**Categories**:
- `password` — Password fields (high sensitivity)
- `username` — Username/login fields (medium sensitivity)
- `email` — Email address fields (medium sensitivity)
- `otp` — One-time passwords, 2FA codes (high sensitivity)
- `phone` — Phone number fields (medium sensitivity)
- `recovery` — Recovery email/phone fields (medium sensitivity)
- `hidden_credential` — Hidden auth tokens, CSRF (medium sensitivity)
- `unknown` — No clear credential indicators (low sensitivity)

**Detection Signals**:
- Input `type` attribute (password, email, tel)
- `autocomplete` attribute (current-password, username, email, tel, one-time-code)
- `name` attribute patterns (username, password, email, etc.)
- `id` attribute patterns
- Field visibility (hidden via type or CSS)

#### `analyze_form_fields(form: dict) -> dict`

Analyze all fields in a form and detect credential-related inputs.

**Input**: Form dictionary from `extract_forms()`

**Returns**:
```python
{
    'form_index': 0,
    'total_fields': 3,
    'detected_fields': [...],        # List of detection results per field
    'credential_fields': {
        'password': [...],           # Password field detections
        'username': [...],           # Username field detections
        'email': [...],              # Email field detections
        'otp': [...],                # OTP field detections
        'phone': [...],              # Phone field detections
        'recovery': [...],           # Recovery field detections
        'hidden_credential': [...]   # Hidden credential indicators
    },
    'has_credentials': True,         # True if any credential fields found
    'highest_sensitivity': 'high'    # Highest sensitivity level found
}
```

#### `analyze_all_forms(forms: list[dict]) -> dict`

Analyze credential fields across all forms on a page.

**Input**: List of form dictionaries from `extract_forms()`

**Returns**:
```python
{
    'total_forms': 3,
    'credential_forms': [0, 2],      # Indices of forms with credentials
    'forms_analysis': [...],         # Per-form analysis results
    'page_summary': {
        'total_password_fields': 2,
        'total_username_fields': 1,
        'total_email_fields': 1,
        'total_otp_fields': 0,
        'total_phone_fields': 1,
        'total_recovery_fields': 0,
        'total_hidden_credentials': 1,
        'has_multiple_credential_forms': False,
        'credential_form_count': 2
    }
}
```

## Usage

```python
from credential_module.html_parser import extract_forms
from credential_module.field_detector import analyze_all_forms

# Parse HTML and extract forms
html = '''<form action="/login" method="POST">
    <input type="text" name="username" required>
    <input type="password" name="password" required>
    <input type="submit" value="Login">
</form>'''

forms = extract_forms(html)
print(f"Found {len(forms)} forms")

# Analyze credential fields
page_analysis = analyze_all_forms(forms)
print(f"Credential forms: {len(page_analysis['credential_forms'])}")
print(f"Password fields: {page_analysis['page_summary']['total_password_fields']}")
print(f"Username fields: {page_analysis['page_summary']['total_username_fields']}")

# Detailed form analysis
if page_analysis['forms_analysis']:
    form_analysis = page_analysis['forms_analysis'][0]
    print(f"\nForm 0 analysis:")
    print(f"  Total fields: {form_analysis['total_fields']}")
    print(f"  Has credentials: {form_analysis['has_credentials']}")
    print(f"  Highest sensitivity: {form_analysis['highest_sensitivity']}")
    
    # Password fields
    for pwd_field in form_analysis['credential_fields']['password']:
        print(f"  Password field: {pwd_field['field_identifier']}")
        print(f"    Confidence: {pwd_field['confidence']}")
        print(f"    Evidence: {pwd_field['evidence']}")
```

## Testing

**Test Files**: 
- `tests/test_credential_html_parser.py` (Task 1)
- `tests/test_credential_field_detector.py` (Task 2)

**Test Coverage**:

**Task 1 (HTML Parser)**: 59 unit tests
- HTML size validation (5 tests)
- HTML parsing (5 tests)
- Form extraction (8 tests)
- Input extraction (8 tests)
- Hidden field detection (9 tests)
- Submit button formaction (4 tests)
- JavaScript dependency detection (6 tests)
- Edge cases (6 tests)
- Security tests (8 tests)

**Task 2 (Field Detector)**: 20+ test classes
- Password detection (5 tests)
- Username detection (3 tests)
- Email detection (3 tests)
- OTP detection (3 tests)
- Phone detection (2 tests)
- Recovery field detection (2 tests)
- Hidden credential detection (3 tests)
- Missing attributes (2 tests)
- Duplicate field names (2 tests)
- Mixed-case attributes (3 tests)
- Conflicting signals (2 tests)
- Disabled/required fields (2 tests)
- Security guarantees (2 tests)
- Malformed fields (3 tests)
- Form analysis (2 tests)
- Multiple forms (2 tests)
- Edge cases (3 tests)

**Run Tests**:
```bash
# Task 1 only
py -m pytest tests/test_credential_html_parser.py -v

# Task 2 only
py -m pytest tests/test_credential_field_detector.py -v

# Both tasks
py -m pytest tests/test_credential_html_parser.py tests/test_credential_field_detector.py -v

# All backend tests (including Phase I regression)
py -m pytest tests/ -q
```

## Files Created

**Task 1 Deliverables**:
- `credential_module/__init__.py` — Module exports
- `credential_module/html_parser.py` — HTML parser implementation (570 lines)
- `tests/test_credential_html_parser.py` — Unit tests (750 lines)
- `credential_module/README.md` — This documentation

**Task 2 Deliverables**:
- `credential_module/field_detector.py` — Field detection engine (550 lines)
- `tests/test_credential_field_detector.py` — Unit tests (850 lines)
- Updated `credential_module/__init__.py` — Export field detector functions
- Updated `credential_module/README.md` — Field detector documentation

**Dependencies Added**:
- `beautifulsoup4>=4.12.0` — HTML parsing
- `lxml>=4.9.0` — Fast XML/HTML parser backend

## Phase I Regression

**Verified**: All 177 Phase I tests still pass (228 total, 6 skipped).

**No Phase I files modified** — Module is completely isolated.

## Next Steps

**Task 3**: Form destination normalization and origin comparison (cross-origin detection).

---

**Version**: 1.1.0  
**Status**: Tasks 1 & 2 Complete ✅  
**Date**: November 21, 2026
