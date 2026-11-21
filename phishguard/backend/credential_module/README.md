# Credential Submission Guardian — HTML Parser

**Phase II Module 1 — Task 1 Complete**

## Overview

Safely parses untrusted HTML and extracts form elements with comprehensive security protections.

## Features

### ✅ Implemented (Task 1)
- HTML parsing with BeautifulSoup + lxml (XXE prevention, entity expansion protection)
- Form extraction with all attributes (action, method, enctype, target, etc.)
- Input field extraction (password, email, text, hidden)
- Hidden field detection (7 methods: type="hidden", CSS display/visibility/opacity, dimensions, positioning)
- Submit button formaction extraction (action override detection)
- HTML size limits (5 MB max, 100 forms max)
- Malformed HTML handling
- JavaScript dependency detection
- **SECURITY**: Password values are NEVER collected

### 📋 Pending (Future Tasks)
- Credential field detection (Task 2)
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

### `extract_forms(html: str) -> list[dict]`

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

## Usage

```python
from credential_module.html_parser import extract_forms, detect_javascript_dependency

# Parse HTML and extract forms
html = '<form action="/login" method="POST"><input type="password"></form>'
forms = extract_forms(html)

print(f"Found {len(forms)} forms")
print(f"First form action: {forms[0]['action']}")
print(f"First form method: {forms[0]['method']}")
print(f"Password fields: {len([i for i in forms[0]['inputs'] if i['type'] == 'password'])}")

# Check for JavaScript dependencies
js_check = detect_javascript_dependency(html)
if js_check['javascript_dependent']:
    print(f"Warning: {js_check['warning']}")
```

## Testing

**Test File**: `tests/test_credential_html_parser.py`

**Test Coverage**: 51 unit tests covering:
- HTML size validation (5 tests)
- HTML parsing (5 tests)
- Form extraction (8 tests)
- Input extraction (8 tests)
- Hidden field detection (9 tests)
- Submit button formaction (4 tests)
- JavaScript dependency detection (6 tests)
- Edge cases (6 tests)

**Run Tests**:
```bash
cd d:\Works\phishguard\phishguard\backend
py -m pytest tests/test_credential_html_parser.py -v
```

**Results**:
- ✅ 51 tests passed
- ⏱️ 0.33 seconds
- 🔒 Security: Password values never collected (verified by tests)

## Files Created

**Task 1 Deliverables**:
- `credential_module/__init__.py` — Module exports
- `credential_module/html_parser.py` — HTML parser implementation (570 lines)
- `tests/test_credential_html_parser.py` — Unit tests (560 lines)
- `credential_module/README.md` — This documentation

**Dependencies Added**:
- `beautifulsoup4>=4.12.0` — HTML parsing
- `lxml>=4.9.0` — Fast XML/HTML parser backend

## Phase I Regression

**Verified**: All 177 Phase I tests still pass (228 total, 6 skipped).

**No Phase I files modified** — Module is completely isolated.

## Next Steps

**Task 2**: Credential field detection (password, email, username patterns).

---

**Version**: 1.0.0  
**Status**: Task 1 Complete ✅  
**Date**: November 21, 2026
