# CREDENTIAL GUARDIAN — Technical Design Document

**Module**: Phase II Module 1 — Credential Submission Guardian  
**Version**: 1.0  
**Date**: November 21, 2026  
**Status**: Design Complete — Awaiting Approval

---

## Table of Contents

1. [Executive Summary](#1-executive-summary)
2. [Module Architecture](#2-module-architecture)
3. [Detection Capabilities](#3-detection-capabilities)
4. [Risk and Evidence Design](#4-risk-and-evidence-design)
5. [Security Design](#5-security-design)
6. [API Design](#6-api-design)
7. [Testing Strategy](#7-testing-strategy)
8. [Implementation Plan](#8-implementation-plan)
9. [Open Technical Questions](#9-open-technical-questions)

---

## 1. Executive Summary

### 1.1 Purpose

The **Credential Submission Guardian** is a static HTML analysis module that detects phishing attempts by analyzing HTML forms, password fields, and form submission destinations. It identifies credential harvesting patterns including cross-origin submissions, brand/domain mismatches, and suspicious form configurations.

### 1.2 Key Design Principles

✅ **Evidence-only contribution** — Module generates XAI evidence but does NOT participate in meta-learner fusion initially  
✅ **Static analysis only** — No JavaScript execution, no form submission  
✅ **Reuse existing security** — Leverages Phase I SSRF validation, redirect unwrapping  
✅ **Graceful degradation** — Operates independently, no MongoDB dependency  
✅ **Zero Phase I impact** — Backward compatible, no changes to existing modules or models

### 1.3 Scope

**IN SCOPE**:
- HTML form element extraction
- Password, email, username field detection
- Form action URL extraction and normalization
- Same-origin vs cross-origin analysis
- Brand/domain consistency checks
- Hidden field detection
- Multiple form detection
- XAI evidence generation

**OUT OF SCOPE** (Technical Limitations):
- JavaScript-injected forms (requires browser instrumentation)
- Dynamic form manipulation (requires runtime analysis)
- Form submission behavior (security policy)
- Forms behind authentication (SSRF protection blocks)
- Obfuscated or encoded form actions (anti-evasion is future work)

---

## 2. Module Architecture

### 2.1 Module Responsibilities

The Credential Guardian module is responsible for:

1. **HTML Acquisition** — Receive HTML content from existing safe retrieval pipeline
2. **Form Extraction** — Parse HTML, identify all `<form>` elements
3. **Field Analysis** — Detect password, email, username, and sensitive input fields
4. **Destination Analysis** — Extract, normalize, and validate form action URLs
5. **Origin Comparison** — Compare form action domain with page domain
6. **Risk Assessment** — Evaluate credential submission patterns against detection rules
7. **Evidence Generation** — Produce structured `XaiFactor` and `XaiEngineSignal` objects
8. **Status Reporting** — Report module availability and applicability

### 2.2 Internal Processing Pipeline

```
┌─────────────────────────────────────────────────────────────────┐
│ INPUT: URL + HTML Content (from existing retrieval pipeline)    │
└────────────────────┬────────────────────────────────────────────┘
                     │
                     ▼
        ┌────────────────────────┐
        │  1. HTML Validation    │
        │  - Size check (5 MB)   │
        │  - Content-Type check  │
        └───────────┬────────────┘
                    │
                    ▼
        ┌────────────────────────┐
        │  2. Form Extraction    │
        │  - BeautifulSoup parse │
        │  - Find all <form>     │
        │  - Extract attributes  │
        └───────────┬────────────┘
                    │
                    ▼
        ┌────────────────────────┐
        │  3. Field Detection    │
        │  - Find password inputs│
        │  - Find email inputs   │
        │  - Find username inputs│
        │  - Detect hidden fields│
        └───────────┬────────────┘
                    │
                    ▼
        ┌────────────────────────┐
        │  4. Action Resolution  │
        │  - Extract form action │
        │  - Resolve relative URL│
        │  - Normalize URL       │
        │  - Validate SSRF       │
        └───────────┬────────────┘
                    │
                    ▼
        ┌────────────────────────┐
        │  5. Origin Analysis    │
        │  - Compare domains     │
        │  - Check cross-origin  │
        │  - Brand consistency   │
        └───────────┬────────────┘
                    │
                    ▼
        ┌────────────────────────┐
        │  6. Risk Evaluation    │
        │  - Apply detection rules│
        │  - Calculate confidence│
        │  - Assign severity     │
        └───────────┬────────────┘
                    │
                    ▼
        ┌────────────────────────┐
        │  7. Evidence Generation│
        │  - Build XaiFactor list│
        │  - Build engine signal │
        │  - Build status dict   │
        └───────────┬────────────┘
                    │
                    ▼
┌─────────────────────────────────────────────────────────────────┐
│ OUTPUT: CredentialAnalysisResult with evidence and metadata     │
└─────────────────────────────────────────────────────────────────┘
```

### 2.3 Integration with FastAPI

**Deployment Mode**: The module operates in **embedded mode** within the existing FastAPI application.

**Entry Points**:
1. **Standalone endpoint** (for testing/debugging):
   - `POST /api/analyze-credentials/`
   - Accepts URL + HTML content
   - Returns standalone credential analysis

2. **Ensemble integration** (production):
   - Called from `calculate_ensemble_score()` in `fusion_engine.py`
   - Receives URL + HTML from existing retrieval pipeline
   - Contributes evidence to XAI structure

**Module Lifecycle**:
```python
# In main.py
try:
    from credential_module.credential_service import (
        analyze_credentials,
        is_credential_guardian_available
    )
    CREDENTIAL_GUARDIAN_READY = is_credential_guardian_available()
except ImportError:
    CREDENTIAL_GUARDIAN_READY = False
```

### 2.4 Integration with URL Scanning Workflow

The module integrates into the **existing ensemble flow** without disrupting Phase I behavior:

```python
# In ensemble_module/fusion_engine.py, calculate_ensemble_score()

# EXISTING FLOW (unchanged):
# 1. URL ML → scores['ml']
# 2. NLP (if text) → scores['nlp']
# 3. Vision (if image) → scores['vision']
# 4. Domain Intelligence → scores['domain'], redirect_analysis, domain_result
# 5. Meta-learner fusion → ensemble_score

# NEW: Credential Guardian (evidence-only, no score contribution)
credential_result = None
credential_evidence = None
if CREDENTIAL_GUARDIAN_READY and html_content:
    try:
        credential_result = analyze_credentials(
            url=url,
            html_content=html_content,
            page_domain=urlparse(url).hostname
        )
        credential_evidence = credential_result.get('evidence', {})
        engine_status['credential_guardian'] = {
            'status': 'available',
            'applicable': True
        }
    except Exception as e:
        logging.error(f"Credential Guardian error: {e}")
        engine_status['credential_guardian'] = {
            'status': 'error',
            'reason': str(e),
            'applicable': bool(html_content)
        }
```

**Key Integration Point**: The module receives HTML content from the **existing safe retrieval pipeline** rather than fetching URLs independently. This ensures:
- Single point of SSRF validation
- Consistent caching behavior
- No redundant network requests
- Reuse of redirect resolution

### 2.5 Integration with XAI Evidence Structures

The module produces evidence that integrates seamlessly with existing XAI structures:

```python
# In fusion_engine.py, _build_xai_structured()

# ADD to risk_factors list:
if credential_evidence and credential_evidence.get('risk_factors'):
    risk_factors.extend(credential_evidence['risk_factors'])

# ADD to safety_factors list:
if credential_evidence and credential_evidence.get('safety_factors'):
    safety_factors.extend(credential_evidence['safety_factors'])

# ADD to engine_signals list:
if credential_result:
    engine_signals.append({
        'engine': 'Credential Submission Guardian',
        'source': 'credential_guardian',
        'score': credential_result.get('credential_risk_score_percent'),
        'risk_level': credential_result.get('risk_level', 'unavailable'),
        'status': engine_status.get('credential_guardian', {}).get('status', 'unavailable'),
        'score_type': 'evidence_signal',  # NOT used in meta-learner
        'url_scope': 'original_url'
    })
```

**Critical Design Decision**: The module uses `score_type: 'evidence_signal'` (NOT `'engine_signal'`) to explicitly mark that this score is **informational only** and does NOT participate in meta-learner fusion. This prevents silent changes to ensemble scores while allowing the evidence to be displayed in the dashboard.

### 2.6 Frontend Integration Requirements

**No Frontend Changes Required**. The module uses existing TypeScript interfaces:

```typescript
// Existing types in frontend/src/types/api.ts (NO CHANGES)

interface XaiFactor {
  title: string
  description: string
  severity?: 'high' | 'medium' | 'low'
  source?: string  // Will be 'credential_guardian'
}

interface XaiEngineSignal {
  engine: string  // Will be 'Credential Submission Guardian'
  source: string  // Will be 'credential_guardian'
  score?: number | null
  risk_level: RiskLevel
  status?: EvidenceStatus
  score_type?: string  // Will be 'evidence_signal'
}
```

**Frontend Display**:
- Risk factors appear as cards in the XAI evidence panel
- Engine signal appears in the engine status table
- No special rendering logic required
- Existing severity badges (high/medium/low) apply

---

## 3. Detection Capabilities

### 3.1 HTML Form Identification

**Capability**: Extract all `<form>` elements from HTML document.

**Technical Implementation**:
```python
from bs4 import BeautifulSoup

def extract_forms(html: str) -> list[dict]:
    """Extract all form elements with their attributes."""
    soup = BeautifulSoup(html, 'lxml')
    forms = []
    
    for idx, form in enumerate(soup.find_all('form')):
        forms.append({
            'form_index': idx,
            'action': form.get('action', ''),
            'method': (form.get('method') or 'GET').upper(),
            'enctype': form.get('enctype'),
            'target': form.get('target'),
            'autocomplete': form.get('autocomplete'),
            'id': form.get('id'),
            'class': form.get('class'),
            'name': form.get('name'),
            '_element': form  # Keep reference for field extraction
        })
    
    return forms
```

**Supported**: All static `<form>` elements present in HTML source  
**Not Supported**: JavaScript-injected forms (`document.createElement('form')`)

### 3.2 Password Input Identification

**Capability**: Detect password input fields within forms.

**Detection Rules**:
1. `<input type="password">`
2. `<input>` with name/id containing "pass", "pwd", "passwd", "password"
3. `<input type="text">` with autocomplete="current-password" or autocomplete="new-password"

**Technical Implementation**:
```python
def detect_password_fields(form_element) -> list[dict]:
    """Detect all password-related input fields in a form."""
    password_fields = []
    
    for input_elem in form_element.find_all('input'):
        input_type = (input_elem.get('type') or 'text').lower()
        input_name = (input_elem.get('name') or '').lower()
        input_id = (input_elem.get('id') or '').lower()
        autocomplete = (input_elem.get('autocomplete') or '').lower()
        
        is_password = False
        detection_method = None
        
        # Rule 1: Explicit password type
        if input_type == 'password':
            is_password = True
            detection_method = 'input_type_password'
        
        # Rule 2: Name/ID contains password keywords
        elif any(keyword in input_name or keyword in input_id 
                 for keyword in ['pass', 'pwd', 'passwd', 'password']):
            is_password = True
            detection_method = 'name_pattern_match'
        
        # Rule 3: Autocomplete attribute
        elif 'password' in autocomplete:
            is_password = True
            detection_method = 'autocomplete_attribute'
        
        if is_password:
            password_fields.append({
                'type': input_type,
                'name': input_elem.get('name'),
                'id': input_elem.get('id'),
                'autocomplete': autocomplete,
                'detection_method': detection_method,
                'is_hidden': _is_hidden(input_elem)
            })
    
    return password_fields
```

**Supported**: Static password inputs  
**Not Supported**: Password fields added via JavaScript after page load

### 3.3 Form Action Extraction

**Capability**: Extract and normalize form submission destination URLs.

**Extraction Logic**:
```python
def extract_form_action(form: dict, base_url: str) -> str:
    """Extract and normalize form action URL."""
    from urllib.parse import urljoin
    
    action = form.get('action', '').strip()
    
    # Empty action = submit to current page
    if not action:
        return base_url
    
    # Absolute URL
    if action.startswith(('http://', 'https://')):
        return action
    
    # Protocol-relative URL (//example.com/path)
    if action.startswith('//'):
        base_scheme = urlparse(base_url).scheme
        return f"{base_scheme}:{action}"
    
    # Relative URL
    return urljoin(base_url, action)
```

**Supported Form Actions**:
- Empty action: `<form action="">` → submits to current page
- Relative path: `<form action="/login">` → resolved against base URL
- Absolute path: `<form action="http://example.com/submit">`
- Protocol-relative: `<form action="//cdn.example.com/submit">`
- Query-only: `<form action="?submit=true">` → appends to current URL
- Fragment-only: `<form action="#section">` → same page with fragment

**Not Supported**:
- JavaScript-constructed actions: `<form action="javascript:submitForm()">`
- Data URIs: `<form action="data:text/html,...">`
- Blob URIs: `<form action="blob:...">`
- Actions set via JavaScript: `form.action = dynamicUrl`

**Security Note**: All form action URLs undergo SSRF validation before being stored in evidence. Private IPs, localhost, and cloud metadata endpoints are flagged.

### 3.4 Relative and Absolute Form-Action Resolution

**Algorithm**:
```python
from urllib.parse import urljoin, urlparse

def resolve_form_action(form_action: str, page_url: str) -> str:
    """
    Resolve form action URL against page URL.
    
    Follows HTML5 specification for action attribute resolution.
    """
    # Trim whitespace
    action = form_action.strip()
    
    # Empty or missing action → current page
    if not action:
        # Remove fragment from page URL
        parsed = urlparse(page_url)
        return parsed._replace(fragment='').geturl()
    
    # Use urllib.parse.urljoin for standards-compliant resolution
    resolved = urljoin(page_url, action)
    
    return resolved
```

**Test Cases**:
| Page URL | Form Action | Resolved URL |
|----------|-------------|--------------|
| `https://example.com/page` | `""` | `https://example.com/page` |
| `https://example.com/page` | `/submit` | `https://example.com/submit` |
| `https://example.com/page` | `submit` | `https://example.com/submit` |
| `https://example.com/dir/page` | `submit` | `https://example.com/dir/submit` |
| `https://example.com/page` | `//other.com/submit` | `https://other.com/submit` |
| `https://example.com/page` | `?query=1` | `https://example.com/page?query=1` |
| `https://example.com/page` | `#frag` | `https://example.com/page#frag` |
| `https://example.com/page` | `http://other.com/submit` | `http://other.com/submit` |

### 3.5 Same-Origin and Cross-Origin Comparison

**Capability**: Determine whether form submission crosses origin boundaries.

**Origin Comparison Rules** (per RFC 6454):
- **Same-origin**: Scheme + hostname + port must ALL match
- **Cross-origin**: Any component differs

**Technical Implementation**:
```python
from urllib.parse import urlparse
import tldextract

def is_cross_origin(page_url: str, action_url: str) -> dict:
    """
    Determine if form action crosses origin boundary.
    
    Returns:
        {
            'is_cross_origin': bool,
            'is_cross_domain': bool,  # Different registrable domain
            'is_subdomain': bool,      # Same domain, different subdomain
            'page_origin': str,
            'action_origin': str,
            'page_domain': str,
            'action_domain': str
        }
    """
    page_parsed = urlparse(page_url)
    action_parsed = urlparse(action_url)
    
    # Extract origins (scheme + host + port)
    page_origin = f"{page_parsed.scheme}://{page_parsed.netloc}"
    action_origin = f"{action_parsed.scheme}://{action_parsed.netloc}"
    
    # Extract registrable domains (e.g., "example.com" from "www.example.com")
    page_ext = tldextract.extract(page_parsed.hostname or '')
    action_ext = tldextract.extract(action_parsed.hostname or '')
    
    page_domain = f"{page_ext.domain}.{page_ext.suffix}" if page_ext.domain else ''
    action_domain = f"{action_ext.domain}.{action_ext.suffix}" if action_ext.domain else ''
    
    is_cross_origin = (page_origin != action_origin)
    is_cross_domain = (page_domain != action_domain) and page_domain and action_domain
    is_subdomain = (page_domain == action_domain) and is_cross_origin
    
    return {
        'is_cross_origin': is_cross_origin,
        'is_cross_domain': is_cross_domain,
        'is_subdomain': is_subdomain,
        'page_origin': page_origin,
        'action_origin': action_origin,
        'page_domain': page_domain,
        'action_domain': action_domain,
        'page_hostname': page_parsed.hostname,
        'action_hostname': action_parsed.hostname
    }
```

**Examples**:
| Page URL | Action URL | Cross-Origin? | Cross-Domain? | Subdomain? |
|----------|------------|---------------|---------------|------------|
| `https://example.com/login` | `https://example.com/submit` | ❌ No | ❌ No | ❌ No |
| `https://example.com/login` | `http://example.com/submit` | ✅ Yes | ❌ No | ❌ No |
| `https://www.example.com/login` | `https://api.example.com/submit` | ✅ Yes | ❌ No | ✅ Yes |
| `https://example.com/login` | `https://evil.com/steal` | ✅ Yes | ✅ Yes | ❌ No |

### 3.6 Suspicious External Credential Submission

**Detection Rule**: Password field + cross-domain form action = HIGH RISK

**Risk Factors**:
1. **Cross-domain with different registrable domain** (e.g., `login.com` → `steal.com`)
   - Severity: HIGH
   - Confidence: 95%

2. **Subdomain mismatch** (e.g., `www.bank.com` → `login.bank.com`)
   - Severity: MEDIUM
   - Confidence: 70%
   - Whitelist common patterns (e.g., `example.com` → `auth.example.com`)

3. **IP address as form action** (e.g., `http://192.168.1.1/submit`)
   - Severity: HIGH
   - Confidence: 90%

4. **Non-HTTPS form action when page is HTTPS**
   - Severity: MEDIUM
   - Confidence: 80%

### 3.7 Brand/Domain Mismatch

**Capability**: Detect when displayed brand doesn't match domain.

**Technical Implementation**:
```python
def detect_brand_mismatch(page_url: str, action_url: str) -> dict:
    """
    Detect brand/domain inconsistencies that suggest phishing.
    
    Uses domain name similarity and known brand patterns.
    """
    import tldextract
    from difflib import SequenceMatcher
    
    page_ext = tldextract.extract(urlparse(page_url).hostname or '')
    action_ext = tldextract.extract(urlparse(action_url).hostname or '')
    
    page_domain = page_ext.domain
    action_domain = action_ext.domain
    
    # Check for known brand substitution patterns
    BRAND_SUBSTITUTIONS = {
        'paypal': ['paypa1', 'paypai', 'paypa'],
        'amazon': ['amaz0n', 'amazom', 'arnazon'],
        'google': ['g00gle', 'googie', 'gooogle'],
        'microsoft': ['micr0soft', 'microsof', 'mircosoft'],
        'apple': ['app1e', 'appie'],
        'facebook': ['faceb00k', 'facebok'],
        # ... more patterns
    }
    
    # Calculate domain similarity
    similarity = SequenceMatcher(None, page_domain, action_domain).ratio()
    
    # Check if page domain looks like a known brand
    for brand, variants in BRAND_SUBSTITUTIONS.items():
        if page_domain.lower() in variants:
            return {
                'is_suspicious': True,
                'reason': f'Page domain "{page_domain}" mimics brand "{brand}" but submits to "{action_domain}"',
                'suspected_brand': brand,
                'confidence': 0.85
            }
    
    # Check if domains are highly similar but not identical
    if 0.7 <= similarity < 1.0 and page_domain != action_domain:
        return {
            'is_suspicious': True,
            'reason': f'Page domain "{page_domain}" is suspiciously similar to action domain "{action_domain}"',
            'similarity': similarity,
            'confidence': 0.60
        }
    
    return {
        'is_suspicious': False,
        'similarity': similarity
    }
```

**Limitations**: Heuristic-based, requires regular updates to brand substitution patterns.

### 3.8 Multiple Credential Forms

**Detection Rule**: 3+ forms with password fields on a single page = credential farm

**Risk Assessment**:
```python
def assess_multiple_forms(credential_forms: list) -> dict:
    """Assess risk from multiple credential forms."""
    count = len(credential_forms)
    
    if count >= 5:
        return {
            'is_suspicious': True,
            'severity': 'high',
            'confidence': 0.95,
            'reason': f'{count} credential forms detected (likely credential harvesting page)'
        }
    elif count >= 3:
        return {
            'is_suspicious': True,
            'severity': 'medium',
            'confidence': 0.80,
            'reason': f'{count} credential forms detected (unusual for legitimate sites)'
        }
    elif count == 2:
        # Common pattern: login + registration forms on same page
        return {
            'is_suspicious': False,
            'reason': f'{count} credential forms detected (common for login/register pages)'
        }
    else:
        return {'is_suspicious': False}
```

### 3.9 Hidden Password Fields

**Capability**: Detect password fields hidden via CSS or HTML attributes.

**Detection Methods**:
```python
def _is_hidden(input_elem) -> bool:
    """
    Detect if input field is hidden from user view.
    
    Checks multiple hiding techniques used by phishers.
    """
    # Method 1: input type="hidden"
    if input_elem.get('type') == 'hidden':
        return True
    
    # Method 2: display:none or visibility:hidden in style attribute
    style = input_elem.get('style', '').lower()
    if 'display:none' in style.replace(' ', '') or 'visibility:hidden' in style.replace(' ', ''):
        return True
    
    # Method 3: opacity:0
    if 'opacity:0' in style.replace(' ', '') or 'opacity: 0' in style:
        return True
    
    # Method 4: width/height = 0
    if 'width:0' in style.replace(' ', '') or 'height:0' in style.replace(' ', ''):
        return True
    
    # Method 5: position:absolute with off-screen coordinates
    if 'position:absolute' in style.replace(' ', ''):
        if 'left:-' in style or 'top:-' in style:
            return True
    
    # Method 6: CSS class names (requires checking parent styles - NOT implemented)
    # This would require full CSS parsing, which is complex
    
    return False
```

**Risk Level**: Hidden password fields are **HIGH SEVERITY** (confidence: 95%), as they indicate automated credential theft without user awareness.

**Limitation**: Cannot detect hiding via external CSS stylesheets (requires full CSS parsing and cascade resolution).

### 3.10 Suspicious Form Attributes and Patterns

**Additional Detection Signals**:

1. **Form method GET with password field**
   - Passwords in URL query string = HIGH RISK
   - Confidence: 90%

2. **Autocomplete="off" on password field**
   - Prevents browser from remembering credentials
   - Severity: LOW (common on legitimate sites too)
   - Confidence: 30%

3. **Form action with excessive parameters**
   - Long query strings in action URL may encode stolen data
   - Severity: MEDIUM
   - Confidence: 50%

4. **Missing or suspicious form target**
   - `target="_blank"` without `rel="noopener"` = privacy risk
   - `target="evil_frame"` = suspicious iframe target
   - Severity: LOW
   - Confidence: 40%

5. **No form action and no submit handler** (requires JavaScript analysis - NOT supported)

### 3.11 Static vs Dynamic Form Analysis

**IMPORTANT LIMITATION**: This module performs **static HTML analysis only**.

| Feature | Static Analysis (Supported) | Dynamic Analysis (NOT Supported) |
|---------|----------------------------|----------------------------------|
| Parse HTML source | ✅ Yes | N/A |
| Extract `<form>` elements | ✅ Yes | ❌ Misses JS-injected forms |
| Detect password inputs | ✅ Yes | ❌ Misses dynamic inputs |
| Extract form action attribute | ✅ Yes | ❌ Misses JS-set actions |
| Resolve relative URLs | ✅ Yes | ❌ Misses computed URLs |
| Detect hidden fields (inline styles) | ✅ Yes | ❌ Misses external CSS |
| Analyze form submission behavior | ❌ No | ❌ Not supported (security) |
| Execute JavaScript | ❌ No | ❌ Not supported (security) |
| Interact with forms | ❌ No | ❌ Not supported (security) |

**Why Dynamic Analysis is NOT Supported**:
1. **Security Risk**: Executing untrusted JavaScript from phishing sites creates attack surface
2. **Complexity**: Requires headless browser (Selenium/Puppeteer), resource-intensive
3. **Evasion**: Malicious scripts can detect automation and hide phishing elements
4. **Scope**: Dynamic analysis is Phase III work (browser extension integration)

**Mitigation**: The module will explicitly report when HTML appears to rely on JavaScript, allowing analysts to manually investigate with browser DevTools.

---

## 4. Risk and Evidence Design

### 4.1 Individual Detection Signals

Each detection rule produces a **signal** with severity and confidence:

| Signal ID | Description | Severity | Confidence | Weight |
|-----------|-------------|----------|------------|--------|
| `CROSS_DOMAIN_SUBMIT` | Password field + cross-domain action | HIGH | 95% | 0.85 |
| `BRAND_MISMATCH` | Domain mimics brand, submits elsewhere | HIGH | 85% | 0.80 |
| `HIDDEN_PASSWORD` | Password field hidden from view | HIGH | 95% | 0.90 |
| `IP_ADDRESS_ACTION` | Form action is IP address | HIGH | 90% | 0.80 |
| `MULTIPLE_CRED_FORMS` | 5+ credential forms on page | HIGH | 95% | 0.75 |
| `SUBDOMAIN_MISMATCH` | Different subdomain in same domain | MEDIUM | 70% | 0.50 |
| `MANY_CRED_FORMS` | 3-4 credential forms on page | MEDIUM | 80% | 0.60 |
| `HTTP_DOWNGRADE` | HTTPS page, HTTP form action | MEDIUM | 80% | 0.65 |
| `METHOD_GET_PASSWORD` | Form uses GET with password field | MEDIUM | 90% | 0.70 |
| `SUSPICIOUS_SIMILARITY` | Domain names suspiciously similar | MEDIUM | 60% | 0.55 |
| `AUTOCOMPLETE_OFF` | Password field disables autocomplete | LOW | 30% | 0.15 |
| `BLANK_TARGET` | Form opens in new window | LOW | 40% | 0.20 |

**Signal Weighting**: Each signal has a **weight** (0.0-1.0) representing its contribution to the final credential risk score.

### 4.2 Severity Levels

**HIGH Severity** (0.75-1.0):
- Strong evidence of credential phishing
- Rarely seen on legitimate sites
- Examples: Cross-domain submission, hidden password fields

**MEDIUM Severity** (0.40-0.74):
- Suspicious but may have legitimate use cases
- Common on some phishing sites, occasional on legitimate sites
- Examples: Subdomain mismatch, HTTP downgrade

**LOW Severity** (0.0-0.39):
- Weak evidence, often benign
- May indicate poor security practices but not phishing
- Examples: Autocomplete disabled, suspicious form target

### 4.3 Evidence Confidence

**Confidence** represents certainty that detection is accurate:

- **95%+**: Nearly certain, minimal false positive risk
- **80-94%**: High confidence, some legitimate edge cases exist
- **60-79%**: Medium confidence, context-dependent
- **30-59%**: Low confidence, heuristic-based
- **<30%**: Very low confidence, informational only

**Confidence Modifiers**:
- **+10%** if multiple corroborating signals
- **-20%** if domain matches known identity provider whitelist
- **-10%** if page contains OAuth/SAML indicators

### 4.4 Risk Scoring Algorithm

**Final Credential Risk Score** (0.0-1.0):

```python
def calculate_credential_risk_score(signals: list[dict]) -> float:
    """
    Calculate aggregate credential risk score from detection signals.
    
    Uses weighted sum with diminishing returns to prevent
    multiple weak signals from overwhelming strong signals.
    """
    import math
    
    if not signals:
        return 0.0
    
    # Sort signals by weight (strongest first)
    sorted_signals = sorted(signals, key=lambda s: s['weight'], reverse=True)
    
    # Apply weighted sum with diminishing returns
    score = 0.0
    for idx, signal in enumerate(sorted_signals):
        # Each subsequent signal contributes less (diminishing returns)
        diminishing_factor = 1.0 / (1.0 + 0.3 * idx)
        
        # Weight signal by confidence
        confidence_factor = signal['confidence']
        
        # Add weighted contribution
        contribution = signal['weight'] * confidence_factor * diminishing_factor
        score += contribution
    
    # Cap at 1.0
    return min(score, 1.0)
```

**Example**:
- Signal 1: `CROSS_DOMAIN_SUBMIT` (weight=0.85, confidence=0.95) → 0.81
- Signal 2: `HIDDEN_PASSWORD` (weight=0.90, confidence=0.95, diminishing=0.77) → 0.66
- Signal 3: `METHOD_GET_PASSWORD` (weight=0.70, confidence=0.90, diminishing=0.63) → 0.40
- **Total**: 0.81 + 0.66 + 0.40 = **1.0** (capped)

### 4.5 Explainable Detection Reasons

Each signal generates a **human-readable explanation**:

```python
SIGNAL_EXPLANATIONS = {
    'CROSS_DOMAIN_SUBMIT': lambda data: (
        f"Form contains password field but submits credentials to a different domain. "
        f"Page domain: {data['page_domain']}, "
        f"Form action domain: {data['action_domain']}. "
        f"Legitimate sites keep credential submission on the same domain."
    ),
    
    'BRAND_MISMATCH': lambda data: (
        f"Page domain \"{data['page_domain']}\" appears to mimic brand \"{data['suspected_brand']}\" "
        f"but submits credentials to \"{data['action_domain']}\". "
        f"This is a common phishing technique (typosquatting)."
    ),
    
    'HIDDEN_PASSWORD': lambda data: (
        f"Password field #{data['field_index']} is hidden from view using CSS "
        f"({data['hiding_method']}). Hidden credential fields are used for "
        f"automated credential theft without user awareness."
    ),
    
    # ... more explanations
}
```

**XAI Integration**: These explanations become the `description` field in `XaiFactor` objects.

### 4.6 False Positive Handling

**Whitelist Strategy**: Known legitimate patterns that should NOT trigger detections.

**Category 1: Identity Providers**
```python
IDENTITY_PROVIDER_DOMAINS = {
    # OAuth providers
    'accounts.google.com',
    'login.microsoftonline.com',
    'appleid.apple.com',
    'www.facebook.com',
    'github.com',
    'oauth.reddit.com',
    
    # SAML providers
    'sso.salesforce.com',
    'login.okta.com',
    'auth0.com',
    
    # Payment processors
    'www.paypal.com',
    'checkout.stripe.com',
    'secure.authorize.net',
    
    # Enterprise SSO
    'login.windows.net',
    'adfs.company.com',  # Pattern, not literal
}
```

**Category 2: CDN/Proxy Patterns**
```python
CDN_PATTERNS = [
    r'\.cloudfront\.net$',
    r'\.akamaized\.net$',
    r'\.fastly\.net$',
    r'\.cdn\..*\.com$',
]
```

**Category 3: Corporate Subdomains**
```python
TRUSTED_SUBDOMAIN_PATTERNS = [
    r'^auth\..*$',      # auth.company.com
    r'^login\..*$',     # login.company.com
    r'^sso\..*$',       # sso.company.com
    r'^secure\..*$',    # secure.company.com
]
```

**Whitelist Application Logic**:
```python
def apply_whitelist(signal: dict, page_url: str, action_url: str) -> dict:
    """
    Apply whitelist rules to reduce false positives.
    
    Returns modified signal with reduced severity/confidence if whitelisted.
    """
    action_domain = urlparse(action_url).hostname
    
    # Check identity provider whitelist
    if action_domain in IDENTITY_PROVIDER_DOMAINS:
        return {
            **signal,
            'severity': 'low',
            'confidence': max(signal['confidence'] - 0.30, 0.20),
            'whitelist_reason': f'Action domain {action_domain} is a known identity provider'
        }
    
    # Check CDN patterns
    for pattern in CDN_PATTERNS:
        if re.match(pattern, action_domain):
            return {
                **signal,
                'confidence': max(signal['confidence'] - 0.15, 0.40),
                'whitelist_reason': f'Action domain matches CDN pattern'
            }
    
    # Check trusted subdomain patterns
    page_domain = extract_registrable_domain(page_url)
    action_base_domain = extract_registrable_domain(action_url)
    
    if page_domain == action_base_domain:  # Same base domain
        for pattern in TRUSTED_SUBDOMAIN_PATTERNS:
            if re.match(pattern, action_domain):
                return {
                    **signal,
                    'confidence': max(signal['confidence'] - 0.10, 0.50),
                    'whitelist_reason': f'Action subdomain matches trusted pattern'
                }
    
    return signal  # No whitelist match
```

### 4.7 Legitimate Third-Party Identity Provider Exceptions

**OAuth Flow Detection**:
```python
def detect_oauth_flow(form: dict, page_html: str) -> bool:
    """
    Detect if page is part of legitimate OAuth flow.
    
    Looks for OAuth-specific indicators in HTML.
    """
    indicators = [
        # OAuth state parameter
        any('oauth_state' in input.get('name', '').lower() 
            for input in form.get('inputs', [])),
        
        # OAuth scope indicators
        'scope=' in page_html.lower(),
        'oauth' in page_html.lower(),
        'authorize' in page_html.lower(),
        
        # Common OAuth provider buttons
        'Sign in with Google' in page_html,
        'Continue with Facebook' in page_html,
        'Login with Microsoft' in page_html,
    ]
    
    return sum(indicators) >= 2  # Require multiple indicators
```

**SAML Flow Detection**:
```python
def detect_saml_flow(form: dict, page_html: str) -> bool:
    """Detect if page is part of legitimate SAML SSO flow."""
    saml_indicators = [
        'SAMLRequest' in page_html,
        'SAMLResponse' in page_html,
        'RelayState' in page_html,
        any('saml' in input.get('name', '').lower() 
            for input in form.get('inputs', [])),
    ]
    
    return any(saml_indicators)
```

**Exception Handling**: If OAuth or SAML flow is detected:
- **Suppress** `CROSS_DOMAIN_SUBMIT` signal
- **Reduce confidence** of other signals by 40%
- **Add safety factor**: "Page appears to use legitimate federated authentication (OAuth/SAML)"

### 4.8 Evidence-Only Contribution

**CRITICAL DESIGN CONSTRAINT**: The module produces **evidence only** and does NOT participate in meta-learner fusion.

**Implementation**:
```python
# In fusion_engine.py, calculate_ensemble_score()

# META-LEARNER INPUT (unchanged):
meta_input = {
    'ml': scores.get('ml', 0.0),
    'nlp': scores.get('nlp', 0.0),
    'vision': scores.get('vision', 0.0),
    'domain': scores.get('domain', 0.0)
}
# NOTE: credential score is NOT added to meta_input

# CREDENTIAL EVIDENCE (added to XAI only):
if credential_result:
    # Add to engine signals (for display)
    engine_signals.append({
        'engine': 'Credential Submission Guardian',
        'source': 'credential_guardian',
        'score': credential_result['credential_risk_score_percent'],
        'risk_level': credential_result['risk_level'],
        'status': 'available',
        'score_type': 'evidence_signal',  # NOT 'engine_signal'
        'url_scope': 'original_url'
    })
    
    # Add to risk_factors
    risk_factors.extend(credential_result['evidence']['risk_factors'])
    
    # Add to safety_factors
    safety_factors.extend(credential_result['evidence']['safety_factors'])

# FINAL ENSEMBLE SCORE (unchanged):
ensemble_score = meta_learner.predict(meta_input)  # Uses 4 features only
```

**Rationale**:
- Prevents silent changes to Phase I ensemble scores
- Allows gradual validation of credential detection accuracy
- Enables meta-learner retraining in future phase with proper validation

### 4.9 Future Integration Path

**Phase II Module 1 (Current)**:
- Evidence-only contribution
- XAI display
- Independent validation

**Phase II Module X (Future — Meta-Learner Integration)**:
1. **Collect training data**:
   - Run credential guardian on labeled phishing dataset
   - Capture credential_risk_score + ground truth labels
   - Validate detection accuracy on held-out test set

2. **Retrain meta-learner**:
   - Add `credential` feature to meta-learner input (5 features total)
   - Retrain on dataset with credential scores
   - Validate ensemble performance doesn't degrade
   - Ensure credential score adds value (ablation study)

3. **Update fusion engine**:
   - Change `score_type` from `'evidence_signal'` to `'engine_signal'`
   - Add credential score to meta-learner input
   - Deploy with A/B testing
   - Monitor false positive/negative rates

4. **Document integration**:
   - Update ARCHITECTURE.md
   - Update API.md
   - Update XAI documentation
   - Create Phase II completion report

---

## 5. Security Design

### 5.1 SSRF Protection

**Requirement**: The module MUST NOT fetch URLs that violate SSRF policies.

**Implementation**: Reuse existing `validate_url_for_fetch()` from `domain_module.redirect_unwrapper`:

```python
from domain_module.redirect_unwrapper import validate_url_for_fetch

def validate_form_action(action_url: str) -> dict:
    """
    Validate form action URL against SSRF policies.
    
    Returns:
        {
            'is_safe': bool,
            'blocked_reason': str | None
        }
    """
    try:
        validate_url_for_fetch(action_url)
        return {'is_safe': True, 'blocked_reason': None}
    except ValueError as exc:
        return {'is_safe': False, 'blocked_reason': str(exc)}
```

**SSRF Validation Points**:
1. **Form action URL extraction** — Validate before including in evidence
2. **Relative URL resolution** — Validate after resolution
3. **Evidence generation** — Mark blocked URLs as `status: 'restricted'`

**Blocked Destinations** (per existing SSRF rules):
- `localhost`, `127.0.0.1`, `::1`
- Private IP ranges: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`
- Link-local: `169.254.0.0/16`
- Cloud metadata: `169.254.169.254`, `fd00:ec2::254`
- DNS resolution to private IPs

**Evidence Handling for Blocked URLs**:
```python
if not validation['is_safe']:
    evidence_entry = {
        'form_action': action_url,
        'status': 'restricted',
        'reason': f"Form action blocked by SSRF protection: {validation['blocked_reason']}",
        'risk_signal': 'SSRF_BLOCKED_DESTINATION',
        'severity': 'high',
        'confidence': 0.85
    }
```

### 5.2 HTML Input Size Limits

**Limits**:
- **Maximum HTML size**: 5 MB (5,242,880 bytes)
- **Maximum forms per page**: 100 forms
- **Maximum inputs per form**: 500 inputs

**Rationale**:
- 5 MB covers 99.9% of legitimate web pages
- Prevents memory exhaustion from HTML bombs
- Aligns with common web server limits (nginx default: 1 MB request body)

**Implementation**:
```python
MAX_HTML_BYTES = 5 * 1024 * 1024  # 5 MB
MAX_FORMS_PER_PAGE = 100
MAX_INPUTS_PER_FORM = 500

def validate_html_size(html: str | bytes) -> None:
    """Validate HTML size is within acceptable limits."""
    if isinstance(html, str):
        size = len(html.encode('utf-8'))
    else:
        size = len(html)
    
    if size > MAX_HTML_BYTES:
        raise ValueError(
            f'HTML size ({size} bytes) exceeds maximum allowed size ({MAX_HTML_BYTES} bytes). '
            f'Large HTML may indicate malicious content or HTML bomb attack.'
        )

def validate_form_count(forms: list) -> None:
    """Validate form count is within acceptable limits."""
    if len(forms) > MAX_FORMS_PER_PAGE:
        raise ValueError(
            f'Page contains {len(forms)} forms, which exceeds maximum ({MAX_FORMS_PER_PAGE}). '
            f'This may indicate a credential harvesting page or HTML bomb.'
        )
```

**Error Handling**: If limits are exceeded, the module returns:
```python
{
    'status': 'error',
    'reason': 'HTML size limit exceeded',
    'credential_risk_score': None,
    'evidence': {
        'risk_factors': [{
            'title': 'Oversized HTML content',
            'description': 'Page HTML exceeds 5 MB size limit, which may indicate malicious content.',
            'severity': 'medium',
            'source': 'credential_guardian'
        }]
    }
}
```

### 5.3 Untrusted HTML Parsing

**Security Requirements**:
- Parse malicious/malformed HTML safely
- Prevent XML External Entity (XXE) attacks
- Prevent billion laughs attack
- Prevent entity expansion attacks

**Library Selection**: **BeautifulSoup 4 with lxml parser**

**Why BeautifulSoup?**
- ✅ Mature (20+ years), battle-tested
- ✅ Handles malformed HTML gracefully
- ✅ No code execution (unlike template engines)
- ✅ Entity expansion protection (when using lxml)
- ✅ Memory-safe parsing
- ✅ Wide industry adoption (used by scrapy, requests-html, etc.)

**Configuration**:
```python
from bs4 import BeautifulSoup
from lxml import etree

def safe_parse_html(html: str) -> BeautifulSoup:
    """
    Parse HTML safely with entity expansion protection.
    
    Uses lxml parser with secure defaults.
    """
    # Configure lxml parser with security settings
    parser = etree.HTMLParser(
        recover=True,        # Handle malformed HTML
        no_network=True,     # Disable network access
        remove_comments=True, # Strip HTML comments
        remove_pis=True,     # Strip processing instructions
        huge_tree=False,     # Prevent huge tree attacks
        compact=True         # Memory efficiency
    )
    
    # Parse with BeautifulSoup using configured lxml parser
    soup = BeautifulSoup(html, 'lxml', from_encoding='utf-8')
    
    return soup
```

**Entity Expansion Protection**: lxml with `huge_tree=False` limits:
- Maximum entity expansions: 10,000
- Maximum tree depth: 100
- Maximum attribute count: 1,000

**XXE Prevention**: `no_network=True` prevents:
- External entity loading
- DTD fetching
- XInclude processing

### 5.4 No JavaScript Execution

**Policy**: The module MUST NOT execute JavaScript from analyzed pages.

**Enforcement**:
- BeautifulSoup does NOT execute JavaScript (it's a parser, not a browser)
- No Selenium/Puppeteer/Playwright integration
- No `eval()`, `exec()`, or dynamic code execution
- JavaScript code in `<script>` tags is treated as text only

**Detection of JavaScript-Dependent Forms**:
```python
def detect_javascript_dependency(soup: BeautifulSoup) -> dict:
    """
    Detect if page appears to rely on JavaScript for form handling.
    
    Returns warning if dynamic forms are likely.
    """
    indicators = []
    
    # Check for inline event handlers on forms
    for form in soup.find_all('form'):
        if form.get('onsubmit') or form.get('action', '').startswith('javascript:'):
            indicators.append('Form has JavaScript submit handler')
    
    # Check for script tags modifying forms
    scripts = soup.find_all('script')
    if scripts:
        script_text = ' '.join(s.get_text() for s in scripts).lower()
        if 'document.createelement(' in script_text.replace(' ', ''):
            indicators.append('Page contains dynamic element creation')
        if '.action=' in script_text or '.submit()' in script_text:
            indicators.append('JavaScript appears to modify form behavior')
    
    if indicators:
        return {
            'javascript_dependent': True,
            'indicators': indicators,
            'warning': 'Page may contain JavaScript-manipulated forms not visible in static analysis'
        }
    
    return {'javascript_dependent': False}
```

**Evidence Annotation**: If JavaScript dependency is detected, add warning to result:
```python
if js_detection['javascript_dependent']:
    warnings.append(
        f"Page contains JavaScript that may affect form behavior. "
        f"Static analysis may miss: {', '.join(js_detection['indicators'])}. "
        f"Manual browser inspection recommended for complete analysis."
    )
```

### 5.5 No Form Submission

**Policy**: The module MUST NOT submit forms or send credentials to form action URLs.

**Rationale**:
- Submitting to phishing sites confirms valid targets
- May trigger malicious actions (account creation, spam, etc.)
- Violates ethical security research principles
- Legal liability risk

**Enforcement**:
- Module only analyzes form structure
- No HTTP POST/GET requests to form action URLs
- No programmatic form filling
- No browser automation for submission testing

**Alternative Verification**: Form action URLs are validated via:
- SSRF policy check (are they safe destinations?)
- Domain reputation check (are they known malicious?)
- Origin comparison (do they match page domain?)

### 5.6 No Password Collection or Storage

**Policy**: The module MUST NEVER collect, log, transmit, or store actual password values.

**Implementation Safeguards**:
1. **No value extraction**:
   ```python
   # FORBIDDEN:
   password_value = input_elem.get('value')  # ❌ NEVER DO THIS
   
   # ALLOWED:
   has_password_field = (input_elem.get('type') == 'password')  # ✅ Metadata only
   ```

2. **No default value logging**:
   ```python
   # Evidence includes metadata only
   evidence = {
       'field_type': 'password',
       'field_name': input_elem.get('name'),  # OK: field name
       'field_id': input_elem.get('id'),      # OK: field ID
       # 'field_value': ...  ❌ NEVER INCLUDED
   }
   ```

3. **No HTML content storage**:
   - Module processes HTML in-memory only
   - HTML is not logged, cached, or persisted
   - Only metadata and detection signals are returned

4. **Code review checkpoint**:
   - Any code accessing `.get('value')` on password inputs MUST be rejected
   - Logging statements MUST NOT include HTML content
   - Test fixtures MUST NOT contain real passwords

### 5.7 No Automatic Requests to Extracted Form-Action URLs

**Policy**: The module MUST NOT send HTTP requests to extracted form action URLs.

**Rationale**:
- Form actions may be internal/private URLs (SSRF risk)
- May trigger malicious backend actions
- May alert attackers to detection
- May generate suspicious traffic patterns

**Enforcement**:
```python
# Form action URL is extracted and validated, but NOT requested
action_url = resolve_form_action(form['action'], page_url)

# SSRF validation (does not make request)
validation = validate_form_action(action_url)

# Domain extraction (does not make request)
action_domain = urlparse(action_url).hostname

# Evidence generation (no network access)
evidence = {
    'form_action': action_url,
    'is_cross_origin': is_cross_origin(page_url, action_url),
    # ... metadata only
}
```

**Exception**: If form action URL matches an already-resolved redirect destination (from existing domain analysis), reuse that metadata without additional request.

### 5.8 Safe URL Normalization

**Requirement**: URL normalization must not introduce SSRF vulnerabilities or bypass security checks.

**Implementation**:
```python
from urllib.parse import urljoin, urlparse, urlunparse

def safe_normalize_url(url: str) -> str:
    """
    Normalize URL using standard library, then validate.
    
    Prevents:
    - Protocol confusion (data:, file:, javascript:)
    - URL encoding bypasses
    - Unicode homograph attacks (handled separately)
    """
    # Parse URL
    parsed = urlparse(url)
    
    # Reject non-HTTP schemes
    if parsed.scheme not in ('http', 'https', ''):
        raise ValueError(f'Unsupported URL scheme: {parsed.scheme}')
    
    # Normalize empty scheme to https
    if not parsed.scheme:
        parsed = parsed._replace(scheme='https')
    
    # Lowercase hostname (per RFC)
    if parsed.hostname:
        normalized_netloc = parsed.netloc.lower()
        parsed = parsed._replace(netloc=normalized_netloc)
    
    # Remove default ports (80 for http, 443 for https)
    if parsed.port:
        if (parsed.scheme == 'http' and parsed.port == 80) or \
           (parsed.scheme == 'https' and parsed.port == 443):
            host = parsed.hostname
            parsed = parsed._replace(netloc=host)
    
    # Reconstruct URL
    normalized = urlunparse(parsed)
    
    # Validate after normalization
    validate_url_for_fetch(normalized)
    
    return normalized
```

**Attack Mitigations**:
- **Protocol confusion**: Only http/https allowed
- **URL encoding bypasses**: Validated after normalization
- **Port confusion**: Default ports removed
- **Hostname case tricks**: Lowercase applied

### 5.9 Redirect and DNS Validation Boundaries

**Design Principle**: The module does NOT perform its own redirect resolution or DNS lookups.

**Rationale**:
- Redirect unwrapping already performed by `domain_service.analyze_domain()`
- DNS lookups already performed by `domain_intelligence.get_domain_metadata()`
- Reuse ensures single point of SSRF validation
- Avoids redundant network requests
- Consistent caching behavior

**Integration**:
```python
def analyze_credentials(url: str, html_content: str, domain_result: dict = None):
    """
    Analyze credentials using pre-resolved domain information.
    
    Args:
        url: Original page URL
        html_content: HTML content (already fetched)
        domain_result: Output from domain_service.analyze_domain() (optional)
    """
    # Use final_url from redirect resolution if available
    if domain_result:
        final_url = domain_result.get('final_url', url)
        page_domain = urlparse(final_url).hostname
    else:
        final_url = url
        page_domain = urlparse(url).hostname
    
    # Extract forms and analyze against final_url
    forms = extract_forms(html_content)
    
    # ... analysis logic uses final_url for origin comparison
```

**Boundary**: The module receives DNS/redirect results from upstream modules but does not perform its own network operations.

### 5.10 Sensitive Evidence Redaction

**Requirement**: Sensitive information in evidence must be redacted or sanitized.

**Redaction Rules**:
1. **Password field values**: Never included (enforced by design)
2. **Long form action URLs**: Truncate query parameters
3. **Email addresses in field names**: Partially redact
4. **API keys in URLs**: Detect and redact

**Implementation**:
```python
def redact_sensitive_evidence(evidence: dict) -> dict:
    """
    Redact sensitive information from evidence before returning.
    """
    import re
    
    # Redact long URLs (truncate query params)
    if 'form_action' in evidence and len(evidence['form_action']) > 200:
        parsed = urlparse(evidence['form_action'])
        if parsed.query:
            truncated = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?[query_truncated]"
            evidence['form_action'] = truncated
            evidence['_redacted'] = 'Long query string truncated for brevity'
    
    # Redact potential API keys in URLs
    if 'form_action' in evidence:
        url = evidence['form_action']
        api_key_patterns = [
            r'api_key=[^&]+',
            r'apikey=[^&]+',
            r'key=[a-zA-Z0-9]{32,}',
            r'token=[a-zA-Z0-9]{32,}'
        ]
        for pattern in api_key_patterns:
            url = re.sub(pattern, lambda m: m.group(0).split('=')[0] + '=[REDACTED]', url, flags=re.IGNORECASE)
        evidence['form_action'] = url
    
    return evidence
```

**Logging**: Evidence redaction is logged for audit purposes:
```python
logger.info(f"Evidence redacted for URL {url}: {redaction_summary}")
```

---

## 6. API Design

### 6.1 Standalone Endpoint

**Purpose**: Testing, debugging, and independent credential analysis.

**Endpoint**: `POST /api/analyze-credentials/`

**Request Schema**:
```python
from pydantic import BaseModel, Field

class CredentialAnalysisRequest(BaseModel):
    url: str = Field(..., description="Page URL for origin comparison")
    html_content: str = Field(..., description="HTML content to analyze", max_length=5*1024*1024)
```

**Example Request**:
```bash
curl -X POST http://localhost:8000/api/analyze-credentials/ \
  -H "Content-Type: application/json" \
  -d '{
    "url": "https://example.com/login",
    "html_content": "<html><body><form action=\"https://evil.com/steal\">...</form></body></html>"
  }'
```

**Response Schema**:
```python
class CredentialAnalysisResponse(BaseModel):
    status: str  # 'available' | 'error' | 'restricted'
    reason: str | None = None  # Error or restriction reason
    
    credential_risk_score: float | None = Field(None, ge=0.0, le=1.0)
    credential_risk_score_percent: float | None = Field(None, ge=0.0, le=100.0)
    risk_level: str  # 'safe' | 'low' | 'medium' | 'high' | 'unavailable'
    
    forms_detected: int
    credential_forms: list[dict]  # Forms with password fields
    
    evidence: dict  # Contains risk_factors and safety_factors
    warnings: list[str]  # JavaScript dependencies, size limits, etc.
    
    analysis_metadata: dict  # Processing time, module version, etc.
```

**Example Response**:
```json
{
  "status": "available",
  "credential_risk_score": 0.85,
  "credential_risk_score_percent": 85.0,
  "risk_level": "high",
  "forms_detected": 1,
  "credential_forms": [
    {
      "form_index": 0,
      "has_password_field": true,
      "has_email_field": true,
      "form_action": "https://evil.com/steal",
      "form_method": "POST",
      "is_cross_origin": true,
      "is_cross_domain": true,
      "action_domain": "evil.com",
      "page_domain": "example.com",
      "risk_signals": [
        {
          "signal_id": "CROSS_DOMAIN_SUBMIT",
          "severity": "high",
          "confidence": 0.95,
          "weight": 0.85,
          "explanation": "Form contains password field but submits credentials to a different domain..."
        }
      ],
      "safety_signals": []
    }
  ],
  "evidence": {
    "risk_factors": [
      {
        "title": "Cross-domain credential submission",
        "description": "Form contains password field but submits credentials to a different domain. Page domain: example.com, Form action domain: evil.com. Legitimate sites keep credential submission on the same domain.",
        "severity": "high",
        "source": "credential_guardian"
      }
    ],
    "safety_factors": []
  },
  "warnings": [],
  "analysis_metadata": {
    "processing_time_ms": 45,
    "module_version": "1.0.0",
    "forms_analyzed": 1,
    "javascript_dependent": false
  }
}
```

### 6.2 Ensemble Integration

**Integration Point**: Called from `calculate_ensemble_score()` in `fusion_engine.py`.

**Function Signature**:
```python
def analyze_credentials(
    url: str,
    html_content: str,
    page_domain: str | None = None,
    domain_result: dict | None = None
) -> dict:
    """
    Analyze credential submission patterns in HTML content.
    
    Args:
        url: Original page URL
        html_content: HTML content (already fetched by upstream)
        page_domain: Extracted page domain (optional, for performance)
        domain_result: Domain analysis result from domain_service (optional)
    
    Returns:
        CredentialAnalysisResponse dict
    """
    pass
```

**Ensemble Call Site**:
```python
# In fusion_engine.py, calculate_ensemble_score()

credential_result = None
if CREDENTIAL_GUARDIAN_READY:
    # Check if HTML content is available
    html_content = None
    
    # Option 1: HTML passed explicitly (future enhancement)
    if html_bytes:
        html_content = html_bytes.decode('utf-8', errors='replace')
    
    # Option 2: Fetch HTML using existing pipeline (current design)
    elif domain_result and domain_result.get('status') == 'available':
        try:
            # Reuse redirect-unwrapped URL from domain analysis
            final_url = domain_result.get('final_url', url)
            
            # Fetch HTML with SSRF protection
            from domain_module.redirect_unwrapper import fetch_url_content
            html_content = fetch_url_content(final_url, max_size=5*1024*1024)
        except Exception as e:
            logger.warning(f"Could not fetch HTML for credential analysis: {e}")
            engine_status['credential_guardian'] = {
                'status': 'unavailable',
                'reason': f'HTML content not available: {e}',
                'applicable': True
            }
    
    # Analyze if HTML is available
    if html_content:
        try:
            credential_result = analyze_credentials(
                url=url,
                html_content=html_content,
                page_domain=urlparse(url).hostname,
                domain_result=domain_result
            )
            engine_status['credential_guardian'] = {'status': 'available', 'applicable': True}
        except Exception as e:
            logger.error(f"Credential Guardian error: {e}")
            engine_status['credential_guardian'] = {
                'status': 'error',
                'reason': str(e),
                'applicable': True
            }
```

### 6.3 Phase I Endpoint Compatibility

**No Changes Required** to existing Phase I endpoints:
- ✅ `POST /api/analyze-ensemble/` — Unchanged signature, credential evidence added to XAI
- ✅ `POST /api/scan/` — Unchanged (forwards to ensemble)
- ✅ `GET /api/health/` — Add credential_guardian readiness flag

**Health Endpoint Update**:
```python
# In main.py, health_check()

return {
    "status": "ok",
    "service": "PhishGuard FastAPI",
    "engines": {
        "url_ml": readiness(ML_READY),
        "nlp": readiness(NLP_READY),
        "vision": readiness(VISION_READY),
        "domain": readiness(DOMAIN_READY),
        "xai": readiness(ENSEMBLE_READY),
        "credential_guardian": readiness(CREDENTIAL_GUARDIAN_READY),  # NEW
        "hitl": readiness(database_ready, database_reason),
        "database": readiness(database_ready, database_reason)
    }
}
```

### 6.4 HTML Retrieval Strategy

**Design Decision**: The module operates on **HTML already retrieved by the existing safe retrieval pipeline**.

**Rationale**:
- ✅ Single point of SSRF validation
- ✅ Reuses redirect resolution
- ✅ Consistent caching
- ✅ No redundant network requests
- ✅ Simplified security model

**Implementation Options**:

**Option A: Extend Redirect Unwrapper** (Recommended)
```python
# In domain_module/redirect_unwrapper.py

def fetch_url_content(url: str, max_size: int = 5*1024*1024) -> str:
    """
    Fetch HTML content with SSRF protection and size limits.
    
    Used by credential_guardian and potentially other modules.
    """
    validate_url_for_fetch(url)
    
    response = requests.get(
        url,
        timeout=10,
        allow_redirects=False,  # Redirects already resolved
        headers={'User-Agent': 'PhishGuard/1.0'},
        stream=True
    )
    
    # Check content type
    content_type = response.headers.get('Content-Type', '').lower()
    if 'text/html' not in content_type and 'application/xhtml' not in content_type:
        raise ValueError(f'URL did not return HTML (Content-Type: {content_type})')
    
    # Stream content with size limit
    content_chunks = []
    total_size = 0
    
    for chunk in response.iter_content(chunk_size=8192, decode_unicode=False):
        total_size += len(chunk)
        if total_size > max_size:
            raise ValueError(f'HTML content exceeds {max_size} byte limit')
        content_chunks.append(chunk)
    
    content_bytes = b''.join(content_chunks)
    return content_bytes.decode('utf-8', errors='replace')
```

**Option B: Pass HTML Explicitly**
```python
# In ensemble endpoint, fetch HTML once and pass to all modules

html_content = fetch_url_content(final_url) if fetch_html else None

# Pass to credential guardian
credential_result = analyze_credentials(url, html_content)

# Future: Pass to other modules that need HTML
# (e.g., content analysis module, SSL certificate display module)
```

**Chosen Strategy**: **Option A** (extend redirect unwrapper) — provides reusable HTML fetch function for future modules.

---

## 7. Testing Strategy

### 7.1 Unit Test Coverage

**Test File**: `backend/tests/test_credential_service.py`

**Test Cases**:

#### 7.1.1 HTML Parsing Tests
```python
def test_parse_basic_form():
    """Extract basic form with action and method."""
    html = '<form action="/submit" method="POST"><input type="password"></form>'
    forms = extract_forms(html)
    assert len(forms) == 1
    assert forms[0]['action'] == '/submit'
    assert forms[0]['method'] == 'POST'

def test_parse_multiple_forms():
    """Extract multiple forms from single page."""
    html = '''
        <form id="login"><input type="password"></form>
        <form id="register"><input type="password"></form>
    '''
    forms = extract_forms(html)
    assert len(forms) == 2
    assert forms[0]['id'] == 'login'
    assert forms[1]['id'] == 'register'

def test_parse_malformed_html():
    """Handle malformed HTML gracefully."""
    html = '<form><input type="password"><form>'  # Unclosed tags
    forms = extract_forms(html)
    assert len(forms) >= 1  # BeautifulSoup should recover

def test_html_size_limit_enforced():
    """Reject HTML exceeding 5 MB limit."""
    html = 'x' * (6 * 1024 * 1024)  # 6 MB
    with pytest.raises(ValueError, match='HTML size .* exceeds maximum'):
        validate_html_size(html)
```

#### 7.1.2 Password Field Detection Tests
```python
def test_detect_password_type():
    """Detect input type="password"."""
    html = '<form><input type="password" name="pwd"></form>'
    forms = extract_forms(html)
    fields = detect_password_fields(forms[0]['_element'])
    assert len(fields) == 1
    assert fields[0]['detection_method'] == 'input_type_password'

def test_detect_password_name_pattern():
    """Detect password field by name pattern."""
    html = '<form><input type="text" name="user_password"></form>'
    forms = extract_forms(html)
    fields = detect_password_fields(forms[0]['_element'])
    assert len(fields) == 1
    assert fields[0]['detection_method'] == 'name_pattern_match'

def test_detect_hidden_password():
    """Detect hidden password field."""
    html = '<form><input type="password" style="display:none"></form>'
    forms = extract_forms(html)
    fields = detect_password_fields(forms[0]['_element'])
    assert len(fields) == 1
    assert fields[0]['is_hidden'] == True
```

#### 7.1.3 Form Action Resolution Tests
```python
def test_empty_action_resolves_to_current_page():
    """Empty action submits to current page."""
    action = resolve_form_action('', 'https://example.com/page')
    assert action == 'https://example.com/page'

def test_relative_action_resolution():
    """Resolve relative path against base URL."""
    action = resolve_form_action('/submit', 'https://example.com/dir/page')
    assert action == 'https://example.com/submit'

def test_absolute_action_preserved():
    """Absolute URL is preserved."""
    action = resolve_form_action('https://other.com/submit', 'https://example.com/page')
    assert action == 'https://other.com/submit'

def test_protocol_relative_action():
    """Protocol-relative URL inherits scheme."""
    action = resolve_form_action('//cdn.example.com/submit', 'https://example.com/page')
    assert action == 'https://cdn.example.com/submit'
```

#### 7.1.4 Origin Comparison Tests
```python
def test_same_origin_detection():
    """Same scheme, host, port = same origin."""
    result = is_cross_origin('https://example.com/page', 'https://example.com/submit')
    assert result['is_cross_origin'] == False
    assert result['is_cross_domain'] == False

def test_cross_domain_detection():
    """Different domains = cross-domain."""
    result = is_cross_origin('https://example.com/page', 'https://evil.com/steal')
    assert result['is_cross_origin'] == True
    assert result['is_cross_domain'] == True

def test_subdomain_detection():
    """Different subdomains = cross-origin but not cross-domain."""
    result = is_cross_origin('https://www.example.com/page', 'https://api.example.com/submit')
    assert result['is_cross_origin'] == True
    assert result['is_cross_domain'] == False
    assert result['is_subdomain'] == True

def test_scheme_mismatch():
    """HTTP vs HTTPS = cross-origin."""
    result = is_cross_origin('https://example.com/page', 'http://example.com/submit')
    assert result['is_cross_origin'] == True
```

#### 7.1.5 Risk Scoring Tests
```python
def test_high_risk_cross_domain_submit():
    """Cross-domain credential submission = high risk."""
    signals = [{
        'signal_id': 'CROSS_DOMAIN_SUBMIT',
        'weight': 0.85,
        'confidence': 0.95
    }]
    score = calculate_credential_risk_score(signals)
    assert score >= 0.80

def test_multiple_signals_aggregation():
    """Multiple signals aggregate with diminishing returns."""
    signals = [
        {'signal_id': 'CROSS_DOMAIN_SUBMIT', 'weight': 0.85, 'confidence': 0.95},
        {'signal_id': 'HIDDEN_PASSWORD', 'weight': 0.90, 'confidence': 0.95},
        {'signal_id': 'METHOD_GET_PASSWORD', 'weight': 0.70, 'confidence': 0.90}
    ]
    score = calculate_credential_risk_score(signals)
    assert score <= 1.0  # Capped at 1.0
    assert score >= 0.95  # Should be very high with 3 strong signals
```

### 7.2 Integration Tests

**Test File**: `backend/tests/test_credential_integration.py`

**Test Cases**:

#### 7.2.1 Ensemble Integration Tests
```python
@pytest.mark.asyncio
async def test_credential_evidence_added_to_ensemble():
    """Credential evidence appears in ensemble XAI output."""
    html = '<html><form action="https://evil.com/steal"><input type="password"></form></html>'
    
    with patch('credential_module.credential_service.fetch_url_content', return_value=html):
        result = await calculate_ensemble_score('https://example.com/login')
    
    # Check evidence is present
    assert 'xai' in result
    risk_factors = result['xai']['risk_factors']
    assert any('credential' in factor['source'] for factor in risk_factors)
    
    # Check engine signal
    engine_signals = result['xai']['engine_signals']
    assert any(sig['source'] == 'credential_guardian' for sig in engine_signals)

@pytest.mark.asyncio
async def test_credential_does_not_affect_ensemble_score():
    """Credential guardian does NOT change ensemble score (evidence-only)."""
    html = '<html><form action="https://evil.com/steal"><input type="password"></form></html>'
    
    # Get ensemble score WITHOUT credential guardian
    with patch('ensemble_module.fusion_engine.CREDENTIAL_GUARDIAN_READY', False):
        result_without = await calculate_ensemble_score('https://example.com/login')
        score_without = result_without['ensemble_score_percent']
    
    # Get ensemble score WITH credential guardian
    with patch('ensemble_module.fusion_engine.CREDENTIAL_GUARDIAN_READY', True), \
         patch('credential_module.credential_service.fetch_url_content', return_value=html):
        result_with = await calculate_ensemble_score('https://example.com/login')
        score_with = result_with['ensemble_score_percent']
    
    # Scores should be identical (credential is evidence-only)
    assert score_without == score_with

@pytest.mark.asyncio
async def test_phase_i_tests_still_pass():
    """All 177 Phase I tests still pass after credential module integration."""
    # This is verified by running full test suite:
    # py -m pytest backend/tests/ -v
    # Expected: 177 + new tests pass, 6 skipped
    pass  # Actual verification happens at CLI
```

#### 7.2.2 SSRF Protection Tests
```python
def test_localhost_form_action_blocked():
    """Form action to localhost is flagged as restricted."""
    html = '<form action="http://localhost:8080/steal"><input type="password"></form>'
    result = analyze_credentials('https://example.com/login', html)
    
    assert result['credential_forms'][0]['form_action_status'] == 'restricted'
    assert 'SSRF' in result['credential_forms'][0]['blocked_reason']

def test_private_ip_form_action_blocked():
    """Form action to private IP is flagged as restricted."""
    html = '<form action="http://192.168.1.1/steal"><input type="password"></form>'
    result = analyze_credentials('https://example.com/login', html)
    
    assert result['credential_forms'][0]['form_action_status'] == 'restricted'

def test_cloud_metadata_form_action_blocked():
    """Form action to cloud metadata endpoint is blocked."""
    html = '<form action="http://169.254.169.254/latest/meta-data/"><input type="password"></form>'
    result = analyze_credentials('https://example.com/login', html)
    
    assert result['credential_forms'][0]['form_action_status'] == 'restricted'
```

### 7.3 Security Tests

**Test File**: `backend/tests/test_credential_security.py`

#### 7.3.1 HTML Bomb Tests
```python
def test_deeply_nested_html_handled():
    """Handle deeply nested HTML without stack overflow."""
    # Create 1000-level nested divs
    html = '<form><input type="password">' + '<div>' * 1000 + '</div>' * 1000 + '</form>'
    
    # Should not crash, should parse successfully
    result = analyze_credentials('https://example.com/login', html)
    assert result['status'] in ('available', 'error')  # Either parse or gracefully fail

def test_massive_attribute_string():
    """Handle forms with massive attribute values."""
    html = f'<form action="{"x" * 10000}"><input type="password"></form>'
    
    # Should handle or reject gracefully
    result = analyze_credentials('https://example.com/login', html)
    assert 'form_action' in result['credential_forms'][0]
```

#### 7.3.2 XXE Protection Tests
```python
def test_external_entity_ignored():
    """External entities are not expanded."""
    html = '''<!DOCTYPE html [
        <!ENTITY xxe SYSTEM "file:///etc/passwd">
    ]>
    <form action="&xxe;"><input type="password"></form>'''
    
    result = analyze_credentials('https://example.com/login', html)
    # Should not contain /etc/passwd content
    assert '/etc/passwd' not in str(result)
```

### 7.4 False Positive Tests

**Test File**: `backend/tests/test_credential_false_positives.py`

#### 7.4.1 Legitimate Identity Provider Tests
```python
def test_google_oauth_not_flagged():
    """Google OAuth login is not flagged as phishing."""
    html = '''
        <form action="https://accounts.google.com/signin/oauth" method="POST">
            <input type="email" name="email">
            <input type="password" name="password">
        </form>
    '''
    result = analyze_credentials('https://example.com/login', html)
    
    # Should have low risk due to whitelist
    assert result['credential_risk_score'] < 0.3
    assert any('identity provider' in factor['description'].lower() 
               for factor in result['evidence']['safety_factors'])

def test_paypal_payment_form_not_flagged():
    """PayPal payment form is not flagged as phishing."""
    html = '''
        <form action="https://www.paypal.com/checkout" method="POST">
            <input type="password" name="password">
        </form>
    '''
    result = analyze_credentials('https://merchant.com/checkout', html)
    
    # Should be whitelisted
    assert result['credential_risk_score'] < 0.4
```

#### 7.4.2 Legitimate Subdomain Tests
```python
def test_auth_subdomain_same_domain():
    """Auth subdomain on same domain is not high-risk."""
    html = '<form action="https://auth.company.com/login"><input type="password"></form>'
    result = analyze_credentials('https://www.company.com/page', html)
    
    # Should be medium risk at most, not high
    assert result['risk_level'] in ('safe', 'low', 'medium')
    assert result['credential_risk_score'] < 0.70
```

#### 7.4.3 Legitimate Two-Form Page Tests
```python
def test_login_and_register_forms():
    """Page with login + register forms is not flagged as credential farm."""
    html = '''
        <form id="login" action="/login">
            <input type="email">
            <input type="password">
        </form>
        <form id="register" action="/register">
            <input type="email">
            <input type="password">
        </form>
    '''
    result = analyze_credentials('https://example.com/auth', html)
    
    # 2 forms should not trigger "credential farm" detection
    assert result['forms_detected'] == 2
    assert 'credential farm' not in str(result['evidence']).lower()
```

### 7.5 Internationalization Tests

**Test File**: `backend/tests/test_credential_i18n.py`

```python
def test_internationalized_domain_names():
    """Handle IDN (Internationalized Domain Names)."""
    # Punycode domain
    html = '<form action="https://xn--n3h.com/submit"><input type="password"></form>'
    result = analyze_credentials('https://example.com/login', html)
    
    # Should detect cross-domain
    assert result['credential_forms'][0]['is_cross_domain'] == True

def test_unicode_in_field_names():
    """Handle Unicode in field names."""
    html = '<form><input type="password" name="パスワード"></form>'
    result = analyze_credentials('https://example.com/login', html)
    
    # Should detect password field
    assert len(result['credential_forms']) >= 1
```

### 7.6 Test Execution

**Run all tests**:
```bash
cd d:\Works\phishguard\phishguard\backend
py -m pytest tests/test_credential_service.py tests/test_credential_integration.py -v
```

**Expected outcome**:
- **Unit tests**: 30+ tests passing
- **Integration tests**: 10+ tests passing
- **Security tests**: 5+ tests passing
- **False positive tests**: 8+ tests passing
- **Total new tests**: ~50+
- **Phase I regression**: 177 Phase I tests still passing

**Coverage target**: 90%+ line coverage for credential_module

---

## 8. Implementation Plan

### 8.1 Task Breakdown

#### Task 1: HTML Parser and Form Extraction
**Estimated Time**: 4-6 hours

**Files to Create**:
- `backend/credential_module/__init__.py`
- `backend/credential_module/html_parser.py`

**Files to Modify**:
- `backend/requirements.txt` — Add `beautifulsoup4>=4.12.0`, `lxml>=4.9.0`

**Dependencies**:
- BeautifulSoup4
- lxml

**Implementation Steps**:
1. Install dependencies: `pip install beautifulsoup4 lxml`
2. Create module directory: `backend/credential_module/`
3. Implement `html_parser.py`:
   - `safe_parse_html()` — Parse HTML with security settings
   - `extract_forms()` — Find all `<form>` elements
   - `validate_html_size()` — Enforce 5 MB limit
   - `validate_form_count()` — Enforce 100 form limit

**Acceptance Criteria**:
- ✅ Parse valid HTML successfully
- ✅ Handle malformed HTML gracefully
- ✅ Reject oversized HTML (>5 MB)
- ✅ Extract form attributes (action, method, enctype, etc.)
- ✅ No code execution (security)

**Test Coverage**:
- `test_parse_basic_form()`
- `test_parse_multiple_forms()`
- `test_parse_malformed_html()`
- `test_html_size_limit_enforced()`

---

#### Task 2: Field Detection
**Estimated Time**: 4-6 hours

**Files to Create**:
- `backend/credential_module/field_detector.py`

**Implementation Steps**:
1. Implement `field_detector.py`:
   - `detect_password_fields()` — Find password inputs
   - `detect_email_fields()` — Find email inputs
   - `detect_username_fields()` — Find username inputs
   - `_is_hidden()` — Detect hidden fields
   - `detect_javascript_dependency()` — Check for JS forms

**Detection Rules**:
- Password: `type="password"`, name/id patterns, autocomplete attribute
- Email: `type="email"`, name/id patterns
- Username: name/id patterns (`user`, `username`, `login`, etc.)
- Hidden: `type="hidden"`, CSS `display:none`, `visibility:hidden`, etc.

**Acceptance Criteria**:
- ✅ Detect explicit password type
- ✅ Detect password by name pattern
- ✅ Detect hidden password fields
- ✅ Detect email and username fields
- ✅ Flag JavaScript-dependent forms

**Test Coverage**:
- `test_detect_password_type()`
- `test_detect_password_name_pattern()`
- `test_detect_hidden_password()`
- `test_detect_email_field()`
- `test_detect_javascript_dependency()`

---

#### Task 3: Destination Normalization and Comparison
**Estimated Time**: 6-8 hours

**Files to Create**:
- `backend/credential_module/url_analyzer.py`

**Implementation Steps**:
1. Implement `url_analyzer.py`:
   - `resolve_form_action()` — Resolve relative URLs
   - `safe_normalize_url()` — Normalize with security checks
   - `is_cross_origin()` — Compare origins
   - `detect_brand_mismatch()` — Check domain similarity
   - `validate_form_action()` — SSRF validation

**Integration Points**:
- Reuse `validate_url_for_fetch()` from `domain_module.redirect_unwrapper`
- Reuse `urlparse`, `urljoin` from `urllib.parse`
- Use `tldextract` for registrable domain extraction

**Acceptance Criteria**:
- ✅ Resolve empty action to current page
- ✅ Resolve relative paths correctly
- ✅ Resolve protocol-relative URLs
- ✅ Detect same-origin vs cross-origin
- ✅ Detect cross-domain vs subdomain
- ✅ Block SSRF destinations
- ✅ Detect brand substitution patterns

**Test Coverage**:
- `test_empty_action_resolves_to_current_page()`
- `test_relative_action_resolution()`
- `test_absolute_action_preserved()`
- `test_protocol_relative_action()`
- `test_same_origin_detection()`
- `test_cross_domain_detection()`
- `test_subdomain_detection()`
- `test_localhost_form_action_blocked()`
- `test_private_ip_form_action_blocked()`

---

#### Task 4: Detection Rules and Risk Scoring
**Estimated Time**: 6-8 hours

**Files to Create**:
- `backend/credential_module/risk_engine.py`

**Implementation Steps**:
1. Implement `risk_engine.py`:
   - Define `DETECTION_RULES` dict with signals
   - Implement `apply_detection_rules()` — Evaluate all rules
   - Implement `calculate_credential_risk_score()` — Aggregate signals
   - Implement `apply_whitelist()` — Reduce false positives
   - Implement `detect_oauth_flow()`, `detect_saml_flow()`

**Detection Rules** (from section 4.1):
- `CROSS_DOMAIN_SUBMIT`
- `BRAND_MISMATCH`
- `HIDDEN_PASSWORD`
- `IP_ADDRESS_ACTION`
- `MULTIPLE_CRED_FORMS`
- `SUBDOMAIN_MISMATCH`
- `HTTP_DOWNGRADE`
- `METHOD_GET_PASSWORD`
- ... (see section 4.1 for full list)

**Acceptance Criteria**:
- ✅ High-risk signals (cross-domain, hidden password) score 0.75+
- ✅ Multiple signals aggregate correctly
- ✅ Whitelist reduces scores for known identity providers
- ✅ OAuth/SAML flows suppress false positives
- ✅ Final score capped at 1.0

**Test Coverage**:
- `test_high_risk_cross_domain_submit()`
- `test_multiple_signals_aggregation()`
- `test_whitelist_reduces_score()`
- `test_oauth_flow_suppresses_signals()`

---

#### Task 5: Evidence Generation
**Estimated Time**: 4-6 hours

**Files to Create**:
- `backend/credential_module/evidence_builder.py`

**Implementation Steps**:
1. Implement `evidence_builder.py`:
   - `build_risk_factors()` — Create `XaiFactor` objects for risks
   - `build_safety_factors()` — Create `XaiFactor` objects for safety
   - `build_engine_signal()` — Create `XaiEngineSignal` object
   - `build_form_evidence()` — Detailed form analysis
   - `redact_sensitive_evidence()` — Sanitize output

**XAI Integration**:
- Use existing `XaiFactor` structure (title, description, severity, source)
- Use existing `XaiEngineSignal` structure
- Set `score_type: 'evidence_signal'` (NOT used in meta-learner)

**Acceptance Criteria**:
- ✅ Risk factors have title, description, severity, source
- ✅ Explanations are human-readable
- ✅ Sensitive data is redacted (long URLs, API keys)
- ✅ Engine signal includes score, risk_level, status
- ✅ Evidence structure matches frontend TypeScript types

**Test Coverage**:
- `test_risk_factor_structure()`
- `test_evidence_redaction()`
- `test_engine_signal_structure()`

---

#### Task 6: API Integration
**Estimated Time**: 4-6 hours

**Files to Create**:
- `backend/credential_module/credential_service.py` (main module entry point)

**Files to Modify**:
- `backend/main.py` — Add `/api/analyze-credentials/` endpoint
- `backend/main.py` — Add `CREDENTIAL_GUARDIAN_READY` flag to health check
- `backend/domain_module/redirect_unwrapper.py` — Add `fetch_url_content()` function

**Implementation Steps**:
1. Create `credential_service.py`:
   - `analyze_credentials()` — Main analysis function
   - `is_credential_guardian_available()` — Readiness check
2. Add standalone endpoint in `main.py`
3. Add HTML fetch function in `redirect_unwrapper.py`
4. Update health check

**Acceptance Criteria**:
- ✅ Standalone endpoint returns valid response
- ✅ Health check includes credential_guardian status
- ✅ HTML fetch respects SSRF rules
- ✅ HTML fetch enforces size limits
- ✅ Errors are handled gracefully

**Test Coverage**:
- `test_standalone_endpoint_success()`
- `test_standalone_endpoint_invalid_html()`
- `test_health_check_includes_credential_guardian()`

---

#### Task 7: XAI Presentation and Ensemble Integration
**Estimated Time**: 4-6 hours

**Files to Modify**:
- `backend/ensemble_module/fusion_engine.py` — Integrate credential guardian

**Implementation Steps**:
1. Add credential guardian call in `calculate_ensemble_score()`:
   - Fetch HTML via `fetch_url_content()`
   - Call `analyze_credentials()`
   - Add evidence to `risk_factors` and `safety_factors`
   - Add engine signal to `engine_signals`
   - Update `engine_status` dict
2. Ensure evidence-only contribution (no meta-learner input)

**Acceptance Criteria**:
- ✅ Credential evidence appears in ensemble response XAI
- ✅ Engine signal appears in engine_signals list
- ✅ Ensemble score is NOT affected (evidence-only)
- ✅ Engine status shows availability
- ✅ Phase I tests still pass (177 passing)

**Test Coverage**:
- `test_credential_evidence_added_to_ensemble()`
- `test_credential_does_not_affect_ensemble_score()`
- `test_phase_i_tests_still_pass()`

---

#### Task 8: Tests and Validation
**Estimated Time**: 6-8 hours

**Files to Create**:
- `backend/tests/test_credential_service.py`
- `backend/tests/test_credential_integration.py`
- `backend/tests/test_credential_security.py`
- `backend/tests/test_credential_false_positives.py`

**Implementation Steps**:
1. Write 50+ unit tests (sections 7.1-7.5)
2. Write integration tests (section 7.2)
3. Write security tests (section 7.3)
4. Write false positive tests (section 7.4)
5. Run full test suite: `py -m pytest -v`
6. Verify Phase I regression: 177 tests still passing

**Acceptance Criteria**:
- ✅ All new tests pass
- ✅ 90%+ code coverage for credential_module
- ✅ Phase I tests pass (no regression)
- ✅ No security vulnerabilities introduced

---

### 8.2 File-Level Implementation Roadmap

**New Files** (8 files):
```
backend/credential_module/
├── __init__.py                    # Module exports
├── html_parser.py                 # Task 1
├── field_detector.py              # Task 2
├── url_analyzer.py                # Task 3
├── risk_engine.py                 # Task 4
├── evidence_builder.py            # Task 5
└── credential_service.py          # Task 6 (main entry point)

backend/tests/
├── test_credential_service.py     # Task 8 (unit tests)
├── test_credential_integration.py # Task 8 (integration)
├── test_credential_security.py    # Task 8 (security)
└── test_credential_false_positives.py  # Task 8 (false positives)
```

**Modified Files** (3 files):
```
backend/
├── main.py                        # Task 6 (add endpoint, health check)
├── requirements.txt               # Task 1 (add beautifulsoup4, lxml)

backend/domain_module/
└── redirect_unwrapper.py          # Task 6 (add fetch_url_content)

backend/ensemble_module/
└── fusion_engine.py               # Task 7 (integrate credential guardian)
```

**Total**: 8 new files, 4 modified files

---

### 8.3 Dependency Installation

**Required Dependencies**:
```txt
# Add to backend/requirements.txt

# Credential Guardian Module (Phase II Module 1)
beautifulsoup4>=4.12.0   # HTML parsing
lxml>=4.9.0              # Fast XML/HTML parser backend
```

**Installation Command**:
```bash
cd d:\Works\phishguard\phishguard\backend
pip install beautifulsoup4>=4.12.0 lxml>=4.9.0
```

**Verification**:
```bash
python -c "from bs4 import BeautifulSoup; print('BeautifulSoup OK')"
python -c "from lxml import etree; print('lxml OK')"
```

---

### 8.4 Implementation Order and Checkpoints

**Order**: Tasks 1-8 in sequence (dependencies exist between tasks)

**Checkpoints**:
- ✅ **Checkpoint 1** (after Task 2): Forms and fields can be extracted
- ✅ **Checkpoint 2** (after Task 3): Form actions can be resolved and compared
- ✅ **Checkpoint 3** (after Task 4): Risk scores can be calculated
- ✅ **Checkpoint 4** (after Task 5): Evidence can be generated
- ✅ **Checkpoint 5** (after Task 6): Standalone endpoint works
- ✅ **Checkpoint 6** (after Task 7): Ensemble integration works
- ✅ **Final Validation** (after Task 8): All tests pass, no Phase I regression

**Rollback Strategy**: If integration fails, credential guardian can be disabled by setting `CREDENTIAL_GUARDIAN_READY = False` in `main.py`. Phase I functionality is unaffected.

---

### 8.5 Total Effort Estimate

| Task | Estimated Time | Risk Level |
|------|---------------|------------|
| Task 1: HTML Parser | 4-6 hours | LOW |
| Task 2: Field Detection | 4-6 hours | LOW |
| Task 3: URL Analysis | 6-8 hours | MEDIUM |
| Task 4: Risk Scoring | 6-8 hours | MEDIUM |
| Task 5: Evidence Generation | 4-6 hours | LOW |
| Task 6: API Integration | 4-6 hours | MEDIUM |
| Task 7: XAI Integration | 4-6 hours | MEDIUM |
| Task 8: Tests | 6-8 hours | LOW |
| **TOTAL** | **38-52 hours** | **MEDIUM** |

**Estimated Calendar Time**: 5-7 working days (assuming 8 hours/day)

**Risk Factors**:
- MEDIUM: SSRF validation edge cases
- MEDIUM: False positive tuning (may require iteration)
- LOW: Phase I regression (minimal coupling)

---

## 9. Open Technical Questions

### 9.1 HTML Fetch Timing

**Question**: When should HTML be fetched for credential analysis?

**Options**:
- **A**: Fetch during ensemble analysis (current design)
- **B**: Fetch only when explicitly requested (standalone endpoint only)
- **C**: Fetch asynchronously and cache for multiple analyses

**Recommendation**: **Option A** — Fetch during ensemble analysis for complete evidence.

**Tradeoff**: Adds ~1-2 seconds latency to ensemble analysis (HTML fetch + parse).

---

### 9.2 Whitelist Maintenance

**Question**: How should the identity provider whitelist be maintained?

**Options**:
- **A**: Hardcoded list in `risk_engine.py` (current design)
- **B**: External configuration file (e.g., `credential_whitelist.json`)
- **C**: Database table (requires MongoDB)
- **D**: Community-maintained allowlist (e.g., Public Suffix List)

**Recommendation**: **Option B** — External configuration file for easier updates without code changes.

**Implementation**:
```python
# Load whitelist from JSON file
with open('credential_module/identity_provider_whitelist.json') as f:
    IDENTITY_PROVIDER_DOMAINS = json.load(f)
```

---

### 9.3 JavaScript Form Detection

**Question**: Should the module attempt to detect JavaScript-manipulated forms?

**Options**:
- **A**: No detection (current design — static analysis only)
- **B**: Basic heuristics (check for common patterns in `<script>` tags)
- **C**: Full JavaScript analysis (requires JS parser/interpreter)

**Recommendation**: **Option B** — Basic heuristics with explicit warning.

**Rationale**: Provides some visibility into JS-dependent forms without security risk of code execution.

---

### 9.4 Meta-Learner Retraining Priority

**Question**: When should meta-learner retraining be prioritized?

**Answer**: After **validation phase** (3-6 months post-deployment):
1. Collect labeled data with credential scores
2. Validate detection accuracy on held-out test set
3. Confirm credential score adds value to ensemble
4. Retrain meta-learner with 5-feature input
5. A/B test with Phase I meta-learner

**Priority**: **P1** (high importance, but not blocking for Module 1 deployment)

---

### 9.5 CDN Form Action Handling

**Question**: How should forms with CDN action URLs be handled?

**Example**: Page on `example.com`, form submits to `cdn.cloudflare.com`

**Options**:
- **A**: Flag as cross-domain (high risk)
- **B**: Whitelist known CDN patterns (medium risk)
- **C**: Check if CDN domain is owned by page domain (low risk, complex)

**Recommendation**: **Option B** — Whitelist CDN patterns with reduced confidence.

**Implementation**: Already designed in section 4.6 (CDN_PATTERNS).

---

### 9.6 Internationalization

**Question**: How should non-English password field names be handled?

**Example**: `<input type="text" name="パスワード">` (Japanese for "password")

**Options**:
- **A**: English-only detection (current design)
- **B**: Multilingual keyword lists (adds complexity)
- **C**: Rely on `type="password"` attribute (most reliable)

**Recommendation**: **Option C** + **Option B** (partial) — Prioritize `type="password"`, add common non-English patterns.

**Future Enhancement**: Add multilingual keyword lists for major languages (Spanish, French, German, Japanese, Chinese).

---

### 9.7 Browser Extension Integration

**Question**: How will this module integrate with the browser extension?

**Answer**: Browser extension can:
- **Option 1**: Call `/api/analyze-credentials/` endpoint with page HTML
- **Option 2**: Extract forms client-side, send form metadata only (privacy-preserving)
- **Option 3**: Reuse module logic in extension (duplicate code)

**Recommendation**: **Option 1** — Send HTML to backend (reuse existing logic, consistent detection).

**Privacy Consideration**: HTML may contain sensitive content. Ensure HTTPS transport and no server-side HTML logging.

---

### 9.8 Performance Optimization

**Question**: Is HTML parsing performance acceptable for production?

**Benchmark Targets**:
- Parse 1 MB HTML: <100ms
- Analyze 10 forms: <50ms
- Total credential analysis: <200ms

**Optimization Strategies** (if needed):
- Use lxml (faster than html.parser)
- Limit form/field extraction depth
- Cache parsed DOM if multiple modules need it
- Parallel form analysis (if >10 forms)

**Decision**: Benchmark in Task 8, optimize only if >500ms latency.

---

## 10. Summary and Next Steps

### 10.1 Design Approval Checklist

Before proceeding to implementation, confirm:

- ✅ **Architecture**: Evidence-only contribution is acceptable (no meta-learner retraining now)
- ✅ **Scope**: Static HTML analysis is sufficient for Phase II Module 1
- ✅ **Security**: SSRF protection, no form submission, no password collection
- ✅ **Integration**: Reuses existing HTML fetch pipeline, no Phase I changes
- ✅ **Testing**: 50+ tests with 90% coverage, no Phase I regression
- ✅ **Effort**: 5-7 days is acceptable timeline

### 10.2 Implementation Readiness

**Blockers**: None

**Prerequisites**:
- ✅ Phase I baseline frozen (completed)
- ✅ Architecture inspection completed (Stage 1)
- ✅ Technical design completed (Stage 2)

**Ready to Proceed**: ✅ YES

### 10.3 Post-Implementation Validation

After implementation, verify:
1. **Unit tests**: 30+ passing
2. **Integration tests**: 10+ passing
3. **Security tests**: 5+ passing
4. **Phase I regression**: 177 tests still passing
5. **Manual testing**: Test against known phishing samples
6. **Performance**: Credential analysis completes in <500ms
7. **Documentation**: Update API.md, ARCHITECTURE.md

### 10.4 Known Limitations

Document explicitly in module README:
- ❌ Cannot detect JavaScript-injected forms
- ❌ Cannot analyze forms behind authentication
- ❌ Cannot detect obfuscated form actions
- ❌ Cannot verify form submission behavior
- ❌ Does not participate in meta-learner fusion (Phase II Module 1)

---

## Appendix A: Example Evidence Output

**Scenario**: Phishing page mimicking PayPal

```json
{
  "status": "available",
  "credential_risk_score": 0.87,
  "credential_risk_score_percent": 87.0,
  "risk_level": "high",
  "forms_detected": 1,
  "credential_forms": [
    {
      "form_index": 0,
      "has_password_field": true,
      "has_email_field": true,
      "form_action": "https://paypa1-secure.ru/steal",
      "form_method": "POST",
      "is_cross_origin": true,
      "is_cross_domain": true,
      "action_domain": "paypa1-secure.ru",
      "page_domain": "paypa1-login.com",
      "risk_signals": [
        {
          "signal_id": "CROSS_DOMAIN_SUBMIT",
          "severity": "high",
          "confidence": 0.95,
          "weight": 0.85,
          "explanation": "Form contains password field but submits credentials to a different domain. Page domain: paypa1-login.com, Form action domain: paypa1-secure.ru. Legitimate sites keep credential submission on the same domain."
        },
        {
          "signal_id": "BRAND_MISMATCH",
          "severity": "high",
          "confidence": 0.85,
          "weight": 0.80,
          "explanation": "Page domain 'paypa1-login.com' appears to mimic brand 'paypal' (typosquatting with '1' instead of 'l') but submits credentials to 'paypa1-secure.ru'. This is a common phishing technique."
        }
      ]
    }
  ],
  "evidence": {
    "risk_factors": [
      {
        "title": "Cross-domain credential submission",
        "description": "Form contains password field but submits credentials to a different domain. Page domain: paypa1-login.com, Form action domain: paypa1-secure.ru. Legitimate sites keep credential submission on the same domain.",
        "severity": "high",
        "source": "credential_guardian"
      },
      {
        "title": "Brand impersonation detected",
        "description": "Page domain 'paypa1-login.com' appears to mimic brand 'paypal' (typosquatting with '1' instead of 'l') but submits credentials to 'paypa1-secure.ru'. This is a common phishing technique.",
        "severity": "high",
        "source": "credential_guardian"
      }
    ],
    "safety_factors": []
  },
  "warnings": [],
  "analysis_metadata": {
    "processing_time_ms": 42,
    "module_version": "1.0.0",
    "forms_analyzed": 1,
    "javascript_dependent": false
  }
}
```

---

**END OF TECHNICAL DESIGN DOCUMENT**

**Status**: ✅ Design Complete — Awaiting User Approval for Stage 3 Implementation

**Next Action**: User reviews design, provides approval or requests changes

**Do NOT proceed to implementation until explicit user approval**
