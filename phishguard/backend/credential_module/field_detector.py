"""
Credential Field Detection Engine

Identifies credential-related form fields (username, password, email, OTP, etc.)
based on HTML attributes and patterns.

SECURITY GUARANTEES:
- Never extracts or returns input values
- Never executes JavaScript
- Never submits forms
- Never accesses external URLs
- Treats all field attributes as untrusted input

DESIGN PRINCIPLES:
- Multi-signal detection (not single-keyword matching)
- Normalized case and whitespace handling
- Graceful handling of missing attributes
- Clear confidence scoring
- Evidence-based classification
"""

import logging
import re
from typing import Any

logger = logging.getLogger(__name__)

# Sensitivity levels for detected fields
SENSITIVITY_HIGH = 'high'        # Passwords, OTPs, security codes
SENSITIVITY_MEDIUM = 'medium'    # Email, username, phone
SENSITIVITY_LOW = 'low'          # General recovery fields

# Detection confidence levels
CONFIDENCE_VERY_HIGH = 0.95  # type="password", explicit autocomplete
CONFIDENCE_HIGH = 0.85       # Strong name/id patterns
CONFIDENCE_MEDIUM = 0.70     # Weaker patterns, label matches
CONFIDENCE_LOW = 0.50        # Ambiguous signals


# ============================================================================
# KEYWORD PATTERNS
# ============================================================================

# Password field patterns (case-insensitive)
PASSWORD_PATTERNS = [
    'password', 'passwd', 'pass', 'pwd', 'passwort', 'contraseña',
    'mot_de_passe', 'senha', 'parola', 'passwrd', 'pword',
    'current-password', 'new-password', 'confirm-password',
    'current_password', 'new_password', 'confirm_password'
]

# Username field patterns
USERNAME_PATTERNS = [
    'username', 'user_name', 'user', 'login', 'userid', 'user_id',
    'account', 'loginid', 'login_id', 'signin', 'sign_in',
    'uname', 'member', 'memberid', 'customer', 'customerid'
]

# Email field patterns
EMAIL_PATTERNS = [
    'email', 'e-mail', 'e_mail', 'emailaddress', 'email_address',
    'user_email', 'useremail', 'mail', 'correo', 'courriel'
]

# OTP and verification code patterns
OTP_PATTERNS = [
    'otp', 'one_time', 'onetime', 'one-time', 'verification_code',
    'verificationcode', 'verify_code', 'verifycode', 'security_code',
    'securitycode', 'auth_code', 'authcode', 'authentication_code',
    'authenticationcode', 'two_factor', 'twofactor', 'two-factor',
    '2fa', 'mfa', 'totp', 'pin', 'code'
]

# Phone and mobile patterns
PHONE_PATTERNS = [
    'phone', 'telephone', 'mobile', 'cell', 'cellphone', 'tel',
    'phone_number', 'phonenumber', 'mobile_number', 'mobilenumber',
    'tel_number', 'telnumber', 'contact_number', 'contactnumber'
]

# Recovery field patterns
RECOVERY_PATTERNS = [
    'recovery_email', 'recoveryemail', 'backup_email', 'backupemail',
    'recovery_phone', 'recoveryphone', 'backup_phone', 'backupphone',
    'alternate_email', 'alternateemail', 'alternate_phone', 'alternatephone',
    'secondary_email', 'secondaryemail', 'secondary_phone', 'secondaryphone'
]

# Hidden credential indicator patterns
HIDDEN_CREDENTIAL_PATTERNS = [
    'csrf', 'token', 'auth', 'session', 'secret', 'key',
    '__request', '__viewstate', 'authenticity', 'nonce'
]


# ============================================================================
# FIELD CATEGORIES
# ============================================================================

CATEGORY_PASSWORD = 'password'
CATEGORY_USERNAME = 'username'
CATEGORY_EMAIL = 'email'
CATEGORY_OTP = 'otp'
CATEGORY_PHONE = 'phone'
CATEGORY_RECOVERY = 'recovery'
CATEGORY_HIDDEN_CREDENTIAL = 'hidden_credential'
CATEGORY_UNKNOWN = 'unknown'


# ============================================================================
# UTILITY FUNCTIONS
# ============================================================================

def _normalize_text(text: str | None) -> str:
    """Normalize text for pattern matching: lowercase, strip, remove special chars."""
    if not text:
        return ''
    
    # Convert to lowercase
    normalized = text.lower().strip()
    
    # Replace common separators with underscore for consistent matching
    normalized = re.sub(r'[-\s\.]+', '_', normalized)
    
    return normalized


def _matches_patterns(text: str, patterns: list[str]) -> tuple[bool, str | None]:
    """
    Check if text matches any pattern.
    
    Returns:
        (matches, matched_pattern)
    """
    if not text:
        return False, None
    
    normalized = _normalize_text(text)
    
    for pattern in patterns:
        # Exact match
        if pattern == normalized:
            return True, pattern
        
        # Pattern appears in text
        if pattern in normalized:
            return True, pattern
    
    return False, None


def _get_autocomplete_hint(autocomplete: str | None) -> str | None:
    """
    Extract credential type from autocomplete attribute.
    
    Returns category hint or None.
    """
    if not autocomplete:
        return None
    
    normalized = _normalize_text(autocomplete)
    
    # Autocomplete standards (HTML spec)
    if 'password' in normalized:
        return CATEGORY_PASSWORD
    if 'username' in normalized:
        return CATEGORY_USERNAME
    if 'email' in normalized:
        return CATEGORY_EMAIL
    if 'tel' in normalized or 'phone' in normalized:
        return CATEGORY_PHONE
    if 'one-time-code' in normalized or 'onetimecode' in normalized:
        return CATEGORY_OTP
    
    return None


# ============================================================================
# FIELD DETECTION
# ============================================================================

def detect_field_purpose(field: dict) -> dict:
    """
    Detect the purpose and sensitivity of a form field.
    
    Uses multi-signal detection based on:
    - input type attribute
    - name attribute
    - id attribute
    - autocomplete attribute
    - placeholder text (if available)
    - aria-label (if available)
    
    Args:
        field: Field dictionary from html_parser.extract_forms()
               Expected keys: type, name, id, autocomplete, required, is_hidden
    
    Returns:
        Detection result dictionary:
        {
            'category': str,         # Field category (password, username, email, etc.)
            'sensitivity': str,      # Sensitivity level (high, medium, low)
            'confidence': float,     # Detection confidence (0.0-1.0)
            'evidence': list[str],   # Detection reasoning
            'is_hidden': bool,       # Whether field is hidden
            'is_required': bool,     # Whether field is required
            'is_disabled': bool,     # Whether field is disabled (always False currently)
            'field_identifier': str  # name or id for reference
        }
    
    Security:
        - Never includes field values
        - Never includes sensitive attribute values (password, tokens)
        - Only includes structural metadata
    """
    # Extract field attributes
    field_type = _normalize_text(field.get('type', 'text'))
    field_name = field.get('name') or ''
    field_id = field.get('id') or ''
    autocomplete = field.get('autocomplete') or ''
    is_hidden = field.get('is_hidden', False)
    is_required = field.get('required', False)
    
    # Field identifier (prefer name over id)
    field_identifier = field_name.strip() if field_name and field_name.strip() else \
                      field_id.strip() if field_id and field_id.strip() else \
                      f"unnamed_{field_type}"
    
    # Normalize attributes
    name_norm = _normalize_text(field_name)
    id_norm = _normalize_text(field_id)
    autocomplete_norm = _normalize_text(autocomplete)
    
    # Evidence accumulator
    evidence = []
    
    # Initialize result
    category = CATEGORY_UNKNOWN
    sensitivity = SENSITIVITY_LOW
    confidence = 0.0
    
    # ========================================================================
    # DETECTION LOGIC (highest confidence first)
    # ========================================================================
    
    # 1. Explicit type="password"
    if field_type == 'password':
        category = CATEGORY_PASSWORD
        sensitivity = SENSITIVITY_HIGH
        confidence = CONFIDENCE_VERY_HIGH
        evidence.append('type="password"')
    
    # 2. Autocomplete attribute (HTML standard)
    elif autocomplete_hint := _get_autocomplete_hint(autocomplete):
        category = autocomplete_hint
        
        if category == CATEGORY_PASSWORD:
            sensitivity = SENSITIVITY_HIGH
            confidence = CONFIDENCE_VERY_HIGH
            evidence.append(f'autocomplete="{autocomplete}"')
        elif category in [CATEGORY_EMAIL, CATEGORY_USERNAME, CATEGORY_PHONE]:
            sensitivity = SENSITIVITY_MEDIUM
            confidence = CONFIDENCE_HIGH
            evidence.append(f'autocomplete="{autocomplete}"')
        elif category == CATEGORY_OTP:
            sensitivity = SENSITIVITY_HIGH
            confidence = CONFIDENCE_HIGH
            evidence.append(f'autocomplete="{autocomplete}"')
    
    # 3. Explicit type="email" - but check if it's a recovery email first
    elif field_type == 'email':
        # Check if name/id indicates recovery email
        name_match_rec, name_pattern_rec = _matches_patterns(name_norm, RECOVERY_PATTERNS)
        id_match_rec, id_pattern_rec = _matches_patterns(id_norm, RECOVERY_PATTERNS)
        
        if name_match_rec or id_match_rec:
            category = CATEGORY_RECOVERY
            sensitivity = SENSITIVITY_MEDIUM
            confidence = CONFIDENCE_HIGH
            evidence.append('type="email"')
            if name_match_rec:
                evidence.append(f'name contains "{name_pattern_rec}"')
            if id_match_rec:
                evidence.append(f'id contains "{id_pattern_rec}"')
        else:
            category = CATEGORY_EMAIL
            sensitivity = SENSITIVITY_MEDIUM
            confidence = CONFIDENCE_VERY_HIGH
            evidence.append('type="email"')
    
    # 4. Explicit type="tel" - but check if it's a recovery phone first
    elif field_type == 'tel':
        # Check if name/id indicates recovery phone
        name_match_rec, name_pattern_rec = _matches_patterns(name_norm, RECOVERY_PATTERNS)
        id_match_rec, id_pattern_rec = _matches_patterns(id_norm, RECOVERY_PATTERNS)
        
        if name_match_rec or id_match_rec:
            category = CATEGORY_RECOVERY
            sensitivity = SENSITIVITY_MEDIUM
            confidence = CONFIDENCE_HIGH
            evidence.append('type="tel"')
            if name_match_rec:
                evidence.append(f'name contains "{name_pattern_rec}"')
            if id_match_rec:
                evidence.append(f'id contains "{id_pattern_rec}"')
        else:
            category = CATEGORY_PHONE
            sensitivity = SENSITIVITY_MEDIUM
            confidence = CONFIDENCE_HIGH
            evidence.append('type="tel"')
    
    # 5. Pattern matching on name/id attributes
    else:
        # Check password patterns
        name_match_pwd, name_pattern_pwd = _matches_patterns(name_norm, PASSWORD_PATTERNS)
        id_match_pwd, id_pattern_pwd = _matches_patterns(id_norm, PASSWORD_PATTERNS)
        
        if name_match_pwd or id_match_pwd:
            category = CATEGORY_PASSWORD
            sensitivity = SENSITIVITY_HIGH
            confidence = CONFIDENCE_HIGH
            if name_match_pwd:
                evidence.append(f'name contains "{name_pattern_pwd}"')
            if id_match_pwd:
                evidence.append(f'id contains "{id_pattern_pwd}"')
        
        # Check OTP patterns (before username, as "code" is more specific)
        else:
            name_match_otp, name_pattern_otp = _matches_patterns(name_norm, OTP_PATTERNS)
            id_match_otp, id_pattern_otp = _matches_patterns(id_norm, OTP_PATTERNS)
            
            if name_match_otp or id_match_otp:
                category = CATEGORY_OTP
                sensitivity = SENSITIVITY_HIGH
                confidence = CONFIDENCE_HIGH
                if name_match_otp:
                    evidence.append(f'name contains "{name_pattern_otp}"')
                if id_match_otp:
                    evidence.append(f'id contains "{id_pattern_otp}"')
            
            # Check recovery patterns (specific before general email/phone)
            else:
                name_match_rec, name_pattern_rec = _matches_patterns(name_norm, RECOVERY_PATTERNS)
                id_match_rec, id_pattern_rec = _matches_patterns(id_norm, RECOVERY_PATTERNS)
                
                if name_match_rec or id_match_rec:
                    category = CATEGORY_RECOVERY
                    sensitivity = SENSITIVITY_MEDIUM
                    confidence = CONFIDENCE_MEDIUM
                    if name_match_rec:
                        evidence.append(f'name contains "{name_pattern_rec}"')
                    if id_match_rec:
                        evidence.append(f'id contains "{id_pattern_rec}"')
                
                # Check email patterns
                else:
                    name_match_email, name_pattern_email = _matches_patterns(name_norm, EMAIL_PATTERNS)
                    id_match_email, id_pattern_email = _matches_patterns(id_norm, EMAIL_PATTERNS)
                    
                    if name_match_email or id_match_email:
                        category = CATEGORY_EMAIL
                        sensitivity = SENSITIVITY_MEDIUM
                        confidence = CONFIDENCE_HIGH
                        if name_match_email:
                            evidence.append(f'name contains "{name_pattern_email}"')
                        if id_match_email:
                            evidence.append(f'id contains "{id_pattern_email}"')
                    
                    # Check username patterns
                    else:
                        name_match_user, name_pattern_user = _matches_patterns(name_norm, USERNAME_PATTERNS)
                        id_match_user, id_pattern_user = _matches_patterns(id_norm, USERNAME_PATTERNS)
                        
                        if name_match_user or id_match_user:
                            category = CATEGORY_USERNAME
                            sensitivity = SENSITIVITY_MEDIUM
                            confidence = CONFIDENCE_HIGH
                            if name_match_user:
                                evidence.append(f'name contains "{name_pattern_user}"')
                            if id_match_user:
                                evidence.append(f'id contains "{id_pattern_user}"')
                        
                        # Check phone patterns
                        else:
                            name_match_phone, name_pattern_phone = _matches_patterns(name_norm, PHONE_PATTERNS)
                            id_match_phone, id_pattern_phone = _matches_patterns(id_norm, PHONE_PATTERNS)
                            
                            if name_match_phone or id_match_phone:
                                category = CATEGORY_PHONE
                                sensitivity = SENSITIVITY_MEDIUM
                                confidence = CONFIDENCE_MEDIUM
                                if name_match_phone:
                                    evidence.append(f'name contains "{name_pattern_phone}"')
                                if id_match_phone:
                                    evidence.append(f'id contains "{id_pattern_phone}"')
    
    # ========================================================================
    # HIDDEN CREDENTIAL DETECTION
    # ========================================================================
    
    # If field is hidden AND type='hidden', check for hidden credential patterns
    # Only override unknown category or less-specific patterns
    if is_hidden and field_type == 'hidden' and category in [CATEGORY_UNKNOWN, CATEGORY_OTP]:
        # Check if it matches known hidden credential patterns (more specific than OTP)
        hidden_match_name, hidden_pattern_name = _matches_patterns(
            name_norm, HIDDEN_CREDENTIAL_PATTERNS
        )
        hidden_match_id, hidden_pattern_id = _matches_patterns(
            id_norm, HIDDEN_CREDENTIAL_PATTERNS
        )
        
        # For OTP category, only override if it's clearly a CSRF/auth token pattern
        if hidden_match_name and hidden_pattern_name in ['csrf', 'authenticity', 'token', 'session']:
            category = CATEGORY_HIDDEN_CREDENTIAL
            sensitivity = SENSITIVITY_MEDIUM
            confidence = CONFIDENCE_MEDIUM
            evidence = [f'hidden field with name containing "{hidden_pattern_name}"']
        elif hidden_match_id and hidden_pattern_id in ['csrf', 'authenticity', 'token', 'session']:
            category = CATEGORY_HIDDEN_CREDENTIAL
            sensitivity = SENSITIVITY_MEDIUM
            confidence = CONFIDENCE_MEDIUM
            evidence = [f'hidden field with id containing "{hidden_pattern_id}"']
        elif category == CATEGORY_UNKNOWN and (hidden_match_name or hidden_match_id):
            # Only set as hidden credential if category is unknown
            category = CATEGORY_HIDDEN_CREDENTIAL
            sensitivity = SENSITIVITY_MEDIUM
            confidence = CONFIDENCE_MEDIUM
            
            if hidden_match_name:
                evidence.append(f'hidden field with name containing "{hidden_pattern_name}"')
            if hidden_match_id:
                evidence.append(f'hidden field with id containing "{hidden_pattern_id}"')
    
    # ========================================================================
    # EVIDENCE ENRICHMENT
    # ========================================================================
    
    # Add field visibility to evidence
    if is_hidden and category in [CATEGORY_PASSWORD, CATEGORY_OTP]:
        evidence.append('field is hidden (high risk)')
    elif is_hidden:
        evidence.append('field is hidden')
    
    # Add required status
    if is_required and category in [CATEGORY_PASSWORD, CATEGORY_USERNAME, CATEGORY_EMAIL]:
        evidence.append('field is required')
    
    # If no strong evidence found, note lack of clear indicators
    if not evidence:
        evidence.append('no clear credential indicators detected')
        category = CATEGORY_UNKNOWN
        sensitivity = SENSITIVITY_LOW
        confidence = CONFIDENCE_LOW
    
    return {
        'category': category,
        'sensitivity': sensitivity,
        'confidence': confidence,
        'evidence': evidence,
        'is_hidden': is_hidden,
        'is_required': is_required,
        'is_disabled': False,  # Not currently tracked by html_parser
        'field_identifier': field_identifier
    }


def analyze_form_fields(form: dict) -> dict:
    """
    Analyze all fields in a form and detect credential-related inputs.
    
    Args:
        form: Form dictionary from html_parser.extract_forms()
              Expected to have 'inputs' key with list of field dictionaries
    
    Returns:
        Analysis result:
        {
            'form_index': int,
            'total_fields': int,
            'detected_fields': list[dict],  # Field detection results
            'credential_fields': {
                'password': list[dict],      # Password field detections
                'username': list[dict],      # Username field detections
                'email': list[dict],         # Email field detections
                'otp': list[dict],           # OTP field detections
                'phone': list[dict],         # Phone field detections
                'recovery': list[dict],      # Recovery field detections
                'hidden_credential': list[dict]  # Hidden credential indicators
            },
            'has_credentials': bool,        # True if any credential fields found
            'highest_sensitivity': str      # Highest sensitivity level found
        }
    """
    inputs = form.get('inputs', [])
    form_index = form.get('form_index', 0)
    
    # Analyze each field
    detected_fields = []
    credential_fields = {
        'password': [],
        'username': [],
        'email': [],
        'otp': [],
        'phone': [],
        'recovery': [],
        'hidden_credential': []
    }
    
    for field in inputs:
        detection = detect_field_purpose(field)
        detected_fields.append(detection)
        
        # Categorize by type
        category = detection['category']
        if category in credential_fields:
            credential_fields[category].append(detection)
    
    # Determine highest sensitivity
    has_high = any(d['sensitivity'] == SENSITIVITY_HIGH for d in detected_fields)
    has_medium = any(d['sensitivity'] == SENSITIVITY_MEDIUM for d in detected_fields)
    
    if has_high:
        highest_sensitivity = SENSITIVITY_HIGH
    elif has_medium:
        highest_sensitivity = SENSITIVITY_MEDIUM
    else:
        highest_sensitivity = SENSITIVITY_LOW
    
    # Check if form has any credential fields
    has_credentials = any(
        credential_fields[cat]
        for cat in ['password', 'username', 'email', 'otp', 'phone', 'recovery']
    )
    
    return {
        'form_index': form_index,
        'total_fields': len(inputs),
        'detected_fields': detected_fields,
        'credential_fields': credential_fields,
        'has_credentials': has_credentials,
        'highest_sensitivity': highest_sensitivity
    }


def analyze_all_forms(forms: list[dict]) -> dict:
    """
    Analyze credential fields across all forms on a page.
    
    Args:
        forms: List of form dictionaries from html_parser.extract_forms()
    
    Returns:
        Page-level analysis:
        {
            'total_forms': int,
            'credential_forms': list[int],      # Indices of forms with credentials
            'forms_analysis': list[dict],       # Per-form analysis results
            'page_summary': {
                'total_password_fields': int,
                'total_username_fields': int,
                'total_email_fields': int,
                'total_otp_fields': int,
                'total_phone_fields': int,
                'total_recovery_fields': int,
                'total_hidden_credentials': int,
                'has_multiple_credential_forms': bool,
                'credential_form_count': int
            }
        }
    """
    forms_analysis = []
    credential_forms = []
    
    # Counters
    total_password = 0
    total_username = 0
    total_email = 0
    total_otp = 0
    total_phone = 0
    total_recovery = 0
    total_hidden_creds = 0
    
    for form in forms:
        analysis = analyze_form_fields(form)
        forms_analysis.append(analysis)
        
        if analysis['has_credentials']:
            credential_forms.append(analysis['form_index'])
        
        # Update counters
        total_password += len(analysis['credential_fields']['password'])
        total_username += len(analysis['credential_fields']['username'])
        total_email += len(analysis['credential_fields']['email'])
        total_otp += len(analysis['credential_fields']['otp'])
        total_phone += len(analysis['credential_fields']['phone'])
        total_recovery += len(analysis['credential_fields']['recovery'])
        total_hidden_creds += len(analysis['credential_fields']['hidden_credential'])
    
    credential_form_count = len(credential_forms)
    has_multiple = credential_form_count >= 2
    
    return {
        'total_forms': len(forms),
        'credential_forms': credential_forms,
        'forms_analysis': forms_analysis,
        'page_summary': {
            'total_password_fields': total_password,
            'total_username_fields': total_username,
            'total_email_fields': total_email,
            'total_otp_fields': total_otp,
            'total_phone_fields': total_phone,
            'total_recovery_fields': total_recovery,
            'total_hidden_credentials': total_hidden_creds,
            'has_multiple_credential_forms': has_multiple,
            'credential_form_count': credential_form_count
        }
    }
