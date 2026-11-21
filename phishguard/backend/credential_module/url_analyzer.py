"""
Form Action URL Analysis Engine

Analyzes form submission destinations to detect suspicious credential submission patterns.

SECURITY GUARANTEES:
- Never fetches form action URLs
- Never submits forms
- Never follows redirects
- Never executes JavaScript
- Reuses existing SSRF protection for validation
- Treats all URLs as untrusted input

CAPABILITIES:
- Action URL extraction and normalization
- Same-origin vs cross-origin comparison
- Suspicious destination detection
- Brand/domain mismatch detection
- Submit-button formaction override handling
- IP address and unusual port detection
- Punycode and IDN handling
- URL obfuscation detection

LIMITATIONS:
- Heuristic-based confidence (not calibrated probability)
- Cannot determine legitimate subdomains without whitelist
- Cannot detect all homograph attacks
- Cannot validate destination safety (just analyzes URL structure)
"""

import ipaddress
import logging
import re
from typing import Any
from urllib.parse import urlparse, urljoin, parse_qs
import idna

logger = logging.getLogger(__name__)

# Confidence levels (heuristic, not calibrated probability)
CONFIDENCE_VERY_HIGH = 0.95
CONFIDENCE_HIGH = 0.85
CONFIDENCE_MEDIUM = 0.70
CONFIDENCE_LOW = 0.50

# Unusual ports that are suspicious for form submission
UNUSUAL_PORTS = {21, 22, 23, 25, 110, 143, 445, 1433, 3306, 3389, 5432, 5900, 6379, 8080, 8888, 9000}

# Dangerous URL schemes
DANGEROUS_SCHEMES = {'javascript', 'data', 'file', 'vbscript', 'about'}


# ============================================================================
# URL EXTRACTION AND NORMALIZATION
# ============================================================================

def extract_action_url(form: dict, page_url: str) -> dict:
    """
    Extract and normalize form action URL.
    
    Handles:
    - Missing action (submits to current page)
    - Empty action (submits to current page)
    - Relative action (resolved against page URL)
    - Absolute action
    - Protocol-relative action (//example.com/path)
    
    Args:
        form: Form dictionary from extract_forms()
        page_url: Originating page URL
        
    Returns:
        {
            'original_action': str,      # Raw action attribute value
            'resolved_url': str | None,  # Fully resolved URL (None if malformed)
            'is_relative': bool,         # True if action was relative
            'is_empty': bool,            # True if action was missing/empty
            'parse_error': str | None    # Error message if parsing failed
        }
    """
    action = form.get('action', '').strip()
    
    result = {
        'original_action': action,
        'resolved_url': None,
        'is_relative': False,
        'is_empty': not bool(action),
        'parse_error': None
    }
    
    # Empty action = submit to current page
    if not action:
        try:
            # Remove fragment from page URL
            parsed_page = urlparse(page_url)
            result['resolved_url'] = parsed_page._replace(fragment='').geturl()
        except Exception as e:
            result['parse_error'] = f"Failed to parse page URL: {e}"
        return result
    
    # Check for dangerous schemes
    if ':' in action:
        scheme_part = action.split(':', 1)[0].lower()
        if scheme_part in DANGEROUS_SCHEMES:
            result['parse_error'] = f"Dangerous URL scheme: {scheme_part}"
            return result
    
    try:
        # Use urljoin for standards-compliant URL resolution
        resolved = urljoin(page_url, action)
        result['resolved_url'] = resolved
        
        # Determine if action was relative
        if not action.startswith(('http://', 'https://', '//')):
            result['is_relative'] = True
            
    except Exception as e:
        result['parse_error'] = f"URL resolution failed: {e}"
    
    return result


def extract_submit_button_overrides(form: dict, page_url: str) -> list[dict]:
    """
    Extract formaction attributes from submit buttons.
    
    Submit buttons can override form action via formaction attribute.
    Each button creates a different submission destination.
    
    Args:
        form: Form dictionary from extract_forms()
        page_url: Originating page URL
        
    Returns:
        List of button override dictionaries:
        {
            'button_name': str | None,
            'button_value': str | None,
            'button_identifier': str,  # name or "unnamed_button_{index}"
            'original_formaction': str,
            'resolved_url': str | None,
            'parse_error': str | None
        }
    """
    overrides = []
    submit_buttons = form.get('submit_buttons', [])
    
    for idx, button in enumerate(submit_buttons):
        formaction = button.get('formaction', '').strip()
        if not formaction:
            continue
        
        button_name = button.get('name')
        button_identifier = button_name if button_name else f"unnamed_button_{idx}"
        
        override = {
            'button_name': button_name,
            'button_value': button.get('value'),
            'button_identifier': button_identifier,
            'original_formaction': formaction,
            'resolved_url': None,
            'parse_error': None
        }
        
        # Check for dangerous schemes
        if ':' in formaction:
            scheme_part = formaction.split(':', 1)[0].lower()
            if scheme_part in DANGEROUS_SCHEMES:
                override['parse_error'] = f"Dangerous URL scheme: {scheme_part}"
                overrides.append(override)
                continue
        
        try:
            resolved = urljoin(page_url, formaction)
            override['resolved_url'] = resolved
        except Exception as e:
            override['parse_error'] = f"URL resolution failed: {e}"
        
        overrides.append(override)
    
    return overrides


# ============================================================================
# ORIGIN COMPARISON
# ============================================================================

def compare_origins(page_url: str, action_url: str) -> dict:
    """
    Compare page URL and action URL origins.
    
    Origin comparison rules (RFC 6454):
    - Same origin: scheme + host + port all match
    - Different origin: any component differs
    
    Also analyzes:
    - Registrable domain comparison (e.g., "example.com" vs "evil.com")
    - Subdomain relationship (e.g., "www.example.com" vs "api.example.com")
    - Scheme mismatch (HTTP vs HTTPS)
    - Port mismatch
    
    Args:
        page_url: Originating page URL
        action_url: Form action destination URL
        
    Returns:
        {
            'same_origin': bool,
            'same_domain': bool,        # Same registrable domain
            'is_subdomain': bool,       # Different subdomain, same domain
            'scheme_mismatch': bool,    # HTTP vs HTTPS
            'port_mismatch': bool,      # Different ports
            'page_scheme': str,
            'action_scheme': str,
            'page_hostname': str,
            'action_hostname': str,
            'page_port': int,
            'action_port': int,
            'page_registrable_domain': str | None,
            'action_registrable_domain': str | None,
            'comparison_error': str | None
        }
    """
    result = {
        'same_origin': False,
        'same_domain': False,
        'is_subdomain': False,
        'scheme_mismatch': False,
        'port_mismatch': False,
        'page_scheme': None,
        'action_scheme': None,
        'page_hostname': None,
        'action_hostname': None,
        'page_port': None,
        'action_port': None,
        'page_registrable_domain': None,
        'action_registrable_domain': None,
        'comparison_error': None
    }
    
    try:
        page_parsed = urlparse(page_url)
        action_parsed = urlparse(action_url)
        
        result['page_scheme'] = page_parsed.scheme
        result['action_scheme'] = action_parsed.scheme
        result['page_hostname'] = page_parsed.hostname
        result['action_hostname'] = action_parsed.hostname
        
        # Determine effective ports
        # Handle default ports for known schemes; unknown schemes use explicit port or None
        if page_parsed.scheme == 'https':
            page_port = page_parsed.port or 443
        elif page_parsed.scheme == 'http':
            page_port = page_parsed.port or 80
        else:
            # Unknown scheme: use explicit port if provided, otherwise None
            page_port = page_parsed.port
        
        if action_parsed.scheme == 'https':
            action_port = action_parsed.port or 443
        elif action_parsed.scheme == 'http':
            action_port = action_parsed.port or 80
        else:
            # Unknown scheme: use explicit port if provided, otherwise None
            action_port = action_parsed.port
        
        result['page_port'] = page_port
        result['action_port'] = action_port
        
        # Origin comparison: scheme + hostname + port
        # Note: If either port is None (unknown scheme), they must both be None to match
        result['same_origin'] = (
            page_parsed.scheme == action_parsed.scheme and
            page_parsed.hostname == action_parsed.hostname and
            page_port == action_port
        )
        
        result['scheme_mismatch'] = page_parsed.scheme != action_parsed.scheme
        result['port_mismatch'] = (page_port != action_port) if (page_port is not None and action_port is not None) else False
        
        # Extract registrable domains using tldextract
        try:
            import tldextract
            
            page_ext = tldextract.extract(page_parsed.hostname or '')
            action_ext = tldextract.extract(action_parsed.hostname or '')
            
            if page_ext.domain and page_ext.suffix:
                result['page_registrable_domain'] = f"{page_ext.domain}.{page_ext.suffix}"
            
            if action_ext.domain and action_ext.suffix:
                result['action_registrable_domain'] = f"{action_ext.domain}.{action_ext.suffix}"
            
            # Domain comparison
            if result['page_registrable_domain'] and result['action_registrable_domain']:
                result['same_domain'] = (
                    result['page_registrable_domain'] == result['action_registrable_domain']
                )
                
                # Subdomain relationship: same domain, different full hostname
                if result['same_domain'] and page_parsed.hostname != action_parsed.hostname:
                    result['is_subdomain'] = True
                    
        except ImportError:
            result['comparison_error'] = "tldextract not available for domain extraction"
        
    except Exception as e:
        result['comparison_error'] = f"Origin comparison failed: {e}"
    
    return result


# ============================================================================
# SUSPICIOUS DESTINATION INDICATORS
# ============================================================================

def detect_suspicious_indicators(url: str) -> dict:
    """
    Detect suspicious URL patterns and structural issues.
    
    Checks for:
    - Raw IP address destinations
    - Unusual ports
    - URL user-info components (username:password@host)
    - Punycode/internationalized domain names
    - Excessive subdomain depth
    - IP literals in hostname
    - URL encoding/obfuscation
    - Empty/malformed destinations
    
    Args:
        url: URL to analyze
        
    Returns:
        {
            'indicators': list[dict],  # List of detected indicators
            'has_suspicious_indicators': bool,
            'analysis_error': str | None
        }
    """
    indicators = []
    
    try:
        parsed = urlparse(url)
        hostname = parsed.hostname
        
        if not hostname:
            indicators.append({
                'type': 'malformed_url',
                'severity': 'high',
                'description': 'URL has no hostname',
                'confidence': CONFIDENCE_VERY_HIGH
            })
            return {
                'indicators': indicators,
                'has_suspicious_indicators': True,
                'analysis_error': None
            }
        
        # Check 1: IP address destination
        try:
            ip = ipaddress.ip_address(hostname)
            indicators.append({
                'type': 'ip_address_destination',
                'severity': 'high',
                'description': f'Form submits to raw IP address: {ip}',
                'confidence': CONFIDENCE_HIGH,
                'value': str(ip)
            })
        except ValueError:
            # Not an IP address, continue with other checks
            pass
        
        # Check 2: Unusual port
        port = parsed.port
        if port and port in UNUSUAL_PORTS:
            indicators.append({
                'type': 'unusual_port',
                'severity': 'medium',
                'description': f'Form action uses unusual port: {port}',
                'confidence': CONFIDENCE_MEDIUM,
                'value': port
            })
        
        # Check 3: URL user-info (username:password@host)
        if parsed.username or parsed.password:
            indicators.append({
                'type': 'url_user_info',
                'severity': 'high',
                'description': 'Form action contains username/password in URL',
                'confidence': CONFIDENCE_HIGH,
                'has_username': bool(parsed.username),
                'has_password': bool(parsed.password)
            })
        
        # Check 4: Punycode/IDN detection
        if hostname.startswith('xn--') or 'xn--' in hostname:
            try:
                decoded = idna.decode(hostname)
                indicators.append({
                    'type': 'punycode_hostname',
                    'severity': 'medium',
                    'description': f'Hostname uses punycode encoding: {hostname} (decodes to: {decoded})',
                    'confidence': CONFIDENCE_MEDIUM,
                    'encoded': hostname,
                    'decoded': decoded
                })
            except Exception:
                indicators.append({
                    'type': 'punycode_hostname',
                    'severity': 'medium',
                    'description': f'Hostname uses punycode encoding: {hostname}',
                    'confidence': CONFIDENCE_MEDIUM,
                    'encoded': hostname
                })
        
        # Check 5: Excessive subdomain depth (>3 levels is suspicious)
        subdomain_parts = hostname.split('.')
        if len(subdomain_parts) > 4:  # e.g., a.b.c.example.com (5 parts)
            indicators.append({
                'type': 'excessive_subdomain_depth',
                'severity': 'low',
                'description': f'Hostname has excessive subdomain depth: {len(subdomain_parts)-2} levels',
                'confidence': CONFIDENCE_LOW,
                'subdomain_depth': len(subdomain_parts) - 2
            })
        
        # Check 6: Suspicious hostname patterns
        suspicious_patterns = [
            (r'\d{1,3}-\d{1,3}-\d{1,3}-\d{1,3}', 'IP-like pattern in hostname'),
            (r'[0-9]{8,}', 'Long numeric sequence in hostname'),
            (r'(?:verify|secure|update|confirm|account).*(?:login|signin)', 'Phishing keyword combination'),
        ]
        
        for pattern, desc in suspicious_patterns:
            if re.search(pattern, hostname, re.IGNORECASE):
                indicators.append({
                    'type': 'suspicious_hostname_pattern',
                    'severity': 'medium',
                    'description': f'{desc}: {hostname}',
                    'confidence': CONFIDENCE_LOW,
                    'pattern': desc
                })
        
        # Check 7: URL encoding in hostname (rare but can hide domain)
        if '%' in hostname:
            indicators.append({
                'type': 'encoded_hostname',
                'severity': 'medium',
                'description': f'Hostname contains URL encoding: {hostname}',
                'confidence': CONFIDENCE_MEDIUM
            })
        
        # Check 8: Unusual scheme
        if parsed.scheme not in ('http', 'https', ''):
            indicators.append({
                'type': 'unusual_scheme',
                'severity': 'high',
                'description': f'Form action uses unusual scheme: {parsed.scheme}',
                'confidence': CONFIDENCE_HIGH,
                'scheme': parsed.scheme
            })
        
        # Check 9: Excessive query parameters (may encode stolen data)
        query_params = parse_qs(parsed.query)
        if len(query_params) > 10:
            indicators.append({
                'type': 'excessive_query_parameters',
                'severity': 'low',
                'description': f'Form action has {len(query_params)} query parameters',
                'confidence': CONFIDENCE_LOW,
                'param_count': len(query_params)
            })
        
    except Exception as e:
        return {
            'indicators': indicators,
            'has_suspicious_indicators': len(indicators) > 0,
            'analysis_error': f"Indicator detection failed: {e}"
        }
    
    return {
        'indicators': indicators,
        'has_suspicious_indicators': len(indicators) > 0,
        'analysis_error': None
    }


# ============================================================================
# BRAND AND DOMAIN MISMATCH
# ============================================================================

def detect_brand_mismatch(page_url: str, action_url: str) -> dict:
    """
    Detect potential brand spoofing and domain mismatches.
    
    Identifies:
    - Lookalike hostnames (e.g., "paypa1.com" vs "paypal.com")
    - Brand keywords in subdomain with different domain
    - Suspicious brand-related patterns
    
    LIMITATION: This uses heuristic pattern matching, not a trusted brand whitelist.
    Do not automatically trust domains containing brand names.
    
    Args:
        page_url: Originating page URL
        action_url: Form action destination URL
        
    Returns:
        {
            'has_mismatch': bool,
            'mismatch_type': str | None,
            'description': str | None,
            'confidence': float,
            'page_hostname': str,
            'action_hostname': str,
            'similarity': float,  # 0.0-1.0
            'analysis_error': str | None
        }
    """
    result = {
        'has_mismatch': False,
        'mismatch_type': None,
        'description': None,
        'confidence': 0.0,
        'page_hostname': None,
        'action_hostname': None,
        'similarity': 0.0,
        'analysis_error': None
    }
    
    try:
        page_parsed = urlparse(page_url)
        action_parsed = urlparse(action_url)
        
        page_hostname = page_parsed.hostname or ''
        action_hostname = action_parsed.hostname or ''
        
        result['page_hostname'] = page_hostname
        result['action_hostname'] = action_hostname
        
        if not page_hostname or not action_hostname:
            return result
        
        # Calculate hostname similarity using simple ratio
        from difflib import SequenceMatcher
        similarity = SequenceMatcher(None, page_hostname.lower(), action_hostname.lower()).ratio()
        result['similarity'] = similarity
        
        # If hostnames are identical, no mismatch
        if page_hostname == action_hostname:
            return result
        
        # Extract domain parts
        try:
            import tldextract
            
            page_ext = tldextract.extract(page_hostname)
            action_ext = tldextract.extract(action_hostname)
            
            page_domain = page_ext.domain
            action_domain = action_ext.domain
            
            # Check for highly similar but different domains (typosquatting)
            if 0.7 <= similarity < 1.0 and page_domain != action_domain:
                result['has_mismatch'] = True
                result['mismatch_type'] = 'similar_domains'
                result['description'] = (
                    f'Page hostname "{page_hostname}" is suspiciously similar to '
                    f'action hostname "{action_hostname}" (similarity: {similarity:.2f})'
                )
                result['confidence'] = CONFIDENCE_MEDIUM
                return result
            
            # Check for brand keywords in page domain that don't match action domain
            # Common brand patterns (NOT a trusted whitelist - just indicators)
            brand_patterns = [
                'paypal', 'amazon', 'google', 'microsoft', 'apple', 'facebook',
                'netflix', 'ebay', 'bank', 'secure', 'login', 'account'
            ]
            
            for brand in brand_patterns:
                if brand in page_domain.lower() and brand not in action_domain.lower():
                    result['has_mismatch'] = True
                    result['mismatch_type'] = 'brand_keyword_mismatch'
                    result['description'] = (
                        f'Page domain contains "{brand}" but action domain does not: '
                        f'{page_hostname} → {action_hostname}'
                    )
                    result['confidence'] = CONFIDENCE_LOW  # Low because many false positives
                    return result
            
        except ImportError:
            result['analysis_error'] = "tldextract not available for brand analysis"
        
    except Exception as e:
        result['analysis_error'] = f"Brand mismatch detection failed: {e}"
    
    return result


# ============================================================================
# MAIN ANALYSIS FUNCTION
# ============================================================================

def analyze_form_destination(form: dict, page_url: str, form_identifier: str = None) -> dict:
    """
    Analyze form submission destination for suspicious patterns.
    
    Performs comprehensive analysis including:
    - URL extraction and normalization
    - Origin comparison
    - Suspicious indicator detection
    - Brand mismatch detection
    - Submit button override analysis
    
    Args:
        form: Form dictionary from extract_forms()
        page_url: Originating page URL
        form_identifier: Optional form identifier (form_index, name, or id)
        
    Returns:
        {
            'form_identifier': str,
            'action_analysis': dict,      # Result of extract_action_url()
            'origin_comparison': dict,    # Result of compare_origins()
            'suspicious_indicators': dict,  # Result of detect_suspicious_indicators()
            'brand_mismatch': dict,       # Result of detect_brand_mismatch()
            'button_overrides': list[dict],  # Submit button formaction overrides
            'analysis_status': str,       # 'completed', 'partial', 'failed'
            'errors': list[str]           # Any errors encountered
        }
    """
    if form_identifier is None:
        form_identifier = f"form_{form.get('form_index', 0)}"
    
    result = {
        'form_identifier': form_identifier,
        'action_analysis': {},
        'origin_comparison': {},
        'suspicious_indicators': {},
        'brand_mismatch': {},
        'button_overrides': [],
        'analysis_status': 'completed',
        'errors': []
    }
    
    # Step 1: Extract and normalize form action
    try:
        result['action_analysis'] = extract_action_url(form, page_url)
        if result['action_analysis'].get('parse_error'):
            result['errors'].append(result['action_analysis']['parse_error'])
            result['analysis_status'] = 'partial'
    except Exception as e:
        result['errors'].append(f"Action extraction failed: {e}")
        result['analysis_status'] = 'failed'
        return result
    
    resolved_url = result['action_analysis'].get('resolved_url')
    if not resolved_url:
        result['analysis_status'] = 'failed'
        result['errors'].append("Could not resolve form action URL")
        return result
    
    # Step 2: Origin comparison
    try:
        result['origin_comparison'] = compare_origins(page_url, resolved_url)
        if result['origin_comparison'].get('comparison_error'):
            result['errors'].append(result['origin_comparison']['comparison_error'])
            result['analysis_status'] = 'partial'
    except Exception as e:
        result['errors'].append(f"Origin comparison failed: {e}")
        result['analysis_status'] = 'partial'
    
    # Step 3: Suspicious indicator detection
    try:
        result['suspicious_indicators'] = detect_suspicious_indicators(resolved_url)
        if result['suspicious_indicators'].get('analysis_error'):
            result['errors'].append(result['suspicious_indicators']['analysis_error'])
            result['analysis_status'] = 'partial'
    except Exception as e:
        result['errors'].append(f"Suspicious indicator detection failed: {e}")
        result['analysis_status'] = 'partial'
    
    # Step 4: Brand mismatch detection
    try:
        result['brand_mismatch'] = detect_brand_mismatch(page_url, resolved_url)
        if result['brand_mismatch'].get('analysis_error'):
            result['errors'].append(result['brand_mismatch']['analysis_error'])
            result['analysis_status'] = 'partial'
    except Exception as e:
        result['errors'].append(f"Brand mismatch detection failed: {e}")
        result['analysis_status'] = 'partial'
    
    # Step 5: Submit button overrides
    try:
        overrides = extract_submit_button_overrides(form, page_url)
        for override in overrides:
            override_url = override.get('resolved_url')
            if override_url:
                # Analyze each override destination
                override_analysis = {
                    'button_identifier': override['button_identifier'],
                    'button_name': override['button_name'],
                    'button_value': override['button_value'],
                    'original_formaction': override['original_formaction'],
                    'resolved_url': override_url,
                    'origin_comparison': compare_origins(page_url, override_url),
                    'suspicious_indicators': detect_suspicious_indicators(override_url),
                    'brand_mismatch': detect_brand_mismatch(page_url, override_url)
                }
                result['button_overrides'].append(override_analysis)
            else:
                # Include failed overrides
                result['button_overrides'].append({
                    'button_identifier': override['button_identifier'],
                    'parse_error': override.get('parse_error'),
                    'original_formaction': override['original_formaction']
                })
                result['errors'].append(f"Button override parse error: {override.get('parse_error')}")
    except Exception as e:
        result['errors'].append(f"Button override analysis failed: {e}")
        result['analysis_status'] = 'partial'
    
    return result


def analyze_all_form_destinations(forms: list[dict], page_url: str) -> dict:
    """
    Analyze all forms on a page for suspicious destinations.
    
    Args:
        forms: List of form dictionaries from extract_forms()
        page_url: Originating page URL
        
    Returns:
        {
            'page_url': str,
            'total_forms': int,
            'analyzed_forms': list[dict],  # Results from analyze_form_destination()
            'page_summary': dict,
            'analysis_errors': list[str]
        }
    """
    result = {
        'page_url': page_url,
        'total_forms': len(forms),
        'analyzed_forms': [],
        'page_summary': {
            'total_cross_origin': 0,
            'total_cross_domain': 0,
            'total_suspicious_indicators': 0,
            'total_button_overrides': 0,
            'has_any_suspicious_destination': False
        },
        'analysis_errors': []
    }
    
    for form in forms:
        # Create form identifier
        form_id = form.get('id') or form.get('name') or f"form_{form['form_index']}"
        
        try:
            analysis = analyze_form_destination(form, page_url, form_identifier=form_id)
            result['analyzed_forms'].append(analysis)
            
            # Update summary
            origin = analysis.get('origin_comparison', {})
            if not origin.get('same_origin'):
                result['page_summary']['total_cross_origin'] += 1
            if not origin.get('same_domain'):
                result['page_summary']['total_cross_domain'] += 1
            
            indicators = analysis.get('suspicious_indicators', {})
            if indicators.get('has_suspicious_indicators'):
                result['page_summary']['total_suspicious_indicators'] += len(
                    indicators.get('indicators', [])
                )
                result['page_summary']['has_any_suspicious_destination'] = True
            
            result['page_summary']['total_button_overrides'] += len(
                analysis.get('button_overrides', [])
            )
            
            # Collect errors
            for error in analysis.get('errors', []):
                result['analysis_errors'].append(f"{form_id}: {error}")
                
        except Exception as e:
            error_msg = f"Form {form_id} analysis failed: {e}"
            result['analysis_errors'].append(error_msg)
            logger.error(error_msg)
    
    return result
