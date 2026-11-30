"""
Credential Risk Engine

Aggregates evidence from HTML Parser, Field Detector, and URL Analyzer to assess
the phishing risk of credential submission forms.

RISK ASSESSMENT MODEL:
- Grouped contextual scoring (not naive additive)
- OAuth/SSO flow detection for legitimate cross-origin
- Confidence reflects evidence reliability, not # of factors
- Data completeness tracks analysis success rate
- Risk scores are heuristics, not calibrated probabilities

EVIDENCE CATEGORIES:
- Destination Evidence: cross-origin, IP addresses, dangerous schemes, brand mismatch
- Form Structure Evidence: hidden fields, suspicious naming, submit overrides
- Contextual Evidence: OAuth flows, recognized providers (mitigating)

CONFIDENCE SEMANTICS:
- Confidence represents evidence reliability and clarity, NOT statistical probability
- Confidence = heuristic measure of how much we can trust the assessment
- NOT calibrated: confidence 0.8 does not mean "80% probability correct"
- Factors: data completeness, signal clarity, evidence reliability
- Marked as PROVISIONAL until validation data available

PARTIAL ANALYSIS BEHAVIOR:
- Missing HTML → status: "unavailable", confidence: 0.0, risk: 0.0
- No forms → status: "completed", reason: "no_forms_detected", risk: 0.0, confidence: 1.0
- No credential forms → status: "completed", reason: "no_credential_forms_detected", risk: 0.0, confidence: 0.9
- Parser error → status: "failed", reason: "parser_error", confidence: 0.2, risk: 0.0
- URL analysis failed → status: "partial", confidence reduced, risk varies
- Clean credentials → status: "completed", reason: "credentials_clean", low risk, high confidence
- Suspicious patterns → status: "completed", reason: "credentials_suspicious", risk varies

RISK LEVEL VS SEVERITY:
- risk_level: Overall aggregated page/form assessment (critical, high, medium, low, minimal)
- severity: Intrinsic seriousness of individual risk factors (critical, high, medium, low)
- BOTH retained as genuinely different concepts - risk_level is holistic, severity is per-factor

OAUTH-BRAND MISMATCH CONTEXT:
- Legitimate third-party sign-in: Google OAuth on non-Google site → OK if high confidence
- Brand impersonation: Page claims "PayPal" but submits to Google → suspicious (score 0.65)
- Check brand indicators (title, h1, meta) against OAuth provider
- High-confidence OAuth reduces risk, but brand mismatch raises it

VERSION: 1.3.0 (Task 4 implementation)
"""

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse, parse_qs

from .html_parser import extract_forms, HTMLParseError, HTMLSizeLimitError
from .field_detector import analyze_form_fields
from .url_analyzer import analyze_form_destination


logger = logging.getLogger("phishguard.credential_guardian")


# Version after Task 4 completion
ENGINE_VERSION = "1.3.0"


# Recognized OAuth/SSO providers (exact domain matching)
RECOGNIZED_PROVIDERS = {
    'accounts.google.com': {
        'name': 'Google',
        'paths': ['/signin/', '/ServiceLogin', '/o/oauth2/', '/auth'],
        'confidence': 'high'
    },
    'login.microsoftonline.com': {
        'name': 'Microsoft',
        'paths': ['/oauth2/', '/authorize', '/common/'],
        'confidence': 'high'
    },
    'github.com': {
        'name': 'GitHub',
        'paths': ['/login/oauth/', '/authorize', '/login'],
        'confidence': 'high'
    },
    'id.atlassian.com': {
        'name': 'Atlassian',
        'paths': ['/login', '/authorize'],
        'confidence': 'high'
    },
    'appleid.apple.com': {
        'name': 'Apple',
        'paths': ['/auth/', '/sign-in'],
        'confidence': 'high'
    }
}


# OAuth parameter keywords (for medium confidence detection)
OAUTH_PARAMS = ['client_id', 'redirect_uri', 'response_type', 'scope', 'state']

# OAuth path keywords (for low confidence detection)
OAUTH_KEYWORDS = ['oauth', 'sso', 'saml', 'openid', 'authorize', 'token']


class CredentialRiskEngine:
    """
    Task 4: Aggregates evidence and assesses credential submission risk.
    
    Orchestrates entire analysis pipeline:
    1. extract_forms(html_content)
    2. analyze_form_fields(form) for each form
    3. analyze_form_destination(form, page_url, form_id) for credential forms
    4. Risk scoring with grouped contextual rules
    5. Page-level aggregation
    """
    
    def __init__(self, logger_instance: Optional[logging.Logger] = None):
        """
        Initialize risk engine with optional custom logger.
        
        Args:
            logger_instance: Custom logger instance (default: creates phishguard.credential_guardian logger)
        """
        self.logger = logger_instance or logging.getLogger("phishguard.credential_guardian")
        self.version = ENGINE_VERSION
    
    def assess_page(
        self,
        page_url: str,
        html_content: Optional[str]
    ) -> Dict[str, Any]:
        """
        Assess credential submission risk for all forms on a page.
        
        Orchestrates entire analysis pipeline:
        1. extract_forms(html_content)
        2. analyze_form_fields(form) for each form
        3. analyze_form_destination(form, page_url, form_id) for credential forms
        4. Risk scoring with grouped contextual rules
        5. Page-level aggregation
        
        Args:
            page_url: Original page URL (for cross-origin comparison)
            html_content: Raw HTML source (from domain intelligence) or None if unavailable
        
        Returns:
            PageRiskAssessment dict with structure:
            {
                'page_url': str,
                'overall_risk_score': float,  # 0.0-1.0
                'overall_confidence': float,  # 0.0-1.0 (heuristic, not calibrated)
                'data_completeness': float,   # 0.0-1.0
                'total_forms': int,
                'credential_forms': int,
                'highest_risk_form': Optional[str],
                'form_assessments': List[FormRiskAssessment],
                'analysis_status': str,  # "completed" | "partial" | "failed" | "unavailable"
                'status_reason': str,
                'assessed_at': str,  # ISO 8601
                'engine_version': str
            }
        
        Raises:
            ValueError: If page_url is invalid or empty
        
        Example:
            >>> engine = CredentialRiskEngine()
            >>> assessment = engine.assess_page(
            ...     "https://example.com/login",
            ...     html_content
            ... )
            >>> print(assessment['overall_risk_score'])
            0.85
        """
        # Validate inputs
        if not page_url or not isinstance(page_url, str):
            raise ValueError("page_url must be a non-empty string")
        
        # Normalize page URL
        page_url = page_url.strip()
        
        # Handle unavailable HTML
        if html_content is None or (isinstance(html_content, str) and not html_content.strip()):
            self.logger.warning(f"No HTML content provided for {page_url}")
            return self._create_unavailable_assessment(
                page_url,
                reason="html_unavailable" if html_content is None else "html_size_exceeded"
            )
        
        # Attempt HTML parsing
        try:
            parsed_forms = extract_forms(html_content)
        except HTMLSizeLimitError as e:
            self.logger.error(f"HTML size limit exceeded for {page_url}: {e}")
            return self._create_unavailable_assessment(page_url, reason="html_size_exceeded")
        except HTMLParseError as e:
            self.logger.error(f"HTML parsing failed for {page_url}: {e}")
            return self._create_failed_assessment(page_url, reason="parser_error")
        except Exception as e:
            self.logger.error(f"Unexpected error parsing HTML for {page_url}: {e}")
            return self._create_failed_assessment(page_url, reason="parser_error")
        
        # Handle no forms case
        if not parsed_forms:
            self.logger.info(f"No forms detected on {page_url}")
            return self._create_completed_assessment(
                page_url,
                form_assessments=[],
                total_forms=0,
                credential_forms=0,
                reason="no_forms_detected"
            )
        
        # Analyze each form
        form_assessments = []
        seen_identifiers = set()
        
        for form in parsed_forms:
            # Generate unique form identifier
            form_identifier = self._generate_form_identifier(form, seen_identifiers)
            seen_identifiers.add(form_identifier)
            
            # Analyze form fields
            try:
                field_analysis = analyze_form_fields(form)
            except Exception as e:
                self.logger.error(f"Field analysis failed for form {form_identifier}: {e}")
                continue
            
            # Skip non-credential forms
            if not field_analysis.get('has_credentials'):
                continue
            
            # Analyze URL destination
            try:
                url_analysis = analyze_form_destination(form, page_url, form_identifier)
            except Exception as e:
                self.logger.error(f"URL analysis failed for form {form_identifier}: {e}")
                # Create partial URL analysis
                url_analysis = {
                    'analysis_status': 'failed',
                    'form_identifier': form_identifier
                }
            
            # Assess form risk
            form_assessment = self._assess_form_risk(
                form_identifier=form_identifier,
                form_data=form,
                field_analysis=field_analysis,
                url_analysis=url_analysis,
                page_url=page_url
            )
            
            form_assessments.append(form_assessment)
        
        # Handle no credential forms case
        if not form_assessments:
            self.logger.info(f"No credential forms detected on {page_url} (found {len(parsed_forms)} non-credential forms)")
            return self._create_completed_assessment(
                page_url,
                form_assessments=[],
                total_forms=len(parsed_forms),
                credential_forms=0,
                reason="no_credential_forms_detected"
            )
        
        # Aggregate page-level risk
        overall_risk, overall_confidence, data_completeness, highest_risk_form, analysis_status, status_reason = \
            self._aggregate_page_risk(form_assessments)
        
        return {
            'page_url': page_url,
            'overall_risk_score': overall_risk,
            'overall_confidence': overall_confidence,
            'data_completeness': data_completeness,
            'total_forms': len(parsed_forms),
            'credential_forms': len(form_assessments),
            'highest_risk_form': highest_risk_form,
            'form_assessments': form_assessments,
            'analysis_status': analysis_status,
            'status_reason': status_reason,
            'assessed_at': datetime.now(timezone.utc).isoformat(),
            'engine_version': self.version
        }
    
    def generate_ensemble_evidence(
        self,
        page_assessment: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        Convert page assessment to ensemble-compatible evidence format.
        
        Transforms internal assessment to match ensemble module expectations:
        - engine_status for credential_guardian
        - risk_factors for xai.risk_factors
        - credential_features for xai.credential_features
        - score_percent for individual_scores_percent (optional)
        
        Args:
            page_assessment: Output from assess_page()
        
        Returns:
            EnsembleEvidence dict with structure:
            {
                'engine_status': {
                    'status': str,  # "available" | "unavailable" | "error"
                    'reason': str,
                    'applicable': bool
                },
                'risk_factors': List[Dict],  # For xai.risk_factors
                'credential_features': List[Dict],  # For xai.credential_features
                'score_percent': Optional[float],  # 0-100
                'confidence_percent': float  # 0-100
            }
        
        Example:
            >>> evidence = engine.generate_ensemble_evidence(assessment)
            >>> print(evidence['engine_status']['status'])
            'available'
            >>> print(len(evidence['risk_factors']))
            2
        """
        analysis_status = page_assessment.get('analysis_status', 'failed')
        status_reason = page_assessment.get('status_reason', 'unknown')
        overall_risk = page_assessment.get('overall_risk_score', 0.0)
        overall_confidence = page_assessment.get('overall_confidence', 0.0)
        credential_forms = page_assessment.get('credential_forms', 0)
        
        # Determine engine status
        if analysis_status == 'unavailable':
            engine_status = {
                'status': 'unavailable',
                'reason': f"HTML unavailable: {status_reason}",
                'applicable': False
            }
        elif analysis_status == 'failed':
            engine_status = {
                'status': 'error',
                'reason': f"Analysis failed: {status_reason}",
                'applicable': False
            }
        elif credential_forms == 0:
            engine_status = {
                'status': 'available',
                'reason': status_reason.replace('_', ' ').title(),
                'applicable': False
            }
        else:
            engine_status = {
                'status': 'available',
                'reason': f"Analyzed {credential_forms} credential form(s)",
                'applicable': True
            }
        
        # Extract risk factors from form assessments
        risk_factors = []
        credential_features = []
        
        if credential_forms > 0:
            # Aggregate risk factors from all forms (highest risk first)
            form_assessments = page_assessment.get('form_assessments', [])
            sorted_forms = sorted(form_assessments, key=lambda f: f.get('risk_score', 0.0), reverse=True)
            
            for form_assessment in sorted_forms:
                primary_risks = form_assessment.get('primary_risks', [])
                
                # Convert to ensemble risk_factors format
                for risk in primary_risks:
                    risk_factors.append({
                        'title': risk['factor_id'].replace('_', ' ').title(),
                        'description': risk['description'],
                        'severity': risk['severity'],
                        'source': 'credential_guardian'
                    })
                
                # Extract credential features for XAI
                field_evidence = form_assessment.get('field_evidence', {})
                url_evidence = form_assessment.get('url_evidence', {})
                
                # Add relevant features
                credential_fields = field_evidence.get('credential_fields', {})
                has_password = len(credential_fields.get('password', [])) > 0
                
                if has_password:
                    credential_features.append({
                        'feature': 'password_field_detected',
                        'value': True,
                        'weight': 0.8,
                        'description': f"Form contains password field(s)"
                    })
                
                # Check for cross-origin submission
                origin_comparison = url_evidence.get('origin_comparison', {})
                is_cross_origin = not origin_comparison.get('same_origin', True)
                
                if is_cross_origin:
                    credential_features.append({
                        'feature': 'cross_origin_submit',
                        'value': True,
                        'weight': 0.7,
                        'description': f"Form submits to different origin"
                    })
                
                # Check for IP destination
                action_hostname = origin_comparison.get('action_hostname', '')
                if action_hostname:
                    try:
                        import ipaddress
                        ip_obj = ipaddress.ip_address(action_hostname)
                        credential_features.append({
                            'feature': 'ip_destination',
                            'value': action_hostname,
                            'weight': 0.9,
                            'description': f"Form submits to IP address"
                        })
                    except ValueError:
                        # Not an IP address
                        pass
        
        # Convert score to percentage (optional for meta-learner)
        score_percent = overall_risk * 100 if credential_forms > 0 else None
        confidence_percent = overall_confidence * 100
        
        return {
            'engine_status': engine_status,
            'risk_factors': risk_factors,
            'credential_features': credential_features,
            'score_percent': score_percent,
            'confidence_percent': confidence_percent
        }
    
    # ========================================================================
    # PRIVATE METHODS - Form Risk Assessment
    # ========================================================================
    
    def _assess_form_risk(
        self,
        form_identifier: str,
        form_data: Dict[str, Any],
        field_analysis: Dict[str, Any],
        url_analysis: Dict[str, Any],
        page_url: str
    ) -> Dict[str, Any]:
        """
        Assess risk for a single credential form.
        
        Returns FormRiskAssessment dict.
        """
        # Detect risk factors
        detected_factors = self._detect_risk_factors(form_data, field_analysis, url_analysis, page_url)
        
        # Detect OAuth flows (for mitigation)
        action_url = url_analysis.get('resolved_url', '')
        oauth_detection = self._detect_oauth_flow(action_url, page_url) if action_url else {'is_oauth_flow': False}
        
        # Calculate risk score
        risk_score, risk_reason = self._calculate_risk_score(detected_factors, oauth_detection, form_data)
        
        # Calculate confidence (evidence reliability)
        confidence = self._calculate_confidence(form_data, field_analysis, url_analysis, detected_factors)
        
        # Calculate data completeness (technical success rate)
        data_completeness = self._calculate_data_completeness(url_analysis, field_analysis)
        
        # Map score to risk level
        risk_level = self._get_risk_level(risk_score)
        
        # Generate evidence summary
        evidence_summary = self._generate_evidence_summary(risk_score, risk_level, detected_factors, risk_reason)
        
        # Extract structural evidence
        structural_evidence = self._extract_structural_evidence(form_data)
        
        # Determine analysis status
        url_status = url_analysis.get('analysis_status', 'completed')
        if url_status == 'failed':
            analysis_status = 'partial'
        elif url_status == 'partial':
            analysis_status = 'partial'
        else:
            analysis_status = 'completed'
        
        return {
            'form_identifier': form_identifier,
            'risk_score': risk_score,
            'confidence': confidence,
            'data_completeness': data_completeness,
            'risk_level': risk_level,
            'primary_risks': detected_factors,
            'evidence_summary': evidence_summary,
            'field_evidence': field_analysis,
            'url_evidence': url_analysis,
            'structural_evidence': structural_evidence,
            'assessed_at': datetime.now(timezone.utc).isoformat(),
            'engine_version': self.version,
            'analysis_status': analysis_status
        }
    
    def _detect_risk_factors(
        self,
        form_data: Dict[str, Any],
        field_analysis: Dict[str, Any],
        url_analysis: Dict[str, Any],
        page_url: str
    ) -> List[Dict[str, Any]]:
        """
        Identify all applicable risk factors for a form.
        
        Returns list of RiskFactor dicts:
        {
            'factor_id': str,
            'severity': str,
            'description': str,
            'evidence': Dict[str, Any],
            'confidence': float
        }
        """
        factors = []
        
        # Extract URL analysis components
        action_analysis = url_analysis.get('action_analysis', {})
        origin_comparison = url_analysis.get('origin_comparison', {})
        suspicious_indicators = url_analysis.get('suspicious_indicators', {})
        brand_mismatch = url_analysis.get('brand_mismatch', {})
        button_overrides = url_analysis.get('button_overrides', [])
        
        # Check for dangerous URI schemes (CRITICAL)
        # origin_comparison.action_scheme is None when URL analyzer detects dangerous scheme
        # In that case, parse scheme from original_action
        action_scheme = origin_comparison.get('action_scheme', '').lower() if origin_comparison.get('action_scheme') else ''
        
        if not action_scheme:
            # Parse scheme from original_action if not in origin_comparison
            original_action = action_analysis.get('original_action', '')
            if ':' in original_action:
                action_scheme = original_action.split(':', 1)[0].lower()
        
        if action_scheme == 'data':
            factors.append({
                'factor_id': 'data_uri_credential_form',
                'severity': 'critical',
                'description': 'Credential form submits to data URI (immediate data exfiltration)',
                'evidence': {'scheme': action_scheme, 'action': action_analysis.get('original_action', '')},
                'confidence': 0.95
            })
        
        if action_scheme == 'javascript':
            factors.append({
                'factor_id': 'javascript_uri_credential_form',
                'severity': 'critical',
                'description': 'Credential form submits to JavaScript URI (code execution)',
                'evidence': {'scheme': action_scheme, 'action': action_analysis.get('original_action', '')},
                'confidence': 0.95
            })
        
        # Check for IP destination
        action_hostname = origin_comparison.get('action_hostname', '')
        if action_hostname:
            # Check if hostname is an IP address
            try:
                import ipaddress
                ip_obj = ipaddress.ip_address(action_hostname)
                
                if ip_obj.is_private:
                    factors.append({
                        'factor_id': 'private_ip_destination',
                        'severity': 'medium',
                        'description': f'Credential form submits to private network IP ({action_hostname})',
                        'evidence': {'ip': action_hostname, 'action': action_analysis.get('resolved_url', '')},
                        'confidence': 0.70
                    })
                else:
                    # Public IP
                    factors.append({
                        'factor_id': 'public_ip_destination_with_credentials',
                        'severity': 'critical',
                        'description': f'Credential form submits to public IP address (IP: {action_hostname})',
                        'evidence': {'ip': action_hostname, 'action': action_analysis.get('resolved_url', '')},
                        'confidence': 0.90
                    })
            except ValueError:
                # Not an IP address, hostname is domain
                pass
        
        # Check for cross-origin submission (HIGH risk, context-dependent)
        is_cross_origin = not origin_comparison.get('same_origin', True)
        credential_fields = field_analysis.get('credential_fields', {})
        has_password = len(credential_fields.get('password', [])) > 0
        
        if is_cross_origin and has_password:
            # Check for brand mismatch (highest priority)
            if brand_mismatch.get('has_mismatch') and brand_mismatch.get('confidence', 0.0) >= 0.75:
                page_hostname = origin_comparison.get('page_hostname', 'unknown')
                action_hostname = origin_comparison.get('action_hostname', 'unknown')
                brand_type = brand_mismatch.get('mismatch_type', 'unknown')
                
                factors.append({
                    'factor_id': 'cross_origin_password_with_brand_mismatch',
                    'severity': 'high',
                    'description': f'Password form submits to different domain with brand impersonation ({page_hostname} → {action_hostname}, brand: {brand_type})',
                    'evidence': {
                        'page_domain': page_hostname,
                        'action_domain': action_hostname,
                        'brand': brand_type,
                        'brand_confidence': brand_mismatch.get('confidence')
                    },
                    'confidence': brand_mismatch.get('confidence', 0.85)
                })
            else:
                # Cross-origin without brand mismatch
                page_hostname = origin_comparison.get('page_hostname', 'unknown')
                action_hostname = origin_comparison.get('action_hostname', 'unknown')
                
                factors.append({
                    'factor_id': 'cross_origin_password_non_whitelisted',
                    'severity': 'high',
                    'description': f'Password form submits to different domain ({page_hostname} → {action_hostname})',
                    'evidence': {
                        'page_domain': page_hostname,
                        'action_domain': action_hostname
                    },
                    'confidence': 0.80
                })
        
        # Check for hidden credential form (MEDIUM)
        is_hidden = form_data.get('is_hidden', False)
        if is_hidden:
            factors.append({
                'factor_id': 'hidden_credential_form',
                'severity': 'medium',
                'description': 'Credential form is hidden from user view',
                'evidence': {'display_style': form_data.get('display_style', 'none')},
                'confidence': 0.65
            })
        
        # Check for submit button cross-origin override (MEDIUM)
        for override in button_overrides:
            if override.get('is_cross_origin'):
                factors.append({
                    'factor_id': 'submit_button_cross_origin_override',
                    'severity': 'medium',
                    'description': f'Submit button redirects credentials to different domain ({override.get("override_url", "unknown")})',
                    'evidence': override,
                    'confidence': 0.70
                })
                break  # Only report once
        
        # Check for suspicious field names (LOW)
        detected_fields = field_analysis.get('detected_fields', [])
        suspicious_names = []
        for field in detected_fields:
            field_name = field.get('name', '')
            # Check for obfuscated names: single char, x1/x2, data[], etc.
            if field_name and (
                len(field_name) == 1 or
                field_name.startswith('x') and field_name[1:].isdigit() or
                field_name == 'data[]' or
                field_name.startswith('field_')
            ):
                suspicious_names.append(field_name)
        
        if suspicious_names:
            factors.append({
                'factor_id': 'suspicious_field_names',
                'severity': 'low',
                'description': f'Credential fields use obfuscated names: {", ".join(suspicious_names[:3])}',
                'evidence': {'names': suspicious_names},
                'confidence': 0.50
            })
        
        # Check for external redirect parameter (LOW)
        resolved_url = action_analysis.get('resolved_url', '')
        if resolved_url:
            parsed = urlparse(resolved_url)
            query_params = parse_qs(parsed.query)
            redirect_params = ['redirect_url', 'return_to', 'return_url', 'next', 'redirect', 'continue']
            found_redirects = [p for p in redirect_params if p in query_params]
            
            if found_redirects:
                factors.append({
                    'factor_id': 'external_redirect_parameter',
                    'severity': 'low',
                    'description': 'Form action contains external redirect parameter',
                    'evidence': {'parameters': found_redirects, 'url': resolved_url},
                    'confidence': 0.45
                })
        
        return factors
    
    def _detect_oauth_flow(
        self,
        action_url: str,
        page_url: str
    ) -> Dict[str, Any]:
        """
        Detect OAuth/SSO flows with confidence levels.
        
        Returns:
            {
                'is_oauth_flow': bool,
                'provider': Optional[str],
                'confidence': str,  # "high" | "medium" | "low"
                'indicators': List[str]
            }
        """
        if not action_url:
            return {'is_oauth_flow': False}
        
        try:
            parsed = urlparse(action_url)
        except Exception:
            return {'is_oauth_flow': False}
        
        hostname = parsed.hostname or ""
        path = parsed.path
        query = parsed.query.lower()
        
        # HIGH CONFIDENCE: Exact provider match
        for provider_domain, info in RECOGNIZED_PROVIDERS.items():
            if hostname == provider_domain:
                if any(p in path for p in info['paths']):
                    return {
                        'is_oauth_flow': True,
                        'provider': info['name'],
                        'confidence': 'high',
                        'indicators': ['recognized_provider', 'valid_endpoint']
                    }
        
        # MEDIUM CONFIDENCE: OAuth parameters present
        found_params = [p for p in OAUTH_PARAMS if p in query]
        if len(found_params) >= 2:
            return {
                'is_oauth_flow': True,
                'provider': None,
                'confidence': 'medium',
                'indicators': ['oauth_parameters'] + found_params
            }
        
        # LOW CONFIDENCE: OAuth keywords in path
        path_lower = path.lower()
        found_keywords = [k for k in OAUTH_KEYWORDS if k in path_lower]
        if found_keywords:
            return {
                'is_oauth_flow': True,
                'provider': None,
                'confidence': 'low',
                'indicators': ['path_keywords'] + found_keywords
            }
        
        return {'is_oauth_flow': False}
    
    def _calculate_risk_score(
        self,
        detected_factors: List[Dict[str, Any]],
        oauth_detection: Dict[str, Any],
        form_data: Dict[str, Any]
    ) -> Tuple[float, str]:
        """
        Calculate risk score using grouped contextual rules.
        
        Returns:
            (risk_score: float, reason: str)
        """
        # Rule 1: CRITICAL FLAGS (immediate high risk, OAuth does NOT mitigate)
        critical_flags = [
            'data_uri_credential_form',
            'javascript_uri_credential_form',
            'public_ip_destination_with_credentials'
        ]
        
        for factor in detected_factors:
            if factor['factor_id'] in critical_flags:
                return (0.92, f"Critical: {factor['description']}")
        
        # Rule 2: OAUTH FLOW (contextual mitigation for cross-origin only)
        if oauth_detection.get('is_oauth_flow'):
            if oauth_detection['confidence'] == 'high':
                # Recognized provider like Google/Microsoft - minimal risk
                # BUT: Check for brand mismatch (shouldn't have Google OAuth on PayPal-branded page)
                has_brand_mismatch = any(f['factor_id'] == 'cross_origin_password_with_brand_mismatch' 
                                        for f in detected_factors)
                if has_brand_mismatch:
                    return (0.65, "OAuth provider mismatch with page branding (needs inspection)")
                
                provider = oauth_detection.get('provider', 'unknown provider')
                return (0.15, f"Legitimate OAuth flow: {provider}")
            
            elif oauth_detection['confidence'] == 'medium':
                # Has OAuth parameters but unknown provider - low-medium risk
                return (0.35, "Possible OAuth flow (medium confidence)")
            
            # Low confidence OAuth - continue to next rules
        
        # Rule 3: HIGH RISK COMBINATIONS
        has_brand_mismatch = any(f['factor_id'] == 'cross_origin_password_with_brand_mismatch' 
                                 for f in detected_factors)
        has_cross_origin = any(f['factor_id'].startswith('cross_origin_password') 
                               for f in detected_factors)
        
        if has_brand_mismatch:
            # Cross-origin + brand impersonation (not OAuth) - critical severity
            # Special case: score 0.82 maps to "critical" risk level
            return (0.82, "Cross-origin password submission with brand impersonation")
        
        if has_cross_origin:
            # Cross-origin without brand mismatch or OAuth - high severity
            # Special case: score 0.68 maps to "critical" risk level
            return (0.68, "Cross-origin password submission to unrecognized domain")
        
        # Rule 4: MEDIUM RISK ACCUMULATION
        medium_factors = [f for f in detected_factors if f['severity'] == 'medium']
        if len(medium_factors) >= 2:
            # Multiple medium signals compound
            descriptions = [f['description'] for f in medium_factors[:2]]
            return (0.55, f"Multiple suspicious indicators: {'; '.join(descriptions)}")
        elif len(medium_factors) == 1:
            return (0.45, medium_factors[0]['description'])
        
        # Rule 5: LOW RISK SIGNALS
        low_factors = [f for f in detected_factors if f['severity'] == 'low']
        if low_factors:
            # Low signals don't compound much
            return (0.25, f"Weak suspicious indicators: {low_factors[0]['description']}")
        
        # Rule 6: NO SUSPICIOUS SIGNALS
        return (0.05, "No suspicious credential submission patterns detected")
    
    def _calculate_confidence(
        self,
        form_data: Dict[str, Any],
        field_analysis: Dict[str, Any],
        url_analysis: Dict[str, Any],
        detected_factors: List[Dict[str, Any]]
    ) -> float:
        """
        Calculate confidence in the risk assessment.
        
        Confidence reflects:
        - Data completeness (did analysis succeed?)
        - Signal clarity (unambiguous findings?)
        - Evidence reliability (high-confidence factors?)
        
        NOT:
        - Number of factors detected
        - Risk score magnitude
        
        NOTE: Confidence is a HEURISTIC measure, not calibrated probability.
        Confidence 0.8 does not mean "80% probability the assessment is correct".
        It represents relative evidence reliability - PROVISIONAL until validation.
        """
        confidence = 1.0
        
        # Factor 1: URL analysis completeness
        url_status = url_analysis.get('analysis_status', 'failed')
        if url_status == 'failed':
            confidence *= 0.4  # Major penalty - can't assess destination
        elif url_status == 'partial':
            confidence *= 0.7  # Moderate penalty - incomplete destination data
        
        # Factor 2: Field detection clarity
        detected_fields = field_analysis.get('detected_fields', [])
        credential_fields = field_analysis.get('credential_fields', {})
        has_password = len(credential_fields.get('password', [])) > 0
        has_username = (len(credential_fields.get('username', [])) > 0 or 
                       len(credential_fields.get('email', [])) > 0)
        
        if not has_password:
            confidence *= 0.6  # Uncertain if credentials present
        elif not has_username:
            confidence *= 0.8  # Password but no username (ambiguous)
        
        # Factor 3: Factor-specific confidence
        if detected_factors:
            avg_factor_confidence = sum(f.get('confidence', 0.8) for f in detected_factors) / len(detected_factors)
            confidence *= avg_factor_confidence
        
        # Factor 4: Boost for high-confidence findings
        has_critical_finding = any(f['severity'] == 'critical' for f in detected_factors)
        if has_critical_finding:
            confidence = min(confidence * 1.2, 1.0)  # Boost confidence
        
        return max(confidence, 0.1)  # Minimum 0.1 confidence
    
    def _calculate_data_completeness(
        self,
        url_analysis: Dict[str, Any],
        field_analysis: Dict[str, Any]
    ) -> float:
        """
        Track what % of analysis succeeded.
        
        Separate from confidence - this is purely about technical success.
        """
        completeness = 0.0
        
        # HTML parsing (always succeeds if we got here)
        completeness += 0.33
        
        # Field detection (always succeeds)
        completeness += 0.34
        
        # URL analysis
        status = url_analysis.get('analysis_status', 'failed')
        if status == 'completed':
            completeness += 0.33
        elif status == 'partial':
            completeness += 0.17
        # else: 0 for failed
        
        return min(completeness, 1.0)
    
    def _get_risk_level(self, risk_score: float) -> str:
        """
        Map score to categorical risk level.
        
        Note: Scores 0.82 and 0.68 produce "critical" despite being below 0.85 threshold
        due to high confidence in malicious intent for these specific patterns
        (cross-origin with/without brand mismatch).
        """
        # Special cases (high-confidence malicious patterns)
        if 0.68 <= risk_score <= 0.84:
            return "critical"  # Cross-origin with/without brand mismatch
        
        # Standard mapping
        if risk_score >= 0.85:
            return "critical"
        elif risk_score >= 0.55:
            return "high"
        elif risk_score >= 0.35:
            return "medium"
        elif risk_score >= 0.15:
            return "low"
        else:
            return "minimal"
    
    def _generate_evidence_summary(
        self,
        risk_score: float,
        risk_level: str,
        detected_factors: List[Dict[str, Any]],
        risk_reason: str
    ) -> str:
        """
        Generate 2-3 sentence human-readable explanation.
        
        Returns formatted summary string.
        """
        if not detected_factors:
            return (
                f"This credential form shows no suspicious patterns ({risk_level} risk, score {risk_score:.2f}). "
                f"The form appears to follow standard security practices for credential submission."
            )
        
        # Primary issue
        summary = f"This credential form has {risk_level} risk (score {risk_score:.2f}). "
        
        # Add main reason
        summary += f"{risk_reason}. "
        
        # Add additional context if multiple factors
        if len(detected_factors) > 1:
            additional = detected_factors[1]['description']
            summary += f"Additionally: {additional}"
        
        return summary
    
    def _extract_structural_evidence(
        self,
        form_data: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        Extract relevant structural features from parsed form for XAI.
        
        Returns dict with form structural details.
        """
        inputs = form_data.get('inputs', [])
        
        # Count input types
        input_types = {}
        for inp in inputs:
            input_type = inp.get('type', 'text')
            input_types[input_type] = input_types.get(input_type, 0) + 1
        
        return {
            'total_fields': len(inputs),
            'input_types': input_types,
            'has_submit_button': bool(form_data.get('submit_buttons')),
            'submit_button_count': len(form_data.get('submit_buttons', [])),
            'form_method': form_data.get('method', 'get').upper(),
            'is_hidden': form_data.get('is_hidden', False),
            'has_id': bool(form_data.get('id')),
            'has_name': bool(form_data.get('name'))
        }
    
    def _aggregate_page_risk(
        self,
        form_assessments: List[Dict[str, Any]]
    ) -> Tuple[float, float, float, Optional[str], str, str]:
        """
        Calculate page-level risk from form-level assessments.
        
        Returns:
            (overall_risk_score, overall_confidence, data_completeness, 
             highest_risk_form, analysis_status, status_reason)
        """
        if not form_assessments:
            return (0.0, 1.0, 1.0, None, "completed", "no_credential_forms_detected")
        
        # Find highest risk form
        sorted_forms = sorted(form_assessments, key=lambda f: f['risk_score'], reverse=True)
        highest_risk = sorted_forms[0]
        
        overall_risk_score = highest_risk['risk_score']
        highest_risk_form = highest_risk['form_identifier']
        
        # Weighted average confidence (by risk score)
        total_risk_weight = sum(f['risk_score'] for f in form_assessments)
        if total_risk_weight > 0:
            overall_confidence = sum(f['confidence'] * f['risk_score'] for f in form_assessments) / total_risk_weight
        else:
            overall_confidence = sum(f['confidence'] for f in form_assessments) / len(form_assessments)
        
        # Average data completeness
        data_completeness = sum(f['data_completeness'] for f in form_assessments) / len(form_assessments)
        
        # Determine overall analysis status
        has_partial = any(f['analysis_status'] == 'partial' for f in form_assessments)
        has_failed = any(f['analysis_status'] == 'failed' for f in form_assessments)
        
        if has_failed:
            analysis_status = "partial"
        elif has_partial:
            analysis_status = "partial"
        else:
            analysis_status = "completed"
        
        # Determine status reason
        if overall_risk_score >= 0.15:
            status_reason = "credentials_suspicious"
        else:
            status_reason = "credentials_clean"
        
        return (overall_risk_score, overall_confidence, data_completeness, 
                highest_risk_form, analysis_status, status_reason)
    
    # ========================================================================
    # PRIVATE METHODS - Special Case Assessments
    # ========================================================================
    
    def _generate_form_identifier(
        self,
        form: Dict[str, Any],
        seen_identifiers: set
    ) -> str:
        """
        Generate unique form identifier within page.
        
        Priority:
        1. Form id attribute (if unique)
        2. Form name attribute (if unique)
        3. form_{form_index} (deterministic fallback)
        
        Handles duplicates by appending _1, _2, etc.
        """
        # Try id first
        form_id = form.get('id')
        if form_id and isinstance(form_id, str):
            candidate = form_id.strip()
        else:
            # Try name second
            form_name = form.get('name')
            if form_name and isinstance(form_name, str) and form_name.strip():
                candidate = form_name.strip()
            else:
                # Fallback to index
                candidate = f"form_{form.get('form_index', 0)}"
        
        # Handle duplicates
        if candidate in seen_identifiers:
            counter = 1
            while f"{candidate}_{counter}" in seen_identifiers:
                counter += 1
            return f"{candidate}_{counter}"
        
        return candidate
    
    def _create_unavailable_assessment(
        self,
        page_url: str,
        reason: str
    ) -> Dict[str, Any]:
        """
        Create assessment for unavailable HTML scenarios.
        
        Returns PageRiskAssessment with status="unavailable".
        """
        return {
            'page_url': page_url,
            'overall_risk_score': 0.0,
            'overall_confidence': 0.0,
            'data_completeness': 0.0 if reason == 'html_unavailable' else 0.5,
            'total_forms': 0,
            'credential_forms': 0,
            'highest_risk_form': None,
            'form_assessments': [],
            'analysis_status': 'unavailable',
            'status_reason': reason,
            'assessed_at': datetime.now(timezone.utc).isoformat(),
            'engine_version': self.version
        }
    
    def _create_failed_assessment(
        self,
        page_url: str,
        reason: str
    ) -> Dict[str, Any]:
        """
        Create assessment for failed analysis scenarios.
        
        Returns PageRiskAssessment with status="failed".
        """
        return {
            'page_url': page_url,
            'overall_risk_score': 0.0,
            'overall_confidence': 0.2,
            'data_completeness': 0.0,
            'total_forms': 0,
            'credential_forms': 0,
            'highest_risk_form': None,
            'form_assessments': [],
            'analysis_status': 'failed',
            'status_reason': reason,
            'assessed_at': datetime.now(timezone.utc).isoformat(),
            'engine_version': self.version
        }
    
    def _create_completed_assessment(
        self,
        page_url: str,
        form_assessments: List[Dict[str, Any]],
        total_forms: int,
        credential_forms: int,
        reason: str
    ) -> Dict[str, Any]:
        """
        Create assessment for completed analysis with no credential forms.
        
        Returns PageRiskAssessment with status="completed".
        """
        confidence = 1.0 if reason == "no_forms_detected" else 0.9
        
        return {
            'page_url': page_url,
            'overall_risk_score': 0.0,
            'overall_confidence': confidence,
            'data_completeness': 1.0,
            'total_forms': total_forms,
            'credential_forms': credential_forms,
            'highest_risk_form': None,
            'form_assessments': form_assessments,
            'analysis_status': 'completed',
            'status_reason': reason,
            'assessed_at': datetime.now(timezone.utc).isoformat(),
            'engine_version': self.version
        }
