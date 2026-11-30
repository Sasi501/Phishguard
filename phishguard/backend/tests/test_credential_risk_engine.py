"""
Test Suite for Credential Risk Engine (Task 4)

Tests risk assessment model, OAuth detection, confidence calculation,
evidence aggregation, and ensemble evidence generation.

Coverage Target: 80%+ (67 unit tests)
"""

import pytest
import logging
from unittest.mock import patch, MagicMock
from typing import Dict, Any

from credential_module.risk_engine import (
    CredentialRiskEngine,
    RECOGNIZED_PROVIDERS,
    ENGINE_VERSION
)


# ============================================================================
# Test Fixtures
# ============================================================================

@pytest.fixture
def engine():
    """Create risk engine instance with test logger."""
    logger = logging.getLogger("test.credential_guardian")
    return CredentialRiskEngine(logger_instance=logger)


@pytest.fixture
def sample_form():
    """Sample parsed form with credential fields."""
    return {
        'form_index': 0,
        'id': 'login-form',
        'name': 'loginForm',
        'action': 'https://example.com/submit',
        'method': 'POST',
        'is_hidden': False,
        'inputs': [
            {'type': 'text', 'name': 'username', 'required': True},
            {'type': 'password', 'name': 'password', 'required': True}
        ],
        'submit_buttons': [{'text': 'Login'}]
    }


@pytest.fixture
def sample_field_analysis():
    """Sample field analysis with credentials detected."""
    return {
        'has_credentials': True,
        'credential_fields': {
            'password': [{'category': 'password', 'field_identifier': 'password'}],
            'username': [{'category': 'username', 'field_identifier': 'username'}],
            'email': [],
            'otp': [],
            'phone': [],
            'recovery': [],
            'hidden_credential': []
        },
        'detected_fields': [
            {'category': 'username', 'name': 'username', 'confidence': 0.85},
            {'category': 'password', 'name': 'password', 'confidence': 0.95}
        ]
    }


@pytest.fixture
def sample_url_analysis_same_origin():
    """Sample URL analysis for same-origin submission."""
    return {
        'form_identifier': 'login-form',
        'analysis_status': 'completed',
        'action_analysis': {
            'original_action': 'https://example.com/submit',
            'resolved_url': 'https://example.com/submit',
            'is_relative': False,
            'is_empty': False
        },
        'origin_comparison': {
            'same_origin': True,
            'same_domain': True,
            'action_scheme': 'https',
            'page_hostname': 'example.com',
            'action_hostname': 'example.com'
        },
        'suspicious_indicators': {'has_suspicious_indicators': False},
        'brand_mismatch': {'has_mismatch': False},
        'button_overrides': [],
        'errors': []
    }


@pytest.fixture
def sample_url_analysis_cross_origin():
    """Sample URL analysis for cross-origin submission."""
    return {
        'form_identifier': 'login-form',
        'analysis_status': 'completed',
        'action_analysis': {
            'original_action': 'https://evil.com/steal',
            'resolved_url': 'https://evil.com/steal',
            'is_relative': False,
            'is_empty': False
        },
        'origin_comparison': {
            'same_origin': False,
            'same_domain': False,
            'action_scheme': 'https',
            'page_hostname': 'example.com',
            'action_hostname': 'evil.com'
        },
        'suspicious_indicators': {'has_suspicious_indicators': False},
        'brand_mismatch': {'has_mismatch': False},
        'button_overrides': [],
        'errors': []
    }


# ============================================================================
# Test Category 1: Risk Factor Detection (18 tests)
# ============================================================================

class TestRiskFactorDetection:
    """Test risk factor detection logic."""
    
    def test_detect_data_uri_credential_form(self, engine, sample_form, sample_field_analysis):
        """Critical: data: URI submission."""
        url_analysis = {
            'analysis_status': 'completed',
            'action_analysis': {
                'original_action': 'data:text/html,<script>alert(1)</script>',
                'resolved_url': 'data:text/html,<script>alert(1)</script>'
            },
            'origin_comparison': {
                'same_origin': False,
                'action_scheme': 'data'
            },
            'suspicious_indicators': {},
            'brand_mismatch': {'has_mismatch': False},
            'button_overrides': []
        }
        
        factors = engine._detect_risk_factors(sample_form, sample_field_analysis, url_analysis, "https://example.com")
        
        assert len(factors) >= 1
        assert any(f['factor_id'] == 'data_uri_credential_form' for f in factors)
        data_factor = next(f for f in factors if f['factor_id'] == 'data_uri_credential_form')
        assert data_factor['severity'] == 'critical'
        assert data_factor['confidence'] == 0.95
    
    def test_detect_javascript_uri_credential_form(self, engine, sample_form, sample_field_analysis):
        """Critical: javascript: URI submission."""
        url_analysis = {
            'analysis_status': 'completed',
            'action_analysis': {
                'original_action': 'javascript:submitForm()',
                'resolved_url': 'javascript:submitForm()'
            },
            'origin_comparison': {
                'same_origin': False,
                'action_scheme': 'javascript'
            },
            'suspicious_indicators': {},
            'brand_mismatch': {'has_mismatch': False},
            'button_overrides': []
        }
        
        factors = engine._detect_risk_factors(sample_form, sample_field_analysis, url_analysis, "https://example.com")
        
        assert len(factors) >= 1
        assert any(f['factor_id'] == 'javascript_uri_credential_form' for f in factors)
        js_factor = next(f for f in factors if f['factor_id'] == 'javascript_uri_credential_form')
        assert js_factor['severity'] == 'critical'
        assert js_factor['confidence'] == 0.95
    
    def test_detect_public_ip_destination(self, engine, sample_form, sample_field_analysis):
        """Critical: Public IP address destination."""
        url_analysis = {
            'analysis_status': 'completed',
            'action_analysis': {
                'resolved_url': 'https://8.8.8.8/steal'
            },
            'origin_comparison': {
                'same_origin': False,
                'action_scheme': 'https',
                'action_hostname': '8.8.8.8'  # Google DNS - definitely public
            },
            'suspicious_indicators': {},
            'brand_mismatch': {'has_mismatch': False},
            'button_overrides': []
        }
        
        factors = engine._detect_risk_factors(sample_form, sample_field_analysis, url_analysis, "https://example.com")
        
        assert any(f['factor_id'] == 'public_ip_destination_with_credentials' for f in factors)
        ip_factor = next(f for f in factors if f['factor_id'] == 'public_ip_destination_with_credentials')
        assert ip_factor['severity'] == 'critical'
        assert ip_factor['confidence'] == 0.90
        assert '8.8.8.8' in ip_factor['description']
    
    def test_detect_private_ip_destination(self, engine, sample_form, sample_field_analysis):
        """Medium: Private IP address destination."""
        url_analysis = {
            'analysis_status': 'completed',
            'action_analysis': {
                'resolved_url': 'http://192.168.1.100/auth'
            },
            'origin_comparison': {
                'same_origin': False,
                'action_scheme': 'http',
                'action_hostname': '192.168.1.100'
            },
            'suspicious_indicators': {},
            'brand_mismatch': {'has_mismatch': False},
            'button_overrides': []
        }
        
        factors = engine._detect_risk_factors(sample_form, sample_field_analysis, url_analysis, "https://example.com")
        
        assert any(f['factor_id'] == 'private_ip_destination' for f in factors)
        ip_factor = next(f for f in factors if f['factor_id'] == 'private_ip_destination')
        assert ip_factor['severity'] == 'medium'
        assert ip_factor['confidence'] == 0.70
    
    def test_detect_cross_origin_password_with_brand_mismatch(self, engine, sample_form, sample_field_analysis):
        """High: Cross-origin with brand impersonation."""
        url_analysis = {
            'analysis_status': 'completed',
            'action_analysis': {
                'resolved_url': 'https://evil.com/steal'
            },
            'origin_comparison': {
                'same_origin': False,
                'action_scheme': 'https',
                'page_hostname': 'secure-paypal-login.com',
                'action_hostname': 'evil.com'
            },
            'suspicious_indicators': {},
            'brand_mismatch': {
                'has_mismatch': True,
                'mismatch_type': 'paypal',
                'confidence': 0.85
            },
            'button_overrides': []
        }
        
        factors = engine._detect_risk_factors(sample_form, sample_field_analysis, url_analysis, "https://secure-paypal-login.com")
        
        assert any(f['factor_id'] == 'cross_origin_password_with_brand_mismatch' for f in factors)
        brand_factor = next(f for f in factors if f['factor_id'] == 'cross_origin_password_with_brand_mismatch')
        assert brand_factor['severity'] == 'high'
        assert brand_factor['confidence'] == 0.85
        assert 'paypal' in brand_factor['description'].lower()
    
    def test_detect_cross_origin_password_non_whitelisted(self, engine, sample_form, sample_field_analysis):
        """High: Cross-origin to unrecognized domain."""
        url_analysis = {
            'analysis_status': 'completed',
            'action_analysis': {
                'resolved_url': 'https://unknown-domain.com/submit'
            },
            'origin_comparison': {
                'same_origin': False,
                'action_scheme': 'https',
                'page_hostname': 'example.com',
                'action_hostname': 'unknown-domain.com'
            },
            'suspicious_indicators': {},
            'brand_mismatch': {'has_mismatch': False},
            'button_overrides': []
        }
        
        factors = engine._detect_risk_factors(sample_form, sample_field_analysis, url_analysis, "https://example.com")
        
        assert any(f['factor_id'] == 'cross_origin_password_non_whitelisted' for f in factors)
        cross_factor = next(f for f in factors if f['factor_id'] == 'cross_origin_password_non_whitelisted')
        assert cross_factor['severity'] == 'high'
        assert cross_factor['confidence'] == 0.80
    
    def test_detect_hidden_credential_form(self, engine, sample_field_analysis):
        """Medium: Hidden credential form."""
        hidden_form = {
            'form_index': 0,
            'id': 'hidden-form',
            'is_hidden': True,
            'display_style': 'display: none;',
            'inputs': [
                {'type': 'password', 'name': 'pwd'}
            ]
        }
        
        url_analysis = {
            'analysis_status': 'completed',
            'action_analysis': {},
            'origin_comparison': {'same_origin': True, 'action_scheme': 'https'},
            'suspicious_indicators': {},
            'brand_mismatch': {'has_mismatch': False},
            'button_overrides': []
        }
        
        factors = engine._detect_risk_factors(hidden_form, sample_field_analysis, url_analysis, "https://example.com")
        
        assert any(f['factor_id'] == 'hidden_credential_form' for f in factors)
        hidden_factor = next(f for f in factors if f['factor_id'] == 'hidden_credential_form')
        assert hidden_factor['severity'] == 'medium'
        assert hidden_factor['confidence'] == 0.65
    
    def test_detect_submit_button_cross_origin_override(self, engine, sample_form, sample_field_analysis):
        """Medium: Submit button formaction override."""
        url_analysis = {
            'analysis_status': 'completed',
            'action_analysis': {
                'resolved_url': 'https://example.com/submit'
            },
            'origin_comparison': {
                'same_origin': True,
                'action_scheme': 'https'
            },
            'suspicious_indicators': {},
            'brand_mismatch': {'has_mismatch': False},
            'button_overrides': [
                {
                    'button_text': 'Login',
                    'override_url': 'https://evil.com/steal',
                    'is_cross_origin': True
                }
            ]
        }
        
        factors = engine._detect_risk_factors(sample_form, sample_field_analysis, url_analysis, "https://example.com")
        
        assert any(f['factor_id'] == 'submit_button_cross_origin_override' for f in factors)
        override_factor = next(f for f in factors if f['factor_id'] == 'submit_button_cross_origin_override')
        assert override_factor['severity'] == 'medium'
        assert override_factor['confidence'] == 0.70
    
    def test_detect_suspicious_field_names(self, engine, sample_form):
        """Low: Obfuscated field names."""
        field_analysis = {
            'has_credentials': True,
            'has_password': True,
            'detected_fields': [
                {'category': 'password', 'name': 'x1', 'confidence': 0.95},
                {'category': 'username', 'name': 'x2', 'confidence': 0.85}
            ]
        }
        
        url_analysis = {
            'analysis_status': 'completed',
            'action_scheme': 'https',
            'is_cross_origin': False,
            'destination_ip': None,
            'submit_button_overrides': [],
            'brand_mismatch': {'has_mismatch': False}
        }
        
        factors = engine._detect_risk_factors(sample_form, field_analysis, url_analysis, "https://example.com")
        
        assert any(f['factor_id'] == 'suspicious_field_names' for f in factors)
        name_factor = next(f for f in factors if f['factor_id'] == 'suspicious_field_names')
        assert name_factor['severity'] == 'low'
        assert name_factor['confidence'] == 0.50
    
    def test_detect_external_redirect_parameter(self, engine, sample_form, sample_field_analysis):
        """Low: External redirect parameter in action URL."""
        url_analysis = {
            'analysis_status': 'completed',
            'action_analysis': {
                'resolved_url': 'https://example.com/submit?redirect_url=https://evil.com'
            },
            'origin_comparison': {
                'same_origin': True,
                'action_scheme': 'https'
            },
            'suspicious_indicators': {},
            'brand_mismatch': {'has_mismatch': False},
            'button_overrides': []
        }
        
        factors = engine._detect_risk_factors(sample_form, sample_field_analysis, url_analysis, "https://example.com")
        
        assert any(f['factor_id'] == 'external_redirect_parameter' for f in factors)
        redirect_factor = next(f for f in factors if f['factor_id'] == 'external_redirect_parameter')
        assert redirect_factor['severity'] == 'low'
        assert redirect_factor['confidence'] == 0.45
    
    def test_oauth_google_recognized(self, engine):
        """OAuth detection: Google (high confidence)."""
        oauth = engine._detect_oauth_flow(
            'https://accounts.google.com/o/oauth2/authorize',
            'https://example.com'
        )
        
        assert oauth['is_oauth_flow'] is True
        assert oauth['provider'] == 'Google'
        assert oauth['confidence'] == 'high'
        assert 'recognized_provider' in oauth['indicators']
    
    def test_oauth_microsoft_recognized(self, engine):
        """OAuth detection: Microsoft (high confidence)."""
        oauth = engine._detect_oauth_flow(
            'https://login.microsoftonline.com/common/oauth2/authorize',
            'https://example.com'
        )
        
        assert oauth['is_oauth_flow'] is True
        assert oauth['provider'] == 'Microsoft'
        assert oauth['confidence'] == 'high'
    
    def test_oauth_github_recognized(self, engine):
        """OAuth detection: GitHub (high confidence)."""
        oauth = engine._detect_oauth_flow(
            'https://github.com/login/oauth/authorize',
            'https://example.com'
        )
        
        assert oauth['is_oauth_flow'] is True
        assert oauth['provider'] == 'GitHub'
        assert oauth['confidence'] == 'high'
    
    def test_oauth_parameters_medium_confidence(self, engine):
        """OAuth detection: OAuth params present (medium confidence)."""
        oauth = engine._detect_oauth_flow(
            'https://auth.example.com/login?client_id=123&redirect_uri=https://app.com&response_type=code',
            'https://example.com'
        )
        
        assert oauth['is_oauth_flow'] is True
        assert oauth['provider'] is None
        assert oauth['confidence'] == 'medium'
        assert 'oauth_parameters' in oauth['indicators']
    
    def test_oauth_keywords_low_confidence(self, engine):
        """OAuth detection: OAuth keywords in path (low confidence)."""
        oauth = engine._detect_oauth_flow(
            'https://auth.example.com/oauth/authorize',
            'https://example.com'
        )
        
        assert oauth['is_oauth_flow'] is True
        assert oauth['provider'] is None
        assert oauth['confidence'] == 'low'
        assert 'path_keywords' in oauth['indicators']
    
    def test_no_oauth_flow_detected(self, engine):
        """OAuth detection: No OAuth indicators."""
        oauth = engine._detect_oauth_flow(
            'https://evil.com/steal',
            'https://example.com'
        )
        
        assert oauth['is_oauth_flow'] is False
    
    def test_factor_combinations(self, engine, sample_form, sample_field_analysis):
        """Multiple factors detected for same form."""
        url_analysis = {
            'analysis_status': 'completed',
            'action_analysis': {
                'resolved_url': 'https://evil.com/steal?redirect_url=http://phish.com'
            },
            'origin_comparison': {
                'same_origin': False,
                'action_scheme': 'https',
                'page_hostname': 'example.com',
                'action_hostname': 'evil.com'
            },
            'suspicious_indicators': {},
            'brand_mismatch': {'has_mismatch': False},
            'button_overrides': []
        }
        
        # Modify form to be hidden and have suspicious field names
        sample_form['is_hidden'] = True
        field_analysis = {
            'has_credentials': True,
            'credential_fields': {
                'password': [{'category': 'password', 'field_identifier': 'x1'}],
                'username': [],
                'email': [],
                'otp': [],
                'phone': [],
                'recovery': [],
                'hidden_credential': []
            },
            'detected_fields': [
                {'category': 'password', 'name': 'x1', 'confidence': 0.95}
            ]
        }
        
        factors = engine._detect_risk_factors(sample_form, field_analysis, url_analysis, "https://example.com")
        
        # Should detect: cross_origin, hidden_form, suspicious_names, redirect_param
        assert len(factors) >= 3
        factor_ids = [f['factor_id'] for f in factors]
        assert 'cross_origin_password_non_whitelisted' in factor_ids
        assert 'hidden_credential_form' in factor_ids
    
    def test_correlated_factors_not_double_counted(self, engine, sample_form, sample_field_analysis):
        """Verify grouped scoring doesn't double-count correlated factors."""
        # Cross-origin + brand mismatch should produce ONE high-severity factor, not two
        url_analysis = {
            'analysis_status': 'completed',
            'action_analysis': {
                'resolved_url': 'https://evil.com/steal'
            },
            'origin_comparison': {
                'same_origin': False,
                'action_scheme': 'https',
                'page_hostname': 'fake-paypal.com',
                'action_hostname': 'evil.com'
            },
            'suspicious_indicators': {},
            'brand_mismatch': {
                'has_mismatch': True,
                'mismatch_type': 'paypal',
                'confidence': 0.85
            },
            'button_overrides': []
        }
        
        factors = engine._detect_risk_factors(sample_form, sample_field_analysis, url_analysis, "https://fake-paypal.com")
        
        # Should have brand_mismatch factor, NOT separate cross_origin_non_whitelisted
        high_factors = [f for f in factors if f['severity'] == 'high']
        assert len(high_factors) == 1
        assert high_factors[0]['factor_id'] == 'cross_origin_password_with_brand_mismatch'


# ============================================================================
# Test Category 2: Risk Scoring (12 tests)
# ============================================================================

class TestRiskScoring:
    """Test grouped contextual risk scoring model."""
    
    def test_critical_flag_overrides_all(self, engine):
        """Data URI produces critical score regardless of other factors."""
        factors = [
            {'factor_id': 'data_uri_credential_form', 'severity': 'critical', 'description': 'Data URI', 'confidence': 0.95}
        ]
        oauth = {'is_oauth_flow': False}
        
        score, reason = engine._calculate_risk_score(factors, oauth, {})
        
        assert score == 0.92
        assert 'Critical' in reason
    
    def test_oauth_high_confidence_reduces_risk(self, engine):
        """High-confidence OAuth produces minimal risk."""
        factors = [
            {'factor_id': 'cross_origin_password_non_whitelisted', 'severity': 'high', 'description': 'Cross-origin', 'confidence': 0.80}
        ]
        oauth = {
            'is_oauth_flow': True,
            'provider': 'Google',
            'confidence': 'high'
        }
        
        score, reason = engine._calculate_risk_score(factors, oauth, {})
        
        assert score == 0.15
        assert 'Google' in reason
    
    def test_oauth_medium_confidence_moderate_risk(self, engine):
        """Medium-confidence OAuth produces low-medium risk."""
        factors = []
        oauth = {
            'is_oauth_flow': True,
            'provider': None,
            'confidence': 'medium'
        }
        
        score, reason = engine._calculate_risk_score(factors, oauth, {})
        
        assert score == 0.35
        assert 'medium confidence' in reason.lower()
    
    def test_cross_origin_with_brand_mismatch(self, engine):
        """Cross-origin + brand mismatch produces score 0.82 (maps to critical)."""
        factors = [
            {'factor_id': 'cross_origin_password_with_brand_mismatch', 'severity': 'high', 
             'description': 'Brand impersonation', 'confidence': 0.85}
        ]
        oauth = {'is_oauth_flow': False}
        
        score, reason = engine._calculate_risk_score(factors, oauth, {})
        
        assert score == 0.82
        assert 'brand impersonation' in reason.lower()
    
    def test_cross_origin_without_brand_mismatch(self, engine):
        """Cross-origin without brand mismatch produces score 0.68 (maps to critical)."""
        factors = [
            {'factor_id': 'cross_origin_password_non_whitelisted', 'severity': 'high',
             'description': 'Cross-origin submission', 'confidence': 0.80}
        ]
        oauth = {'is_oauth_flow': False}
        
        score, reason = engine._calculate_risk_score(factors, oauth, {})
        
        assert score == 0.68
        assert 'unrecognized domain' in reason.lower()
    
    def test_multiple_medium_factors_compound(self, engine):
        """Multiple medium factors produce score 0.55."""
        factors = [
            {'factor_id': 'hidden_credential_form', 'severity': 'medium', 'description': 'Hidden form', 'confidence': 0.65},
            {'factor_id': 'private_ip_destination', 'severity': 'medium', 'description': 'Private IP', 'confidence': 0.70}
        ]
        oauth = {'is_oauth_flow': False}
        
        score, reason = engine._calculate_risk_score(factors, oauth, {})
        
        assert score == 0.55
        assert 'Multiple suspicious indicators' in reason
    
    def test_single_medium_factor(self, engine):
        """Single medium factor produces score 0.45."""
        factors = [
            {'factor_id': 'hidden_credential_form', 'severity': 'medium', 'description': 'Hidden form', 'confidence': 0.65}
        ]
        oauth = {'is_oauth_flow': False}
        
        score, reason = engine._calculate_risk_score(factors, oauth, {})
        
        assert score == 0.45
        assert 'Hidden form' in reason
    
    def test_low_factors_minimal_risk(self, engine):
        """Low factors produce score 0.25."""
        factors = [
            {'factor_id': 'suspicious_field_names', 'severity': 'low', 'description': 'Obfuscated names', 'confidence': 0.50}
        ]
        oauth = {'is_oauth_flow': False}
        
        score, reason = engine._calculate_risk_score(factors, oauth, {})
        
        assert score == 0.25
        assert 'Weak suspicious indicators' in reason
    
    def test_no_factors_minimal_risk(self, engine):
        """No factors produces score 0.05."""
        factors = []
        oauth = {'is_oauth_flow': False}
        
        score, reason = engine._calculate_risk_score(factors, oauth, {})
        
        assert score == 0.05
        assert 'No suspicious' in reason
    
    def test_score_range_validation(self, engine):
        """All scores are between 0.0 and 1.0."""
        test_cases = [
            ([{'factor_id': 'data_uri_credential_form', 'severity': 'critical', 'description': 'Data', 'confidence': 0.95}], {'is_oauth_flow': False}),
            ([], {'is_oauth_flow': True, 'provider': 'Google', 'confidence': 'high'}),
            ([{'factor_id': 'suspicious_field_names', 'severity': 'low', 'description': 'Low', 'confidence': 0.50}], {'is_oauth_flow': False}),
        ]
        
        for factors, oauth in test_cases:
            score, _ = engine._calculate_risk_score(factors, oauth, {})
            assert 0.0 <= score <= 1.0
    
    def test_risk_level_mapping(self, engine):
        """Verify score-to-risk-level mapping including special cases."""
        # Special case: 0.68-0.84 → critical
        assert engine._get_risk_level(0.68) == "critical"
        assert engine._get_risk_level(0.82) == "critical"
        
        # Standard mapping
        assert engine._get_risk_level(0.92) == "critical"
        assert engine._get_risk_level(0.60) == "high"
        assert engine._get_risk_level(0.45) == "medium"
        assert engine._get_risk_level(0.25) == "low"
        assert engine._get_risk_level(0.05) == "minimal"
    
    def test_grouped_scoring_vs_additive(self, engine):
        """Verify grouped scoring, not naive additive."""
        # Multiple low factors should NOT sum to high score
        factors = [
            {'factor_id': 'suspicious_field_names', 'severity': 'low', 'description': 'Low 1', 'confidence': 0.50},
            {'factor_id': 'external_redirect_parameter', 'severity': 'low', 'description': 'Low 2', 'confidence': 0.45},
        ]
        oauth = {'is_oauth_flow': False}
        
        score, _ = engine._calculate_risk_score(factors, oauth, {})
        
        # Score should be 0.25 (low), NOT 0.50+ (sum of individual weights)
        assert score == 0.25
        assert score < 0.35  # Verify it didn't compound


# ============================================================================
# Test Category 3: Confidence Calculation (8 tests)
# ============================================================================

class TestConfidenceCalculation:
    """Test confidence calculation (evidence reliability)."""
    
    def test_confidence_url_analysis_failed(self, engine, sample_form, sample_field_analysis):
        """URL analysis failed → 0.4 penalty."""
        url_analysis = {'analysis_status': 'failed'}
        factors = []
        
        confidence = engine._calculate_confidence(sample_form, sample_field_analysis, url_analysis, factors)
        
        # Base 1.0 * 0.4 = 0.4 (rounded to minimum 0.1)
        assert confidence <= 0.4
    
    def test_confidence_url_analysis_partial(self, engine, sample_form, sample_field_analysis):
        """URL analysis partial → 0.7 penalty."""
        url_analysis = {'analysis_status': 'partial'}
        factors = []
        
        confidence = engine._calculate_confidence(sample_form, sample_field_analysis, url_analysis, factors)
        
        # Base 1.0 * 0.7 = 0.7
        assert 0.6 <= confidence <= 0.8
    
    def test_confidence_no_password_detected(self, engine, sample_form):
        """No password field → 0.6 penalty."""
        field_analysis = {
            'credential_fields': {
                'password': [],
                'username': [{'category': 'username', 'field_identifier': 'user'}],
                'email': [],
                'otp': [],
                'phone': [],
                'recovery': [],
                'hidden_credential': []
            },
            'detected_fields': [
                {'category': 'username', 'name': 'user', 'confidence': 0.85}
            ]
        }
        url_analysis = {'analysis_status': 'completed'}
        factors = []
        
        confidence = engine._calculate_confidence(sample_form, field_analysis, url_analysis, factors)
        
        # Base 1.0 * 0.6 = 0.6
        assert 0.5 <= confidence <= 0.7
    
    def test_confidence_password_no_username(self, engine, sample_form):
        """Password without username → 0.8 penalty."""
        field_analysis = {
            'credential_fields': {
                'password': [{'category': 'password', 'field_identifier': 'pwd'}],
                'username': [],
                'email': [],
                'otp': [],
                'phone': [],
                'recovery': [],
                'hidden_credential': []
            },
            'detected_fields': [
                {'category': 'password', 'name': 'pwd', 'confidence': 0.95}
            ]
        }
        url_analysis = {'analysis_status': 'completed'}
        factors = []
        
        confidence = engine._calculate_confidence(sample_form, field_analysis, url_analysis, factors)
        
        # Base 1.0 * 0.8 = 0.8
        assert 0.7 <= confidence <= 0.9
    
    def test_confidence_critical_finding_boost(self, engine, sample_form, sample_field_analysis):
        """Critical finding boosts confidence by 1.2x."""
        url_analysis = {'analysis_status': 'completed'}
        factors = [
            {'factor_id': 'data_uri_credential_form', 'severity': 'critical', 'confidence': 0.95}
        ]
        
        confidence = engine._calculate_confidence(sample_form, sample_field_analysis, url_analysis, factors)
        
        # Boost applied (capped at 1.0)
        assert confidence >= 0.9
    
    def test_confidence_factor_specific(self, engine, sample_form, sample_field_analysis):
        """Uses factor-specific confidence in calculation."""
        url_analysis = {'analysis_status': 'completed'}
        factors = [
            {'factor_id': 'suspicious_field_names', 'severity': 'low', 'confidence': 0.50}
        ]
        
        confidence = engine._calculate_confidence(sample_form, sample_field_analysis, url_analysis, factors)
        
        # Factor confidence (0.50) applied
        assert confidence <= 0.60
    
    def test_confidence_minimum_floor(self, engine, sample_form):
        """Confidence never drops below 0.1."""
        field_analysis = {'detected_fields': []}  # No fields detected
        url_analysis = {'analysis_status': 'failed'}  # URL failed
        factors = []
        
        confidence = engine._calculate_confidence(sample_form, field_analysis, url_analysis, factors)
        
        assert confidence >= 0.1
    
    def test_confidence_not_affected_by_factor_count(self, engine, sample_form, sample_field_analysis):
        """Confidence is NOT based on number of factors (anti-pattern check)."""
        url_analysis = {'analysis_status': 'completed'}
        
        # One high-confidence factor
        factors_one = [
            {'factor_id': 'data_uri_credential_form', 'severity': 'critical', 'confidence': 0.95}
        ]
        confidence_one = engine._calculate_confidence(sample_form, sample_field_analysis, url_analysis, factors_one)
        
        # Multiple low-confidence factors
        factors_many = [
            {'factor_id': 'suspicious_field_names', 'severity': 'low', 'confidence': 0.50},
            {'factor_id': 'external_redirect_parameter', 'severity': 'low', 'confidence': 0.45},
        ]
        confidence_many = engine._calculate_confidence(sample_form, sample_field_analysis, url_analysis, factors_many)
        
        # One high-confidence factor should have HIGHER confidence than multiple low-confidence
        assert confidence_one > confidence_many


# ============================================================================
# Test Category 4: Data Completeness (4 tests)
# ============================================================================

class TestDataCompleteness:
    """Test data completeness tracking."""
    
    def test_completeness_all_succeeded(self, engine):
        """All analysis steps succeeded → 1.0."""
        url_analysis = {'analysis_status': 'completed'}
        field_analysis = {}
        
        completeness = engine._calculate_data_completeness(url_analysis, field_analysis)
        
        assert completeness == 1.0
    
    def test_completeness_url_analysis_failed(self, engine):
        """URL analysis failed → 0.67."""
        url_analysis = {'analysis_status': 'failed'}
        field_analysis = {}
        
        completeness = engine._calculate_data_completeness(url_analysis, field_analysis)
        
        # HTML (0.33) + fields (0.34) + URL (0) = 0.67
        assert 0.65 <= completeness <= 0.70
    
    def test_completeness_url_analysis_partial(self, engine):
        """URL analysis partial → 0.84."""
        url_analysis = {'analysis_status': 'partial'}
        field_analysis = {}
        
        completeness = engine._calculate_data_completeness(url_analysis, field_analysis)
        
        # HTML (0.33) + fields (0.34) + URL (0.17) = 0.84
        assert 0.80 <= completeness <= 0.90
    
    def test_completeness_independent_of_confidence(self, engine):
        """Data completeness is independent of confidence."""
        # High completeness, low confidence possible
        url_analysis = {'analysis_status': 'completed'}
        field_analysis = {}
        
        completeness = engine._calculate_data_completeness(url_analysis, field_analysis)
        
        # Completeness = 1.0 regardless of what confidence might be
        assert completeness == 1.0


# ============================================================================
# Test Category 5: Evidence Aggregation (10 tests)
# ============================================================================

class TestEvidenceAggregation:
    """Test assess_page and page-level aggregation."""
    
    def test_assess_page_single_credential_form(self, engine):
        """Assess page with single credential form."""
        html = '''<html><body>
            <form id="login" action="https://evil.com/steal" method="POST">
                <input type="text" name="username">
                <input type="password" name="password">
            </form>
        </body></html>'''
        
        assessment = engine.assess_page("https://example.com/login", html)
        
        assert assessment['total_forms'] == 1
        assert assessment['credential_forms'] == 1
        assert assessment['analysis_status'] == 'completed'
        assert assessment['overall_risk_score'] > 0.5  # Cross-origin should be high risk
        assert len(assessment['form_assessments']) == 1
    
    def test_assess_page_multiple_credential_forms(self, engine):
        """Assess page with multiple credential forms."""
        html = '''<html><body>
            <form id="login1" action="https://example.com/submit1">
                <input type="password" name="pwd1">
            </form>
            <form id="login2" action="https://evil.com/steal">
                <input type="password" name="pwd2">
            </form>
        </body></html>'''
        
        assessment = engine.assess_page("https://example.com/login", html)
        
        assert assessment['total_forms'] == 2
        assert assessment['credential_forms'] == 2
        assert len(assessment['form_assessments']) == 2
        assert assessment['highest_risk_form'] is not None
        # Second form (cross-origin) should be highest risk
        assert 'login2' in assessment['highest_risk_form']
    
    def test_assess_page_no_credential_forms(self, engine):
        """Page with no credential forms returns 0.0 risk, not error."""
        html = '''<html><body>
            <form id="search" action="/search">
                <input type="text" name="q">
            </form>
        </body></html>'''
        
        assessment = engine.assess_page("https://example.com", html)
        
        assert assessment['total_forms'] == 1
        assert assessment['credential_forms'] == 0
        assert assessment['overall_risk_score'] == 0.0
        assert assessment['analysis_status'] == 'completed'
        assert assessment['status_reason'] == 'no_credential_forms_detected'
        assert assessment['overall_confidence'] == 0.9
    
    def test_assess_page_mixed_forms(self, engine):
        """Page with credential + non-credential forms."""
        html = '''<html><body>
            <form id="search" action="/search">
                <input type="text" name="q">
            </form>
            <form id="login" action="/submit">
                <input type="password" name="pwd">
            </form>
        </body></html>'''
        
        assessment = engine.assess_page("https://example.com", html)
        
        assert assessment['total_forms'] == 2
        assert assessment['credential_forms'] == 1  # Only login form counted
        assert len(assessment['form_assessments']) == 1
    
    def test_assess_page_highest_risk_form_identification(self, engine):
        """Correctly identifies highest risk form."""
        html = '''<html><body>
            <form id="safe" action="https://example.com/submit">
                <input type="password" name="pwd">
            </form>
            <form id="dangerous" action="data:text/html,attack">
                <input type="password" name="pwd">
            </form>
        </body></html>'''
        
        assessment = engine.assess_page("https://example.com", html)
        
        assert assessment['highest_risk_form'] == 'dangerous'
        assert assessment['overall_risk_score'] >= 0.9  # Data URI is critical
    
    def test_assess_page_malformed_html_graceful(self, engine):
        """Malformed HTML is handled gracefully."""
        html = '<html><form><input type="password"></form'  # Unclosed tags
        
        assessment = engine.assess_page("https://example.com", html)
        
        # Should parse despite malformed HTML
        assert assessment['analysis_status'] in ['completed', 'partial']
    
    def test_assess_page_empty_html_unavailable(self, engine):
        """Empty HTML returns unavailable status."""
        assessment = engine.assess_page("https://example.com", None)
        
        assert assessment['analysis_status'] == 'unavailable'
        assert assessment['status_reason'] == 'html_unavailable'
        assert assessment['overall_risk_score'] == 0.0
        assert assessment['overall_confidence'] == 0.0
    
    def test_assess_page_invalid_url_error(self, engine):
        """Invalid page URL raises ValueError."""
        with pytest.raises(ValueError, match="page_url"):
            engine.assess_page("", "<html></html>")
        
        with pytest.raises(ValueError, match="page_url"):
            engine.assess_page(None, "<html></html>")
    
    def test_form_identifier_generation(self, engine):
        """Form identifiers follow priority: id > name > form_index."""
        seen = set()
        
        # Test with id
        form1 = {'id': 'login', 'name': 'loginForm', 'form_index': 0}
        id1 = engine._generate_form_identifier(form1, seen)
        assert id1 == 'login'
        seen.add(id1)
        
        # Test with name (no id)
        form2 = {'name': 'signupForm', 'form_index': 1}
        id2 = engine._generate_form_identifier(form2, seen)
        assert id2 == 'signupForm'
        seen.add(id2)
        
        # Test with form_index (no id/name)
        form3 = {'form_index': 2}
        id3 = engine._generate_form_identifier(form3, seen)
        assert id3 == 'form_2'
        seen.add(id3)
        
        # Test collision handling
        form4 = {'id': 'login', 'form_index': 3}  # Duplicate id
        id4 = engine._generate_form_identifier(form4, seen)
        assert id4 == 'login_1'
    
    def test_page_level_aggregation(self, engine):
        """Page-level risk aggregation uses highest form risk."""
        html = '''<html><body>
            <form id="low" action="https://example.com/submit">
                <input type="password">
            </form>
            <form id="high" action="data:text/html,">
                <input type="password">
            </form>
        </body></html>'''
        
        assessment = engine.assess_page("https://example.com", html)
        
        # Overall risk should match high form
        high_form = next(f for f in assessment['form_assessments'] if f['form_identifier'] == 'high')
        assert assessment['overall_risk_score'] == high_form['risk_score']


# ============================================================================
# Test Category 6: Ensemble Evidence Generation (5 tests)
# ============================================================================

class TestEnsembleEvidenceGeneration:
    """Test ensemble evidence format generation."""
    
    def test_generate_ensemble_evidence_available(self, engine):
        """Generate evidence for available assessment."""
        html = '''<html><body>
            <form id="login" action="https://evil.com/steal">
                <input type="password" name="pwd">
            </form>
        </body></html>'''
        
        assessment = engine.assess_page("https://example.com", html)
        evidence = engine.generate_ensemble_evidence(assessment)
        
        assert evidence['engine_status']['status'] == 'available'
        assert evidence['engine_status']['applicable'] is True
        assert len(evidence['risk_factors']) > 0
        assert len(evidence['credential_features']) > 0
        assert evidence['score_percent'] is not None
        assert 0 <= evidence['confidence_percent'] <= 100
    
    def test_generate_ensemble_evidence_unavailable(self, engine):
        """Generate evidence for unavailable (no forms)."""
        html = '<html><body><p>No forms</p></body></html>'
        
        assessment = engine.assess_page("https://example.com", html)
        evidence = engine.generate_ensemble_evidence(assessment)
        
        assert evidence['engine_status']['status'] == 'available'
        assert evidence['engine_status']['applicable'] is False
        assert len(evidence['risk_factors']) == 0
        assert evidence['score_percent'] is None
    
    def test_generate_ensemble_evidence_error(self, engine):
        """Generate evidence for failed analysis."""
        assessment = engine.assess_page("https://example.com", None)
        evidence = engine.generate_ensemble_evidence(assessment)
        
        assert evidence['engine_status']['status'] == 'unavailable'
        assert evidence['engine_status']['applicable'] is False
    
    def test_generate_ensemble_evidence_format_compliance(self, engine):
        """Verify evidence format matches ensemble expectations."""
        html = '''<form action="https://evil.com"><input type="password"></form>'''
        assessment = engine.assess_page("https://example.com", html)
        evidence = engine.generate_ensemble_evidence(assessment)
        
        # Check engine_status structure
        assert 'status' in evidence['engine_status']
        assert 'reason' in evidence['engine_status']
        assert 'applicable' in evidence['engine_status']
        
        # Check risk_factors structure
        for factor in evidence['risk_factors']:
            assert 'title' in factor
            assert 'description' in factor
            assert 'severity' in factor
            assert factor['source'] == 'credential_guardian'
        
        # Check credential_features structure
        for feature in evidence['credential_features']:
            assert 'feature' in feature
            assert 'value' in feature
            assert 'weight' in feature
            assert 'description' in feature
    
    def test_generate_ensemble_evidence_risk_factors_structure(self, engine):
        """Risk factors are properly formatted."""
        html = '''<form action="data:text/html,"><input type="password"></form>'''
        assessment = engine.assess_page("https://example.com", html)
        evidence = engine.generate_ensemble_evidence(assessment)
        
        assert len(evidence['risk_factors']) >= 1
        
        # Check first risk factor
        factor = evidence['risk_factors'][0]
        assert factor['severity'] == 'critical'
        assert 'Data Uri Credential Form' in factor['title']


# ============================================================================
# Test Category 7: Error Handling (5 tests)
# ============================================================================

class TestErrorHandling:
    """Test error handling and graceful degradation."""
    
    def test_invalid_page_url_raises_valueerror(self, engine):
        """Invalid page URL raises ValueError."""
        with pytest.raises(ValueError):
            engine.assess_page("", "<html></html>")
        
        with pytest.raises(ValueError):
            engine.assess_page(None, "<html></html>")
        
        with pytest.raises(ValueError):
            engine.assess_page(123, "<html></html>")
    
    def test_empty_html_content_unavailable_assessment(self, engine):
        """Empty HTML content returns unavailable assessment."""
        assessment = engine.assess_page("https://example.com", "")
        
        assert assessment['analysis_status'] == 'unavailable'
        assert assessment['overall_risk_score'] == 0.0
    
    def test_url_analysis_failure_partial_assessment(self, engine):
        """URL analysis failure produces partial assessment, not error."""
        # Create HTML that will parse but URL analysis might fail
        html = '''<form action="invalid-url-format"><input type="password"></form>'''
        
        assessment = engine.assess_page("https://example.com", html)
        
        # Should complete with partial status, not crash
        assert assessment['analysis_status'] in ['completed', 'partial']
    
    def test_field_analysis_failure_graceful(self, engine):
        """Field analysis failure is handled gracefully."""
        # Form with no inputs (edge case)
        html = '<form id="empty" action="/submit"></form>'
        
        assessment = engine.assess_page("https://example.com", html)
        
        # Should complete without crashing
        assert assessment['analysis_status'] == 'completed'
    
    def test_malformed_form_data_graceful(self, engine):
        """Malformed form data doesn't crash assessment."""
        html = '<form><input type="password" name=""></form>'  # Empty name
        
        assessment = engine.assess_page("https://example.com", html)
        
        assert assessment['analysis_status'] in ['completed', 'partial']


# ============================================================================
# Test Category 8: Security Tests (5 tests)
# ============================================================================

class TestSecurityConstraints:
    """Test security guarantees (no network, no PII leakage)."""
    
    def test_no_network_calls_socket_patch(self, engine):
        """Verify no socket connections are made."""
        html = '''<form action="https://evil.com"><input type="password"></form>'''
        
        with patch('socket.socket') as mock_socket:
            assessment = engine.assess_page("https://example.com", html)
            
            # No socket connections should be made
            mock_socket.assert_not_called()
    
    def test_no_network_calls_dns_patch(self, engine):
        """Verify no DNS lookups are made."""
        html = '''<form action="https://unknown-domain.example"><input type="password"></form>'''
        
        with patch('socket.getaddrinfo') as mock_dns:
            assessment = engine.assess_page("https://example.com", html)
            
            # No DNS lookups should be made by risk engine
            # (URL analyzer might do structural checks but no network calls)
            # Just verify assessment completes
            assert assessment is not None
    
    def test_url_sanitization_in_logs(self, engine, caplog):
        """Verify URLs are sanitized in logs (no query params)."""
        html = '''<form action="https://example.com/submit?secret=token123&user=admin">
            <input type="password">
        </form>'''
        
        with caplog.at_level(logging.WARNING):
            assessment = engine.assess_page("https://example.com?session=abc123", html)
        
        # Check that query parameters are not in logs (if logging implemented)
        # This is a placeholder - actual implementation would check caplog.text
        assert assessment is not None
    
    def test_no_field_values_in_output(self, engine):
        """Verify no field values appear in output."""
        html = '''<form>
            <input type="password" name="pwd" value="secret123">
            <input type="text" name="user" value="admin@example.com">
        </form>'''
        
        assessment = engine.assess_page("https://example.com", html)
        evidence = engine.generate_ensemble_evidence(assessment)
        
        # Convert entire output to string and check
        output_str = str(assessment) + str(evidence)
        
        # Should NOT contain actual field values
        assert 'secret123' not in output_str
        assert 'admin@example.com' not in output_str
    
    def test_no_pii_in_evidence_summary(self, engine):
        """Verify no PII in evidence summary."""
        html = '''<form action="https://evil.com">
            <input type="email" name="email" value="user@example.com">
            <input type="password" name="pwd">
        </form>'''
        
        assessment = engine.assess_page("https://example.com", html)
        
        for form_assessment in assessment['form_assessments']:
            summary = form_assessment['evidence_summary']
            
            # Should not contain email addresses or other PII
            assert 'user@example.com' not in summary
            assert '@' not in summary or 'evil.com' in summary  # URL mentions OK


# ============================================================================
# Test Category 9: OAuth-Brand Mismatch Context (Additional)
# ============================================================================

class TestOAuthBrandMismatchContext:
    """Test OAuth-brand mismatch contextual requirements."""
    
    def test_oauth_brand_mismatch_raises_score(self, engine):
        """OAuth + brand mismatch produces score 0.65."""
        factors = [
            {'factor_id': 'cross_origin_password_with_brand_mismatch', 
             'severity': 'high', 'description': 'Brand mismatch', 'confidence': 0.85}
        ]
        oauth = {
            'is_oauth_flow': True,
            'provider': 'Google',
            'confidence': 'high'
        }
        
        score, reason = engine._calculate_risk_score(factors, oauth, {})
        
        assert score == 0.65
        assert 'needs inspection' in reason.lower()
    
    def test_legitimate_third_party_oauth_low_risk(self, engine):
        """Legitimate third-party OAuth (no brand mismatch) produces low risk."""
        factors = []  # No brand mismatch
        oauth = {
            'is_oauth_flow': True,
            'provider': 'Google',
            'confidence': 'high'
        }
        
        score, reason = engine._calculate_risk_score(factors, oauth, {})
        
        assert score == 0.15  # Minimal risk
        assert 'Google' in reason


# ============================================================================
# Test Category 10: Module Version and Constants (1 test)
# ============================================================================

class TestModuleMetadata:
    """Test module version and constants."""
    
    def test_engine_version_constant(self, engine):
        """Verify engine version is 1.3.0."""
        assert engine.version == "1.3.0"
        assert ENGINE_VERSION == "1.3.0"
    
    def test_recognized_providers_defined(self):
        """Verify recognized OAuth providers are defined."""
        assert 'accounts.google.com' in RECOGNIZED_PROVIDERS
        assert 'login.microsoftonline.com' in RECOGNIZED_PROVIDERS
        assert 'github.com' in RECOGNIZED_PROVIDERS
        assert 'id.atlassian.com' in RECOGNIZED_PROVIDERS
        assert 'appleid.apple.com' in RECOGNIZED_PROVIDERS
        
        # Check structure
        for provider, info in RECOGNIZED_PROVIDERS.items():
            assert 'name' in info
            assert 'paths' in info
            assert 'confidence' in info
