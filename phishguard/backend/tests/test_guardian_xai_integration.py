"""
Unit tests for Credential Guardian XAI integration.
Task 4.4.1: Verify Guardian evidence appears in XAI payload structure.
"""

import pytest
import sys
from pathlib import Path

# Add backend to path for imports
backend_path = Path(__file__).parent.parent
sys.path.insert(0, str(backend_path))

from ensemble_module.fusion_engine import _build_xai_structured


def test_guardian_evidence_in_xai_when_available():
    """Test 1: Guardian evidence appears in XAI payload when provided."""
    guardian_evidence = {
        'engine_status': {
            'status': 'available',
            'applicable': True,
            'evidence_only': True
        },
        'risk_level': 'HIGH',
        'risk_factors': [
            'Password input field detected',
            'Login form with email and password fields'
        ],
        'credential_features': {
            'password_fields': 1,
            'email_fields': 1,
            'login_form_detected': True
        }
    }
    
    xai = _build_xai_structured(
        url='https://test.example.com',
        risk_level='suspicious',
        scores={'ml': 0.6, 'nlp': 0.5, 'vision': 0.0, 'domain': 0.4},
        ml_result={'ml_score': 0.6},
        nlp_result={'nlp_score': 0.5},
        vision_result=None,
        domain_result={'score': 0.4, 'applicable': True},
        threat_result=None,
        redirect_analysis={'original_url': 'https://test.example.com', 'final_url': 'https://test.example.com'},
        engine_status={
            'url_ml': {'status': 'available', 'applicable': True},
            'nlp': {'status': 'available', 'applicable': True},
            'vision': {'status': 'unavailable', 'applicable': False},
            'domain_intelligence': {'status': 'available', 'applicable': True},
            'credential_guardian': guardian_evidence['engine_status']
        },
        guardian_evidence=guardian_evidence
    )
    
    # Verify Guardian evidence is in XAI
    assert 'credential_guardian' in xai
    assert xai['credential_guardian'] is not None
    assert xai['credential_guardian']['risk_level'] == 'HIGH'
    assert len(xai['credential_guardian']['risk_factors']) == 2
    assert 'Password input field detected' in xai['credential_guardian']['risk_factors']
    assert xai['credential_guardian']['credential_features']['password_fields'] == 1
    assert xai['credential_guardian']['applicable'] is True


def test_guardian_evidence_none_when_not_available():
    """Test 2: Guardian evidence is None when Guardian didn't run."""
    xai = _build_xai_structured(
        url='https://test.example.com',
        risk_level='safe',
        scores={'ml': 0.1, 'nlp': 0.1, 'vision': 0.0, 'domain': 0.1},
        ml_result={'ml_score': 0.1},
        nlp_result={'nlp_score': 0.1},
        vision_result=None,
        domain_result={'score': 0.1, 'applicable': True},
        threat_result=None,
        redirect_analysis={'original_url': 'https://test.example.com', 'final_url': 'https://test.example.com'},
        engine_status={
            'url_ml': {'status': 'available', 'applicable': True},
            'nlp': {'status': 'available', 'applicable': True},
            'vision': {'status': 'unavailable', 'applicable': False},
            'domain_intelligence': {'status': 'available', 'applicable': True}
        },
        guardian_evidence=None  # Guardian didn't run
    )
    
    # Verify Guardian evidence is None
    assert 'credential_guardian' in xai
    assert xai['credential_guardian'] is None


def test_guardian_evidence_structure_complete():
    """Test 3: Guardian evidence structure contains all expected fields."""
    guardian_evidence = {
        'engine_status': {
            'status': 'available',
            'applicable': True,
            'evidence_only': True
        },
        'risk_level': 'MEDIUM',
        'risk_factors': [
            'Single password field detected',
            'No suspicious external form action'
        ],
        'credential_features': {
            'password_fields': 1,
            'email_fields': 0,
            'login_form_detected': True,
            'form_action_external': False
        }
    }
    
    xai = _build_xai_structured(
        url='https://legitimate-site.com',
        risk_level='safe',
        scores={'ml': 0.2, 'nlp': 0.1, 'vision': 0.0, 'domain': 0.15},
        ml_result={'ml_score': 0.2},
        nlp_result={'nlp_score': 0.1},
        vision_result=None,
        domain_result={'score': 0.15, 'applicable': True},
        threat_result=None,
        redirect_analysis={'original_url': 'https://legitimate-site.com', 'final_url': 'https://legitimate-site.com'},
        engine_status={
            'url_ml': {'status': 'available', 'applicable': True},
            'nlp': {'status': 'available', 'applicable': True},
            'vision': {'status': 'unavailable', 'applicable': False},
            'domain_intelligence': {'status': 'available', 'applicable': True},
            'credential_guardian': guardian_evidence['engine_status']
        },
        guardian_evidence=guardian_evidence
    )
    
    guardian_xai = xai['credential_guardian']
    
    # Verify all expected fields are present
    assert 'risk_factors' in guardian_xai
    assert 'credential_features' in guardian_xai
    assert 'risk_level' in guardian_xai
    assert 'applicable' in guardian_xai
    
    # Verify field values
    assert guardian_xai['risk_level'] == 'MEDIUM'
    assert len(guardian_xai['risk_factors']) == 2
    assert guardian_xai['credential_features']['password_fields'] == 1
    assert guardian_xai['credential_features']['form_action_external'] is False
    assert guardian_xai['applicable'] is True


def test_no_sensitive_values_in_guardian_xai():
    """Test 4: Guardian XAI contains no actual password/OTP values."""
    guardian_evidence = {
        'engine_status': {
            'status': 'available',
            'applicable': True
        },
        'risk_level': 'HIGH',
        'risk_factors': [
            'Multiple password fields detected',
            'OTP field present',
            'Form submits to external domain'
        ],
        'credential_features': {
            'password_fields': 2,
            'email_fields': 1,
            'otp_fields': 1,
            'login_form_detected': True,
            'form_action_external': True
        }
    }
    
    xai = _build_xai_structured(
        url='https://phishing.example.com',
        risk_level='phishing',
        scores={'ml': 0.9, 'nlp': 0.8, 'vision': 0.0, 'domain': 0.85},
        ml_result={'ml_score': 0.9},
        nlp_result={'nlp_score': 0.8},
        vision_result=None,
        domain_result={'score': 0.85, 'applicable': True},
        threat_result=None,
        redirect_analysis={'original_url': 'https://phishing.example.com', 'final_url': 'https://phishing.example.com'},
        engine_status={
            'url_ml': {'status': 'available', 'applicable': True},
            'nlp': {'status': 'available', 'applicable': True},
            'vision': {'status': 'unavailable', 'applicable': False},
            'domain_intelligence': {'status': 'available', 'applicable': True},
            'credential_guardian': guardian_evidence['engine_status']
        },
        guardian_evidence=guardian_evidence
    )
    
    guardian_xai = xai['credential_guardian']
    
    # Verify features are counts/booleans, not actual values
    features = guardian_xai['credential_features']
    assert isinstance(features['password_fields'], int)
    assert isinstance(features['email_fields'], int)
    assert isinstance(features['otp_fields'], int)
    assert isinstance(features['login_form_detected'], bool)
    assert isinstance(features['form_action_external'], bool)
    
    # Verify risk factors describe structure, not values
    for factor in guardian_xai['risk_factors']:
        # Should not contain actual credential values
        assert 'password123' not in factor.lower()
        assert 'secret' not in factor.lower()
        assert '@' not in factor  # No actual email addresses
        
        # Should describe structural observations
        assert any(word in factor.lower() for word in ['field', 'detected', 'form', 'domain', 'present'])


def test_guardian_error_state_in_xai():
    """Test 5: Guardian error state is properly represented when Guardian fails."""
    # Simulate Guardian error - no evidence dict, only error status
    xai = _build_xai_structured(
        url='https://test.example.com',
        risk_level='suspicious',
        scores={'ml': 0.5, 'nlp': 0.4, 'vision': 0.0, 'domain': 0.45},
        ml_result={'ml_score': 0.5},
        nlp_result={'nlp_score': 0.4},
        vision_result=None,
        domain_result={'score': 0.45, 'applicable': True},
        threat_result=None,
        redirect_analysis={'original_url': 'https://test.example.com', 'final_url': 'https://test.example.com'},
        engine_status={
            'url_ml': {'status': 'available', 'applicable': True},
            'nlp': {'status': 'available', 'applicable': True},
            'vision': {'status': 'unavailable', 'applicable': False},
            'domain_intelligence': {'status': 'available', 'applicable': True},
            'credential_guardian': {
                'status': 'error',
                'reason': 'Guardian analysis failed',
                'applicable': False
            }
        },
        guardian_evidence=None  # No evidence due to error
    )
    
    # Verify Guardian evidence is None (not included due to error)
    assert 'credential_guardian' in xai
    assert xai['credential_guardian'] is None
    
    # Verify engine_status still reflects the error (checked separately)
    assert 'credential_guardian' in xai['engine_status']
    assert xai['engine_status']['credential_guardian']['status'] == 'error'


if __name__ == '__main__':
    pytest.main([__file__, '-v'])
