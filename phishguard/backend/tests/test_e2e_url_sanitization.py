"""
Task 4.4.1.4.13: End-to-end URL sanitization verification.

Tests that credentials embedded in URLs do NOT leak through any API response path.
Tests complete JSON-serialized responses to verify no credentials anywhere.
"""

import json
from unittest.mock import patch
from domain_module.domain_service import analyze_domain


# Synthetic test credentials
SYNTHETIC_USERNAME = 'demo_user'
SYNTHETIC_PASSWORD = 'DEMO_PASSWORD_123'
SYNTHETIC_TOKEN = 'DEMO_TOKEN_456'
SYNTHETIC_API_KEY = 'DEMO_API_KEY_789'


def test_domain_analysis_credentials_in_original_url():
    """
    Test that credentials in the original submitted URL are sanitized.
    """
    unwrap_result = {
        'original_url': f'http://{SYNTHETIC_USERNAME}:{SYNTHETIC_PASSWORD}@evil.com/login',
        'final_url': 'http://evil.com/dashboard',
        'redirect_chain': [
            {'url': f'http://{SYNTHETIC_USERNAME}:{SYNTHETIC_PASSWORD}@evil.com/login', 'status_code': 302},
            {'url': 'http://evil.com/dashboard', 'status_code': 200},
        ],
        'num_redirects': 1,
        'loop_detected': False,
        'suspicious_redirects': False,
        'resolution_state': 'completed',
        'errors': [],
        'blocked_reason': None,
    }
    
    mock_metadata = {'domain': 'evil.com', 'age_days': 10, 'ssl_valid': True}
    mock_risk = {'domain_score': 0.8, 'domain_risk_level': 'phishing', 'domain_signals': []}
    
    with patch('domain_module.domain_service.unwrap_url', return_value=unwrap_result), \
         patch('domain_module.domain_service.is_likely_shortener', return_value=False), \
         patch('domain_module.domain_service.get_domain_metadata', return_value=mock_metadata), \
         patch('domain_module.domain_service.calculate_domain_risk', return_value=mock_risk), \
         patch('domain_module.ti_integration.check_url_against_feeds', return_value={'ti_hits': 0}):
        
        result = analyze_domain(f'http://{SYNTHETIC_USERNAME}:{SYNTHETIC_PASSWORD}@evil.com/login')
        
        # Serialize complete response
        response_json = json.dumps(result)
        
        # CRITICAL: No credentials anywhere in response
        assert SYNTHETIC_USERNAME not in response_json, "Username leaked in response"
        assert SYNTHETIC_PASSWORD not in response_json, "Password leaked in response"
        
        # Verify safe parts preserved
        assert 'evil.com' in response_json
        assert result['status'] == 'available'


def test_domain_analysis_credentials_in_redirect_chain():
    """
    Test that credentials in redirect chain URLs are sanitized.
    """
    unwrap_result = {
        'original_url': 'http://shortener.com/xyz',
        'final_url': f'http://evil.com/api?token={SYNTHETIC_TOKEN}',
        'redirect_chain': [
            {'url': 'http://shortener.com/xyz', 'status_code': 302},
            {'url': f'http://user:{SYNTHETIC_PASSWORD}@evil.com/intermediate', 'status_code': 302},
            {'url': f'http://evil.com/api?token={SYNTHETIC_TOKEN}', 'status_code': 200},
        ],
        'num_redirects': 2,
        'loop_detected': False,
        'suspicious_redirects': True,
        'resolution_state': 'completed',
        'errors': [],
        'blocked_reason': None,
    }
    
    mock_metadata = {'domain': 'evil.com', 'age_days': 5, 'ssl_valid': False}
    mock_risk = {'domain_score': 0.9, 'domain_risk_level': 'phishing', 'domain_signals': ['new_domain']}
    
    with patch('domain_module.domain_service.unwrap_url', return_value=unwrap_result), \
         patch('domain_module.domain_service.is_likely_shortener', return_value=False), \
         patch('domain_module.domain_service.get_domain_metadata', return_value=mock_metadata), \
         patch('domain_module.domain_service.calculate_domain_risk', return_value=mock_risk), \
         patch('domain_module.ti_integration.check_url_against_feeds', return_value={'ti_hits': 0}):
        
        result = analyze_domain('http://shortener.com/xyz')
        
        # Serialize complete response
        response_json = json.dumps(result)
        
        # CRITICAL: No credentials anywhere
        assert SYNTHETIC_PASSWORD not in response_json, "Password leaked in redirect_chain"
        assert SYNTHETIC_TOKEN not in response_json, "Token leaked in redirect_chain"
        
        # Verify redirect_chain field exists and has correct structure
        assert 'redirect_chain' in result
        assert len(result['redirect_chain']) == 3
        
        # Verify redirect_analysis.redirect_chain also sanitized
        assert 'redirect_analysis' in result
        assert 'redirect_chain' in result['redirect_analysis']
        assert len(result['redirect_analysis']['redirect_chain']) == 3
        
        # Neither chain should contain credentials
        chain_str = json.dumps(result['redirect_chain'])
        assert SYNTHETIC_PASSWORD not in chain_str
        assert SYNTHETIC_TOKEN not in chain_str
        
        analysis_chain_str = json.dumps(result['redirect_analysis']['redirect_chain'])
        assert SYNTHETIC_PASSWORD not in analysis_chain_str
        assert SYNTHETIC_TOKEN not in analysis_chain_str


def test_domain_analysis_credentials_in_query_parameters():
    """
    Test that sensitive query parameters are redacted.
    """
    unwrap_result = {
        'original_url': f'http://api.com/login?password={SYNTHETIC_PASSWORD}&user=john',
        'final_url': f'http://api.com/dashboard?api_key={SYNTHETIC_API_KEY}&session=abc123',
        'redirect_chain': [
            {'url': f'http://api.com/login?password={SYNTHETIC_PASSWORD}&user=john', 'status_code': 302},
            {'url': f'http://api.com/dashboard?api_key={SYNTHETIC_API_KEY}&session=abc123', 'status_code': 200},
        ],
        'num_redirects': 1,
        'loop_detected': False,
        'suspicious_redirects': False,
        'resolution_state': 'completed',
        'errors': [],
        'blocked_reason': None,
    }
    
    mock_metadata = {'domain': 'api.com', 'age_days': 1000, 'ssl_valid': True}
    mock_risk = {'domain_score': 0.2, 'domain_risk_level': 'safe', 'domain_signals': []}
    
    with patch('domain_module.domain_service.unwrap_url', return_value=unwrap_result), \
         patch('domain_module.domain_service.is_likely_shortener', return_value=False), \
         patch('domain_module.domain_service.get_domain_metadata', return_value=mock_metadata), \
         patch('domain_module.domain_service.calculate_domain_risk', return_value=mock_risk), \
         patch('domain_module.ti_integration.check_url_against_feeds', return_value={'ti_hits': 0}):
        
        result = analyze_domain(f'http://api.com/login?password={SYNTHETIC_PASSWORD}&user=john')
        
        # Serialize complete response
        response_json = json.dumps(result)
        
        # CRITICAL: Sensitive query params redacted
        assert SYNTHETIC_PASSWORD not in response_json, "Password query param leaked"
        assert SYNTHETIC_API_KEY not in response_json, "API key query param leaked"
        
        # Safe query param preserved
        assert 'user=john' in response_json
        
        # REDACTED marker present (URL-encoded or not)
        from urllib.parse import unquote
        assert '[REDACTED]' in unquote(response_json)


def test_restricted_response_credentials_sanitized():
    """
    Test that credentials in blocked/restricted responses are sanitized.
    """
    unwrap_result = {
        'original_url': f'http://{SYNTHETIC_USERNAME}:{SYNTHETIC_PASSWORD}@10.0.0.1/admin',
        'final_url': f'http://{SYNTHETIC_USERNAME}:{SYNTHETIC_PASSWORD}@10.0.0.1/admin',
        'redirect_chain': [
            {'url': f'http://{SYNTHETIC_USERNAME}:{SYNTHETIC_PASSWORD}@10.0.0.1/admin', 'status_code': None, 'note': 'unsafe_url'},
        ],
        'num_redirects': 0,
        'loop_detected': False,
        'suspicious_redirects': False,
        'resolution_state': 'blocked',
        'errors': [f'unsafe_url:Blocked private IP with credentials'],
        'blocked_reason': 'Unsafe destination resolved to blocked address: 10.0.0.1',
    }
    
    with patch('domain_module.domain_service.unwrap_url', return_value=unwrap_result), \
         patch('domain_module.domain_service.is_likely_shortener', return_value=False):
        
        result = analyze_domain(f'http://{SYNTHETIC_USERNAME}:{SYNTHETIC_PASSWORD}@10.0.0.1/admin')
        
        # Serialize complete response
        response_json = json.dumps(result)
        
        # CRITICAL: No credentials in restricted response
        assert SYNTHETIC_USERNAME not in response_json, "Username leaked in restricted response"
        assert SYNTHETIC_PASSWORD not in response_json, "Password leaked in restricted response"
        
        # Verify status and structure
        assert result['status'] == 'restricted'
        assert 'redirect_analysis' in result
        assert 'redirect_chain' in result
        
        # Verify blocked IP is sanitized in blocked_reason
        assert '10.0.0.1' not in result.get('redirect_analysis', {}).get('blocked_reason', '')


def test_multiple_credential_types_in_single_response():
    """
    Test that all credential types are sanitized in complex scenario.
    """
    unwrap_result = {
        'original_url': f'http://{SYNTHETIC_USERNAME}:{SYNTHETIC_PASSWORD}@evil.com/start',
        'final_url': f'http://final.com?token={SYNTHETIC_TOKEN}',
        'redirect_chain': [
            {'url': f'http://{SYNTHETIC_USERNAME}:{SYNTHETIC_PASSWORD}@evil.com/start', 'status_code': 302},
            {'url': f'http://evil.com/middle?api_key={SYNTHETIC_API_KEY}', 'status_code': 302},
            {'url': f'http://final.com?token={SYNTHETIC_TOKEN}', 'status_code': 200},
        ],
        'num_redirects': 2,
        'loop_detected': False,
        'suspicious_redirects': True,
        'resolution_state': 'completed',
        'errors': [],
        'blocked_reason': None,
    }
    
    mock_metadata = {'domain': 'final.com', 'age_days': 1, 'ssl_valid': False}
    mock_risk = {'domain_score': 0.95, 'domain_risk_level': 'phishing', 'domain_signals': ['suspicious_redirect_chain']}
    
    with patch('domain_module.domain_service.unwrap_url', return_value=unwrap_result), \
         patch('domain_module.domain_service.is_likely_shortener', return_value=False), \
         patch('domain_module.domain_service.get_domain_metadata', return_value=mock_metadata), \
         patch('domain_module.domain_service.calculate_domain_risk', return_value=mock_risk), \
         patch('domain_module.ti_integration.check_url_against_feeds', return_value={'ti_hits': 0}):
        
        result = analyze_domain(f'http://{SYNTHETIC_USERNAME}:{SYNTHETIC_PASSWORD}@evil.com/start')
        
        # Serialize complete response
        response_json = json.dumps(result)
        
        # CRITICAL: No credentials of any type
        credentials = [SYNTHETIC_USERNAME, SYNTHETIC_PASSWORD, SYNTHETIC_TOKEN, SYNTHETIC_API_KEY]
        for cred in credentials:
            assert cred not in response_json, f"Credential '{cred}' leaked in response"
        
        # Verify ALL URL-bearing fields are sanitized
        assert 'original_url' in result
        assert 'final_url' in result
        assert 'redirect_chain' in result
        assert 'redirect_analysis' in result
        
        # Check each field individually
        for cred in credentials:
            assert cred not in result['original_url']
            assert cred not in result['final_url']
            assert cred not in str(result['redirect_chain'])
            assert cred not in str(result['redirect_analysis'])


if __name__ == '__main__':
    import pytest
    pytest.main([__file__, '-v'])
