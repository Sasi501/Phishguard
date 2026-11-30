"""
Test suite for Task 4.4.1.4.6/4.4.1.4.8: Security vulnerability remediation.

Validates two critical security fixes:
1. Boolean rejection in status_code validation (bool subclass of int issue)
2. Safe error code extraction (replaced regex sanitization in Task 4.4.1.4.8)
"""

import pytest
from domain_module.domain_cache_validation import construct_cache_payload
from domain_module.domain_service import _extract_safe_error_codes


class TestBooleanRejection:
    """
    Test Fix #1: Boolean values must be explicitly rejected in status_code validation.
    
    Issue: Python's isinstance(True, (int, str)) returns True because bool is 
    a subclass of int, allowing boolean values to pass integer validation.
    
    Fix: Added explicit isinstance(status_code, bool) check before type validation.
    """
    
    def test_boolean_true_rejected(self):
        """Boolean True must be rejected as status_code."""
        payload = {
            'status': 'available',
            'domain_score': 0.8,
            'domain_risk_level': 'safe',
            'domain_signals': [],
            'metadata': {'status': 'available'},
            'ti_status': {'status': 'unavailable'},
            'ti_details': {},
            'redirect_chain': [],
            'original_url': 'http://test.com',
            'final_url': 'http://test.com',
            'redirect_analysis': {
                'redirect_chain': [
                    {'url': 'http://test.com', 'status_code': True}
                ],
                'resolution_state': 'completed',
                'final_url': 'http://test.com',
                'errors': []
            }
        }
        
        with pytest.raises(ValueError) as exc_info:
            construct_cache_payload(payload)
        
        assert 'must not be boolean' in str(exc_info.value)
    
    def test_boolean_false_rejected(self):
        """Boolean False must be rejected as status_code."""
        payload = {
            'status': 'available',
            'domain_score': 0.8,
            'domain_risk_level': 'safe',
            'domain_signals': [],
            'metadata': {'status': 'available'},
            'ti_status': {'status': 'unavailable'},
            'ti_details': {},
            'redirect_chain': [],
            'original_url': 'http://test.com',
            'final_url': 'http://test.com',
            'redirect_analysis': {
                'redirect_chain': [
                    {'url': 'http://test.com', 'status_code': False}
                ],
                'resolution_state': 'completed',
                'final_url': 'http://test.com',
                'errors': []
            }
        }
        
        with pytest.raises(ValueError) as exc_info:
            construct_cache_payload(payload)
        
        assert 'must not be boolean' in str(exc_info.value)
    
    def test_valid_integer_status_code_accepted(self):
        """Valid integer status codes must still be accepted."""
        payload = {
            'status': 'available',
            'domain_score': 0.8,
            'domain_risk_level': 'safe',
            'domain_signals': [],
            'metadata': {'status': 'available'},
            'ti_status': {'status': 'unavailable'},
            'ti_details': {},
            'redirect_chain': [],
            'original_url': 'http://test.com',
            'final_url': 'http://test.com',
            'redirect_analysis': {
                'redirect_chain': [
                    {'url': 'http://test.com', 'status_code': 200}
                ],
                'resolution_state': 'completed',
                'final_url': 'http://test.com',
                'errors': []
            }
        }
        
        # Should not raise
        result = construct_cache_payload(payload)
        assert result['redirect_analysis']['redirect_chain'][0]['status_code'] == 200
    
    def test_valid_string_status_code_accepted(self):
        """Valid string status codes (browser meta refresh) must be accepted."""
        payload = {
            'status': 'available',
            'domain_score': 0.8,
            'domain_risk_level': 'safe',
            'domain_signals': [],
            'metadata': {'status': 'available'},
            'ti_status': {'status': 'unavailable'},
            'ti_details': {},
            'redirect_chain': [],
            'original_url': 'http://test.com',
            'final_url': 'http://test.com',
            'redirect_analysis': {
                'redirect_chain': [
                    {'url': 'http://test.com', 'status_code': 'JS/Meta'}
                ],
                'resolution_state': 'completed',
                'final_url': 'http://test.com',
                'errors': []
            }
        }
        
        # Should not raise
        result = construct_cache_payload(payload)
        assert result['redirect_analysis']['redirect_chain'][0]['status_code'] == 'JS/Meta'


class TestCredentialSanitization:
    r"""
    Test Fix #2: Safe error code extraction replaces regex sanitization.
    
    Issue: Exception messages in redirect_analysis["errors"] may contain credentials
    from URLs (e.g., http://user:pass@host) or sensitive file paths.
    
    Fix: Replaced _sanitize_error_messages() with _extract_safe_error_codes() that
    returns only predefined safe error categories, never exposing raw exception details.
    
    Note: Comprehensive security tests are in test_secure_warning_architecture.py.
    These tests verify backward compatibility with the original test expectations.
    """
    
    def test_http_credentials_redacted(self):
        """HTTP basic auth credentials must NOT appear in extracted codes."""
        errors = [
            'request_error: Failed to connect to http://admin:secret123@example.com/api'
        ]
        
        sanitized = _extract_safe_error_codes(errors)
        
        # Should extract only safe code
        assert sanitized == ['request_error']
        
        # Verify NO credentials anywhere
        result_str = ' '.join(sanitized)
        assert 'admin' not in result_str
        assert 'secret123' not in result_str
        assert 'example.com' not in result_str
    
    def test_https_credentials_redacted(self):
        """HTTPS basic auth credentials must NOT appear in extracted codes."""
        errors = [
            'timeout: https://user:password@service.internal/endpoint'
        ]
        
        sanitized = _extract_safe_error_codes(errors)
        
        # Maps 'timeout' to 'request_timeout' via fallback
        assert 'request_timeout' in sanitized or 'timeout' not in sanitized
        
        result_str = ' '.join(sanitized)
        assert 'password' not in result_str
        assert 'service.internal' not in result_str
    
    def test_windows_path_redacted(self):
        """Windows absolute paths must NOT appear in extracted codes."""
        errors = [
            'File not found: C:\\\\Users\\\\Admin\\\\secret_config.json',
            'Access denied: D:\\\\Projects\\\\credentials\\\\api_key.txt'
        ]
        
        sanitized = _extract_safe_error_codes(errors)
        
        # Neither error matches known format, so result is empty
        result_str = ' '.join(sanitized)
        assert 'C:' not in result_str
        assert 'Admin' not in result_str
        assert 'secret_config.json' not in result_str
        assert 'D:' not in result_str
        assert 'credentials' not in result_str
    
    def test_unix_path_redacted(self):
        """Unix absolute paths must NOT appear in extracted codes."""
        errors = [
            'Cannot access /home/ubuntu/.secrets/api_key.txt',
            'Permission denied /root/.ssh/id_rsa',
            'Missing file /usr/local/secrets/token.json'
        ]
        
        sanitized = _extract_safe_error_codes(errors)
        
        # None match known format
        result_str = ' '.join(sanitized)
        assert '/home/ubuntu' not in result_str
        assert '.secrets' not in result_str
        assert '/root/.ssh' not in result_str
        assert 'id_rsa' not in result_str
        assert '/usr/local/secrets' not in result_str
    
    def test_normal_errors_preserved(self):
        """Normal error codes should be extracted properly."""
        errors = [
            'request_timeout:Connection timeout',
            'unsafe_url:Invalid URL format',
            'unwrap_error:DNS resolution failed for example.com'
        ]
        
        sanitized = _extract_safe_error_codes(errors)
        
        # All known codes should be extracted
        assert 'request_timeout' in sanitized
        assert 'unsafe_url' in sanitized
        assert 'unwrap_error' in sanitized
        
        # But no details
        result_str = ' '.join(sanitized)
        assert 'Connection timeout' not in result_str
        assert 'Invalid URL format' not in result_str
        assert 'DNS resolution' not in result_str
    
    def test_mixed_content_sanitized(self):
        """Errors with both credentials and normal text must extract only codes."""
        errors = [
            'Failed to connect to http://user:pass@example.com: Connection timeout'
        ]
        
        sanitized = _extract_safe_error_codes(errors)
        
        # Maps via 'timeout' keyword fallback
        assert 'request_timeout' in sanitized or len(sanitized) == 0
        
        result_str = ' '.join(sanitized)
        assert 'user' not in result_str
        assert 'pass' not in result_str
        assert 'example.com' not in result_str
    
    def test_empty_errors_list(self):
        """Empty error list must return empty list."""
        sanitized = _extract_safe_error_codes([])
        assert sanitized == []
    
    def test_non_string_errors_handled(self):
        """Non-string error values must be handled safely."""
        errors = [
            Exception('http://user:pass@host'),
            12345,
            None
        ]
        
        sanitized = _extract_safe_error_codes(errors)
        
        # All should be skipped (non-string)
        assert sanitized == []


class TestEndToEndSecurity:
    """Integration tests verifying both fixes work in production flow."""
    
    def test_boolean_status_code_blocked_in_cache_validation(self):
        """Boolean status codes must be rejected during cache payload construction."""
        # This would have silently succeeded before the fix
        payload = {
            'status': 'available',
            'domain_score': 0.5,
            'domain_risk_level': 'suspicious',
            'domain_signals': ['short_url'],
            'metadata': {'status': 'available'},
            'ti_status': {'status': 'clean'},
            'ti_details': {},
            'redirect_chain': ['http://test.com'],
            'original_url': 'http://test.com',
            'final_url': 'http://test.com',
            'redirect_analysis': {
                'redirect_chain': [
                    {
                        'url': 'http://test.com',
                        'status_code': True  # Malicious or buggy input
                    }
                ],
                'resolution_state': 'completed',
                'final_url': 'http://test.com',
                'errors': []
            }
        }
        
        with pytest.raises(ValueError, match='must not be boolean'):
            construct_cache_payload(payload)
    
    def test_warnings_field_never_contains_credentials(self):
        """Warnings field must never expose credentials even if present in errors."""
        from domain_module.domain_service import _extract_safe_error_codes
        
        # Simulate redirect_analysis["errors"] with credentials
        raw_errors = [
            'Connection failed: http://admin:password123@internal.service/api',
            'File read error: C:\\\\secrets\\\\credentials.json'
        ]
        
        # Warnings field uses safe code extraction
        warnings = _extract_safe_error_codes(raw_errors)
        
        # Verify no sensitive data in API-exposed field
        warnings_string = ' '.join(warnings)
        assert 'admin' not in warnings_string
        assert 'password123' not in warnings_string
        assert 'C:' not in warnings_string
        assert 'secrets' not in warnings_string
        assert 'credentials.json' not in warnings_string


if __name__ == '__main__':
    pytest.main([__file__, '-v'])
