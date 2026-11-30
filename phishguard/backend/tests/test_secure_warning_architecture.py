"""
Test suite for Task 4.4.1.4.8: Secure Warning Sanitization Architecture.

Validates that the new safe error code extraction prevents ALL forms of
credential and sensitive data leakage in API warning responses.

This replaces the incomplete regex-based sanitization with a bounded,
safe error code architecture.
"""

import pytest
from domain_module.domain_service import _extract_safe_error_codes


class TestSafeErrorCodeExtraction:
    """
    Test that _extract_safe_error_codes() returns only safe error categories
    and never exposes credentials, URLs, paths, or exception details.
    """
    
    def test_basic_url_credentials_not_leaked(self):
        """HTTP basic auth credentials must NOT appear in output."""
        errors = [
            'request_error:ConnectionError: Failed to connect to http://admin:secret123@example.com/api'
        ]
        
        result = _extract_safe_error_codes(errors)
        
        # Should extract only the safe code
        assert result == ['request_error']
        
        # Verify NO credentials in output
        result_str = ' '.join(result)
        assert 'admin' not in result_str
        assert 'secret123' not in result_str
        assert 'example.com' not in result_str
        assert '@' not in result_str
    
    def test_url_encoded_credentials_not_leaked(self):
        """URL-encoded credentials must NOT appear in output."""
        errors = [
            'request_timeout:http://admin%3Asecret@internal.com/api timed out'
        ]
        
        result = _extract_safe_error_codes(errors)
        
        assert result == ['request_timeout']
        result_str = ' '.join(result)
        assert 'admin' not in result_str
        assert 'secret' not in result_str
        assert '%3A' not in result_str
        assert 'internal.com' not in result_str
    
    def test_query_parameter_token_not_leaked(self):
        """Query parameter tokens must NOT appear in output."""
        errors = [
            'request_error:GET http://api.example.com/data?token=sk_live_1234567890abcdef failed'
        ]
        
        result = _extract_safe_error_codes(errors)
        
        assert result == ['request_error']
        result_str = ' '.join(result)
        assert 'token=' not in result_str
        assert 'sk_live' not in result_str
        assert '1234567890' not in result_str
    
    def test_query_parameter_password_not_leaked(self):
        """Query parameter passwords must NOT appear in output."""
        errors = [
            'unsafe_url:http://evil.com/login?user=admin&password=secret123&foo=bar blocked'
        ]
        
        result = _extract_safe_error_codes(errors)
        
        assert result == ['unsafe_url']
        result_str = ' '.join(result)
        assert 'password=' not in result_str
        assert 'secret123' not in result_str
        assert 'admin' not in result_str
    
    def test_query_parameter_api_key_not_leaked(self):
        """API keys in query parameters must NOT appear in output."""
        errors = [
            'request_error:http://service.internal/api?api_key=AIza_SECRET_KEY_HERE connection refused'
        ]
        
        result = _extract_safe_error_codes(errors)
        
        assert result == ['request_error']
        result_str = ' '.join(result)
        assert 'api_key=' not in result_str
        assert 'AIza' not in result_str
        assert 'SECRET_KEY' not in result_str
    
    def test_query_parameter_secret_not_leaked(self):
        """Generic 'secret' query parameters must NOT appear in output."""
        errors = [
            'unsafe_redirect:http://phish.com/steal?secret=user_session_token_xyz redirected'
        ]
        
        result = _extract_safe_error_codes(errors)
        
        assert result == ['unsafe_redirect']
        result_str = ' '.join(result)
        assert 'secret=' not in result_str
        assert 'user_session_token' not in result_str
    
    def test_fragment_token_not_leaked(self):
        """Fragment identifiers with tokens must NOT appear in output."""
        errors = [
            'browser_error:http://app.example.com/dashboard#access_token=bearer_xyz123 failed to load'
        ]
        
        result = _extract_safe_error_codes(errors)
        
        assert result == ['browser_error']
        result_str = ' '.join(result)
        assert '#access_token' not in result_str
        assert 'bearer_xyz123' not in result_str
    
    def test_mixed_query_parameters_not_leaked(self):
        """Multiple sensitive query parameters must NOT appear."""
        errors = [
            'request_error:http://api.com/auth?user=admin&pass=secret&key=xyz&foo=bar failed'
        ]
        
        result = _extract_safe_error_codes(errors)
        
        assert result == ['request_error']
        result_str = ' '.join(result)
        assert 'user=' not in result_str
        assert 'pass=' not in result_str
        assert 'key=' not in result_str
        assert 'admin' not in result_str
        assert 'secret' not in result_str
    
    def test_windows_path_not_leaked(self):
        """Windows file paths must NOT appear in output."""
        errors = [
            r'unwrap_error:FileNotFoundError: C:\Users\Admin\secrets\credentials.json not found'
        ]
        
        result = _extract_safe_error_codes(errors)
        
        assert result == ['unwrap_error']
        result_str = ' '.join(result)
        assert 'C:' not in result_str
        assert 'Users' not in result_str
        assert 'Admin' not in result_str
        assert 'credentials.json' not in result_str
    
    def test_unix_home_path_not_leaked(self):
        """/home/ paths must NOT appear in output."""
        errors = [
            'browser_error:PermissionError: /home/ubuntu/.secrets/api_key.txt permission denied'
        ]
        
        result = _extract_safe_error_codes(errors)
        
        assert result == ['browser_error']
        result_str = ' '.join(result)
        assert '/home' not in result_str
        assert 'ubuntu' not in result_str
        assert '.secrets' not in result_str
        assert 'api_key.txt' not in result_str
    
    def test_unix_root_path_not_leaked(self):
        """/root/ paths must NOT appear in output."""
        errors = [
            'unwrap_error:IOError: /root/.ssh/id_rsa access denied'
        ]
        
        result = _extract_safe_error_codes(errors)
        
        assert result == ['unwrap_error']
        result_str = ' '.join(result)
        assert '/root' not in result_str
        assert '.ssh' not in result_str
        assert 'id_rsa' not in result_str
    
    def test_unix_usr_path_not_leaked(self):
        """/usr/ paths must NOT appear in output."""
        errors = [
            'response_read_error:/usr/local/secrets/db_password.txt read failed'
        ]
        
        result = _extract_safe_error_codes(errors)
        
        assert result == ['response_read_error']
        result_str = ' '.join(result)
        assert '/usr' not in result_str
        assert 'local' not in result_str
        assert 'secrets' not in result_str
        assert 'db_password.txt' not in result_str
    
    def test_unix_opt_path_not_leaked(self):
        """/opt/ paths must NOT appear in output."""
        errors = [
            'browser_error:FileNotFoundError: /opt/secrets/api_credentials.json missing'
        ]
        
        result = _extract_safe_error_codes(errors)
        
        assert result == ['browser_error']
        result_str = ' '.join(result)
        assert '/opt' not in result_str
        assert 'secrets' not in result_str
        assert 'api_credentials.json' not in result_str
    
    def test_unix_var_path_not_leaked(self):
        """/var/ paths must NOT appear in output."""
        errors = [
            'unwrap_error:PermissionError: /var/secrets/token.txt cannot be read'
        ]
        
        result = _extract_safe_error_codes(errors)
        
        assert result == ['unwrap_error']
        result_str = ' '.join(result)
        assert '/var' not in result_str
        assert 'secrets' not in result_str
        assert 'token.txt' not in result_str
    
    def test_unix_etc_path_not_leaked(self):
        """/etc/ paths must NOT appear in output."""
        errors = [
            'request_error:OSError: /etc/phishguard/private_keys/ssl.pem not found'
        ]
        
        result = _extract_safe_error_codes(errors)
        
        assert result == ['request_error']
        result_str = ' '.join(result)
        assert '/etc' not in result_str
        assert 'phishguard' not in result_str
        assert 'private_keys' not in result_str
        assert 'ssl.pem' not in result_str
    
    def test_unix_tmp_path_not_leaked(self):
        """/tmp/ paths must NOT appear in output."""
        errors = [
            'browser_error:File /tmp/session_credentials_12345.tmp cleanup failed'
        ]
        
        result = _extract_safe_error_codes(errors)
        
        assert result == ['browser_error']
        result_str = ' '.join(result)
        assert '/tmp' not in result_str
        assert 'session_credentials' not in result_str
        assert '12345.tmp' not in result_str
    
    def test_malformed_url_credentials_not_leaked(self):
        """Malformed URLs with credentials must NOT appear."""
        errors = [
            'request_error:http://user:pass connection failed'
        ]
        
        result = _extract_safe_error_codes(errors)
        
        assert result == ['request_error']
        result_str = ' '.join(result)
        assert 'user' not in result_str
        assert 'pass' not in result_str
    
    def test_unicode_input_handled_safely(self):
        """Unicode characters must be handled without errors."""
        errors = [
            'unwrap_error:Файл не найден: /home/user/секрет.txt'
        ]
        
        result = _extract_safe_error_codes(errors)
        
        assert result == ['unwrap_error']
        result_str = ' '.join(result)
        # Only the safe code should be present
        assert result_str == 'unwrap_error'
    
    def test_control_characters_handled_safely(self):
        """Control characters must be handled without errors."""
        errors = [
            'browser_error:Invalid data\x00\x01\x02\x03\x04 in response'
        ]
        
        result = _extract_safe_error_codes(errors)
        
        assert result == ['browser_error']
        result_str = ' '.join(result)
        assert '\x00' not in result_str
        assert '\x01' not in result_str
    
    def test_empty_string_handled(self):
        """Empty strings must be handled safely."""
        errors = ['', '   ', '\n']
        
        result = _extract_safe_error_codes(errors)
        
        # Empty/whitespace-only strings should be ignored
        assert result == []
    
    def test_non_string_values_handled(self):
        """Non-string values must be handled safely."""
        errors = [None, 12345, {'error': 'test'}, Exception('test')]
        
        result = _extract_safe_error_codes(errors)
        
        assert result == []
    
    def test_extremely_long_message_handled(self):
        """Extremely long error messages must be handled efficiently."""
        long_message = 'request_error:' + 'x' * 100000
        errors = [long_message]
        
        result = _extract_safe_error_codes(errors)
        
        # Should extract only the prefix
        assert result == ['request_error']
        # Result should be bounded
        result_str = ' '.join(result)
        assert len(result_str) < 100
    
    def test_multiple_errors_deduplicated(self):
        """Multiple errors of the same type should be deduplicated."""
        errors = [
            'request_timeout:First timeout',
            'request_error:First error',
            'request_timeout:Second timeout',
            'request_error:Second error',
            'unsafe_url:Blocked URL'
        ]
        
        result = _extract_safe_error_codes(errors)
        
        # Should have 3 unique codes
        assert len(result) == 3
        assert 'request_timeout' in result
        assert 'request_error' in result
        assert 'unsafe_url' in result
        # No duplicates
        assert result.count('request_timeout') == 1
        assert result.count('request_error') == 1
    
    def test_exception_with_credentials_and_paths(self):
        """Complex exception messages with multiple sensitive elements."""
        errors = [
            'unwrap_error:ConnectionError: Failed to connect to http://admin:secret@192.168.1.1/api, '
            'config file /etc/phishguard/credentials.json missing, '
            'token=sk_live_xyz in query params'
        ]
        
        result = _extract_safe_error_codes(errors)
        
        assert result == ['unwrap_error']
        result_str = ' '.join(result)
        
        # Verify ALL sensitive data removed
        assert 'admin' not in result_str
        assert 'secret' not in result_str
        assert '192.168.1.1' not in result_str
        assert '/etc' not in result_str
        assert 'credentials.json' not in result_str
        assert 'token=' not in result_str
        assert 'sk_live' not in result_str


class TestAllKnownErrorCodes:
    """Test that all known error codes from redirect_unwrapper are properly extracted."""
    
    def test_total_timeout_extracted(self):
        errors = ['total_timeout:redirect resolution budget exceeded']
        result = _extract_safe_error_codes(errors)
        assert result == ['total_timeout']
    
    def test_request_timeout_extracted(self):
        errors = ['request_timeout:ConnectionTimeout after 5s']
        result = _extract_safe_error_codes(errors)
        assert result == ['request_timeout']
    
    def test_request_error_extracted(self):
        errors = ['request_error:ConnectionError: DNS failed']
        result = _extract_safe_error_codes(errors)
        assert result == ['request_error']
    
    def test_response_timeout_extracted(self):
        errors = ['response_timeout:Body read timeout']
        result = _extract_safe_error_codes(errors)
        assert result == ['response_timeout']
    
    def test_response_read_error_extracted(self):
        errors = ['response_read_error:ChunkedEncodingError']
        result = _extract_safe_error_codes(errors)
        assert result == ['response_read_error']
    
    def test_unsafe_url_extracted(self):
        errors = ['unsafe_url:Private IP address blocked']
        result = _extract_safe_error_codes(errors)
        assert result == ['unsafe_url']
    
    def test_unsafe_redirect_extracted(self):
        errors = ['unsafe_redirect:Redirect to private network blocked']
        result = _extract_safe_error_codes(errors)
        assert result == ['unsafe_redirect']
    
    def test_unsafe_meta_refresh_extracted(self):
        errors = ['unsafe_meta_refresh:Meta refresh to localhost blocked']
        result = _extract_safe_error_codes(errors)
        assert result == ['unsafe_meta_refresh']
    
    def test_unsafe_browser_url_extracted(self):
        errors = ['unsafe_browser_url:Browser navigated to blocked URL']
        result = _extract_safe_error_codes(errors)
        assert result == ['unsafe_browser_url']
    
    def test_redirect_limit_exceeded_extracted(self):
        errors = ['redirect_limit_exceeded:max_redirects reached']
        result = _extract_safe_error_codes(errors)
        assert result == ['redirect_limit_exceeded']
    
    def test_unwrap_error_extracted(self):
        errors = ['unwrap_error:Unexpected exception during resolution']
        result = _extract_safe_error_codes(errors)
        assert result == ['unwrap_error']
    
    def test_browser_error_extracted(self):
        errors = ['browser_error:Selenium WebDriver crashed']
        result = _extract_safe_error_codes(errors)
        assert result == ['browser_error']


class TestBoundedBehavior:
    """Test that output is properly bounded to prevent abuse."""
    
    def test_maximum_20_codes_returned(self):
        """Output must be bounded to prevent abuse with many errors."""
        errors = [f'request_error:Error {i}' for i in range(100)]
        
        result = _extract_safe_error_codes(errors)
        
        # Should be bounded to 20 items
        assert len(result) <= 20
    
    def test_deduplication_reduces_output(self):
        """Deduplication should keep output minimal."""
        errors = ['request_timeout:a'] * 50 + ['unsafe_url:b'] * 50
        
        result = _extract_safe_error_codes(errors)
        
        # Should have only 2 unique codes despite 100 errors
        assert len(result) == 2
        assert set(result) == {'request_timeout', 'unsafe_url'}


class TestEdgeCases:
    """Test edge cases and malformed inputs."""
    
    def test_error_without_colon_handled(self):
        """Errors without colons should be handled gracefully."""
        errors = ['timeout_occurred']
        result = _extract_safe_error_codes(errors)
        # Should map to generic timeout code
        assert 'request_timeout' in result
    
    def test_unknown_prefix_mapped_to_generic(self):
        """Unknown error prefixes with colons should be ignored (not mapped)."""
        errors = ['unknown_error_type:something happened']
        result = _extract_safe_error_codes(errors)
        # Unknown prefixes are not in SAFE_ERROR_CODES, so they're skipped
        assert result == []
    
    def test_mixed_valid_and_invalid_errors(self):
        """Mix of valid and invalid errors should extract only valid ones."""
        errors = [
            'request_timeout:valid',
            '',
            None,
            'unsafe_url:also valid',
            12345,
            'unknown_code:invalid'
        ]
        
        result = _extract_safe_error_codes(errors)
        
        # Should extract only the two valid codes
        assert len(result) == 2
        assert 'request_timeout' in result
        assert 'unsafe_url' in result


class TestPhaseICompatibility:
    """Test that Phase I API compatibility is maintained."""
    
    def test_warnings_field_returns_string_list(self):
        """warnings field must remain a list of strings."""
        errors = ['request_timeout:test', 'unsafe_url:test']
        
        result = _extract_safe_error_codes(errors)
        
        assert isinstance(result, list)
        assert all(isinstance(code, str) for code in result)
    
    def test_empty_errors_returns_empty_list(self):
        """Empty errors should return empty list, not None."""
        errors = []
        
        result = _extract_safe_error_codes(errors)
        
        assert result == []
        assert isinstance(result, list)
    
    def test_safe_codes_are_descriptive(self):
        """Safe codes should still provide useful diagnostic categories."""
        errors = [
            'request_timeout:ConnectionTimeout',
            'unsafe_redirect:Blocked private IP',
            'browser_error:Selenium crashed'
        ]
        
        result = _extract_safe_error_codes(errors)
        
        # Should have 3 distinct, meaningful categories
        assert len(result) == 3
        assert 'request_timeout' in result
        assert 'unsafe_redirect' in result
        assert 'browser_error' in result


if __name__ == '__main__':
    pytest.main([__file__, '-v'])
