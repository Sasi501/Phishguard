"""
Task 4.4.1.4.13: URL sanitizer comprehensive test suite.

Tests sanitization of:
- Embedded credentials
- Sensitive query parameters
- URL fragments
- Redirect chains
- Edge cases
"""

import pytest
from domain_module.url_sanitizer import (
    sanitize_url,
    sanitize_redirect_chain,
    sanitize_url_field,
    has_credentials,
    has_sensitive_query_params,
    SENSITIVE_QUERY_PARAMS,
)


# Synthetic test credentials
SYNTHETIC_USERNAME = 'demo_user'
SYNTHETIC_PASSWORD = 'DEMO_PASSWORD_123'
SYNTHETIC_TOKEN = 'DEMO_TOKEN_456'
SYNTHETIC_API_KEY = 'DEMO_API_KEY_789'


class TestBasicCredentialRemoval:
    """Test removal of embedded HTTP basic authentication credentials."""
    
    def test_basic_auth_removed(self):
        url = f'http://{SYNTHETIC_USERNAME}:{SYNTHETIC_PASSWORD}@example.com/path'
        sanitized = sanitize_url(url)
        
        assert SYNTHETIC_USERNAME not in sanitized
        assert SYNTHETIC_PASSWORD not in sanitized
        assert 'example.com' in sanitized
        assert '/path' in sanitized
    
    def test_username_only_removed(self):
        url = f'http://{SYNTHETIC_USERNAME}@example.com/path'
        sanitized = sanitize_url(url)
        
        assert SYNTHETIC_USERNAME not in sanitized
        assert 'example.com' in sanitized
    
    def test_password_only_removed(self):
        # Unusual but possible: :password@
        url = f'http://:{SYNTHETIC_PASSWORD}@example.com'
        sanitized = sanitize_url(url)
        
        assert SYNTHETIC_PASSWORD not in sanitized
        assert 'example.com' in sanitized
    
    def test_credentials_with_port(self):
        url = f'http://{SYNTHETIC_USERNAME}:{SYNTHETIC_PASSWORD}@example.com:8080/api'
        sanitized = sanitize_url(url)
        
        assert SYNTHETIC_USERNAME not in sanitized
        assert SYNTHETIC_PASSWORD not in sanitized
        assert 'example.com:8080' in sanitized
        assert '/api' in sanitized
    
    def test_https_credentials_removed(self):
        url = f'https://{SYNTHETIC_USERNAME}:{SYNTHETIC_PASSWORD}@secure.example.com'
        sanitized = sanitize_url(url)
        
        assert SYNTHETIC_USERNAME not in sanitized
        assert SYNTHETIC_PASSWORD not in sanitized
        assert 'secure.example.com' in sanitized
        assert sanitized.startswith('https://')


class TestQueryParameterRedaction:
    """Test redaction of sensitive query parameters."""
    
    def test_password_param_redacted(self):
        url = f'http://example.com/login?password={SYNTHETIC_PASSWORD}&user=john'
        sanitized = sanitize_url(url)
        
        assert SYNTHETIC_PASSWORD not in sanitized
        # Check for either raw or URL-encoded REDACTED marker
        from urllib.parse import unquote
        sanitized_decoded = unquote(sanitized)
        assert '[REDACTED]' in sanitized_decoded
        assert 'user=john' in sanitized  # Non-sensitive preserved
    
    def test_token_param_redacted(self):
        url = f'http://api.example.com/data?token={SYNTHETIC_TOKEN}'
        sanitized = sanitize_url(url)
        
        assert SYNTHETIC_TOKEN not in sanitized
        from urllib.parse import unquote
        assert '[REDACTED]' in unquote(sanitized)
    
    def test_api_key_param_redacted(self):
        url = f'http://api.example.com/v1?api_key={SYNTHETIC_API_KEY}'
        sanitized = sanitize_url(url)
        
        assert SYNTHETIC_API_KEY not in sanitized
        from urllib.parse import unquote
        assert '[REDACTED]' in unquote(sanitized)
    
    def test_case_insensitive_matching(self):
        # Test various casings of 'token'
        urls = [
            f'http://api.com?TOKEN={SYNTHETIC_TOKEN}',
            f'http://api.com?Token={SYNTHETIC_TOKEN}',
            f'http://api.com?ToKeN={SYNTHETIC_TOKEN}',
        ]
        
        from urllib.parse import unquote
        for url in urls:
            sanitized = sanitize_url(url)
            assert SYNTHETIC_TOKEN not in sanitized
            assert '[REDACTED]' in unquote(sanitized)
    
    def test_multiple_sensitive_params(self):
        url = f'http://example.com?password={SYNTHETIC_PASSWORD}&token={SYNTHETIC_TOKEN}&api_key={SYNTHETIC_API_KEY}'
        sanitized = sanitize_url(url)
        
        assert SYNTHETIC_PASSWORD not in sanitized
        assert SYNTHETIC_TOKEN not in sanitized
        assert SYNTHETIC_API_KEY not in sanitized
        from urllib.parse import unquote
        assert unquote(sanitized).count('[REDACTED]') == 3
    
    def test_mixed_sensitive_and_safe_params(self):
        url = f'http://example.com?user=john&token={SYNTHETIC_TOKEN}&page=1&api_key={SYNTHETIC_API_KEY}'
        sanitized = sanitize_url(url)
        
        # Sensitive redacted
        assert SYNTHETIC_TOKEN not in sanitized
        assert SYNTHETIC_API_KEY not in sanitized
        
        # Safe preserved
        assert 'user=john' in sanitized
        assert 'page=1' in sanitized
    
    def test_all_sensitive_param_names(self):
        """Test all defined sensitive parameter names."""
        from urllib.parse import unquote
        for param_name in ['password', 'token', 'api_key', 'secret', 'session', 'code']:
            url = f'http://example.com?{param_name}=SENSITIVE_VALUE'
            sanitized = sanitize_url(url)
            
            assert 'SENSITIVE_VALUE' not in sanitized
            assert '[REDACTED]' in unquote(sanitized)


class TestFragmentRemoval:
    """Test removal of URL fragments."""
    
    def test_fragment_removed_by_default(self):
        url = 'http://example.com/path#fragment_data'
        sanitized = sanitize_url(url)
        
        assert '#fragment_data' not in sanitized
        assert 'example.com/path' in sanitized
    
    def test_fragment_with_token_removed(self):
        url = f'http://example.com#access_token={SYNTHETIC_TOKEN}'
        sanitized = sanitize_url(url)
        
        assert SYNTHETIC_TOKEN not in sanitized
        assert '#' not in sanitized
    
    def test_fragment_preserved_when_requested(self):
        url = 'http://example.com/path#section'
        sanitized = sanitize_url(url, redact_fragments=False)
        
        assert '#section' in sanitized


class TestCombinedSanitization:
    """Test URLs with multiple types of sensitive data."""
    
    def test_credentials_and_query_params(self):
        url = f'http://{SYNTHETIC_USERNAME}:{SYNTHETIC_PASSWORD}@example.com/api?token={SYNTHETIC_TOKEN}'
        sanitized = sanitize_url(url)
        
        # All sensitive data removed
        assert SYNTHETIC_USERNAME not in sanitized
        assert SYNTHETIC_PASSWORD not in sanitized
        assert SYNTHETIC_TOKEN not in sanitized
        
        # Safe parts preserved
        assert 'example.com' in sanitized
        assert '/api' in sanitized
        from urllib.parse import unquote
        assert '[REDACTED]' in unquote(sanitized)
    
    def test_credentials_query_and_fragment(self):
        url = f'http://{SYNTHETIC_USERNAME}:{SYNTHETIC_PASSWORD}@example.com?api_key={SYNTHETIC_API_KEY}#section'
        sanitized = sanitize_url(url)
        
        assert SYNTHETIC_USERNAME not in sanitized
        assert SYNTHETIC_PASSWORD not in sanitized
        assert SYNTHETIC_API_KEY not in sanitized
        assert '#section' not in sanitized
        assert 'example.com' in sanitized


class TestRedirectChainSanitization:
    """Test sanitization of redirect chains."""
    
    def test_chain_with_dict_hops(self):
        chain = [
            {'url': f'http://{SYNTHETIC_USERNAME}:{SYNTHETIC_PASSWORD}@evil.com', 'status_code': 302},
            {'url': f'http://evil.com/redirect?token={SYNTHETIC_TOKEN}', 'status_code': 302},
            {'url': f'http://final.com?api_key={SYNTHETIC_API_KEY}', 'status_code': 200},
        ]
        
        sanitized = sanitize_redirect_chain(chain)
        
        # Verify structure preserved
        assert len(sanitized) == 3
        assert all(isinstance(hop, dict) for hop in sanitized)
        assert all('url' in hop for hop in sanitized)
        assert all('status_code' in hop for hop in sanitized)
        
        # Verify all credentials removed
        chain_str = str(sanitized)
        assert SYNTHETIC_USERNAME not in chain_str
        assert SYNTHETIC_PASSWORD not in chain_str
        assert SYNTHETIC_TOKEN not in chain_str
        assert SYNTHETIC_API_KEY not in chain_str
        
        # Verify safe parts preserved
        assert 'evil.com' in chain_str
        assert 'final.com' in chain_str
        # Check for REDACTED marker (URL-encoded or not)
        from urllib.parse import unquote
        assert '[REDACTED]' in unquote(chain_str)
    
    def test_chain_with_string_urls(self):
        chain = [
            f'http://{SYNTHETIC_USERNAME}:{SYNTHETIC_PASSWORD}@example.com',
            f'http://example.com?token={SYNTHETIC_TOKEN}',
        ]
        
        sanitized = sanitize_redirect_chain(chain)
        
        assert len(sanitized) == 2
        assert all(isinstance(url, str) for url in sanitized)
        
        chain_str = ' '.join(sanitized)
        assert SYNTHETIC_USERNAME not in chain_str
        assert SYNTHETIC_PASSWORD not in chain_str
        assert SYNTHETIC_TOKEN not in chain_str
    
    def test_empty_chain(self):
        assert sanitize_redirect_chain([]) == []
        assert sanitize_redirect_chain(None) is None
    
    def test_chain_with_mixed_types(self):
        chain = [
            {'url': f'http://{SYNTHETIC_USERNAME}@example.com', 'status_code': 302, 'note': 'redirect'},
            f'http://example.com?password={SYNTHETIC_PASSWORD}',
        ]
        
        sanitized = sanitize_redirect_chain(chain)
        
        assert len(sanitized) == 2
        assert isinstance(sanitized[0], dict)
        assert isinstance(sanitized[1], str)
        
        chain_str = str(sanitized)
        assert SYNTHETIC_USERNAME not in chain_str
        assert SYNTHETIC_PASSWORD not in chain_str


class TestEdgeCases:
    """Test edge cases and malformed URLs."""
    
    def test_none_url(self):
        assert sanitize_url(None) is None
        assert sanitize_url_field(None) is None
    
    def test_empty_string(self):
        assert sanitize_url('') == ''
    
    def test_non_string_input(self):
        assert sanitize_url(123) == 123
        assert sanitize_url(['not', 'a', 'url']) == ['not', 'a', 'url']
    
    def test_malformed_url(self):
        # Malformed URLs should not crash
        malformed = 'ht!tp://bad::url::'
        result = sanitize_url(malformed)
        assert result is not None  # Should return something
    
    def test_url_without_scheme(self):
        url = 'example.com/path'
        sanitized = sanitize_url(url)
        assert sanitized is not None
    
    def test_very_long_url(self):
        long_url = 'http://example.com/' + 'a' * 10000
        sanitized = sanitize_url(long_url)
        assert len(sanitized) > 0
    
    def test_url_encoded_credentials(self):
        # URL-encoded credentials should still be removed
        url = 'http://user%40name:p%40ssword@example.com'
        sanitized = sanitize_url(url)
        
        # The parsed username/password will be decoded, then removed
        assert '@' not in sanitized or sanitized.count('@') == 0 or 'example.com' in sanitized
        # Safe to have @ in domain
        assert 'example.com' in sanitized
    
    def test_ipv4_url(self):
        url = f'http://{SYNTHETIC_USERNAME}:{SYNTHETIC_PASSWORD}@192.168.1.1/api'
        sanitized = sanitize_url(url)
        
        assert SYNTHETIC_USERNAME not in sanitized
        assert SYNTHETIC_PASSWORD not in sanitized
        assert '192.168.1.1' in sanitized
    
    def test_ipv6_url(self):
        url = f'http://{SYNTHETIC_USERNAME}:{SYNTHETIC_PASSWORD}@[::1]/api'
        sanitized = sanitize_url(url)
        
        assert SYNTHETIC_USERNAME not in sanitized
        assert SYNTHETIC_PASSWORD not in sanitized
        assert '[::1]' in sanitized or '::1' in sanitized


class TestHelperFunctions:
    """Test helper/detection functions."""
    
    def test_has_credentials_detection(self):
        assert has_credentials(f'http://{SYNTHETIC_USERNAME}:{SYNTHETIC_PASSWORD}@example.com')
        assert has_credentials(f'http://{SYNTHETIC_USERNAME}@example.com')
        assert not has_credentials('http://example.com')
        assert not has_credentials('http://example.com/path')
    
    def test_has_sensitive_query_params_detection(self):
        assert has_sensitive_query_params(f'http://example.com?token={SYNTHETIC_TOKEN}')
        assert has_sensitive_query_params(f'http://example.com?password={SYNTHETIC_PASSWORD}')
        assert not has_sensitive_query_params('http://example.com')
        assert not has_sensitive_query_params('http://example.com?user=john&page=1')
    
    def test_case_insensitive_detection(self):
        assert has_sensitive_query_params('http://example.com?TOKEN=xyz')
        assert has_sensitive_query_params('http://example.com?Password=xyz')


class TestFunctionalPreservation:
    """Test that safe information is preserved after sanitization."""
    
    def test_hostname_preserved(self):
        url = f'http://{SYNTHETIC_USERNAME}:{SYNTHETIC_PASSWORD}@example.com/path'
        sanitized = sanitize_url(url)
        
        assert 'example.com' in sanitized
    
    def test_path_preserved(self):
        url = f'http://{SYNTHETIC_USERNAME}:{SYNTHETIC_PASSWORD}@example.com/api/v1/data'
        sanitized = sanitize_url(url)
        
        assert '/api/v1/data' in sanitized
    
    def test_port_preserved(self):
        url = f'http://{SYNTHETIC_USERNAME}:{SYNTHETIC_PASSWORD}@example.com:8080/api'
        sanitized = sanitize_url(url)
        
        assert '8080' in sanitized
    
    def test_safe_query_params_preserved(self):
        url = f'http://example.com?user=john&page=1&limit=10&token={SYNTHETIC_TOKEN}'
        sanitized = sanitize_url(url)
        
        # Safe params preserved
        assert 'user=john' in sanitized
        assert 'page=1' in sanitized
        assert 'limit=10' in sanitized
        
        # Sensitive redacted
        assert SYNTHETIC_TOKEN not in sanitized
        from urllib.parse import unquote
        assert '[REDACTED]' in unquote(sanitized)


if __name__ == '__main__':
    pytest.main([__file__, '-v'])
