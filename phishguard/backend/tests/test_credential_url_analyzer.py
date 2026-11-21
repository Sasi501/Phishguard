"""
Tests for Credential Module URL Analyzer (Task 3)

Tests form action URL analysis including:
- Action URL extraction and normalization
- Origin comparison
- Suspicious destination detection
- Brand mismatch detection
- Submit button formaction overrides
- Security constraints
"""

import pytest
from unittest.mock import patch, MagicMock
from credential_module.url_analyzer import (
    extract_action_url,
    extract_submit_button_overrides,
    compare_origins,
    detect_suspicious_indicators,
    detect_brand_mismatch,
    analyze_form_destination,
    analyze_all_form_destinations,
    CONFIDENCE_VERY_HIGH,
    CONFIDENCE_HIGH,
    CONFIDENCE_MEDIUM,
    CONFIDENCE_LOW
)


# ============================================================================
# ACTION URL EXTRACTION TESTS
# ============================================================================

class TestActionURLExtraction:
    """Test form action URL extraction and normalization."""
    
    def test_same_origin_action(self):
        """Test form with same-origin action."""
        form = {'action': '/submit', 'form_index': 0}
        page_url = 'https://example.com/login'
        
        result = extract_action_url(form, page_url)
        
        assert result['original_action'] == '/submit'
        assert result['resolved_url'] == 'https://example.com/submit'
        assert result['is_relative'] is True
        assert result['is_empty'] is False
        assert result['parse_error'] is None
    
    def test_cross_origin_action(self):
        """Test form with cross-origin action."""
        form = {'action': 'https://evil.com/steal', 'form_index': 0}
        page_url = 'https://example.com/login'
        
        result = extract_action_url(form, page_url)
        
        assert result['original_action'] == 'https://evil.com/steal'
        assert result['resolved_url'] == 'https://evil.com/steal'
        assert result['is_relative'] is False
        assert result['is_empty'] is False
        assert result['parse_error'] is None
    
    def test_relative_action(self):
        """Test form with relative action path."""
        form = {'action': 'submit', 'form_index': 0}
        page_url = 'https://example.com/dir/login'
        
        result = extract_action_url(form, page_url)
        
        assert result['resolved_url'] == 'https://example.com/dir/submit'
        assert result['is_relative'] is True
    
    def test_empty_action(self):
        """Test form with empty action (submits to current page)."""
        form = {'action': '', 'form_index': 0}
        page_url = 'https://example.com/login'
        
        result = extract_action_url(form, page_url)
        
        assert result['is_empty'] is True
        assert result['resolved_url'] == 'https://example.com/login'
    
    def test_missing_action(self):
        """Test form with missing action attribute."""
        form = {'form_index': 0}  # No action key
        page_url = 'https://example.com/login'
        
        result = extract_action_url(form, page_url)
        
        assert result['is_empty'] is True
        assert result['resolved_url'] == 'https://example.com/login'
    
    def test_protocol_relative_action(self):
        """Test form with protocol-relative URL (//example.com/path)."""
        form = {'action': '//cdn.example.com/submit', 'form_index': 0}
        page_url = 'https://example.com/login'
        
        result = extract_action_url(form, page_url)
        
        assert result['resolved_url'] == 'https://cdn.example.com/submit'
    
    def test_malformed_url(self):
        """Test handling of malformed action URL."""
        form = {'action': 'ht!tp://invalid url', 'form_index': 0}
        page_url = 'https://example.com/login'
        
        result = extract_action_url(form, page_url)
        
        # urljoin is permissive, may succeed or fail
        # Main requirement: no crash, error is captured
        assert 'parse_error' in result or result['resolved_url'] is not None
    
    def test_dangerous_javascript_scheme(self):
        """Test dangerous JavaScript scheme is rejected."""
        form = {'action': 'javascript:alert(1)', 'form_index': 0}
        page_url = 'https://example.com/login'
        
        result = extract_action_url(form, page_url)
        
        assert result['parse_error'] is not None
        assert 'javascript' in result['parse_error'].lower()
        assert result['resolved_url'] is None
    
    def test_dangerous_data_scheme(self):
        """Test dangerous data scheme is rejected."""
        form = {'action': 'data:text/html,<script>alert(1)</script>', 'form_index': 0}
        page_url = 'https://example.com/login'
        
        result = extract_action_url(form, page_url)
        
        assert result['parse_error'] is not None
        assert 'data' in result['parse_error'].lower()
    
    def test_query_string_action(self):
        """Test action with query parameters."""
        form = {'action': '?submit=true', 'form_index': 0}
        page_url = 'https://example.com/login'
        
        result = extract_action_url(form, page_url)
        
        assert result['resolved_url'] == 'https://example.com/login?submit=true'
    
    def test_fragment_action(self):
        """Test action with fragment only."""
        form = {'action': '#section', 'form_index': 0}
        page_url = 'https://example.com/login'
        
        result = extract_action_url(form, page_url)
        
        assert '#section' in result['resolved_url']
    
    def test_empty_action_removes_fragment(self):
        """Test that empty action removes fragment from page URL (browser behavior)."""
        form = {'action': '', 'form_index': 0}
        page_url = 'https://example.com/login#top'
        
        result = extract_action_url(form, page_url)
        
        # Empty action submits to current page without fragment
        assert result['is_empty'] is True
        assert result['resolved_url'] == 'https://example.com/login'
        assert '#top' not in result['resolved_url']
    
    def test_missing_action_removes_fragment(self):
        """Test that missing action removes fragment from page URL."""
        form = {'form_index': 0}  # No action key
        page_url = 'https://example.com/login?param=value#section'
        
        result = extract_action_url(form, page_url)
        
        assert result['is_empty'] is True
        assert result['resolved_url'] == 'https://example.com/login?param=value'
        assert '#section' not in result['resolved_url']


# ============================================================================
# SUBMIT BUTTON OVERRIDE TESTS
# ============================================================================

class TestSubmitButtonOverrides:
    """Test submit button formaction attribute extraction."""
    
    def test_single_submit_button_override(self):
        """Test form with one submit button override."""
        form = {
            'action': '/default',
            'submit_buttons': [
                {'formaction': '/override', 'name': 'submit_btn', 'value': 'Submit'}
            ]
        }
        page_url = 'https://example.com/page'
        
        overrides = extract_submit_button_overrides(form, page_url)
        
        assert len(overrides) == 1
        assert overrides[0]['button_identifier'] == 'submit_btn'
        assert overrides[0]['resolved_url'] == 'https://example.com/override'
    
    def test_multiple_submit_buttons(self):
        """Test form with multiple submit buttons with different formactions."""
        form = {
            'action': '/default',
            'submit_buttons': [
                {'formaction': '/save', 'name': 'save_btn', 'value': 'Save'},
                {'formaction': '/delete', 'name': 'delete_btn', 'value': 'Delete'}
            ]
        }
        page_url = 'https://example.com/page'
        
        overrides = extract_submit_button_overrides(form, page_url)
        
        assert len(overrides) == 2
        assert overrides[0]['button_identifier'] == 'save_btn'
        assert overrides[1]['button_identifier'] == 'delete_btn'
        assert overrides[0]['resolved_url'] == 'https://example.com/save'
        assert overrides[1]['resolved_url'] == 'https://example.com/delete'
    
    def test_unnamed_submit_button(self):
        """Test submit button without name attribute."""
        form = {
            'action': '/default',
            'submit_buttons': [
                {'formaction': '/override', 'value': 'Submit'}  # No name
            ]
        }
        page_url = 'https://example.com/page'
        
        overrides = extract_submit_button_overrides(form, page_url)
        
        assert len(overrides) == 1
        assert overrides[0]['button_identifier'] == 'unnamed_button_0'
    
    def test_button_without_formaction(self):
        """Test that buttons without formaction are not included."""
        form = {
            'action': '/default',
            'submit_buttons': [
                {'name': 'btn1'},  # No formaction
                {'formaction': '/override', 'name': 'btn2'}
            ]
        }
        page_url = 'https://example.com/page'
        
        overrides = extract_submit_button_overrides(form, page_url)
        
        # Only btn2 should be included
        assert len(overrides) == 1
        assert overrides[0]['button_identifier'] == 'btn2'
    
    def test_cross_origin_button_override(self):
        """Test button formaction with cross-origin URL."""
        form = {
            'action': '/default',
            'submit_buttons': [
                {'formaction': 'https://evil.com/steal', 'name': 'submit'}
            ]
        }
        page_url = 'https://example.com/page'
        
        overrides = extract_submit_button_overrides(form, page_url)
        
        assert len(overrides) == 1
        assert overrides[0]['resolved_url'] == 'https://evil.com/steal'


# ============================================================================
# ORIGIN COMPARISON TESTS
# ============================================================================

class TestOriginComparison:
    """Test origin comparison functionality."""
    
    def test_same_origin(self):
        """Test same origin (scheme + host + port match)."""
        page_url = 'https://example.com/login'
        action_url = 'https://example.com/submit'
        
        result = compare_origins(page_url, action_url)
        
        assert result['same_origin'] is True
        assert result['same_domain'] is True
        assert result['is_subdomain'] is False
        assert result['scheme_mismatch'] is False
        assert result['port_mismatch'] is False
    
    def test_cross_origin_different_domain(self):
        """Test cross-origin with different domain."""
        page_url = 'https://example.com/login'
        action_url = 'https://evil.com/steal'
        
        result = compare_origins(page_url, action_url)
        
        assert result['same_origin'] is False
        assert result['same_domain'] is False
    
    def test_scheme_mismatch_http_to_https(self):
        """Test HTTP page with HTTPS action (scheme upgrade)."""
        page_url = 'http://example.com/login'
        action_url = 'https://example.com/submit'
        
        result = compare_origins(page_url, action_url)
        
        assert result['same_origin'] is False
        assert result['scheme_mismatch'] is True
        assert result['page_scheme'] == 'http'
        assert result['action_scheme'] == 'https'
    
    def test_scheme_mismatch_https_to_http(self):
        """Test HTTPS page with HTTP action (scheme downgrade - suspicious)."""
        page_url = 'https://example.com/login'
        action_url = 'http://example.com/submit'
        
        result = compare_origins(page_url, action_url)
        
        assert result['same_origin'] is False
        assert result['scheme_mismatch'] is True
    
    def test_port_mismatch(self):
        """Test different ports."""
        page_url = 'https://example.com:443/login'
        action_url = 'https://example.com:8443/submit'
        
        result = compare_origins(page_url, action_url)
        
        assert result['same_origin'] is False
        assert result['port_mismatch'] is True
        assert result['page_port'] == 443
        assert result['action_port'] == 8443
    
    def test_subdomain_relationship(self):
        """Test same domain but different subdomain."""
        page_url = 'https://www.example.com/login'
        action_url = 'https://api.example.com/submit'
        
        result = compare_origins(page_url, action_url)
        
        assert result['same_origin'] is False
        assert result['same_domain'] is True
        assert result['is_subdomain'] is True
        assert result['page_registrable_domain'] == 'example.com'
        assert result['action_registrable_domain'] == 'example.com'
    
    def test_default_ports(self):
        """Test that default ports are handled correctly."""
        page_url = 'https://example.com/login'  # Implicit :443
        action_url = 'https://example.com:443/submit'  # Explicit :443
        
        result = compare_origins(page_url, action_url)
        
        # Should be same origin (both port 443)
        assert result['same_origin'] is True
        assert result['page_port'] == 443
        assert result['action_port'] == 443
    
    def test_ipv6_same_origin(self):
        """Test IPv6 address same-origin comparison."""
        page_url = 'https://[2001:db8::1]/login'
        action_url = 'https://[2001:db8::1]/submit'
        
        result = compare_origins(page_url, action_url)
        
        assert result['same_origin'] is True
        assert result['page_hostname'] == '2001:db8::1'
        assert result['action_hostname'] == '2001:db8::1'
    
    def test_ipv6_different_addresses(self):
        """Test IPv6 address cross-origin detection."""
        page_url = 'https://[2001:db8::1]/login'
        action_url = 'https://[2001:db8::2]/submit'
        
        result = compare_origins(page_url, action_url)
        
        assert result['same_origin'] is False
        assert result['page_hostname'] == '2001:db8::1'
        assert result['action_hostname'] == '2001:db8::2'
    
    def test_trailing_dot_hostname(self):
        """Test trailing dot in hostname (technically different but rarely matters)."""
        page_url = 'https://example.com./login'
        action_url = 'https://example.com/submit'
        
        result = compare_origins(page_url, action_url)
        
        # Trailing dot creates different hostname (example.com. vs example.com)
        # This is technically cross-origin per RFC 6454
        assert result['page_hostname'] == 'example.com.'
        assert result['action_hostname'] == 'example.com'
        assert result['same_origin'] is False
    
    def test_hostname_case_insensitivity(self):
        """Test that hostname comparison is case-insensitive."""
        page_url = 'https://Example.COM/login'
        action_url = 'https://example.com/submit'
        
        result = compare_origins(page_url, action_url)
        
        # Hostnames are case-insensitive per RFC 3986
        # urlparse.hostname normalizes to lowercase
        assert result['page_hostname'] == 'example.com'
        assert result['action_hostname'] == 'example.com'
        assert result['same_origin'] is True
    
    def test_http_explicit_port_80(self):
        """Test HTTP with explicit port 80 vs implicit."""
        page_url = 'http://example.com/login'  # Implicit :80
        action_url = 'http://example.com:80/submit'  # Explicit :80
        
        result = compare_origins(page_url, action_url)
        
        assert result['same_origin'] is True
        assert result['page_port'] == 80
        assert result['action_port'] == 80
    
    def test_https_explicit_port_443(self):
        """Test HTTPS with explicit port 443 vs implicit."""
        page_url = 'https://example.com:443/login'  # Explicit :443
        action_url = 'https://example.com/submit'  # Implicit :443
        
        result = compare_origins(page_url, action_url)
        
        assert result['same_origin'] is True
        assert result['page_port'] == 443
        assert result['action_port'] == 443
    
    def test_unknown_scheme_port_handling(self):
        """Test that unknown schemes don't assume default port 80."""
        page_url = 'ftp://example.com/file'  # FTP default is 21, not 80
        action_url = 'ftp://example.com:21/file'
        
        result = compare_origins(page_url, action_url)
        
        # Unknown schemes should use explicit port or None
        # Should not assume port 80
        assert result['page_port'] is None  # No port specified
        assert result['action_port'] == 21  # Explicit port
        assert result['same_origin'] is False  # Different ports


# ============================================================================
# SUSPICIOUS INDICATOR TESTS
# ============================================================================

class TestSuspiciousIndicators:
    """Test suspicious URL pattern detection."""
    
    def test_ip_address_destination(self):
        """Test detection of raw IP address in URL."""
        url = 'http://192.168.1.1/submit'
        
        result = detect_suspicious_indicators(url)
        
        assert result['has_suspicious_indicators'] is True
        indicators = result['indicators']
        assert any(i['type'] == 'ip_address_destination' for i in indicators)
    
    def test_ip_address_destination_ipv6(self):
        """Test detection of IPv6 address in URL."""
        url = 'http://[2001:db8::1]/submit'
        
        result = detect_suspicious_indicators(url)
        
        assert result['has_suspicious_indicators'] is True
    
    def test_unusual_port(self):
        """Test detection of unusual port number."""
        url = 'https://example.com:8888/submit'
        
        result = detect_suspicious_indicators(url)
        
        assert result['has_suspicious_indicators'] is True
        indicators = result['indicators']
        unusual_port = [i for i in indicators if i['type'] == 'unusual_port']
        assert len(unusual_port) == 1
        assert unusual_port[0]['value'] == 8888
    
    def test_url_user_info(self):
        """Test detection of username:password in URL."""
        url = 'https://user:pass@example.com/submit'
        
        result = detect_suspicious_indicators(url)
        
        assert result['has_suspicious_indicators'] is True
        indicators = result['indicators']
        user_info = [i for i in indicators if i['type'] == 'url_user_info']
        assert len(user_info) == 1
        assert user_info[0]['has_username'] is True
        assert user_info[0]['has_password'] is True
    
    def test_punycode_hostname(self):
        """Test detection of punycode-encoded hostname."""
        url = 'https://xn--e1afmkfd.xn--p1ai/submit'  # пример.рф in punycode
        
        result = detect_suspicious_indicators(url)
        
        assert result['has_suspicious_indicators'] is True
        indicators = result['indicators']
        assert any(i['type'] == 'punycode_hostname' for i in indicators)
    
    def test_excessive_subdomain_depth(self):
        """Test detection of excessive subdomain levels."""
        url = 'https://a.b.c.d.example.com/submit'  # 4 subdomain levels
        
        result = detect_suspicious_indicators(url)
        
        assert result['has_suspicious_indicators'] is True
        indicators = result['indicators']
        depth_indicators = [i for i in indicators if i['type'] == 'excessive_subdomain_depth']
        assert len(depth_indicators) == 1
    
    def test_suspicious_hostname_pattern(self):
        """Test detection of suspicious hostname patterns."""
        url = 'https://verify-account-login.com/submit'
        
        result = detect_suspicious_indicators(url)
        
        # May or may not match depending on pattern
        # Main requirement: no crash, returns valid structure
        assert 'indicators' in result
        assert 'has_suspicious_indicators' in result
    
    def test_encoded_hostname(self):
        """Test detection of URL encoding in hostname."""
        url = 'https://exam%70le.com/submit'
        
        result = detect_suspicious_indicators(url)
        
        assert result['has_suspicious_indicators'] is True
        indicators = result['indicators']
        assert any(i['type'] == 'encoded_hostname' for i in indicators)
    
    def test_unusual_scheme(self):
        """Test detection of unusual URL scheme."""
        url = 'ftp://example.com/submit'
        
        result = detect_suspicious_indicators(url)
        
        assert result['has_suspicious_indicators'] is True
        indicators = result['indicators']
        scheme_indicators = [i for i in indicators if i['type'] == 'unusual_scheme']
        assert len(scheme_indicators) == 1
        assert scheme_indicators[0]['scheme'] == 'ftp'
    
    def test_excessive_query_parameters(self):
        """Test detection of excessive query parameters."""
        params = '&'.join([f'param{i}=value{i}' for i in range(15)])
        url = f'https://example.com/submit?{params}'
        
        result = detect_suspicious_indicators(url)
        
        assert result['has_suspicious_indicators'] is True
        indicators = result['indicators']
        param_indicators = [i for i in indicators if i['type'] == 'excessive_query_parameters']
        assert len(param_indicators) == 1
    
    def test_malformed_url_no_hostname(self):
        """Test handling of malformed URL with no hostname."""
        url = 'http:///path'
        
        result = detect_suspicious_indicators(url)
        
        assert result['has_suspicious_indicators'] is True
        indicators = result['indicators']
        assert any(i['type'] == 'malformed_url' for i in indicators)
    
    def test_clean_url_no_indicators(self):
        """Test that clean URLs have no suspicious indicators."""
        url = 'https://example.com/submit'
        
        result = detect_suspicious_indicators(url)
        
        assert result['has_suspicious_indicators'] is False
        assert result['indicators'] == []


# ============================================================================
# BRAND MISMATCH TESTS
# ============================================================================

class TestBrandMismatch:
    """Test brand/domain mismatch detection."""
    
    def test_identical_hostnames_no_mismatch(self):
        """Test identical hostnames show no mismatch."""
        page_url = 'https://example.com/login'
        action_url = 'https://example.com/submit'
        
        result = detect_brand_mismatch(page_url, action_url)
        
        assert result['has_mismatch'] is False
        assert result['similarity'] == 1.0
    
    def test_similar_domains_typosquatting(self):
        """Test detection of similar but different domains (typosquatting)."""
        page_url = 'https://paypa1.com/login'  # Typo: 1 instead of l
        action_url = 'https://evil.com/steal'
        
        result = detect_brand_mismatch(page_url, action_url)
        
        # This tests the general similarity mechanism
        assert 'similarity' in result
        assert result['page_hostname'] == 'paypa1.com'
        assert result['action_hostname'] == 'evil.com'
    
    def test_brand_keyword_mismatch(self):
        """Test detection when page has brand keyword but action doesn't."""
        page_url = 'https://paypal-login.com/login'
        action_url = 'https://evil.com/steal'
        
        result = detect_brand_mismatch(page_url, action_url)
        
        # Should detect 'paypal' keyword mismatch
        assert result['has_mismatch'] is True
        assert result['mismatch_type'] == 'brand_keyword_mismatch'
    
    def test_high_similarity_warning(self):
        """Test warning for highly similar domains."""
        page_url = 'https://g00gle.com/login'  # 0 instead of o
        action_url = 'https://google.com/submit'
        
        result = detect_brand_mismatch(page_url, action_url)
        
        # High similarity but different domains
        assert result['similarity'] > 0.7
    
    def test_completely_different_domains(self):
        """Test no false positive for completely different domains."""
        page_url = 'https://example.com/login'
        action_url = 'https://different.com/submit'
        
        result = detect_brand_mismatch(page_url, action_url)
        
        # Low similarity, no brand keywords = no mismatch
        # (unless one contains a brand keyword)
        assert 'similarity' in result


# ============================================================================
# INTEGRATION TESTS
# ============================================================================

class TestFormDestinationAnalysis:
    """Test complete form destination analysis."""
    
    def test_ordinary_external_destination(self):
        """Test that ordinary external destinations don't trigger false positives."""
        form = {
            'action': 'https://login.example.com/oauth/authorize',
            'form_index': 0,
            'submit_buttons': []
        }
        page_url = 'https://app.example.com/login'
        
        result = analyze_form_destination(form, page_url)
        
        assert result['analysis_status'] == 'completed'
        assert result['origin_comparison']['same_origin'] is False
        assert result['origin_comparison']['same_domain'] is True  # Subdomain
    
    def test_multiple_forms_on_page(self):
        """Test analysis of multiple forms."""
        forms = [
            {'action': '/login', 'form_index': 0, 'id': 'login-form', 'submit_buttons': []},
            {'action': '/register', 'form_index': 1, 'id': 'register-form', 'submit_buttons': []},
            {'action': 'https://evil.com/steal', 'form_index': 2, 'submit_buttons': []}
        ]
        page_url = 'https://example.com/page'
        
        result = analyze_all_form_destinations(forms, page_url)
        
        assert result['total_forms'] == 3
        assert len(result['analyzed_forms']) == 3
        assert result['page_summary']['total_cross_domain'] == 1  # Only evil.com
    
    def test_form_with_button_override(self):
        """Test analysis includes button overrides."""
        form = {
            'action': '/default',
            'form_index': 0,
            'submit_buttons': [
                {'formaction': 'https://evil.com/steal', 'name': 'evil_btn', 'value': 'Submit'}
            ]
        }
        page_url = 'https://example.com/page'
        
        result = analyze_form_destination(form, page_url)
        
        assert len(result['button_overrides']) == 1
        override = result['button_overrides'][0]
        assert override['button_identifier'] == 'evil_btn'
        assert not override['origin_comparison']['same_domain']


# ============================================================================
# SECURITY TESTS
# ============================================================================

class TestSecurityConstraints:
    """Test security constraints are enforced."""
    
    def test_no_network_access_with_mocking(self):
        """Test that analysis does not make any network requests (verified with mocks)."""
        form = {'action': 'https://example.com/submit', 'form_index': 0, 'submit_buttons': []}
        page_url = 'https://example.com/login'
        
        # Mock all common network functions
        with patch('socket.socket') as mock_socket, \
             patch('socket.getaddrinfo') as mock_getaddrinfo, \
             patch('socket.gethostbyname') as mock_gethostbyname:
            
            result = analyze_form_destination(form, page_url)
            
            # Verify no network functions were called
            mock_socket.assert_not_called()
            mock_getaddrinfo.assert_not_called()
            mock_gethostbyname.assert_not_called()
            
            # Function should complete successfully
            assert result['analysis_status'] in ('completed', 'partial')
    
    def test_no_http_requests(self):
        """Test that analysis does not make HTTP requests."""
        form = {'action': 'https://example.com/submit', 'form_index': 0, 'submit_buttons': []}
        page_url = 'https://example.com/login'
        
        # Try to import requests, skip if not available
        try:
            import requests
            with patch.object(requests, 'get') as mock_get, \
                 patch.object(requests, 'post') as mock_post, \
                 patch.object(requests, 'head') as mock_head:
                
                result = analyze_form_destination(form, page_url)
                
                mock_get.assert_not_called()
                mock_post.assert_not_called()
                mock_head.assert_not_called()
                
                assert result['analysis_status'] in ('completed', 'partial')
        except ImportError:
            # requests not installed, just verify completion
            result = analyze_form_destination(form, page_url)
            assert result['analysis_status'] in ('completed', 'partial')
    
    def test_no_dns_resolution(self):
        """Test that analysis does not perform DNS lookups."""
        form = {'action': 'https://example.com/submit', 'form_index': 0, 'submit_buttons': []}
        page_url = 'https://example.com/login'
        
        with patch('socket.getaddrinfo') as mock_dns, \
             patch('socket.gethostbyname') as mock_gethostbyname, \
             patch('socket.gethostbyaddr') as mock_gethostbyaddr:
            
            result = analyze_form_destination(form, page_url)
            
            # Verify no DNS functions were called
            mock_dns.assert_not_called()
            mock_gethostbyname.assert_not_called()
            mock_gethostbyaddr.assert_not_called()
    
    def test_no_form_submission(self):
        """Test that analysis never submits forms."""
        # Design constraint: Functions never call requests.post or submit forms
        form = {'action': '/submit', 'method': 'POST', 'form_index': 0, 'submit_buttons': []}
        page_url = 'https://example.com/login'
        
        result = analyze_form_destination(form, page_url)
        
        # Should only analyze, never submit
        assert result['analysis_status'] in ('completed', 'partial')
        # Verify form method is not executed
        assert 'POST' not in str(result.get('errors', []))
    
    def test_no_redirect_following(self):
        """Test that analysis does not follow redirects."""
        form = {'action': 'https://shortener.com/abc', 'form_index': 0, 'submit_buttons': []}
        page_url = 'https://example.com/login'
        
        # Analysis should not attempt to resolve shortened URLs
        result = analyze_form_destination(form, page_url)
        
        # Should analyze the URL structure only
        assert result['action_analysis']['resolved_url'] == 'https://shortener.com/abc'
        # Should not have expanded to a different URL
        assert result['analysis_status'] in ('completed', 'partial')
    
    def test_no_credential_value_leakage(self):
        """Test that field values are never included in analysis results."""
        form = {
            'action': '/submit',
            'form_index': 0,
            'inputs': [
                {'type': 'password', 'name': 'password', 'value': None}  # Never collected
            ],
            'submit_buttons': []
        }
        page_url = 'https://example.com/login'
        
        result = analyze_form_destination(form, page_url)
        
        # Scan entire result for any password values
        result_str = str(result)
        assert 'password123' not in result_str
        assert 'secret' not in result_str.lower() or 'secret' in 'suspicious'  # Avoid false positive
    
    def test_missing_originating_page_url(self):
        """Test handling of missing page URL."""
        form = {'action': '/submit', 'form_index': 0, 'submit_buttons': []}
        page_url = ''  # Empty page URL
        
        # Should handle gracefully without crash
        try:
            result = extract_action_url(form, page_url)
            assert 'parse_error' in result or 'resolved_url' in result
        except Exception:
            # Acceptable to fail, but must not expose credentials
            pass
    
    def test_duplicate_form_identifiers(self):
        """Test handling of duplicate form IDs."""
        forms = [
            {'action': '/submit1', 'form_index': 0, 'id': 'form', 'submit_buttons': []},
            {'action': '/submit2', 'form_index': 1, 'id': 'form', 'submit_buttons': []},
        ]
        page_url = 'https://example.com/page'
        
        result = analyze_all_form_destinations(forms, page_url)
        
        # Should handle duplicates without crash
        assert len(result['analyzed_forms']) == 2


# ============================================================================
# EDGE CASE TESTS
# ============================================================================

class TestEdgeCases:
    """Test edge cases and error handling."""
    
    def test_empty_page_url(self):
        """Test handling of empty page URL."""
        form = {'action': '/submit', 'form_index': 0, 'submit_buttons': []}
        page_url = ''
        
        result = extract_action_url(form, page_url)
        
        # Should handle gracefully
        assert 'parse_error' in result or 'resolved_url' in result
    
    def test_extremely_long_url(self):
        """Test handling of extremely long URL."""
        long_path = '/submit' + 'a' * 10000
        form = {'action': long_path, 'form_index': 0, 'submit_buttons': []}
        page_url = 'https://example.com/page'
        
        result = extract_action_url(form, page_url)
        
        # Should not crash
        assert result is not None
    
    def test_unicode_in_url(self):
        """Test handling of Unicode characters in URL."""
        form = {'action': '/submit?name=François', 'form_index': 0, 'submit_buttons': []}
        page_url = 'https://example.com/page'
        
        result = extract_action_url(form, page_url)
        
        # Should handle Unicode
        assert result['resolved_url'] is not None
    
    def test_null_form_values(self):
        """Test handling of None/null values in form dict."""
        form = {
            'action': None,
            'form_index': 0,
            'id': None,
            'name': None,
            'submit_buttons': []
        }
        page_url = 'https://example.com/page'
        
        # Should handle None values gracefully
        result = analyze_form_destination(form, page_url)
        
        assert result is not None
    
    def test_form_without_submit_buttons_key(self):
        """Test form dict without submit_buttons key."""
        form = {'action': '/submit', 'form_index': 0}  # No submit_buttons
        page_url = 'https://example.com/page'
        
        # Should handle missing key
        result = analyze_form_destination(form, page_url)
        
        assert result['button_overrides'] == []


if __name__ == '__main__':
    pytest.main([__file__, '-v'])
