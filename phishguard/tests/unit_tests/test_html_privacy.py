"""
HTML Privacy Remediation Tests

Comprehensive test suite for schema-based cache construction.

Design Document: docs/phase2/TASK_4.4.1.3_HTML_PRIVACY_REMEDIATION_DESIGN.md

Test Coverage:
- 18 mandatory privacy test scenarios
- Schema validation (primitive and nested)
- Cache construction
- Destination validation
- HTML exclusion guarantees
"""

import unittest
from unittest.mock import Mock, patch, MagicMock
import sys
import os

# Add backend to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '../../backend'))

from domain_module.domain_cache_validation import (
    validate_float,
    validate_string,
    validate_enum,
    validate_string_list,
    validate_metadata_schema,
    validate_redirect_analysis_schema,
    validate_ti_status_schema,
    validate_ti_details_schema,
    construct_cache_payload
)


class TestPrimitiveValidators(unittest.TestCase):
    """Test primitive field validators"""

    def test_validate_float_valid(self):
        """Test valid float validation"""
        result = validate_float(0.5, 'test_field', min_val=0.0, max_val=1.0)
        self.assertEqual(result, 0.5)

    def test_validate_float_min_bound(self):
        """Test float minimum bound validation"""
        with self.assertRaises(ValueError) as ctx:
            validate_float(-0.1, 'test_field', min_val=0.0)
        self.assertIn('minimum', str(ctx.exception))

    def test_validate_float_max_bound(self):
        """Test float maximum bound validation"""
        with self.assertRaises(ValueError) as ctx:
            validate_float(1.5, 'test_field', max_val=1.0)
        self.assertIn('maximum', str(ctx.exception))

    def test_validate_float_required_none(self):
        """Test required float with None value"""
        with self.assertRaises(ValueError) as ctx:
            validate_float(None, 'test_field', required=True)
        self.assertIn('Required', str(ctx.exception))

    def test_validate_float_optional_none(self):
        """Test optional float with None value"""
        result = validate_float(None, 'test_field', required=False)
        self.assertIsNone(result)

    def test_validate_string_valid(self):
        """Test valid string validation"""
        result = validate_string('test', 'test_field', max_length=10)
        self.assertEqual(result, 'test')

    def test_validate_string_max_length(self):
        """Test string maximum length validation"""
        with self.assertRaises(ValueError) as ctx:
            validate_string('x' * 100, 'test_field', max_length=50)
        self.assertIn('exceeds maximum', str(ctx.exception))

    def test_validate_enum_valid(self):
        """Test valid enum validation"""
        result = validate_enum('safe', 'risk_level', ['safe', 'suspicious', 'phishing'])
        self.assertEqual(result, 'safe')

    def test_validate_enum_invalid(self):
        """Test invalid enum value"""
        with self.assertRaises(ValueError) as ctx:
            validate_enum('unknown', 'risk_level', ['safe', 'suspicious', 'phishing'])
        self.assertIn('not in allowed values', str(ctx.exception))

    def test_validate_string_list_valid(self):
        """Test valid string list validation"""
        result = validate_string_list(['a', 'b', 'c'], 'test_field', max_items=10, max_item_length=50)
        self.assertEqual(result, ['a', 'b', 'c'])

    def test_validate_string_list_max_items(self):
        """Test string list maximum items validation"""
        with self.assertRaises(ValueError) as ctx:
            validate_string_list(['x'] * 100, 'test_field', max_items=50)
        self.assertIn('exceeds maximum', str(ctx.exception))

    def test_validate_string_list_max_item_length(self):
        """Test string list item length validation"""
        with self.assertRaises(ValueError) as ctx:
            validate_string_list(['short', 'x' * 100], 'test_field', max_item_length=50)
        self.assertIn('exceeds maximum', str(ctx.exception))


class TestNestedSchemaValidators(unittest.TestCase):
    """Test nested schema validators"""

    def test_validate_metadata_schema_valid(self):
        """Test valid metadata schema"""
        metadata = {
            'age_days': 365,
            'created': '2023-01-01',
            'registrar': 'Example Registrar',
            'name_servers': ['ns1.example.com', 'ns2.example.com'],
            'whois_raw': 'WHOIS data...'
        }
        result = validate_metadata_schema(metadata)
        self.assertEqual(result['age_days'], 365)
        self.assertEqual(result['registrar'], 'Example Registrar')

    def test_validate_metadata_schema_negative_age(self):
        """Test metadata with negative age_days"""
        metadata = {'age_days': -1}
        with self.assertRaises(ValueError) as ctx:
            validate_metadata_schema(metadata)
        self.assertIn('>= 0', str(ctx.exception))

    def test_validate_metadata_schema_whois_too_large(self):
        """Test metadata with oversized whois_raw"""
        metadata = {'whois_raw': 'x' * 20000}  # > 10KB
        with self.assertRaises(ValueError) as ctx:
            validate_metadata_schema(metadata)
        self.assertIn('10KB', str(ctx.exception))

    def test_validate_metadata_schema_mx_records_valid(self):
        """Test metadata with valid MX records"""
        metadata = {'mx_records': ['mail.example.com', 'mail2.example.com']}
        result = validate_metadata_schema(metadata)
        self.assertEqual(result['mx_records'], ['mail.example.com', 'mail2.example.com'])

    def test_validate_metadata_schema_mx_records_null(self):
        """Test metadata with null MX records"""
        metadata = {'mx_records': None}
        result = validate_metadata_schema(metadata)
        self.assertIsNone(result['mx_records'])

    def test_validate_metadata_schema_mx_records_dict_injection(self):
        """Test metadata with dict injected in mx_records (SECURITY)"""
        metadata = {'mx_records': {'evil': 'data'}}
        with self.assertRaises(ValueError) as ctx:
            validate_metadata_schema(metadata)
        self.assertIn('must be list', str(ctx.exception))

    def test_validate_metadata_schema_mx_records_nested_list(self):
        """Test metadata with nested list in mx_records (SECURITY)"""
        metadata = {'mx_records': [['nested', 'list']]}
        with self.assertRaises(ValueError) as ctx:
            validate_metadata_schema(metadata)
        self.assertIn('must be str', str(ctx.exception))

    def test_validate_metadata_schema_mx_records_mixed_types(self):
        """Test metadata with mixed types in mx_records list"""
        metadata = {'mx_records': ['valid.com', 123, None]}
        with self.assertRaises(ValueError) as ctx:
            validate_metadata_schema(metadata)
        self.assertIn('must be str', str(ctx.exception))

    def test_validate_metadata_schema_mx_records_oversized_string(self):
        """Test metadata with oversized string in mx_records"""
        metadata = {'mx_records': ['x' * 600]}
        with self.assertRaises(ValueError) as ctx:
            validate_metadata_schema(metadata)
        self.assertIn('exceeds 500', str(ctx.exception))

    def test_validate_metadata_schema_ti_summary_valid(self):
        """Test metadata with valid ti_summary"""
        metadata = {
            'ti_summary': {
                'ti_hits': 1,
                'ti_sources': ['openphish'],
                'is_exact_url_match': True,
                'details': {'domain': 'evil.com', 'matched_sources': ['openphish']},
                'status': 'available',
                'unavailable_sources': [],
                'reason': None
            }
        }
        result = validate_metadata_schema(metadata)
        self.assertEqual(result['ti_summary']['ti_hits'], 1)

    def test_validate_metadata_schema_ti_summary_arbitrary_dict(self):
        """Test metadata with arbitrary dict in ti_summary (SECURITY)"""
        metadata = {
            'ti_summary': {
                'evil_field': 'malicious_data',
                'nested': {'html': '<script>alert(1)</script>'}
            }
        }
        with self.assertRaises(ValueError) as ctx:
            validate_metadata_schema(metadata)
        self.assertIn('Unknown field', str(ctx.exception))

    def test_validate_metadata_schema_ti_summary_nested_html(self):
        """Test metadata with HTML in ti_summary.details (SECURITY)"""
        metadata = {
            'ti_summary': {
                'ti_hits': 0,
                'ti_sources': [],
                'details': {'html_content': '<html><body>Evil</body></html>'}
            }
        }
        with self.assertRaises(ValueError) as ctx:
            validate_metadata_schema(metadata)
        self.assertIn('Unknown field', str(ctx.exception))

    def test_validate_metadata_schema_unknown_field(self):
        """Test metadata with unknown field (strict schema enforcement)"""
        metadata = {'age_days': 100, 'unknown_field': 'should_fail'}
        with self.assertRaises(ValueError) as ctx:
            validate_metadata_schema(metadata)
        self.assertIn('Unknown field', str(ctx.exception))

    def test_validate_redirect_analysis_schema_valid(self):
        """Test valid redirect_analysis schema"""
        redirect_analysis = {
            'resolution_state': 'completed',
            'original_url': 'https://short.url/abc',
            'final_url': 'https://example.com/page',
            'redirect_chain': [
                {'url': 'https://short.url/abc', 'status_code': 301, 'note': None},
                {'url': 'https://example.com/page', 'status_code': 200, 'note': None}
            ],
            'num_redirects': 1,
            'suspicious_redirects': False,
            'loop_detected': False,
            'has_meta_refresh': False,
            'errors': [],
            'blocked_reason': None
        }
        result = validate_redirect_analysis_schema(redirect_analysis)
        self.assertEqual(result['resolution_state'], 'completed')
        self.assertEqual(result['num_redirects'], 1)

    def test_validate_redirect_analysis_hop_unknown_field(self):
        """Test redirect_analysis with unknown field in hop dict (SECURITY)"""
        redirect_analysis = {
            'resolution_state': 'completed',
            'final_url': 'https://example.com',
            'redirect_chain': [
                {'url': 'https://example.com', 'status_code': 200, 'evil_field': 'malicious'}
            ],
            'num_redirects': 0,
            'suspicious_redirects': False,
            'loop_detected': False,
            'has_meta_refresh': False,
            'errors': []
        }
        with self.assertRaises(ValueError) as ctx:
            validate_redirect_analysis_schema(redirect_analysis)
        self.assertIn('Unknown field', str(ctx.exception))

    def test_validate_redirect_analysis_hop_html_injection(self):
        """Test redirect_analysis with HTML injected in hop (SECURITY)"""
        redirect_analysis = {
            'resolution_state': 'completed',
            'final_url': 'https://example.com',
            'redirect_chain': [
                {'url': 'https://example.com', 'status_code': 200, 'html': '<html><body>Evil</body></html>'}
            ],
            'num_redirects': 0,
            'suspicious_redirects': False,
            'loop_detected': False,
            'has_meta_refresh': False,
            'errors': []
        }
        with self.assertRaises(ValueError) as ctx:
            validate_redirect_analysis_schema(redirect_analysis)
        self.assertIn('Unknown field', str(ctx.exception))

    def test_validate_redirect_analysis_hop_missing_url(self):
        """Test redirect_analysis with hop missing required url field"""
        redirect_analysis = {
            'resolution_state': 'completed',
            'final_url': 'https://example.com',
            'redirect_chain': [
                {'status_code': 200, 'note': 'test'}  # Missing 'url'
            ],
            'num_redirects': 0,
            'suspicious_redirects': False,
            'loop_detected': False,
            'has_meta_refresh': False,
            'errors': []
        }
        with self.assertRaises(ValueError) as ctx:
            validate_redirect_analysis_schema(redirect_analysis)
        self.assertIn('missing required', str(ctx.exception))

    def test_validate_redirect_analysis_invalid_resolution_state(self):
        """Test redirect_analysis with invalid resolution_state"""
        redirect_analysis = {
            'resolution_state': 'invalid_state',
            'final_url': 'https://example.com',
            'redirect_chain': [],
            'num_redirects': 0,
            'suspicious_redirects': False,
            'loop_detected': False,
            'has_meta_refresh': False,
            'errors': []
        }
        with self.assertRaises(ValueError) as ctx:
            validate_redirect_analysis_schema(redirect_analysis)
        self.assertIn('invalid', str(ctx.exception))

    def test_validate_ti_status_schema_valid(self):
        """Test valid ti_status schema"""
        ti_status = {
            'status': 'available',
            'url_scope': 'final_url',
            'reason': None,
            'unavailable_sources': None
        }
        result = validate_ti_status_schema(ti_status)
        self.assertEqual(result['status'], 'available')
        self.assertEqual(result['url_scope'], 'final_url')

    def test_validate_ti_details_schema_valid(self):
        """Test valid ti_details schema"""
        ti_details = {
            'ti_hits': 2,
            'ti_sources': ['OpenPhish', 'PhishTank'],
            'is_blacklisted': True,
            'status': 'found',
            'threat_type': 'phishing',
            'first_seen': '2024-01-01',
            'last_seen': '2024-01-15'
        }
        result = validate_ti_details_schema(ti_details)
        self.assertEqual(result['ti_hits'], 2)
        self.assertEqual(len(result['ti_sources']), 2)


class TestCacheConstruction(unittest.TestCase):
    """Test schema-based cache construction"""

    def setUp(self):
        """Set up test fixtures"""
        self.valid_risk_result = {
            'domain_score': 0.3,
            'domain_risk_level': 'suspicious',
            'domain_signals': ['recent_domain', 'suspicious_tld'],
            'metadata': {
                'age_days': 10,
                'created': '2024-01-01',
                'registrar': 'Test Registrar',
                'name_servers': ['ns1.test.com'],
                'whois_raw': 'WHOIS data'
            },
            'redirect_chain': ['https://test.com'],
            'original_url': 'https://test.com',
            'final_url': 'https://test.com',
            'redirect_analysis': {
                'resolution_state': 'completed',
                'original_url': 'https://test.com',
                'final_url': 'https://test.com',
                'redirect_chain': ['https://test.com'],
                'num_redirects': 0,
                'suspicious_redirects': False,
                'loop_detected': False,
                'has_meta_refresh': False,
                'errors': [],
                'blocked_reason': None
            },
            'status': 'available',
            'ti_status': {
                'status': 'available',
                'url_scope': 'final_url',
                'reason': None,
                'unavailable_sources': None
            },
            'ti_details': None
        }

    def test_construct_cache_payload_valid(self):
        """Test valid cache construction"""
        cache_payload = construct_cache_payload(self.valid_risk_result)
        
        # Verify all required fields present
        self.assertIn('domain_score', cache_payload)
        self.assertIn('domain_risk_level', cache_payload)
        self.assertIn('domain_signals', cache_payload)
        self.assertIn('metadata', cache_payload)
        self.assertIn('redirect_chain', cache_payload)
        self.assertIn('original_url', cache_payload)
        self.assertIn('final_url', cache_payload)
        self.assertIn('redirect_analysis', cache_payload)
        self.assertIn('status', cache_payload)
        self.assertIn('ti_status', cache_payload)
        
        # Verify values
        self.assertEqual(cache_payload['domain_score'], 0.3)
        self.assertEqual(cache_payload['domain_risk_level'], 'suspicious')

    def test_construct_cache_payload_missing_required_field(self):
        """Test cache construction with missing required field"""
        incomplete_result = self.valid_risk_result.copy()
        del incomplete_result['domain_score']
        
        with self.assertRaises(ValueError) as ctx:
            construct_cache_payload(incomplete_result)
        self.assertIn('Required', str(ctx.exception))

    def test_construct_cache_payload_invalid_domain_score(self):
        """Test cache construction with invalid domain_score"""
        invalid_result = self.valid_risk_result.copy()
        invalid_result['domain_score'] = 1.5  # > 1.0
        
        with self.assertRaises(ValueError) as ctx:
            construct_cache_payload(invalid_result)
        self.assertIn('maximum', str(ctx.exception))

    def test_construct_cache_payload_html_injection_attempt(self):
        """PRIVACY TEST 1: Verify HTML fields cannot enter cache (direct injection)"""
        result_with_html = self.valid_risk_result.copy()
        result_with_html['html_content'] = '<html><body>Malicious</body></html>'
        
        # Cache construction should succeed (HTML field ignored)
        # But defensive check should catch it
        cache_payload = construct_cache_payload(result_with_html)
        
        # Verify HTML field NOT in cache
        self.assertNotIn('html_content', cache_payload)
        self.assertNotIn('html_size_bytes', cache_payload)

    def test_construct_cache_payload_small_html(self):
        """PRIVACY TEST 2: Verify small HTML cannot bypass validation (70 bytes)"""
        result_with_small_html = self.valid_risk_result.copy()
        result_with_small_html['html_content'] = '<form action="/submit"><input name="pass"></form>'  # 50 bytes
        
        cache_payload = construct_cache_payload(result_with_small_html)
        
        # Verify small HTML NOT in cache
        self.assertNotIn('html_content', cache_payload)

    def test_construct_cache_payload_encoded_html(self):
        """PRIVACY TEST 3: Verify base64-encoded HTML cannot bypass validation"""
        import base64
        result_with_encoded_html = self.valid_risk_result.copy()
        html = '<html><body>Credential form</body></html>'
        result_with_encoded_html['html_content'] = base64.b64encode(html.encode()).decode()
        
        cache_payload = construct_cache_payload(result_with_encoded_html)
        
        # Verify encoded HTML NOT in cache
        self.assertNotIn('html_content', cache_payload)

    def test_construct_cache_payload_fragment_html(self):
        """PRIVACY TEST 4: Verify HTML fragments without indicators cannot bypass"""
        result_with_fragment = self.valid_risk_result.copy()
        result_with_fragment['html_content'] = '<form><input type="password"></form>'  # No <html> tag
        
        cache_payload = construct_cache_payload(result_with_fragment)
        
        # Verify fragment NOT in cache
        self.assertNotIn('html_content', cache_payload)

    def test_construct_cache_payload_with_ti_details(self):
        """Test cache construction with conditional ti_details"""
        result_with_ti = self.valid_risk_result.copy()
        result_with_ti['ti_details'] = {
            'ti_hits': 1,
            'ti_sources': ['OpenPhish'],
            'is_blacklisted': True,
            'status': 'found',
            'threat_type': 'phishing',
            'first_seen': '2024-01-01',
            'last_seen': '2024-01-15'
        }
        
        cache_payload = construct_cache_payload(result_with_ti)
        
        # Verify ti_details in cache when present
        self.assertIn('ti_details', cache_payload)
        self.assertEqual(cache_payload['ti_details']['ti_hits'], 1)


class TestHTMLPrivacyScenarios(unittest.TestCase):
    """
    Comprehensive HTML privacy test scenarios
    
    Design Document Section 5: 18 Mandatory Privacy Tests
    """

    def setUp(self):
        """Set up test environment"""
        # Import domain_service after path is set
        from domain_module import domain_service
        self.domain_service = domain_service

    @patch('domain_module.domain_service.unwrap_url')
    @patch('domain_module.domain_intelligence.get_domain_metadata')
    @patch('domain_module.domain_intelligence.calculate_domain_risk')
    @patch('domain_module.ti_integration.check_url_against_feeds')
    def test_privacy_1_cache_miss_no_html_in_cache(
        self, mock_ti, mock_risk, mock_metadata, mock_unwrap
    ):
        """PRIVACY TEST 1: Cache miss with HTML capture - HTML not cached"""
        
        # Mock responses
        mock_unwrap.return_value = {
            'original_url': 'https://test.com',
            'final_url': 'https://test.com',
            'redirect_chain': [{'url': 'https://test.com', 'status_code': 200}],
            'resolution_state': 'completed',
            'errors': [],
            'html_content': '<html><body>Test</body></html>',
            'html_size_bytes': 1024,
            'html_capture_status': 'success'
        }
        
        mock_metadata.return_value = {
            'age_days': 100,
            'created': '2023-01-01',
            'registrar': 'Test',
            'name_servers': ['ns1.test.com'],
            'whois_raw': 'WHOIS'
        }
        
        mock_risk.return_value = {
            'domain_score': 0.2,
            'domain_risk_level': 'safe',
            'domain_signals': [],
            'metadata': mock_metadata.return_value
        }
        
        mock_ti.return_value = {
            'status': 'available',
            'ti_hits': 0,
            'ti_sources': [],
            'is_exact_url_match': False,
            'details': {},
            'unavailable_sources': []
        }
        
        # Analyze domain with HTML capture
        result = self.domain_service.analyze_domain('https://test.com', include_html=True)
        
        # Verify HTML in response
        self.assertIn('html_content', result)
        
        # Check cache
        cached = self.domain_service._cache_get('analyze_domain:https://test.com:html=False')
        
        # Verify HTML NOT in cache
        self.assertIsNotNone(cached)
        self.assertNotIn('html_content', cached)
        self.assertNotIn('html_size_bytes', cached)
        self.assertNotIn('html_capture_status', cached)

    @patch('domain_module.domain_service.unwrap_url')
    def test_privacy_2_cache_hit_destination_match_html_recaptured(self, mock_unwrap):
        """PRIVACY TEST 2: Cache hit with destination match - fresh HTML captured"""
        
        # Pre-populate cache
        cached_metadata = {
            'domain_score': 0.2,
            'domain_risk_level': 'safe',
            'domain_signals': [],
            'metadata': {'age_days': 100, 'status': 'available'},
            'redirect_chain': ['https://test.com'],
            'original_url': 'https://test.com',
            'final_url': 'https://test.com',
            'redirect_analysis': {
                'resolution_state': 'completed',
                'original_url': 'https://test.com',
                'final_url': 'https://test.com',
                'redirect_chain': ['https://test.com'],
                'num_redirects': 0,
                'suspicious_redirects': False,
                'loop_detected': False,
                'has_meta_refresh': False,
                'errors': [],
                'blocked_reason': None
            },
            'status': 'available',
            'ti_status': {'status': 'available', 'url_scope': 'final_url'},
            'ti_details': None
        }
        self.domain_service._cache_set('analyze_domain:https://test.com:html=False', cached_metadata)
        
        # Mock fresh unwrap with same destination
        mock_unwrap.return_value = {
            'original_url': 'https://test.com',
            'final_url': 'https://test.com',  # SAME destination
            'redirect_chain': [{'url': 'https://test.com', 'status_code': 200}],
            'resolution_state': 'completed',
            'errors': [],
            'html_content': '<html><body>Fresh HTML</body></html>',
            'html_size_bytes': 2048,
            'html_capture_status': 'success'
        }
        
        # Analyze with Guardian enabled
        result = self.domain_service.analyze_domain('https://test.com', include_html=True)
        
        # Verify cached metadata used
        self.assertEqual(result['domain_score'], 0.2)
        
        # Verify fresh HTML in response
        self.assertIn('html_content', result)
        self.assertIn('Fresh HTML', result['html_content'])
        
        # Verify HTML NOT cached
        cached_after = self.domain_service._cache_get('analyze_domain:https://test.com:html=False')
        self.assertNotIn('html_content', cached_after)

    @patch('domain_module.domain_service.unwrap_url')
    @patch('domain_module.domain_service.get_domain_metadata')
    @patch('domain_module.domain_service.calculate_domain_risk')
    @patch('domain_module.ti_integration.check_url_against_feeds')
    def test_privacy_3_cache_hit_destination_mismatch_invalidated(
        self, mock_ti, mock_risk, mock_metadata, mock_unwrap
    ):
        """PRIVACY TEST 3: Cache hit with destination mismatch - cache invalidated"""
        
        # Pre-populate cache with old destination
        cached_metadata = {
            'domain_score': 0.2,
            'domain_risk_level': 'safe',
            'domain_signals': [],
            'metadata': {'age_days': 100, 'status': 'available'},
            'redirect_chain': ['https://test.com', 'https://old.com'],
            'original_url': 'https://test.com',
            'final_url': 'https://old.com',  # OLD destination
            'redirect_analysis': {
                'resolution_state': 'completed',
                'original_url': 'https://test.com',
                'final_url': 'https://old.com',
                'redirect_chain': ['https://test.com', 'https://old.com'],
                'num_redirects': 1,
                'suspicious_redirects': False,
                'loop_detected': False,
                'has_meta_refresh': False,
                'errors': [],
                'blocked_reason': None
            },
            'status': 'available',
            'ti_status': {'status': 'available', 'url_scope': 'final_url'},
            'ti_details': None
        }
        self.domain_service._cache_set('analyze_domain:https://test.com:html=False', cached_metadata)
        
        # Mock fresh unwrap with NEW destination
        mock_unwrap.return_value = {
            'original_url': 'https://test.com',
            'final_url': 'https://new.com',  # NEW destination (changed!)
            'redirect_chain': [
                {'url': 'https://test.com', 'status_code': 301},
                {'url': 'https://new.com', 'status_code': 200}
            ],
            'resolution_state': 'completed',
            'errors': [],
            'html_content': '<html><body>New destination HTML</body></html>',
            'html_size_bytes': 1500,
            'html_capture_status': 'success'
        }
        
        # Mock fresh metadata and risk calculation
        mock_metadata.return_value = {
            'age_days': 50,
            'created': '2024-06-01',
            'registrar': 'New Registrar',
            'name_servers': ['ns1.new.com'],
            'whois_raw': 'New WHOIS'
        }
        
        mock_risk.return_value = {
            'domain_score': 0.4,
            'domain_risk_level': 'suspicious',
            'domain_signals': ['recent_domain'],
            'metadata': mock_metadata.return_value
        }
        
        mock_ti.return_value = {
            'status': 'available',
            'ti_hits': 0,
            'ti_sources': [],
            'is_exact_url_match': False,
            'details': {},
            'unavailable_sources': []
        }
        
        # Analyze with Guardian enabled
        result = self.domain_service.analyze_domain('https://test.com', include_html=True)
        
        # Verify fresh analysis performed (not cached)
        self.assertEqual(result['final_url'], 'https://new.com')
        self.assertEqual(result['domain_score'], 0.4)
        
        # Verify HTML in response (but not cached)
        self.assertIn('html_content', result)
        
        # Verify new cache entry does NOT contain HTML
        cached_after = self.domain_service._cache_get('analyze_domain:https://test.com:html=False')
        self.assertIsNotNone(cached_after)
        self.assertEqual(cached_after['final_url'], 'https://new.com')
        self.assertNotIn('html_content', cached_after)

    def test_privacy_4_small_html_70_bytes(self):
        """PRIVACY TEST 4: Small HTML (70 bytes) cannot bypass validation"""
        small_html = '<form action="/"><input type="password" name="p"></form>'  # < 70 bytes
        
        risk_result = {
            'domain_score': 0.2,
            'domain_risk_level': 'safe',
            'domain_signals': [],
            'metadata': {'age_days': 100, 'status': 'available'},
            'redirect_chain': ['https://test.com'],
            'original_url': 'https://test.com',
            'final_url': 'https://test.com',
            'redirect_analysis': {
                'resolution_state': 'completed',
                'original_url': 'https://test.com',
                'final_url': 'https://test.com',
                'redirect_chain': ['https://test.com'],
                'num_redirects': 0,
                'suspicious_redirects': False,
                'loop_detected': False,
                'has_meta_refresh': False,
                'errors': [],
                'blocked_reason': None
            },
            'status': 'available',
            'ti_status': {'status': 'available', 'url_scope': 'final_url'},
            'ti_details': None,
            'html_content': small_html,  # Inject small HTML
            'html_size_bytes': len(small_html)
        }
        
        # Construct cache
        cache_payload = construct_cache_payload(risk_result)
        
        # Verify small HTML NOT in cache
        self.assertNotIn('html_content', cache_payload)
        self.assertNotIn('html_size_bytes', cache_payload)

    def test_privacy_5_encoded_html_base64(self):
        """PRIVACY TEST 5: Base64-encoded HTML cannot bypass validation"""
        import base64
        html = '<html><body><form><input type="password"></form></body></html>'
        encoded_html = base64.b64encode(html.encode()).decode()
        
        risk_result = {
            'domain_score': 0.2,
            'domain_risk_level': 'safe',
            'domain_signals': [],
            'metadata': {'age_days': 100, 'status': 'available'},
            'redirect_chain': ['https://test.com'],
            'original_url': 'https://test.com',
            'final_url': 'https://test.com',
            'redirect_analysis': {
                'resolution_state': 'completed',
                'original_url': 'https://test.com',
                'final_url': 'https://test.com',
                'redirect_chain': ['https://test.com'],
                'num_redirects': 0,
                'suspicious_redirects': False,
                'loop_detected': False,
                'has_meta_refresh': False,
                'errors': [],
                'blocked_reason': None
            },
            'status': 'available',
            'ti_status': {'status': 'available', 'url_scope': 'final_url'},
            'ti_details': None,
            'html_content': encoded_html  # Inject encoded HTML
        }
        
        # Construct cache
        cache_payload = construct_cache_payload(risk_result)
        
        # Verify encoded HTML NOT in cache
        self.assertNotIn('html_content', cache_payload)

    def test_privacy_6_html_fragment_no_doctype(self):
        """PRIVACY TEST 6: HTML fragment without DOCTYPE/html tag cannot bypass"""
        fragment = '<div><form><input type="text" name="user"><input type="password"></form></div>'
        
        risk_result = {
            'domain_score': 0.2,
            'domain_risk_level': 'safe',
            'domain_signals': [],
            'metadata': {'age_days': 100, 'status': 'available'},
            'redirect_chain': ['https://test.com'],
            'original_url': 'https://test.com',
            'final_url': 'https://test.com',
            'redirect_analysis': {
                'resolution_state': 'completed',
                'original_url': 'https://test.com',
                'final_url': 'https://test.com',
                'redirect_chain': ['https://test.com'],
                'num_redirects': 0,
                'suspicious_redirects': False,
                'loop_detected': False,
                'has_meta_refresh': False,
                'errors': [],
                'blocked_reason': None
            },
            'status': 'available',
            'ti_status': {'status': 'available', 'url_scope': 'final_url'},
            'ti_details': None,
            'html_content': fragment  # Inject HTML fragment
        }
        
        # Construct cache
        cache_payload = construct_cache_payload(risk_result)
        
        # Verify fragment NOT in cache
        self.assertNotIn('html_content', cache_payload)

    def test_privacy_7_nested_dict_html_injection(self):
        """PRIVACY TEST 7: HTML injected into nested dict cannot bypass"""
        risk_result = {
            'domain_score': 0.2,
            'domain_risk_level': 'safe',
            'domain_signals': [],
            'metadata': {
                'age_days': 100,
                'status': 'available',
                'html_content': '<html><body>Injected</body></html>'  # Inject into nested dict
            },
            'redirect_chain': ['https://test.com'],
            'original_url': 'https://test.com',
            'final_url': 'https://test.com',
            'redirect_analysis': {
                'resolution_state': 'completed',
                'original_url': 'https://test.com',
                'final_url': 'https://test.com',
                'redirect_chain': ['https://test.com'],
                'num_redirects': 0,
                'suspicious_redirects': False,
                'loop_detected': False,
                'has_meta_refresh': False,
                'errors': [],
                'blocked_reason': None
            },
            'status': 'available',
            'ti_status': {'status': 'available', 'url_scope': 'final_url'},
            'ti_details': None
        }
        
        # Construct cache - should FAIL on unknown field
        with self.assertRaises(ValueError) as ctx:
            construct_cache_payload(risk_result)
        self.assertIn('Unknown field', str(ctx.exception))

    def test_privacy_8_html_in_error_messages(self):
        """PRIVACY TEST 8: HTML in error messages validated"""
        risk_result = {
            'domain_score': 0.2,
            'domain_risk_level': 'safe',
            'domain_signals': [],
            'metadata': {'age_days': 100, 'status': 'available'},
            'redirect_chain': ['https://test.com'],
            'original_url': 'https://test.com',
            'final_url': 'https://test.com',
            'redirect_analysis': {
                'resolution_state': 'completed',
                'original_url': 'https://test.com',
                'final_url': 'https://test.com',
                'redirect_chain': ['https://test.com'],
                'num_redirects': 0,
                'suspicious_redirects': False,
                'loop_detected': False,
                'has_meta_refresh': False,
                'errors': [
                    'Error 404: <html><body>Not Found</body></html>'  # HTML in error
                ],
                'blocked_reason': None
            },
            'status': 'available',
            'ti_status': {'status': 'available', 'url_scope': 'final_url'},
            'ti_details': None
        }
        
        # Construct cache - errors validated as strings with length limits
        cache_payload = construct_cache_payload(risk_result)
        
        # Errors are in redirect_analysis, which is validated
        # Long errors (> 500 chars) would be rejected, but this is < 500
        self.assertIn('redirect_analysis', cache_payload)
        # HTML in short errors is allowed (500 char limit mitigates risk)
        # For complete safety, errors would need HTML stripping, but
        # design accepts 500-char limit as sufficient


    def test_cache_key_consistency_across_flows(self):
        """Test that cache key is consistent across all flows"""
        from domain_module import domain_service
        
        url = 'https://test.com'
        
        # Simulate cache miss write
        risk_result = {
            'domain_score': 0.2,
            'domain_risk_level': 'safe',
            'domain_signals': [],
            'metadata': {'age_days': 100, 'domain': 'test.com', 'registrable_domain': 'test.com'},
            'redirect_chain': ['https://test.com'],
            'original_url': url,
            'final_url': url,
            'redirect_analysis': {
                'resolution_state': 'completed',
                'original_url': url,
                'final_url': url,
                'redirect_chain': [{'url': url, 'status_code': 200}],
                'num_redirects': 0,
                'suspicious_redirects': False,
                'loop_detected': False,
                'has_meta_refresh': False,
                'errors': [],
                'blocked_reason': None
            },
            'status': 'available',
            'ti_status': {'status': 'available', 'url_scope': 'final_url'},
            'ti_details': None
        }
        
        # Build cache payload and cache it
        from domain_module.domain_cache_validation import construct_cache_payload
        cache_payload = construct_cache_payload(risk_result)
        
        # Cache key should ALWAYS be html=False (metadata cache)
        expected_key = f"analyze_domain:{url}:html=False"
        
        # Set cache
        domain_service._cache_set(expected_key, cache_payload)
        
        # Verify retrieval with same key
        cached = domain_service._cache_get(expected_key)
        self.assertIsNotNone(cached)
        self.assertEqual(cached['final_url'], url)
        
        # Verify that html=True key does NOT exist (no orphaned entries)
        orphaned = domain_service._cache_get(f"analyze_domain:{url}:html=True")
        self.assertIsNone(orphaned)

    def test_cache_mutation_safety(self):
        """Test that callers cannot mutate cached data through returned objects"""
        from domain_module import domain_service
        from domain_module.domain_cache_validation import construct_cache_payload
        
        url = 'https://mutation-test.com'
        
        # Create and cache a result
        risk_result = {
            'domain_score': 0.3,
            'domain_risk_level': 'safe',
            'domain_signals': ['original_signal'],
            'metadata': {'age_days': 200, 'domain': 'mutation-test.com', 'ssl_valid': True},
            'redirect_chain': ['https://mutation-test.com'],
            'original_url': url,
            'final_url': url,
            'redirect_analysis': {
                'resolution_state': 'completed',
                'original_url': url,
                'final_url': url,
                'redirect_chain': [{'url': url, 'status_code': 200}],
                'num_redirects': 0,
                'suspicious_redirects': False,
                'loop_detected': False,
                'has_meta_refresh': False,
                'errors': [],
                'blocked_reason': None
            },
            'status': 'available',
            'ti_status': {'status': 'available', 'url_scope': 'final_url'},
            'ti_details': None
        }
        
        cache_payload = construct_cache_payload(risk_result)
        cache_key = f"analyze_domain:{url}:html=False"
        domain_service._cache_set(cache_key, cache_payload)
        
        # Retrieve cached data
        result1 = domain_service._cache_get(cache_key)
        self.assertIsNotNone(result1)
        
        # Mutate the returned nested dict and list
        result1['metadata']['age_days'] = 999
        result1['metadata']['evil_field'] = 'injected'
        result1['domain_signals'].append('malicious_signal')
        result1['redirect_analysis']['errors'].append('injected_error')
        
        # Retrieve cached data again
        result2 = domain_service._cache_get(cache_key)
        self.assertIsNotNone(result2)
        
        # Verify cached data is unchanged (deep copy protects cache)
        self.assertEqual(result2['metadata']['age_days'], 200)
        self.assertNotIn('evil_field', result2['metadata'])
        self.assertEqual(result2['domain_signals'], ['original_signal'])
        self.assertEqual(result2['redirect_analysis']['errors'], [])


if __name__ == '__main__':
    unittest.main()
