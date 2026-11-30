"""
Cache regression tests for HTML capture functionality.

Verifies that cache keys properly distinguish between HTML and non-HTML requests,
preventing cache pollution and incorrect HTML suppression.
"""
import unittest
from unittest.mock import patch, MagicMock
from domain_module.domain_service import analyze_domain, _cache_get, _cache_set, _CACHE


class MockUnwrapResult:
    """Mock unwrap_url result for testing."""
    
    @staticmethod
    def without_html():
        """Result without HTML capture."""
        return {
            "original_url": "http://example.com/",
            "final_url": "http://example.com/",
            "redirect_chain": [{"url": "http://example.com/", "status_code": 200}],
            "num_redirects": 0,
            "loop_detected": False,
            "suspicious_redirects": False,
            "resolution_state": "completed",
            "errors": [],
            "blocked_reason": None,
        }
    
    @staticmethod
    def with_html_success():
        """Result with successful HTML capture."""
        result = MockUnwrapResult.without_html()
        result.update({
            "html_content": "<html><body>Test Content</body></html>",
            "html_size_bytes": 42,
            "html_content_type": "text/html; charset=utf-8",
            "html_encoding": "utf-8",
            "html_capture_status": "success",
            "html_capture_error": None,
        })
        return result
    
    @staticmethod
    def with_html_failure():
        """Result with failed HTML capture."""
        result = MockUnwrapResult.without_html()
        result.update({
            "html_content": None,
            "html_size_bytes": 6000000,
            "html_content_type": "text/html",
            "html_encoding": "utf-8",
            "html_capture_status": "size_exceeded",
            "html_capture_error": "HTML size 6000000 bytes exceeds limit 5242880 bytes",
        })
        return result


class HTMLCaptureCacheTests(unittest.TestCase):
    """Test cache correctness for HTML capture."""
    
    def setUp(self):
        """Clear cache before each test."""
        _CACHE.clear()
    
    def tearDown(self):
        """Clear cache after each test."""
        _CACHE.clear()
    
    def test_scenario_a_normal_then_html_capture(self):
        """
        Scenario A: Normal analysis followed by HTML capture.
        
        First call: include_html=False
        Second call: include_html=True
        
        Expected: Second call does NOT return the non-HTML cache entry.
        HTML retrieval IS attempted for second call.
        """
        url = "http://example.com/"
        
        # Mock domain intelligence and TI
        mock_metadata = {"domain": "example.com", "age_days": 100}
        mock_ti_result = {"ti_hits": 0, "status": "available"}
        
        def mock_unwrap_side_effect(*args, **kwargs):
            """Return result based on capture_html parameter."""
            if kwargs.get("capture_html"):
                return MockUnwrapResult.with_html_success()
            else:
                return MockUnwrapResult.without_html()
        
        with patch("domain_module.domain_service.unwrap_url", side_effect=mock_unwrap_side_effect) as mock_unwrap, \
             patch("domain_module.domain_service.get_domain_metadata", return_value=mock_metadata), \
             patch("domain_module.domain_service.calculate_domain_risk", side_effect=lambda *a,**k: {"domain_score": 0.3, "domain_risk_level": "safe", "domain_signals": [], "metadata": mock_metadata}), \
             patch("domain_module.ti_integration.check_url_against_feeds", return_value=mock_ti_result):
            
            # First call: include_html=False
            result1 = analyze_domain(url, include_html=False)
            
            # Verify no HTML fields in result
            self.assertNotIn("html_content", result1)
            self.assertNotIn("html_capture_status", result1)
            
            # Verify unwrap_url called with capture_html=False
            self.assertEqual(mock_unwrap.call_count, 1)
            self.assertEqual(mock_unwrap.call_args[1]["capture_html"], False)
            
            # Second call: include_html=True
            result2 = analyze_domain(url, include_html=True)
            
            # Verify HTML fields ARE present in result
            self.assertIn("html_content", result2)
            self.assertEqual(result2["html_capture_status"], "success")
            self.assertIn("Test Content", result2["html_content"])
            
            # Verify unwrap_url called AGAIN with capture_html=True (not from cache)
            self.assertEqual(mock_unwrap.call_count, 2)
            self.assertEqual(mock_unwrap.call_args[1]["capture_html"], True)
            
            # Verify metadata cached with canonical key
            cache_key_no_html = f"analyze_domain:{url}:html=False"
            
            cached_no_html = _cache_get(cache_key_no_html)
            
            self.assertIsNotNone(cached_no_html)
            self.assertNotIn("html_content", cached_no_html)
    
    def test_scenario_b_html_capture_then_normal(self):
        """
        Scenario B: HTML capture followed by normal analysis.
        
        First call: include_html=True
        Second call: include_html=False
        
        Expected: Second caller does NOT receive raw HTML or HTML metadata.
        """
        url = "http://example.com/"
        
        mock_metadata = {"domain": "example.com", "age_days": 100}
        mock_ti_result = {"ti_hits": 0, "status": "available"}
        
        def mock_unwrap_side_effect(*args, **kwargs):
            """Return result based on capture_html parameter."""
            if kwargs.get("capture_html"):
                return MockUnwrapResult.with_html_success()
            else:
                return MockUnwrapResult.without_html()
        
        with patch("domain_module.domain_service.unwrap_url", side_effect=mock_unwrap_side_effect) as mock_unwrap, \
             patch("domain_module.domain_service.get_domain_metadata", return_value=mock_metadata), \
             patch("domain_module.domain_service.calculate_domain_risk", side_effect=lambda *a,**k: {"domain_score": 0.3, "domain_risk_level": "safe", "domain_signals": [], "metadata": mock_metadata}), \
             patch("domain_module.ti_integration.check_url_against_feeds", return_value=mock_ti_result):
            
            # First call: include_html=True
            result1 = analyze_domain(url, include_html=True)
            
            # Verify HTML fields present
            self.assertIn("html_content", result1)
            self.assertEqual(result1["html_capture_status"], "success")
            
            # Second call: include_html=False
            result2 = analyze_domain(url, include_html=False)
            
            # Verify HTML fields NOT present in result
            self.assertNotIn("html_content", result2)
            self.assertNotIn("html_capture_status", result2)
            
            # Verify unwrap_url NOT called again (metadata cached from first call)
            self.assertEqual(mock_unwrap.call_count, 1)
    
    def test_scenario_c_failed_html_capture_isolation(self):
        """
        Scenario C: Failed HTML capture does not contaminate normal cache.
        
        Simulate HTML capture failure (size exceeded).
        Verify failure result does not affect normal-analysis cache.
        """
        url = "http://example.com/"
        
        mock_metadata = {"domain": "example.com", "age_days": 100}
        mock_ti_result = {"ti_hits": 0, "status": "available"}
        
        def mock_unwrap_side_effect(*args, **kwargs):
            """Return result based on capture_html parameter."""
            if kwargs.get("capture_html"):
                return MockUnwrapResult.with_html_failure()
            else:
                return MockUnwrapResult.without_html()
        
        def mock_risk_side_effect(*args, **kwargs):
            """Return fresh dict each time to avoid mutation."""
            return {"domain_score": 0.3, "domain_risk_level": "safe", "domain_signals": [], "metadata": mock_metadata}
        
        with patch("domain_module.domain_service.unwrap_url", side_effect=mock_unwrap_side_effect) as mock_unwrap, \
             patch("domain_module.domain_service.get_domain_metadata", return_value=mock_metadata), \
             patch("domain_module.domain_service.calculate_domain_risk", side_effect=mock_risk_side_effect), \
             patch("domain_module.ti_integration.check_url_against_feeds", return_value=mock_ti_result):
            
            # First call: include_html=True with failure
            result1 = analyze_domain(url, include_html=True)
            
            # Verify failure status present
            self.assertEqual(result1["html_capture_status"], "size_exceeded")
            self.assertIsNone(result1["html_content"])
            self.assertIn("exceeds limit", result1["html_capture_error"])
            
            # Second call: include_html=False
            result2 = analyze_domain(url, include_html=False)
            
            # Verify normal result does NOT contain HTML failure metadata
            self.assertNotIn("html_capture_status", result2)
            self.assertNotIn("html_capture_error", result2)
            
            # Third call: include_html=True again
            # Verify failure is cached and returned without re-fetching
            result3 = analyze_domain(url, include_html=True)
            
            # Should be cached failure result
            self.assertEqual(result3["html_capture_status"], "size_exceeded")
            
            # Verify unwrap_url only called twice (not three times)
            # Third call should hit cache
            self.assertEqual(mock_unwrap.call_count, 2)
    
    def test_cache_hit_preserves_html_when_requested(self):
        """
        Verify cache hit returns HTML when include_html=True.
        """
        url = "http://example.com/"
        
        mock_metadata = {"domain": "example.com", "age_days": 100}
        mock_ti_result = {"ti_hits": 0, "status": "available"}
        
        with patch("domain_module.domain_service.unwrap_url") as mock_unwrap, \
             patch("domain_module.domain_service.get_domain_metadata", return_value=mock_metadata), \
             patch("domain_module.domain_service.calculate_domain_risk", side_effect=lambda *a,**k: {"domain_score": 0.3, "domain_risk_level": "safe", "domain_signals": [], "metadata": mock_metadata}), \
             patch("domain_module.ti_integration.check_url_against_feeds", return_value=mock_ti_result):
            
            # First call: include_html=True
            mock_unwrap.return_value = MockUnwrapResult.with_html_success()
            result1 = analyze_domain(url, include_html=True)
            
            self.assertIn("html_content", result1)
            self.assertEqual(mock_unwrap.call_count, 1)
            
            # Second call: include_html=True (cache hit, but HTML re-captured for Guardian)
            result2 = analyze_domain(url, include_html=True)
            
            # Verify HTML still present
            self.assertIn("html_content", result2)
            self.assertEqual(result2["html_content"], result1["html_content"])
            
            # Verify unwrap_url called again for destination validation + fresh HTML
            self.assertEqual(mock_unwrap.call_count, 2)
    
    def test_cache_hit_preserves_no_html_when_not_requested(self):
        """
        Verify cache hit returns no HTML when include_html=False.
        """
        url = "http://example.com/"
        
        mock_metadata = {"domain": "example.com", "age_days": 100}
        mock_ti_result = {"ti_hits": 0, "status": "available"}
        
        with patch("domain_module.domain_service.unwrap_url") as mock_unwrap, \
             patch("domain_module.domain_service.get_domain_metadata", return_value=mock_metadata), \
             patch("domain_module.domain_service.calculate_domain_risk", side_effect=lambda *a,**k: {"domain_score": 0.3, "domain_risk_level": "safe", "domain_signals": [], "metadata": mock_metadata}), \
             patch("domain_module.ti_integration.check_url_against_feeds", return_value=mock_ti_result):
            
            # First call: include_html=False
            mock_unwrap.return_value = MockUnwrapResult.without_html()
            result1 = analyze_domain(url, include_html=False)
            
            self.assertNotIn("html_content", result1)
            self.assertEqual(mock_unwrap.call_count, 1)
            
            # Second call: include_html=False (should hit cache)
            result2 = analyze_domain(url, include_html=False)
            
            # Verify still no HTML
            self.assertNotIn("html_content", result2)
            
            # Verify unwrap_url NOT called again (cache hit)
            self.assertEqual(mock_unwrap.call_count, 1)


if __name__ == "__main__":
    unittest.main()
