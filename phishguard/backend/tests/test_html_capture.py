"""
Tests for HTML capture functionality in redirect_unwrapper.py

Verifies that capture_html parameter correctly captures HTML content
with all security controls intact.
"""
import socket
import unittest
from unittest.mock import patch, MagicMock
import requests
from domain_module.redirect_unwrapper import unwrap_url, validate_url_for_fetch, _MAX_HTML_BYTES


class MockResponse:
    """Mock HTTP response for testing."""
    
    def __init__(self, url, status_code=200, headers=None, body=b"", encoding="utf-8"):
        self.url = url
        self.status_code = status_code
        self.headers = headers or {}
        self.body = body
        self.encoding = encoding
        self.requested_bytes = 0
        self._closed = False
    
    def iter_content(self, chunk_size=1024):
        """Simulate streaming response."""
        for offset in range(0, len(self.body), chunk_size):
            chunk = self.body[offset:offset + chunk_size]
            self.requested_bytes += len(chunk)
            yield chunk
    
    def close(self):
        """Mark response as closed."""
        self._closed = True


class HTMLCaptureTests(unittest.TestCase):
    """Test HTML capture functionality."""
    
    def test_default_capture_disabled_preserves_old_behavior(self):
        """Default capture_html=False preserves existing behavior."""
        def fake_get(url, allow_redirects, timeout, stream):
            return MockResponse(url, status_code=200, body=b"<html><body>test</body></html>")
        
        with patch("requests.Session.get", side_effect=fake_get):
            result = unwrap_url("http://example.com/")
            
            # Verify old fields are present
            self.assertIn("original_url", result)
            self.assertIn("final_url", result)
            self.assertIn("redirect_chain", result)
            self.assertIn("num_redirects", result)
            self.assertIn("resolution_state", result)
            
            # Verify HTML fields are NOT present when capture_html=False
            self.assertNotIn("html_content", result)
            self.assertNotIn("html_size_bytes", result)
            self.assertNotIn("html_capture_status", result)
    
    def test_successful_html_capture(self):
        """HTML capture returns content when enabled."""
        html_content = b"<html><head><title>Test</title></head><body><h1>Hello World</h1></body></html>"
        
        def fake_get(url, allow_redirects, timeout, stream):
            return MockResponse(
                url, 
                status_code=200,
                headers={"Content-Type": "text/html; charset=utf-8"},
                body=html_content,
                encoding="utf-8"
            )
        
        with patch("requests.Session.get", side_effect=fake_get):
            result = unwrap_url("http://example.com/", capture_html=True)
            
            self.assertEqual(result["resolution_state"], "completed")
            self.assertEqual(result["html_capture_status"], "success")
            self.assertIsNotNone(result["html_content"])
            self.assertIn("Hello World", result["html_content"])
            self.assertEqual(result["html_size_bytes"], len(html_content))
            self.assertEqual(result["html_content_type"], "text/html; charset=utf-8")
            self.assertEqual(result["html_encoding"], "utf-8")
            self.assertIsNone(result["html_capture_error"])
    
    def test_xhtml_capture(self):
        """XHTML content type is accepted."""
        xhtml_content = b'<?xml version="1.0"?><html xmlns="http://www.w3.org/1999/xhtml"><body>XHTML</body></html>'
        
        def fake_get(url, allow_redirects, timeout, stream):
            return MockResponse(
                url,
                status_code=200,
                headers={"Content-Type": "application/xhtml+xml"},
                body=xhtml_content
            )
        
        with patch("requests.Session.get", side_effect=fake_get):
            result = unwrap_url("http://example.com/", capture_html=True)
            
            self.assertEqual(result["html_capture_status"], "success")
            self.assertIn("XHTML", result["html_content"])
    
    def test_content_type_with_charset_accepted(self):
        """Content-Type with charset parameter is accepted."""
        html_content = b"<html><body>With charset</body></html>"
        
        def fake_get(url, allow_redirects, timeout, stream):
            return MockResponse(
                url,
                status_code=200,
                headers={"Content-Type": "text/html; charset=utf-8"},
                body=html_content
            )
        
        with patch("requests.Session.get", side_effect=fake_get):
            result = unwrap_url("http://example.com/", capture_html=True)
            
            self.assertEqual(result["html_capture_status"], "success")
            self.assertIn("With charset", result["html_content"])
    
    def test_content_type_false_positive_mytext_html_rejected(self):
        """False positive 'mytext/html' is rejected by exact media type matching."""
        content = b"Not HTML"
        
        def fake_get(url, allow_redirects, timeout, stream):
            return MockResponse(
                url,
                status_code=200,
                headers={"Content-Type": "mytext/html"},
                body=content
            )
        
        with patch("requests.Session.get", side_effect=fake_get):
            result = unwrap_url("http://example.com/", capture_html=True)
            
            self.assertEqual(result["html_capture_status"], "invalid_content_type")
            self.assertIsNone(result["html_content"])
            self.assertIn("Content-Type is not HTML", result["html_capture_error"])
    
    def test_content_type_false_positive_text_htmlish_rejected(self):
        """False positive 'text/htmlish' is rejected."""
        content = b"Not HTML"
        
        def fake_get(url, allow_redirects, timeout, stream):
            return MockResponse(
                url,
                status_code=200,
                headers={"Content-Type": "text/htmlish"},
                body=content
            )
        
        with patch("requests.Session.get", side_effect=fake_get):
            result = unwrap_url("http://example.com/", capture_html=True)
            
            self.assertEqual(result["html_capture_status"], "invalid_content_type")
            self.assertIsNone(result["html_content"])
    
    def test_content_type_application_json_rejected(self):
        """application/json is properly rejected (already tested, but explicit)."""
        json_content = b'{"message": "This is JSON"}'
        
        def fake_get(url, allow_redirects, timeout, stream):
            return MockResponse(
                url,
                status_code=200,
                headers={"Content-Type": "application/json"},
                body=json_content
            )
        
        with patch("requests.Session.get", side_effect=fake_get):
            result = unwrap_url("http://example.com/", capture_html=True)
            
            self.assertEqual(result["html_capture_status"], "invalid_content_type")
            self.assertIsNone(result["html_content"])
    
    def test_non_html_content_rejection(self):
        """Non-HTML content types are rejected."""
        json_content = b'{"message": "This is JSON"}'
        
        def fake_get(url, allow_redirects, timeout, stream):
            return MockResponse(
                url,
                status_code=200,
                headers={"Content-Type": "application/json"},
                body=json_content
            )
        
        with patch("requests.Session.get", side_effect=fake_get):
            result = unwrap_url("http://example.com/", capture_html=True)
            
            self.assertEqual(result["html_capture_status"], "invalid_content_type")
            self.assertIsNone(result["html_content"])
            self.assertIn("Content-Type is not HTML", result["html_capture_error"])
    
    def test_missing_content_length(self):
        """HTML capture works without Content-Length header."""
        html_content = b"<html><body>No Content-Length header</body></html>"
        
        def fake_get(url, allow_redirects, timeout, stream):
            return MockResponse(
                url,
                status_code=200,
                headers={"Content-Type": "text/html"},  # No Content-Length
                body=html_content
            )
        
        with patch("requests.Session.get", side_effect=fake_get):
            result = unwrap_url("http://example.com/", capture_html=True)
            
            self.assertEqual(result["html_capture_status"], "success")
            self.assertIn("No Content-Length", result["html_content"])
            self.assertEqual(result["html_size_bytes"], len(html_content))
    
    def test_misleading_content_length(self):
        """Size limit enforced even if Content-Length lies."""
        html_content = b"<html><body>Actual content</body></html>"
        
        def fake_get(url, allow_redirects, timeout, stream):
            return MockResponse(
                url,
                status_code=200,
                headers={
                    "Content-Type": "text/html",
                    "Content-Length": "100",  # Lies - actual content is different size
                },
                body=html_content
            )
        
        with patch("requests.Session.get", side_effect=fake_get):
            result = unwrap_url("http://example.com/", capture_html=True)
            
            # Should succeed - we enforce limit during streaming, not from header
            self.assertEqual(result["html_capture_status"], "success")
            self.assertEqual(result["html_size_bytes"], len(html_content))
    
    def test_response_exceeding_5mb(self):
        """HTML exceeding 5 MB limit is rejected."""
        # Create content that exceeds 5 MB
        large_html = b"x" * (_MAX_HTML_BYTES + 1000)
        
        def fake_get(url, allow_redirects, timeout, stream):
            return MockResponse(
                url,
                status_code=200,
                headers={"Content-Type": "text/html"},
                body=large_html
            )
        
        with patch("requests.Session.get", side_effect=fake_get):
            result = unwrap_url("http://example.com/", capture_html=True)
            
            self.assertEqual(result["html_capture_status"], "size_exceeded")
            self.assertIsNone(result["html_content"])
            self.assertIn("exceeds limit", result["html_capture_error"])
            self.assertGreater(result["html_size_bytes"], _MAX_HTML_BYTES)
    
    def test_invalid_encoding(self):
        """Invalid encoding handled safely with replacement."""
        # Invalid UTF-8 sequence
        invalid_html = b"<html><body>\xff\xfe Invalid UTF-8</body></html>"
        
        def fake_get(url, allow_redirects, timeout, stream):
            return MockResponse(
                url,
                status_code=200,
                headers={"Content-Type": "text/html; charset=utf-8"},
                body=invalid_html,
                encoding="utf-8"
            )
        
        with patch("requests.Session.get", side_effect=fake_get):
            result = unwrap_url("http://example.com/", capture_html=True)
            
            # Should succeed with replacement characters
            self.assertEqual(result["html_capture_status"], "success")
            self.assertIsNotNone(result["html_content"])
            # Invalid bytes replaced with � (U+FFFD REPLACEMENT CHARACTER)
            self.assertIn("Invalid UTF-8", result["html_content"])
    
    def test_empty_response(self):
        """Empty HTML response handled correctly."""
        def fake_get(url, allow_redirects, timeout, stream):
            return MockResponse(
                url,
                status_code=200,
                headers={"Content-Type": "text/html"},
                body=b""
            )
        
        with patch("requests.Session.get", side_effect=fake_get):
            result = unwrap_url("http://example.com/", capture_html=True)
            
            self.assertEqual(result["html_capture_status"], "success")
            self.assertEqual(result["html_content"], "")
            self.assertEqual(result["html_size_bytes"], 0)
    
    def test_timeout_during_html_capture(self):
        """Timeout during HTML capture fails gracefully."""
        def fake_get(url, allow_redirects, timeout, stream):
            response = MockResponse(url, status_code=200, headers={"Content-Type": "text/html"})
            # Simulate timeout during iter_content
            response.iter_content = lambda chunk_size: (_ for _ in ()).throw(requests.Timeout("Timeout"))
            return response
        
        with patch("requests.Session.get", side_effect=fake_get):
            result = unwrap_url("http://example.com/", capture_html=True, timeout=1, total_timeout=2)
            
            # Resolution should fail
            self.assertEqual(result["resolution_state"], "failed")
    
    def test_redirect_destination_ssrf_rejection(self):
        """SSRF protection active during HTML capture."""
        def fake_get(url, allow_redirects, timeout, stream):
            if url == "http://example.com/":
                return MockResponse(
                    url,
                    status_code=301,
                    headers={"Location": "http://localhost/private"}
                )
            return MockResponse(url, status_code=200)
        
        # Mock DNS resolution to return localhost
        def fake_getaddrinfo(host, port, *args, **kwargs):
            if host == "localhost":
                return [(socket.AF_INET, socket.SOCK_STREAM, 0, '', ('127.0.0.1', port))]
            return [(socket.AF_INET, socket.SOCK_STREAM, 0, '', ('93.184.216.34', port))]
        
        with patch("requests.Session.get", side_effect=fake_get):
            with patch("socket.getaddrinfo", side_effect=fake_getaddrinfo):
                result = unwrap_url("http://example.com/", capture_html=True)
                
                self.assertEqual(result["resolution_state"], "blocked")
                self.assertIn("Unsafe destination", result["blocked_reason"])
                # HTML should not be captured from blocked destination
                self.assertEqual(result["html_capture_status"], "not_captured")
    
    def test_redirect_loop_no_html(self):
        """Redirect loop detected, no HTML captured."""
        def fake_get(url, allow_redirects, timeout, stream):
            if url == "http://a.example/":
                return MockResponse(url, status_code=301, headers={"Location": "http://b.example/"})
            elif url == "http://b.example/":
                return MockResponse(url, status_code=301, headers={"Location": "http://a.example/"})
            return MockResponse(url, status_code=200)
        
        with patch("requests.Session.get", side_effect=fake_get):
            result = unwrap_url("http://a.example/", capture_html=True)
            
            self.assertEqual(result["resolution_state"], "loop")
            self.assertTrue(result["loop_detected"])
            # HTML not captured because loop detected
            self.assertEqual(result["html_capture_status"], "not_captured")
    
    def test_redirect_limit_no_html(self):
        """Redirect limit reached, no HTML captured."""
        def fake_get(url, allow_redirects, timeout, stream):
            # Create infinite redirect chain
            num = int(url.split("/")[-1]) if url.split("/")[-1].isdigit() else 0
            next_num = num + 1
            return MockResponse(
                url,
                status_code=301,
                headers={"Location": f"http://example.com/{next_num}"}
            )
        
        with patch("requests.Session.get", side_effect=fake_get):
            result = unwrap_url("http://example.com/0", capture_html=True, max_redirects=3)
            
            self.assertEqual(result["resolution_state"], "limit_exceeded")
            # HTML not captured because limit reached
            self.assertEqual(result["html_capture_status"], "not_captured")
    
    def test_response_closure_on_success(self):
        """Response closed after successful HTML capture."""
        mock_response = MockResponse(
            "http://example.com/",
            status_code=200,
            headers={"Content-Type": "text/html"},
            body=b"<html><body>Test</body></html>"
        )
        
        def fake_get(url, allow_redirects, timeout, stream):
            return mock_response
        
        with patch("requests.Session.get", side_effect=fake_get):
            result = unwrap_url("http://example.com/", capture_html=True)
            
            self.assertEqual(result["html_capture_status"], "success")
            # Response should be closed
            self.assertTrue(mock_response._closed)
    
    def test_response_closure_on_failure(self):
        """Response closed even when HTML capture fails."""
        mock_response = MockResponse(
            "http://example.com/",
            status_code=200,
            headers={"Content-Type": "application/json"},  # Wrong content type
            body=b'{"data": "test"}'
        )
        
        def fake_get(url, allow_redirects, timeout, stream):
            return mock_response
        
        with patch("requests.Session.get", side_effect=fake_get):
            result = unwrap_url("http://example.com/", capture_html=True)
            
            self.assertEqual(result["html_capture_status"], "invalid_content_type")
            # Response should still be closed
            self.assertTrue(mock_response._closed)
    
    def test_html_capture_with_redirects(self):
        """HTML captured from final destination after redirects."""
        final_html = b"<html><body>Final destination</body></html>"
        
        def fake_get(url, allow_redirects, timeout, stream):
            if url == "http://short.url/":
                return MockResponse(url, status_code=301, headers={"Location": "http://final.url/"})
            elif url == "http://final.url/":
                return MockResponse(
                    url,
                    status_code=200,
                    headers={"Content-Type": "text/html"},
                    body=final_html
                )
            return MockResponse(url, status_code=200)
        
        with patch("requests.Session.get", side_effect=fake_get):
            result = unwrap_url("http://short.url/", capture_html=True)
            
            self.assertEqual(result["resolution_state"], "completed")
            self.assertEqual(result["final_url"], "http://final.url/")
            self.assertEqual(result["html_capture_status"], "success")
            self.assertIn("Final destination", result["html_content"])
            self.assertEqual(result["num_redirects"], 1)
    
    def test_meta_refresh_followed_then_html_captured(self):
        """Meta-refresh redirect followed, HTML captured from final page."""
        intermediate_html = b'<html><head><meta http-equiv="refresh" content="0;url=http://final.url/"></head></html>'
        final_html = b"<html><body>Final destination page</body></html>"
        
        def fake_get(url, allow_redirects, timeout, stream):
            if url == "http://start.url/":
                return MockResponse(
                    url,
                    status_code=200,
                    headers={"Content-Type": "text/html"},
                    body=intermediate_html
                )
            elif url == "http://final.url/":
                return MockResponse(
                    url,
                    status_code=200,
                    headers={"Content-Type": "text/html"},
                    body=final_html
                )
            return MockResponse(url, status_code=200)
        
        with patch("requests.Session.get", side_effect=fake_get):
            result = unwrap_url("http://start.url/", capture_html=True)
            
            self.assertEqual(result["resolution_state"], "completed")
            self.assertEqual(result["final_url"], "http://final.url/")
            self.assertEqual(result["html_capture_status"], "success")
            # HTML should be from final destination, not intermediate
            self.assertIn("Final destination page", result["html_content"])
            # Should NOT contain the meta refresh tag from intermediate page
            self.assertNotIn('http-equiv="refresh"', result["html_content"])


if __name__ == "__main__":
    unittest.main()
