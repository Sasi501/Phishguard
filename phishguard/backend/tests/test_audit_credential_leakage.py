"""
Task 4.4.1.4.9: Independent security audit - credential leakage verification.

This test proves that redirect_analysis["errors"] containing raw exception
messages with credentials IS INCLUDED in API responses, bypassing the safe
error code extraction.
"""

from domain_module.domain_service import _build_redirect_analysis


def test_redirect_analysis_contains_raw_credentials():
    """
    CRITICAL TEST: Verify that redirect_analysis["errors"] contains raw
    exception messages with credentials, paths, and sensitive data.
    
    This field is included in API responses at multiple locations:
    - domain_service.py line 210 (restricted result)
    - domain_service.py line 275 (available result)
    - domain_service.py line 445 (allowlist result)
    """
    # Simulate redirect_unwrapper output with credentials in errors
    unwrap_result = {
        'original_url': 'http://example.com',
        'final_url': 'http://example.com',
        'redirect_chain': [],
        'num_redirects': 0,
        'loop_detected': False,
        'suspicious_redirects': False,
        'resolution_state': 'failed',
        'errors': [
            'request_error:ConnectionError: http://admin:password123@internal.service/api',
            'request_timeout:GET http://api.com/data?token=sk_live_SECRET_KEY timed out',
            'unsafe_url:Blocked http://phish.com?api_key=AIza_SUPER_SECRET',
            'unwrap_error:FileNotFoundError: /etc/phishguard/secrets/credentials.json',
            'browser_error:PermissionError: C:\\Users\\Admin\\.secrets\\api_tokens.txt',
        ],
        'blocked_reason': None
    }
    
    # Build redirect_analysis as domain_service does
    redirect_analysis = _build_redirect_analysis('http://example.com', unwrap_result)
    
    # Verify raw errors are present
    assert 'errors' in redirect_analysis
    errors = redirect_analysis['errors']
    
    print("\n" + "=" * 80)
    print("REDIRECT_ANALYSIS CONTENTS (included in API response)")
    print("=" * 80)
    print(f"redirect_analysis['errors'] = {errors}")
    print()
    
    # Check for credential leakage
    leaked = []
    
    for error in errors:
        if 'password123' in error:
            leaked.append('HTTP basic auth password')
        if 'sk_live_SECRET_KEY' in error:
            leaked.append('API token in query parameter')
        if 'AIza_SUPER_SECRET' in error:
            leaked.append('API key in query parameter')
        if '/etc/phishguard/secrets/credentials.json' in error:
            leaked.append('Unix sensitive file path')
        if 'C:\\Users\\Admin\\.secrets\\api_tokens.txt' in error:
            leaked.append('Windows sensitive file path')
    
    # ASSERT FAILURE TO DOCUMENT THE VULNERABILITY
    if leaked:
        print("❌ SECURITY VULNERABILITY CONFIRMED:")
        print(f"   {len(leaked)} sensitive values found in redirect_analysis['errors']:")
        for item in leaked:
            print(f"   - {item}")
        print()
        print("   This field is serialized into API responses at:")
        print("   - domain_service.py:210 (restricted results)")
        print("   - domain_service.py:275 (available results)")
        print("   - domain_service.py:445 (allowlist results)")
        print()
        print("   The 'warnings' field extracts safe codes, but 'redirect_analysis'")
        print("   containing raw 'errors' is ALSO included in the response.")
        print("=" * 80)
        
        assert False, f"CRITICAL: {len(leaked)} sensitive values exposed in redirect_analysis['errors']"
    else:
        print("✅ PASS: No sensitive data found")
        print("=" * 80)


if __name__ == '__main__':
    test_redirect_analysis_contains_raw_credentials()
