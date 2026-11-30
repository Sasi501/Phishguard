"""
Task 4.4.1.4.13: Independent audit - redirect_chain credential leakage verification.

CRITICAL FINDING: redirect_chain contains full URLs with embedded credentials.
"""

import json
from domain_module.domain_service import _build_redirect_analysis


def test_redirect_chain_contains_credentials():
    """
    CRITICAL: Verify that redirect_chain contains URLs with credentials.
    
    The redirect_analysis["redirect_chain"] field contains a list of dicts,
    each with a "url" key that stores the FULL URL including any embedded
    credentials in the URL structure.
    
    This is SEPARATE from the errors field that was fixed in Task 4.4.1.4.12.
    """
    # Simulate redirect through URLs with credentials
    unwrap_result = {
        'original_url': 'http://admin:password123@evil.com/login',
        'final_url': 'http://api.evil.com/dashboard?token=SECRET_TOKEN_456',
        'redirect_chain': [
            {'url': 'http://admin:password123@evil.com/login', 'status_code': 302},
            {'url': 'http://evil.com/redirect?api_key=DEMO_API_KEY_789', 'status_code': 302},
            {'url': 'http://api.evil.com/dashboard?token=SECRET_TOKEN_456', 'status_code': 200},
        ],
        'num_redirects': 2,
        'loop_detected': False,
        'suspicious_redirects': True,
        'resolution_state': 'completed',
        'errors': [],
        'blocked_reason': None,
    }
    
    # Build redirect_analysis as domain_service does
    redirect_analysis = _build_redirect_analysis('http://admin:password123@evil.com/login', unwrap_result)
    
    # Serialize to JSON (simulating API response)
    response_json = json.dumps(redirect_analysis)
    
    print("\n" + "=" * 80)
    print("REDIRECT_ANALYSIS STRUCTURE")
    print("=" * 80)
    print(f"redirect_analysis keys: {list(redirect_analysis.keys())}")
    print(f"\nredirect_chain: {redirect_analysis['redirect_chain']}")
    print(f"\nFull JSON response:")
    print(response_json)
    print("=" * 80)
    
    # Check for credential leakage in redirect_chain
    leaked = []
    
    if 'password123' in response_json:
        leaked.append('HTTP basic auth password in redirect_chain')
    if 'SECRET_TOKEN_456' in response_json:
        leaked.append('API token in query parameter')
    if 'DEMO_API_KEY_789' in response_json:
        leaked.append('API key in query parameter')
    
    if leaked:
        print("\n❌ CRITICAL SECURITY VULNERABILITY:")
        print(f"   {len(leaked)} credentials found in redirect_chain:")
        for item in leaked:
            print(f"   - {item}")
        print()
        print("   The redirect_chain field contains FULL URLs with credentials.")
        print("   This is INDEPENDENT of the errors field fixed in Task 4.4.1.4.12.")
        print()
        print("   Leakage paths:")
        print("   - redirect_analysis['redirect_chain'] (list of dicts with 'url' key)")
        print("   - Extracted to response['redirect_chain'] (list of URL strings)")
        print("   - Both included in final API response")
        print("=" * 80)
        
        assert False, f"CRITICAL: {len(leaked)} credentials exposed in redirect_chain"
    else:
        print("✅ PASS: No credentials found in redirect_chain")
        print("=" * 80)


def test_redirect_chain_in_full_response():
    """
    Test that credentials in redirect_chain appear in the full domain_service response.
    """
    from unittest.mock import patch
    
    # Unwrap result with credentials in URLs
    unwrap_with_creds = {
        'original_url': 'http://user:pass@evil.com',
        'final_url': 'http://evil.com/dashboard?token=SECRET',
        'redirect_chain': [
            {'url': 'http://user:pass@evil.com', 'status_code': 302},
            {'url': 'http://evil.com/dashboard?token=SECRET', 'status_code': 200},
        ],
        'num_redirects': 1,
        'loop_detected': False,
        'suspicious_redirects': False,
        'resolution_state': 'completed',
        'errors': [],
        'blocked_reason': None,
    }
    
    mock_metadata = {
        'domain': 'evil.com',
        'age_days': 100,
        'ssl_valid': True,
    }
    
    mock_risk = {
        'domain_score': 0.8,
        'domain_risk_level': 'phishing',
        'domain_signals': [],
    }
    
    with patch('domain_module.domain_service.unwrap_url', return_value=unwrap_with_creds), \
         patch('domain_module.domain_service.is_likely_shortener', return_value=False), \
         patch('domain_module.domain_service.get_domain_metadata', return_value=mock_metadata), \
         patch('domain_module.domain_service.calculate_domain_risk', return_value=mock_risk), \
         patch('domain_module.ti_integration.check_url_against_feeds', return_value={'ti_hits': 0}):
        
        from domain_module.domain_service import analyze_domain
        
        result = analyze_domain('http://user:pass@evil.com')
        
        # Serialize complete response
        response_json = json.dumps(result)
        
        print("\n" + "=" * 80)
        print("FULL DOMAIN ANALYSIS RESPONSE")
        print("=" * 80)
        print(f"Response keys: {list(result.keys())}")
        if 'redirect_chain' in result:
            print(f"\nredirect_chain field: {result['redirect_chain']}")
        if 'redirect_analysis' in result and 'redirect_chain' in result['redirect_analysis']:
            print(f"\nredirect_analysis.redirect_chain: {result['redirect_analysis']['redirect_chain']}")
        print("=" * 80)
        
        # Check for credentials
        leaked = []
        if 'pass' in response_json:
            leaked.append('Password "pass" in full response')
        if 'SECRET' in response_json:
            leaked.append('Token "SECRET" in full response')
        
        if leaked:
            print(f"\n❌ VULNERABILITY CONFIRMED IN FULL RESPONSE:")
            for item in leaked:
                print(f"   - {item}")
            print()
            print("   Both redirect_chain fields contain credentials:")
            print("   1. response['redirect_chain'] - extracted URL list")
            print("   2. response['redirect_analysis']['redirect_chain'] - full chain dicts")
            print("=" * 80)
            assert False, f"CRITICAL: Credentials in full domain analysis response"
        else:
            print("✅ PASS: No credentials in full response")
            print("=" * 80)


if __name__ == '__main__':
    print("=" * 80)
    print("Task 4.4.1.4.13: Redirect Chain Credential Leakage Audit")
    print("=" * 80)
    print()
    
    test_redirect_chain_contains_credentials()
    print()
    test_redirect_chain_in_full_response()
