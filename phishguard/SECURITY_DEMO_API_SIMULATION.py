#!/usr/bin/env python3
"""
PhishGuard API Response Simulation
Demonstrates what analyze_domain() actually returns
"""

import sys
import os
import json
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'backend'))

def simulate_api_call():
    """Simulate what happens when analyze_domain is called with a URL that causes errors."""
    
    print("=" * 80)
    print("  PHISHGUARD API RESPONSE SIMULATION")
    print("=" * 80)
    print()
    
    # Mock the redirect_unwrapper to return errors with synthetic credentials
    mock_unwrap_result = {
        'original_url': 'http://test.example.com',
        'final_url': 'http://test.example.com',
        'redirect_chain': [],
        'num_redirects': 0,
        'loop_detected': False,
        'suspicious_redirects': False,
        'resolution_state': 'failed',
        'errors': [
            'request_error:ConnectionError: http://demo_user:DEMO_PASSWORD_123@internal.test/api',
            'request_timeout:GET http://api.test/data?token=DEMO_TOKEN_456 timed out'
        ],
        'blocked_reason': None
    }
    
    # Mock domain metadata and risk calculation
    mock_metadata = {
        'age_days': 100,
        'ssl_valid': True,
        'mx_records': [],
        'suspicious_tld': False
    }
    
    mock_risk_result = {
        'domain_score': 0.5,
        'domain_risk_level': 'suspicious',
        'domain_signals': [],
        'metadata': mock_metadata
    }
    
    mock_ti_result = {
        'ti_hits': 0,
        'ti_sources': []
    }
    
    # Import and patch
    from domain_module import domain_service
    
    with patch('domain_module.domain_service.unwrap_url', return_value=mock_unwrap_result), \
         patch('domain_module.domain_service.get_domain_metadata', return_value=mock_metadata), \
         patch('domain_module.domain_service.calculate_domain_risk', return_value=mock_risk_result), \
         patch('domain_module.ti_integration.check_url_against_feeds', return_value=mock_ti_result):
        
        # Call analyze_domain as the API endpoint would
        result = domain_service.analyze_domain('http://test.example.com')
    
    # Serialize as FastAPI would
    response_json = json.dumps(result, indent=2)
    
    print("API ENDPOINT: POST /api/analyze-domain/")
    print("REQUEST BODY: {\"url\": \"http://test.example.com\"}")
    print()
    print("RESPONSE (excerpt):")
    print("-" * 80)
    
    # Print relevant parts
    lines = response_json.split('\n')
    in_redirect_analysis = False
    in_errors = False
    printed_lines = 0
    
    for line in lines:
        if '"redirect_analysis"' in line:
            in_redirect_analysis = True
        
        if in_redirect_analysis:
            print(line)
            printed_lines += 1
            
            if '"errors"' in line:
                in_errors = True
            
            # Print errors section completely
            if in_errors:
                if ']' in line and 'errors' not in line:
                    in_errors = False
            
            # Stop after redirect_analysis section
            if printed_lines > 2 and '},' in line and not in_errors:
                break
    
    print("  ... (remaining fields)")
    print("-" * 80)
    print()
    
    # Check for leaked credentials
    leaked = []
    if 'DEMO_PASSWORD_123' in response_json:
        leaked.append('Password')
    if 'DEMO_TOKEN_456' in response_json:
        leaked.append('Token')
    
    if leaked:
        print(f"❌ VULNERABILITY: {len(leaked)} sensitive values found in API response")
        for item in leaked:
            print(f"   - {item} exposed")
        print()
        print("These values appear in: response['redirect_analysis']['errors']")
        return 1
    else:
        print("✅ No sensitive values found in response")
        return 0

if __name__ == '__main__':
    try:
        sys.exit(simulate_api_call())
    except Exception as e:
        print(f"❌ Simulation failed: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(2)
