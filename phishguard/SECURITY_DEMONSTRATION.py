#!/usr/bin/env python3
"""
PhishGuard Security Vulnerability Demonstration
Task 4.4.1.4.9 Finding - Credential Leakage via redirect_analysis.errors

This demonstration shows how sensitive information can leak through the
redirect_analysis.errors field despite the safe warning code implementation.

SYNTHETIC TEST DATA ONLY - NO REAL CREDENTIALS
"""

import sys
import os
import json

# Add backend to path for imports
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'backend'))

from domain_module.domain_service import _build_redirect_analysis, _extract_safe_error_codes


def print_header(title):
    """Print a formatted section header."""
    print("\n" + "=" * 80)
    print(f"  {title}")
    print("=" * 80 + "\n")


def print_check(passed, message):
    """Print a check result."""
    symbol = "✅" if passed else "❌"
    status = "PASS" if passed else "FAIL"
    print(f"{symbol} {status}: {message}")


def demonstrate_vulnerability():
    """
    Demonstrate the security vulnerability using synthetic test data.
    
    This simulates what happens when redirect_unwrapper encounters an
    exception containing sensitive information.
    """
    
    print_header("PHISHGUARD SECURITY VULNERABILITY DEMONSTRATION")
    
    print("Task: 4.4.1.4.9 - Independent Security Audit")
    print("Finding: Credential leakage via redirect_analysis.errors field")
    print("Date: 2024-11-23")
    print("\nDemonstration Mode: SYNTHETIC TEST DATA ONLY")
    
    # =========================================================================
    # STEP 1: Simulate redirect_unwrapper output with synthetic sensitive data
    # =========================================================================
    
    print_header("1. SYNTHETIC TEST SCENARIO")
    
    print("Simulating redirect_unwrapper encountering exceptions with sensitive data:")
    print()
    
    # Synthetic test data - NOT real credentials
    test_scenarios = [
        {
            'type': 'HTTP Basic Auth',
            'value': 'DEMO_PASSWORD_123',
            'error': 'request_error:ConnectionError: http://demo_user:DEMO_PASSWORD_123@test.internal/api'
        },
        {
            'type': 'Token Query Parameter',
            'value': 'DEMO_TOKEN_456',
            'error': 'request_timeout:GET http://api.example.com/data?token=DEMO_TOKEN_456 timed out'
        },
        {
            'type': 'API Key Query Parameter',
            'value': 'DEMO_API_KEY_789',
            'error': 'unsafe_url:Blocked http://phish.com/steal?api_key=DEMO_API_KEY_789'
        },
        {
            'type': 'Unix Sensitive Path',
            'value': '/etc/phishguard/secrets/demo_credentials.json',
            'error': 'unwrap_error:FileNotFoundError: /etc/phishguard/secrets/demo_credentials.json not found'
        },
        {
            'type': 'Windows Sensitive Path',
            'value': r'C:\DemoSecrets\api_tokens.txt',
            'error': r'browser_error:PermissionError: C:\DemoSecrets\api_tokens.txt permission denied'
        }
    ]
    
    for i, scenario in enumerate(test_scenarios, 1):
        print(f"{i}. {scenario['type']}")
        print(f"   Synthetic Value: {scenario['value']}")
        print(f"   Exception Error: {scenario['error']}")
        print()
    
    # =========================================================================
    # STEP 2: Build redirect_analysis as domain_service does
    # =========================================================================
    
    print_header("2. REDIRECT_ANALYSIS CONSTRUCTION")
    
    unwrap_result = {
        'original_url': 'http://test-demo.example.com',
        'final_url': 'http://test-demo.example.com',
        'redirect_chain': [],
        'num_redirects': 0,
        'loop_detected': False,
        'suspicious_redirects': False,
        'resolution_state': 'failed',
        'errors': [scenario['error'] for scenario in test_scenarios],
        'blocked_reason': None
    }
    
    print("Building redirect_analysis using _build_redirect_analysis()...")
    redirect_analysis = _build_redirect_analysis('http://test-demo.example.com', unwrap_result)
    
    print(f"✓ redirect_analysis created")
    print(f"  - Contains {len(redirect_analysis['errors'])} error messages")
    print()
    
    # =========================================================================
    # STEP 3: Extract safe warning codes
    # =========================================================================
    
    print_header("3. SAFE WARNINGS FIELD (Using _extract_safe_error_codes)")
    
    safe_warnings = _extract_safe_error_codes(redirect_analysis['errors'])
    
    print("Safe warning codes extracted:")
    print(f"  warnings = {safe_warnings}")
    print()
    
    # Check if any sensitive values leaked into warnings
    warnings_str = json.dumps(safe_warnings)
    warnings_leaked = []
    
    for scenario in test_scenarios:
        if scenario['value'] in warnings_str:
            warnings_leaked.append(scenario['type'])
    
    if warnings_leaked:
        print_check(False, f"Sensitive data found in warnings: {warnings_leaked}")
    else:
        print_check(True, "No sensitive data in warnings field")
        print("    The safe warning architecture works correctly!")
    
    # =========================================================================
    # STEP 4: Check redirect_analysis.errors field
    # =========================================================================
    
    print_header("4. REDIRECT_ANALYSIS.ERRORS FIELD (In API Response)")
    
    print("This field is included in API responses at multiple locations:")
    print("  - domain_service.py:210 (restricted results)")
    print("  - domain_service.py:275 (available results)")  
    print("  - domain_service.py:445 (allowlist results)")
    print()
    
    print("redirect_analysis['errors'] contents:")
    for i, error in enumerate(redirect_analysis['errors'], 1):
        print(f"  {i}. {error}")
    print()
    
    # =========================================================================
    # STEP 5: Simulate complete API response
    # =========================================================================
    
    print_header("5. SIMULATED API RESPONSE")
    
    # Simulate the complete response structure as domain_service returns it
    api_response = {
        'status': 'available',
        'domain_score': 0.5,
        'domain_risk_level': 'suspicious',
        'domain_signals': [],
        'metadata': {},
        'ti_status': {},
        'ti_details': {},
        'redirect_chain': [],
        'original_url': 'http://test-demo.example.com',
        'final_url': 'http://test-demo.example.com',
        'redirect_analysis': redirect_analysis,  # <-- INCLUDES RAW ERRORS
        'warnings': safe_warnings                 # <-- SAFE CODES ONLY
    }
    
    # Serialize to JSON as FastAPI would
    response_json = json.dumps(api_response, indent=2)
    
    print("Complete API response structure:")
    print("```json")
    # Print first 50 lines to keep output manageable
    lines = response_json.split('\n')
    for line in lines[:50]:
        print(line)
    if len(lines) > 50:
        print(f"... ({len(lines) - 50} more lines)")
    print("```")
    print()
    
    # =========================================================================
    # STEP 6: Check for sensitive value leakage
    # =========================================================================
    
    print_header("6. SENSITIVE VALUE LEAKAGE CHECK")
    
    print("Searching serialized API response for synthetic sensitive values...")
    print()
    
    leaked_values = []
    for scenario in test_scenarios:
        if scenario['value'] in response_json:
            leaked_values.append({
                'type': scenario['type'],
                'value': scenario['value']
            })
    
    if leaked_values:
        print_check(False, f"{len(leaked_values)}/{len(test_scenarios)} sensitive values EXPOSED")
        print()
        print("LEAKED VALUES:")
        for item in leaked_values:
            print(f"  ❌ {item['type']}: {item['value']}")
        print()
        print("LOCATION: redirect_analysis.errors field in API response")
    else:
        print_check(True, "No sensitive values found in API response")
    
    # =========================================================================
    # STEP 7: Final verdict
    # =========================================================================
    
    print_header("7. FINAL SECURITY RESULT")
    
    if leaked_values:
        print("🔴 VULNERABILITY CONFIRMED")
        print()
        print("FINDINGS:")
        print("  ✅ warnings field: Correctly sanitized (safe codes only)")
        print("  ❌ redirect_analysis.errors: Contains raw exception messages")
        print()
        print("IMPACT:")
        print("  - Credentials in URLs are exposed to API consumers")
        print("  - API keys and tokens in query parameters are exposed")
        print("  - Internal file paths are exposed")
        print()
        print("EXPLANATION:")
        print("  The safe warning architecture (_extract_safe_error_codes) successfully")
        print("  sanitizes the 'warnings' field. However, the 'redirect_analysis.errors'")
        print("  field also contains the same raw exception messages and is included")
        print("  in the API response.")
        print()
        print("  Sanitizing ONE field does not guarantee the COMPLETE response is safe.")
        print()
        print("REMEDIATION REQUIRED:")
        print("  1. Remove redirect_analysis.errors from API responses, OR")
        print("  2. Apply _extract_safe_error_codes() to redirect_analysis.errors, OR")
        print("  3. Exclude redirect_analysis entirely from API responses")
    else:
        print("✅ NO VULNERABILITY DETECTED")
        print()
        print("All sensitive values are properly sanitized in the API response.")
    
    print()
    print("=" * 80)
    
    return len(leaked_values) > 0


if __name__ == '__main__':
    try:
        vulnerability_found = demonstrate_vulnerability()
        sys.exit(1 if vulnerability_found else 0)
    except Exception as e:
        print(f"\n❌ DEMONSTRATION FAILED: {e}", file=sys.stderr)
        import traceback
        traceback.print_exc()
        sys.exit(2)
