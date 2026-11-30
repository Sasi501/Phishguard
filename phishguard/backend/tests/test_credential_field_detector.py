"""
Tests for Credential Field Detection Engine

Tests field purpose detection, sensitivity classification, and security guarantees.
"""

import pytest
from credential_module.field_detector import (
    detect_field_purpose,
    analyze_form_fields,
    analyze_all_forms,
    CATEGORY_PASSWORD,
    CATEGORY_USERNAME,
    CATEGORY_EMAIL,
    CATEGORY_OTP,
    CATEGORY_PHONE,
    CATEGORY_RECOVERY,
    CATEGORY_HIDDEN_CREDENTIAL,
    CATEGORY_UNKNOWN,
    SENSITIVITY_HIGH,
    SENSITIVITY_MEDIUM,
    SENSITIVITY_LOW,
    CONFIDENCE_VERY_HIGH,
    CONFIDENCE_HIGH,
    CONFIDENCE_MEDIUM,
    CONFIDENCE_LOW
)
from credential_module.html_parser import extract_forms


class TestPasswordDetection:
    """Test password field detection."""
    
    def test_explicit_password_type(self):
        """Detect password field by type='password'."""
        field = {
            'type': 'password',
            'name': 'pwd',
            'id': 'password_field',
            'autocomplete': None,
            'required': True,
            'is_hidden': False
        }
        
        result = detect_field_purpose(field)
        
        assert result['category'] == CATEGORY_PASSWORD
        assert result['sensitivity'] == SENSITIVITY_HIGH
        assert result['confidence'] == CONFIDENCE_VERY_HIGH
        assert 'type="password"' in result['evidence']
        assert result['is_required'] is True
        assert result['is_hidden'] is False
    
    def test_password_by_name_pattern(self):
        """Detect password field by name pattern."""
        field = {
            'type': 'text',
            'name': 'user_password',
            'id': None,
            'autocomplete': None,
            'required': False,
            'is_hidden': False
        }
        
        result = detect_field_purpose(field)
        
        assert result['category'] == CATEGORY_PASSWORD
        assert result['sensitivity'] == SENSITIVITY_HIGH
        assert result['confidence'] == CONFIDENCE_HIGH
        assert any('password' in ev.lower() for ev in result['evidence'])
    
    def test_password_by_id_pattern(self):
        """Detect password field by id pattern."""
        field = {
            'type': 'text',
            'name': 'field123',
            'id': 'input_passwd',
            'autocomplete': None,
            'required': False,
            'is_hidden': False
        }
        
        result = detect_field_purpose(field)
        
        assert result['category'] == CATEGORY_PASSWORD
        assert result['sensitivity'] == SENSITIVITY_HIGH
    
    def test_password_by_autocomplete(self):
        """Detect password field by autocomplete attribute."""
        field = {
            'type': 'text',
            'name': 'credential',
            'id': None,
            'autocomplete': 'current-password',
            'required': True,
            'is_hidden': False
        }
        
        result = detect_field_purpose(field)
        
        assert result['category'] == CATEGORY_PASSWORD
        assert result['sensitivity'] == SENSITIVITY_HIGH
        assert result['confidence'] == CONFIDENCE_VERY_HIGH
        assert 'autocomplete' in result['evidence'][0].lower()
    
    def test_hidden_password_field(self):
        """Detect hidden password field."""
        field = {
            'type': 'password',
            'name': 'pwd',
            'id': None,
            'autocomplete': None,
            'required': False,
            'is_hidden': True
        }
        
        result = detect_field_purpose(field)
        
        assert result['category'] == CATEGORY_PASSWORD
        assert result['is_hidden'] is True
        assert any('hidden' in ev.lower() for ev in result['evidence'])


class TestUsernameDetection:
    """Test username field detection."""
    
    def test_username_by_name(self):
        """Detect username field by name attribute."""
        field = {
            'type': 'text',
            'name': 'username',
            'id': None,
            'autocomplete': None,
            'required': True,
            'is_hidden': False
        }
        
        result = detect_field_purpose(field)
        
        assert result['category'] == CATEGORY_USERNAME
        assert result['sensitivity'] == SENSITIVITY_MEDIUM
        assert result['confidence'] == CONFIDENCE_HIGH
        assert 'username' in result['evidence'][0].lower()
    
    def test_username_variations(self):
        """Detect username field variations."""
        variations = ['user', 'login', 'user_id', 'userid', 'loginid', 'account']
        
        for name in variations:
            field = {
                'type': 'text',
                'name': name,
                'id': None,
                'autocomplete': None,
                'required': False,
                'is_hidden': False
            }
            
            result = detect_field_purpose(field)
            
            assert result['category'] == CATEGORY_USERNAME, f"Failed for name='{name}'"
            assert result['sensitivity'] == SENSITIVITY_MEDIUM
    
    def test_username_by_autocomplete(self):
        """Detect username by autocomplete attribute."""
        field = {
            'type': 'text',
            'name': 'field1',
            'id': None,
            'autocomplete': 'username',
            'required': False,
            'is_hidden': False
        }
        
        result = detect_field_purpose(field)
        
        assert result['category'] == CATEGORY_USERNAME
        assert result['confidence'] == CONFIDENCE_HIGH


class TestEmailDetection:
    """Test email field detection."""
    
    def test_email_by_type(self):
        """Detect email field by type='email'."""
        field = {
            'type': 'email',
            'name': 'contact',
            'id': None,
            'autocomplete': None,
            'required': True,
            'is_hidden': False
        }
        
        result = detect_field_purpose(field)
        
        assert result['category'] == CATEGORY_EMAIL
        assert result['sensitivity'] == SENSITIVITY_MEDIUM
        assert result['confidence'] == CONFIDENCE_VERY_HIGH
        assert 'type="email"' in result['evidence']
    
    def test_email_by_name_pattern(self):
        """Detect email field by name pattern."""
        variations = ['email', 'e-mail', 'e_mail', 'emailaddress', 'user_email']
        
        for name in variations:
            field = {
                'type': 'text',
                'name': name,
                'id': None,
                'autocomplete': None,
                'required': False,
                'is_hidden': False
            }
            
            result = detect_field_purpose(field)
            
            assert result['category'] == CATEGORY_EMAIL, f"Failed for name='{name}'"
    
    def test_email_by_autocomplete(self):
        """Detect email by autocomplete attribute."""
        field = {
            'type': 'text',
            'name': 'field2',
            'id': None,
            'autocomplete': 'email',
            'required': False,
            'is_hidden': False
        }
        
        result = detect_field_purpose(field)
        
        assert result['category'] == CATEGORY_EMAIL


class TestOTPDetection:
    """Test OTP and verification code detection."""
    
    def test_otp_by_name(self):
        """Detect OTP field by name."""
        variations = ['otp', 'verification_code', 'verifycode', 'auth_code']
        
        for name in variations:
            field = {
                'type': 'text',
                'name': name,
                'id': None,
                'autocomplete': None,
                'required': False,
                'is_hidden': False
            }
            
            result = detect_field_purpose(field)
            
            assert result['category'] == CATEGORY_OTP, f"Failed for name='{name}'"
            assert result['sensitivity'] == SENSITIVITY_HIGH
    
    def test_two_factor_code(self):
        """Detect 2FA code field."""
        field = {
            'type': 'text',
            'name': 'two_factor_code',
            'id': '2fa_input',
            'autocomplete': None,
            'required': True,
            'is_hidden': False
        }
        
        result = detect_field_purpose(field)
        
        assert result['category'] == CATEGORY_OTP
        assert result['sensitivity'] == SENSITIVITY_HIGH
    
    def test_otp_by_autocomplete(self):
        """Detect OTP by autocomplete attribute."""
        field = {
            'type': 'text',
            'name': 'code',
            'id': None,
            'autocomplete': 'one-time-code',
            'required': False,
            'is_hidden': False
        }
        
        result = detect_field_purpose(field)
        
        assert result['category'] == CATEGORY_OTP


class TestPhoneDetection:
    """Test phone number field detection."""
    
    def test_phone_by_type(self):
        """Detect phone field by type='tel'."""
        field = {
            'type': 'tel',
            'name': 'contact',
            'id': None,
            'autocomplete': None,
            'required': False,
            'is_hidden': False
        }
        
        result = detect_field_purpose(field)
        
        assert result['category'] == CATEGORY_PHONE
        assert result['sensitivity'] == SENSITIVITY_MEDIUM
        assert result['confidence'] == CONFIDENCE_HIGH
    
    def test_phone_by_name_pattern(self):
        """Detect phone field by name pattern."""
        variations = ['phone', 'telephone', 'mobile', 'cell', 'phone_number']
        
        for name in variations:
            field = {
                'type': 'text',
                'name': name,
                'id': None,
                'autocomplete': None,
                'required': False,
                'is_hidden': False
            }
            
            result = detect_field_purpose(field)
            
            assert result['category'] == CATEGORY_PHONE, f"Failed for name='{name}'"


class TestRecoveryDetection:
    """Test recovery field detection."""
    
    def test_recovery_email(self):
        """Detect recovery email field."""
        field = {
            'type': 'email',
            'name': 'recovery_email',
            'id': None,
            'autocomplete': None,
            'required': False,
            'is_hidden': False
        }
        
        result = detect_field_purpose(field)
        
        # Should match recovery pattern before general email pattern
        assert result['category'] == CATEGORY_RECOVERY
        assert result['sensitivity'] == SENSITIVITY_MEDIUM
    
    def test_backup_phone(self):
        """Detect backup phone field."""
        field = {
            'type': 'tel',
            'name': 'backup_phone',
            'id': None,
            'autocomplete': None,
            'required': False,
            'is_hidden': False
        }
        
        result = detect_field_purpose(field)
        
        # Should match recovery pattern before general phone pattern
        assert result['category'] == CATEGORY_RECOVERY


class TestHiddenCredentialDetection:
    """Test hidden credential indicator detection."""
    
    def test_hidden_csrf_token(self):
        """Detect hidden CSRF token (not credential)."""
        field = {
            'type': 'hidden',
            'name': 'csrf_token',
            'id': None,
            'autocomplete': None,
            'required': False,
            'is_hidden': True
        }
        
        result = detect_field_purpose(field)
        
        assert result['category'] == CATEGORY_HIDDEN_CREDENTIAL
        assert result['sensitivity'] == SENSITIVITY_MEDIUM
        assert 'hidden field' in result['evidence'][0].lower()
    
    def test_hidden_auth_token(self):
        """Detect hidden authentication token."""
        field = {
            'type': 'hidden',
            'name': 'auth_token',
            'id': None,
            'autocomplete': None,
            'required': False,
            'is_hidden': True
        }
        
        result = detect_field_purpose(field)
        
        assert result['category'] == CATEGORY_HIDDEN_CREDENTIAL
    
    def test_ordinary_hidden_field_not_malicious(self):
        """Ordinary hidden field should NOT be automatically classified as malicious."""
        field = {
            'type': 'hidden',
            'name': 'form_id',
            'id': None,
            'autocomplete': None,
            'required': False,
            'is_hidden': True
        }
        
        result = detect_field_purpose(field)
        
        # Should be UNKNOWN or similar, not automatically suspicious
        assert result['category'] == CATEGORY_UNKNOWN
        assert result['sensitivity'] == SENSITIVITY_LOW


class TestMissingAttributes:
    """Test handling of missing attributes."""
    
    def test_minimal_field_no_attributes(self):
        """Handle field with minimal attributes."""
        field = {
            'type': 'text',
            'name': None,
            'id': None,
            'autocomplete': None,
            'required': False,
            'is_hidden': False
        }
        
        result = detect_field_purpose(field)
        
        assert result['category'] == CATEGORY_UNKNOWN
        assert result['confidence'] == CONFIDENCE_LOW
        assert result['field_identifier']  # Should have some identifier
    
    def test_field_with_only_type(self):
        """Handle field with only type attribute."""
        field = {
            'type': 'password',
            'name': None,
            'id': None,
            'autocomplete': None,
            'required': False,
            'is_hidden': False
        }
        
        result = detect_field_purpose(field)
        
        # Should still detect password by type
        assert result['category'] == CATEGORY_PASSWORD
        assert result['confidence'] == CONFIDENCE_VERY_HIGH


class TestDuplicateFieldNames:
    """Test handling of duplicate field names."""
    
    def test_multiple_password_fields(self):
        """Handle multiple password fields in same form."""
        html = '''<form action="/change_password" method="post">
            <input type="password" name="current_password">
            <input type="password" name="new_password">
            <input type="password" name="confirm_password">
        </form>'''
        
        forms = extract_forms(html)
        analysis = analyze_form_fields(forms[0])
        
        assert len(analysis['credential_fields']['password']) == 3
        assert analysis['highest_sensitivity'] == SENSITIVITY_HIGH
    
    def test_duplicate_username_fields(self):
        """Handle duplicate username fields."""
        form = {
            'form_index': 0,
            'inputs': [
                {'type': 'text', 'name': 'username', 'id': 'user1', 'autocomplete': None, 'required': True, 'is_hidden': False},
                {'type': 'text', 'name': 'username', 'id': 'user2', 'autocomplete': None, 'required': False, 'is_hidden': False}
            ]
        }
        
        analysis = analyze_form_fields(form)
        
        assert len(analysis['credential_fields']['username']) == 2


class TestMixedCaseAttributes:
    """Test case-insensitive detection."""
    
    def test_mixed_case_name(self):
        """Detect field with mixed-case name."""
        field = {
            'type': 'text',
            'name': 'UserName',
            'id': None,
            'autocomplete': None,
            'required': False,
            'is_hidden': False
        }
        
        result = detect_field_purpose(field)
        
        assert result['category'] == CATEGORY_USERNAME
    
    def test_uppercase_password(self):
        """Detect PASSWORD in uppercase."""
        field = {
            'type': 'text',
            'name': 'PASSWORD',
            'id': None,
            'autocomplete': None,
            'required': False,
            'is_hidden': False
        }
        
        result = detect_field_purpose(field)
        
        assert result['category'] == CATEGORY_PASSWORD
    
    def test_camelcase_email(self):
        """Detect camelCase email."""
        field = {
            'type': 'text',
            'name': 'userEmail',
            'id': None,
            'autocomplete': None,
            'required': False,
            'is_hidden': False
        }
        
        result = detect_field_purpose(field)
        
        assert result['category'] == CATEGORY_EMAIL


class TestConflictingSignals:
    """Test handling of conflicting detection signals."""
    
    def test_password_type_with_username_name(self):
        """Type='password' should override name='username'."""
        field = {
            'type': 'password',
            'name': 'username',
            'id': None,
            'autocomplete': None,
            'required': False,
            'is_hidden': False
        }
        
        result = detect_field_purpose(field)
        
        # Type takes precedence
        assert result['category'] == CATEGORY_PASSWORD
    
    def test_autocomplete_overrides_name(self):
        """Autocomplete should take precedence."""
        field = {
            'type': 'text',
            'name': 'field1',
            'id': None,
            'autocomplete': 'current-password',
            'required': False,
            'is_hidden': False
        }
        
        result = detect_field_purpose(field)
        
        assert result['category'] == CATEGORY_PASSWORD
        assert result['confidence'] == CONFIDENCE_VERY_HIGH


class TestDisabledAndRequiredFields:
    """Test disabled and required field handling."""
    
    def test_required_password_field(self):
        """Required password field should be noted."""
        field = {
            'type': 'password',
            'name': 'pwd',
            'id': None,
            'autocomplete': None,
            'required': True,
            'is_hidden': False
        }
        
        result = detect_field_purpose(field)
        
        assert result['is_required'] is True
        assert any('required' in ev.lower() for ev in result['evidence'])
    
    def test_disabled_field(self):
        """Disabled field should be tracked."""
        field = {
            'type': 'text',
            'name': 'username',
            'id': None,
            'autocomplete': None,
            'required': False,
            'is_hidden': False
        }
        
        result = detect_field_purpose(field)
        
        # Currently always False (not tracked by html_parser yet)
        assert result['is_disabled'] is False


class TestSecurityGuarantees:
    """Test security guarantees (no value leakage)."""
    
    def test_no_password_value_in_result(self):
        """Detection result must NOT include password value."""
        field = {
            'type': 'password',
            'name': 'pwd',
            'id': None,
            'value': None,  # html_parser ensures this is None
            'autocomplete': None,
            'required': False,
            'is_hidden': False
        }
        
        result = detect_field_purpose(field)
        
        # Check that 'value' key doesn't appear anywhere in result
        assert 'value' not in result
        assert 'value' not in str(result['evidence'])
    
    def test_no_input_value_leakage(self):
        """Detection must never include actual input values."""
        field = {
            'type': 'text',
            'name': 'username',
            'id': None,
            'value': None,  # Parser should never include this for password
            'autocomplete': None,
            'required': False,
            'is_hidden': False
        }
        
        result = detect_field_purpose(field)
        
        # Result should only contain metadata, not values
        assert 'value' not in result
        
        # Evidence should only reference structure, not content
        for evidence_item in result['evidence']:
            assert 'value' not in evidence_item.lower()


class TestMalformedFields:
    """Test handling of malformed or unusual field markup."""
    
    def test_empty_name_and_id(self):
        """Handle field with empty string name and id."""
        field = {
            'type': 'password',
            'name': '',
            'id': '',
            'autocomplete': None,
            'required': False,
            'is_hidden': False
        }
        
        result = detect_field_purpose(field)
        
        assert result['category'] == CATEGORY_PASSWORD
        assert result['field_identifier']  # Should generate identifier
    
    def test_whitespace_only_name(self):
        """Handle field with whitespace-only name."""
        field = {
            'type': 'text',
            'name': '   ',
            'id': 'field1',
            'autocomplete': None,
            'required': False,
            'is_hidden': False
        }
        
        result = detect_field_purpose(field)
        
        assert result['field_identifier'] == 'field1'
    
    def test_special_characters_in_name(self):
        """Handle special characters in field name."""
        field = {
            'type': 'text',
            'name': 'user-name_123',
            'id': None,
            'autocomplete': None,
            'required': False,
            'is_hidden': False
        }
        
        result = detect_field_purpose(field)
        
        # Should normalize and match username pattern
        assert result['category'] == CATEGORY_USERNAME


class TestFormAnalysis:
    """Test form-level analysis."""
    
    def test_analyze_login_form(self):
        """Analyze typical login form."""
        html = '''<form action="/login" method="post">
            <input type="text" name="username" required>
            <input type="password" name="password" required>
            <input type="submit" value="Login">
        </form>'''
        
        forms = extract_forms(html)
        analysis = analyze_form_fields(forms[0])
        
        assert analysis['total_fields'] == 2  # Submit not included
        assert len(analysis['credential_fields']['username']) == 1
        assert len(analysis['credential_fields']['password']) == 1
        assert analysis['has_credentials'] is True
        assert analysis['highest_sensitivity'] == SENSITIVITY_HIGH
    
    def test_analyze_registration_form(self):
        """Analyze registration form with multiple fields."""
        html = '''<form action="/register" method="post">
            <input type="text" name="username" required>
            <input type="email" name="email" required>
            <input type="password" name="password" required>
            <input type="password" name="confirm_password" required>
            <input type="tel" name="phone">
        </form>'''
        
        forms = extract_forms(html)
        analysis = analyze_form_fields(forms[0])
        
        assert analysis['total_fields'] == 5
        assert len(analysis['credential_fields']['username']) == 1
        assert len(analysis['credential_fields']['email']) == 1
        assert len(analysis['credential_fields']['password']) == 2
        assert len(analysis['credential_fields']['phone']) == 1
        assert analysis['has_credentials'] is True


class TestMultipleFormsAnalysis:
    """Test analysis of multiple forms on a page."""
    
    def test_multiple_forms_on_page(self):
        """Analyze page with multiple forms."""
        html = '''
        <form action="/login" method="post">
            <input type="text" name="username">
            <input type="password" name="password">
        </form>
        <form action="/search" method="get">
            <input type="text" name="query">
        </form>
        <form action="/newsletter" method="post">
            <input type="email" name="email">
        </form>
        '''
        
        forms = extract_forms(html)
        page_analysis = analyze_all_forms(forms)
        
        assert page_analysis['total_forms'] == 3
        assert len(page_analysis['credential_forms']) == 2  # login and newsletter
        assert page_analysis['page_summary']['total_password_fields'] == 1
        assert page_analysis['page_summary']['total_username_fields'] == 1
        assert page_analysis['page_summary']['total_email_fields'] == 1
        assert page_analysis['page_summary']['has_multiple_credential_forms'] is True
    
    def test_page_with_no_credential_forms(self):
        """Analyze page with no credential forms."""
        html = '''
        <form action="/search" method="get">
            <input type="text" name="query">
            <input type="submit" value="Search">
        </form>
        '''
        
        forms = extract_forms(html)
        page_analysis = analyze_all_forms(forms)
        
        assert page_analysis['total_forms'] == 1
        assert len(page_analysis['credential_forms']) == 0
        assert page_analysis['page_summary']['credential_form_count'] == 0
        assert page_analysis['page_summary']['has_multiple_credential_forms'] is False


class TestEdgeCases:
    """Test edge cases and boundary conditions."""
    
    def test_form_with_no_inputs(self):
        """Handle form with no input fields."""
        form = {
            'form_index': 0,
            'inputs': []
        }
        
        analysis = analyze_form_fields(form)
        
        assert analysis['total_fields'] == 0
        assert analysis['has_credentials'] is False
        assert len(analysis['detected_fields']) == 0
    
    def test_empty_forms_list(self):
        """Handle empty forms list."""
        page_analysis = analyze_all_forms([])
        
        assert page_analysis['total_forms'] == 0
        assert len(page_analysis['credential_forms']) == 0
        assert page_analysis['page_summary']['credential_form_count'] == 0
    
    def test_form_with_only_hidden_fields(self):
        """Handle form with only hidden fields."""
        html = '''<form action="/submit" method="post">
            <input type="hidden" name="csrf_token" value="abc123">
            <input type="hidden" name="form_id" value="123">
        </form>'''
        
        forms = extract_forms(html)
        analysis = analyze_form_fields(forms[0])
        
        # Hidden CSRF token should be detected as hidden credential
        # But form_id should be unknown
        assert analysis['total_fields'] == 2
        assert len(analysis['credential_fields']['hidden_credential']) == 1


if __name__ == '__main__':
    pytest.main([__file__, '-v'])
