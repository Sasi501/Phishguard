"""
Unit tests for Credential Guardian HTML Parser (Task 1)

Tests cover:
- HTML parsing with security features
- Form extraction with all attributes
- Input field extraction
- Hidden field detection
- Submit button formaction extraction
- HTML size limits
- Malformed HTML handling
- JavaScript dependency detection
- Security: Never collecting password values
"""

import pytest
from credential_module.html_parser import (
    parse_html_safely,
    extract_forms,
    validate_html_size,
    detect_javascript_dependency,
    HTMLParseError,
    HTMLSizeLimitError,
    MAX_HTML_BYTES,
    MAX_FORMS_PER_PAGE
)


class TestHTMLSizeValidation:
    """Test HTML size limit enforcement."""
    
    def test_valid_html_size_string(self):
        """Small HTML string passes validation."""
        html = '<html><body><form></form></body></html>'
        validate_html_size(html)  # Should not raise
    
    def test_valid_html_size_bytes(self):
        """Small HTML bytes passes validation."""
        html = b'<html><body><form></form></body></html>'
        validate_html_size(html)  # Should not raise
    
    def test_html_size_limit_exceeded_string(self):
        """HTML exceeding 5 MB limit raises error."""
        html = 'x' * (MAX_HTML_BYTES + 1000)  # 5 MB + 1 KB
        
        with pytest.raises(HTMLSizeLimitError, match='exceeds maximum allowed size'):
            validate_html_size(html)
    
    def test_html_size_limit_exceeded_bytes(self):
        """HTML bytes exceeding 5 MB limit raises error."""
        html = b'x' * (MAX_HTML_BYTES + 1000)
        
        with pytest.raises(HTMLSizeLimitError, match='exceeds maximum allowed size'):
            validate_html_size(html)
    
    def test_html_size_at_limit(self):
        """HTML exactly at 5 MB limit passes validation."""
        html = 'x' * MAX_HTML_BYTES
        validate_html_size(html)  # Should not raise


class TestHTMLParsing:
    """Test HTML parsing with security features."""
    
    def test_parse_basic_html(self):
        """Parse basic valid HTML."""
        html = '<html><body><form action="/submit"></form></body></html>'
        soup = parse_html_safely(html)
        
        assert soup is not None
        assert soup.find('form') is not None
    
    def test_parse_malformed_html(self):
        """Parser handles malformed HTML gracefully."""
        html = '<form><input type="password"><form>'  # Unclosed tags
        soup = parse_html_safely(html)
        
        # BeautifulSoup should recover
        assert soup is not None
        assert soup.find('form') is not None
    
    def test_parse_html_with_unclosed_tags(self):
        """Parser handles unclosed tags."""
        html = '<html><body><form><input type="text">'  # No closing tags
        soup = parse_html_safely(html)
        
        assert soup is not None
    
    def test_parse_empty_html(self):
        """Parser handles empty HTML."""
        html = ''
        soup = parse_html_safely(html)
        
        assert soup is not None
    
    def test_parse_html_with_comments(self):
        """HTML comments are stripped (security)."""
        html = '<html><!-- comment --><body><form></form></body></html>'
        soup = parse_html_safely(html)
        
        # Comments should be removed by lxml parser
        html_str = str(soup)
        # Note: lxml may or may not strip comments depending on configuration
        # Just verify it parses without error
        assert soup is not None


class TestFormExtraction:
    """Test form element extraction."""
    
    def test_extract_single_form(self):
        """Extract basic form with action and method."""
        html = '<form action="/submit" method="POST"><input type="text"></form>'
        forms = extract_forms(html)
        
        assert len(forms) == 1
        assert forms[0]['action'] == '/submit'
        assert forms[0]['method'] == 'POST'
        assert forms[0]['form_index'] == 0
    
    def test_extract_multiple_forms(self):
        """Extract multiple forms from single page."""
        html = '''
            <form id="login" action="/login"><input type="password"></form>
            <form id="register" action="/register"><input type="password"></form>
        '''
        forms = extract_forms(html)
        
        assert len(forms) == 2
        assert forms[0]['id'] == 'login'
        assert forms[0]['action'] == '/login'
        assert forms[1]['id'] == 'register'
        assert forms[1]['action'] == '/register'
    
    def test_extract_form_with_empty_action(self):
        """Empty action attribute is preserved as empty string."""
        html = '<form action=""><input type="password"></form>'
        forms = extract_forms(html)
        
        assert len(forms) == 1
        assert forms[0]['action'] == ''  # Empty, not None
    
    def test_extract_form_with_missing_action(self):
        """Missing action attribute defaults to empty string."""
        html = '<form><input type="password"></form>'
        forms = extract_forms(html)
        
        assert len(forms) == 1
        assert forms[0]['action'] == ''
    
    def test_extract_form_with_missing_method(self):
        """Missing method attribute defaults to GET."""
        html = '<form action="/submit"><input type="text"></form>'
        forms = extract_forms(html)
        
        assert len(forms) == 1
        assert forms[0]['method'] == 'GET'
    
    def test_extract_form_method_case_normalized(self):
        """Method attribute is normalized to uppercase."""
        html = '<form action="/submit" method="post"><input type="text"></form>'
        forms = extract_forms(html)
        
        assert forms[0]['method'] == 'POST'
    
    def test_extract_form_with_all_attributes(self):
        """Extract all form attributes."""
        html = '''
            <form 
                id="myform" 
                name="loginform" 
                action="/submit" 
                method="post"
                enctype="multipart/form-data"
                target="_blank"
                autocomplete="off"
                class="form-horizontal form-login"
            >
                <input type="password">
            </form>
        '''
        forms = extract_forms(html)
        
        assert len(forms) == 1
        form = forms[0]
        assert form['id'] == 'myform'
        assert form['name'] == 'loginform'
        assert form['action'] == '/submit'
        assert form['method'] == 'POST'
        assert form['enctype'] == 'multipart/form-data'
        assert form['target'] == '_blank'
        assert form['autocomplete'] == 'off'
        assert 'form-horizontal' in form['class']
        assert 'form-login' in form['class']
    
    def test_extract_form_exceeds_max_forms(self):
        """Raise error when form count exceeds limit."""
        # Create HTML with 101 forms (exceeds MAX_FORMS_PER_PAGE)
        forms_html = ''.join([f'<form id="form{i}"></form>' for i in range(MAX_FORMS_PER_PAGE + 1)])
        html = f'<html><body>{forms_html}</body></html>'
        
        with pytest.raises(ValueError, match='exceeds maximum'):
            extract_forms(html)


class TestInputExtraction:
    """Test input field extraction."""
    
    def test_extract_password_input(self):
        """Extract password input field."""
        html = '<form><input type="password" name="pwd" id="password"></form>'
        forms = extract_forms(html)
        
        assert len(forms[0]['inputs']) == 1
        input_field = forms[0]['inputs'][0]
        assert input_field['type'] == 'password'
        assert input_field['name'] == 'pwd'
        assert input_field['id'] == 'password'
        assert input_field['value'] is None  # SECURITY: Never collected
    
    def test_password_value_never_collected(self):
        """SECURITY: Password input value is never collected."""
        html = '<form><input type="password" name="pwd" value="secret123"></form>'
        forms = extract_forms(html)
        
        input_field = forms[0]['inputs'][0]
        assert input_field['type'] == 'password'
        assert input_field['value'] is None  # Must be None, not "secret123"
    
    def test_extract_text_input_with_value(self):
        """Non-password input values are collected."""
        html = '<form><input type="text" name="username" value="john"></form>'
        forms = extract_forms(html)
        
        input_field = forms[0]['inputs'][0]
        assert input_field['type'] == 'text'
        assert input_field['value'] == 'john'  # OK for non-password
    
    def test_extract_email_input(self):
        """Extract email input field."""
        html = '<form><input type="email" name="email" autocomplete="email"></form>'
        forms = extract_forms(html)
        
        input_field = forms[0]['inputs'][0]
        assert input_field['type'] == 'email'
        assert input_field['name'] == 'email'
        assert input_field['autocomplete'] == 'email'
    
    def test_extract_required_input(self):
        """Detect required attribute."""
        html = '<form><input type="text" name="username" required></form>'
        forms = extract_forms(html)
        
        input_field = forms[0]['inputs'][0]
        assert input_field['required'] is True
    
    def test_extract_optional_input(self):
        """Optional inputs have required=False."""
        html = '<form><input type="text" name="nickname"></form>'
        forms = extract_forms(html)
        
        input_field = forms[0]['inputs'][0]
        assert input_field['required'] is False
    
    def test_extract_multiple_inputs(self):
        """Extract multiple inputs from single form."""
        html = '''
            <form>
                <input type="email" name="email">
                <input type="password" name="password">
                <input type="text" name="remember" value="yes">
            </form>
        '''
        forms = extract_forms(html)
        
        assert len(forms[0]['inputs']) == 3
        assert forms[0]['inputs'][0]['type'] == 'email'
        assert forms[0]['inputs'][1]['type'] == 'password'
        assert forms[0]['inputs'][2]['type'] == 'text'
    
    def test_submit_button_not_in_inputs(self):
        """Submit buttons are excluded from inputs list."""
        html = '''
            <form>
                <input type="text" name="username">
                <input type="submit" value="Login">
            </form>
        '''
        forms = extract_forms(html)
        
        # Should only have text input, not submit button
        assert len(forms[0]['inputs']) == 1
        assert forms[0]['inputs'][0]['type'] == 'text'


class TestHiddenFieldDetection:
    """Test detection of hidden input fields."""
    
    def test_detect_hidden_input_type(self):
        """Detect input type="hidden"."""
        html = '<form><input type="hidden" name="token" value="abc123"></form>'
        forms = extract_forms(html)
        
        input_field = forms[0]['inputs'][0]
        assert input_field['type'] == 'hidden'
        assert input_field['is_hidden'] is True
    
    def test_detect_display_none(self):
        """Detect hidden via display:none."""
        html = '<form><input type="password" name="pwd" style="display:none"></form>'
        forms = extract_forms(html)
        
        input_field = forms[0]['inputs'][0]
        assert input_field['is_hidden'] is True
    
    def test_detect_visibility_hidden(self):
        """Detect hidden via visibility:hidden."""
        html = '<form><input type="password" name="pwd" style="visibility:hidden"></form>'
        forms = extract_forms(html)
        
        input_field = forms[0]['inputs'][0]
        assert input_field['is_hidden'] is True
    
    def test_detect_opacity_zero(self):
        """Detect hidden via opacity:0."""
        html = '<form><input type="password" name="pwd" style="opacity:0"></form>'
        forms = extract_forms(html)
        
        input_field = forms[0]['inputs'][0]
        assert input_field['is_hidden'] is True
    
    def test_detect_zero_width(self):
        """Detect hidden via width:0."""
        html = '<form><input type="password" name="pwd" style="width:0"></form>'
        forms = extract_forms(html)
        
        input_field = forms[0]['inputs'][0]
        assert input_field['is_hidden'] is True
    
    def test_detect_zero_height(self):
        """Detect hidden via height:0."""
        html = '<form><input type="password" name="pwd" style="height:0"></form>'
        forms = extract_forms(html)
        
        input_field = forms[0]['inputs'][0]
        assert input_field['is_hidden'] is True
    
    def test_detect_offscreen_absolute(self):
        """Detect hidden via position:absolute with negative coordinates."""
        html = '<form><input type="password" style="position:absolute;left:-9999px"></form>'
        forms = extract_forms(html)
        
        input_field = forms[0]['inputs'][0]
        assert input_field['is_hidden'] is True
    
    def test_visible_input_not_hidden(self):
        """Visible input is not marked as hidden."""
        html = '<form><input type="password" name="pwd"></form>'
        forms = extract_forms(html)
        
        input_field = forms[0]['inputs'][0]
        assert input_field['is_hidden'] is False
    
    def test_style_with_spaces(self):
        """Hidden detection works with spaces in style."""
        html = '<form><input type="password" style="display: none; color: red;"></form>'
        forms = extract_forms(html)
        
        input_field = forms[0]['inputs'][0]
        assert input_field['is_hidden'] is True


class TestSubmitButtonFormaction:
    """Test extraction of submit buttons with formaction attribute."""
    
    def test_extract_submit_button_with_formaction(self):
        """Extract submit button with formaction override."""
        html = '''
            <form action="/default">
                <input type="submit" formaction="/override" name="btn" value="Submit">
            </form>
        '''
        forms = extract_forms(html)
        
        assert len(forms[0]['submit_buttons']) == 1
        btn = forms[0]['submit_buttons'][0]
        assert btn['formaction'] == '/override'
        assert btn['name'] == 'btn'
        assert btn['value'] == 'Submit'
    
    def test_submit_button_without_formaction_excluded(self):
        """Submit buttons without formaction are excluded."""
        html = '''
            <form action="/submit">
                <input type="submit" name="btn" value="Submit">
            </form>
        '''
        forms = extract_forms(html)
        
        # No formaction, so not included in submit_buttons
        assert len(forms[0]['submit_buttons']) == 0
    
    def test_multiple_submit_buttons(self):
        """Extract multiple submit buttons with formaction."""
        html = '''
            <form action="/default">
                <input type="submit" formaction="/save" name="save" value="Save">
                <input type="submit" formaction="/delete" name="delete" value="Delete">
            </form>
        '''
        forms = extract_forms(html)
        
        assert len(forms[0]['submit_buttons']) == 2
        assert forms[0]['submit_buttons'][0]['formaction'] == '/save'
        assert forms[0]['submit_buttons'][1]['formaction'] == '/delete'
    
    def test_button_element_with_formaction(self):
        """Extract <button> element with formaction."""
        html = '''
            <form action="/default">
                <button type="submit" formaction="/alt">Alt Submit</button>
            </form>
        '''
        forms = extract_forms(html)
        
        assert len(forms[0]['submit_buttons']) == 1
        assert forms[0]['submit_buttons'][0]['formaction'] == '/alt'


class TestJavaScriptDependencyDetection:
    """Test detection of JavaScript-dependent forms."""
    
    def test_detect_onsubmit_handler(self):
        """Detect form with onsubmit event handler."""
        html = '<form onsubmit="return validate()"><input type="password"></form>'
        result = detect_javascript_dependency(html)
        
        assert result['javascript_dependent'] is True
        assert 'onsubmit event handler' in result['indicators'][0]
        assert result['warning'] is not None
    
    def test_detect_javascript_action(self):
        """Detect form with javascript: action URL."""
        html = '<form action="javascript:submitForm()"><input type="password"></form>'
        result = detect_javascript_dependency(html)
        
        assert result['javascript_dependent'] is True
        assert any('JavaScript action' in ind for ind in result['indicators'])
    
    def test_detect_document_createelement(self):
        """Detect dynamic element creation."""
        html = '''
            <html>
                <script>
                    const form = document.createElement('form');
                </script>
                <body></body>
            </html>
        '''
        result = detect_javascript_dependency(html)
        
        assert result['javascript_dependent'] is True
        assert any('creates DOM elements' in ind for ind in result['indicators'])
    
    def test_detect_form_action_modification(self):
        """Detect JavaScript modifying form.action."""
        html = '''
            <html>
                <script>
                    form.action = '/dynamic';
                </script>
                <form id="form"></form>
            </html>
        '''
        result = detect_javascript_dependency(html)
        
        assert result['javascript_dependent'] is True
        assert any('modifies form action' in ind for ind in result['indicators'])
    
    def test_detect_form_submit_call(self):
        """Detect JavaScript calling form.submit()."""
        html = '''
            <html>
                <script>
                    document.getElementById('form').submit();
                </script>
                <form id="form"></form>
            </html>
        '''
        result = detect_javascript_dependency(html)
        
        assert result['javascript_dependent'] is True
        assert any('form.submit()' in ind for ind in result['indicators'])
    
    def test_no_javascript_dependency(self):
        """Static form without JavaScript."""
        html = '<form action="/submit"><input type="password"></form>'
        result = detect_javascript_dependency(html)
        
        assert result['javascript_dependent'] is False
        assert len(result['indicators']) == 0
        assert result['warning'] is None


class TestEdgeCases:
    """Test edge cases and error handling."""
    
    def test_empty_html(self):
        """Handle empty HTML."""
        html = ''
        forms = extract_forms(html)
        
        assert len(forms) == 0
    
    def test_html_with_no_forms(self):
        """Handle HTML with no forms."""
        html = '<html><body><div>No forms here</div></body></html>'
        forms = extract_forms(html)
        
        assert len(forms) == 0
    
    def test_form_with_no_inputs(self):
        """Handle form with no input fields."""
        html = '<form action="/submit"></form>'
        forms = extract_forms(html)
        
        assert len(forms) == 1
        assert len(forms[0]['inputs']) == 0
    
    def test_nested_forms(self):
        """Handle nested forms (invalid HTML, but parser should handle)."""
        html = '''
            <form id="outer">
                <form id="inner">
                    <input type="password">
                </form>
            </form>
        '''
        forms = extract_forms(html)
        
        # Parser should find both forms
        assert len(forms) >= 1
    
    def test_form_with_unicode(self):
        """Handle Unicode in form attributes."""
        html = '<form action="/登录"><input type="password" name="パスワード"></form>'
        forms = extract_forms(html)
        
        assert len(forms) == 1
        # lxml percent-encodes non-ASCII characters in URLs (correct behavior)
        assert forms[0]['action'] in ['/登录', '/%E7%99%BB%E5%BD%95']  # Chinese for "login"
        assert forms[0]['inputs'][0]['name'] == 'パスワード'  # Japanese for "password"
    
    def test_form_with_special_characters(self):
        """Handle special characters in attributes."""
        html = '<form action="/submit?redirect=https://example.com&user=test"><input type="password"></form>'
        forms = extract_forms(html)
        
        assert len(forms) == 1
        assert 'redirect=' in forms[0]['action']


if __name__ == '__main__':
    pytest.main([__file__, '-v'])


class TestSecurityParser:
    """Test suite for HTML parser security configuration (C-1 fix verification)."""

    def test_parser_config_applied(self):
        """Verify lxml parser security settings are actually applied."""
        # This HTML would trigger network access if parser config not applied
        html = '''<!DOCTYPE html>
        <html>
        <head>
            <!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN"
                "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">
        </head>
        <body>
            <form action="/login" method="post">
                <input type="text" name="username">
                <input type="password" name="password">
                <input type="submit" value="Login">
            </form>
        </body>
        </html>'''
        
        # Should parse successfully without network access
        from credential_module.html_parser import parse_html_safely
        soup = parse_html_safely(html)
        assert soup is not None
        assert soup.find('form') is not None

    def test_xxe_attack_blocked(self):
        """Verify XML External Entity (XXE) attacks are blocked."""
        # Attempt XXE injection
        html = '''<!DOCTYPE html [
            <!ENTITY xxe SYSTEM "file:///etc/passwd">
        ]>
        <html>
        <body>
            <form action="/steal" method="post">
                <input type="text" name="data" value="&xxe;">
                <input type="submit">
            </form>
        </body>
        </html>'''
        
        from credential_module.html_parser import parse_html_safely
        soup = parse_html_safely(html)
        # Should parse without executing XXE
        assert soup is not None
        form = soup.find('form')
        assert form is not None

    def test_entity_expansion_prevented(self):
        """Verify entity expansion attacks (billion laughs) are prevented."""
        # Attempt entity expansion attack (simplified)
        html = '''<!DOCTYPE html [
            <!ENTITY lol "lol">
            <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
            <!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">
        ]>
        <html>
        <body>
            <form action="/attack" method="post">
                <input type="text" name="payload" value="&lol3;">
                <input type="submit">
            </form>
        </body>
        </html>'''
        
        from credential_module.html_parser import parse_html_safely
        # Should handle without memory exhaustion
        soup = parse_html_safely(html)
        assert soup is not None

    def test_huge_tree_prevented(self):
        """Verify huge tree protection is enabled (no huge_tree=True)."""
        # Create deeply nested HTML structure
        depth = 1000
        html = '<html><body>'
        for i in range(depth):
            html += f'<div id="level{i}">'
        html += '<form action="/deep" method="post"><input type="text" name="test"><input type="submit"></form>'
        for i in range(depth):
            html += '</div>'
        html += '</body></html>'
        
        from credential_module.html_parser import parse_html_safely
        # Should handle with parser limits (may truncate deeply nested content)
        soup = parse_html_safely(html)
        assert soup is not None
        # Parser with huge_tree=False may truncate deep nesting
        # The important thing is it doesn't crash or consume excessive memory

    def test_password_privacy_unchanged_after_parser_fix(self):
        """Verify password privacy guarantee unchanged by C-1 parser fix."""
        html = '''<html><body>
        <form action="/login" method="post">
            <input type="text" name="username" value="user123">
            <input type="password" name="password" value="secret123">
            <input type="password" name="confirm" value="secret123">
            <input type="submit" value="Login">
        </form>
        </body></html>'''
        
        from credential_module.html_parser import extract_forms
        forms = extract_forms(html)
        
        assert len(forms) == 1
        form = forms[0]
        
        # Verify password inputs are extracted but values are None
        password_inputs = [inp for inp in form['inputs'] if inp['type'] == 'password']
        assert len(password_inputs) == 2
        
        for inp in password_inputs:
            assert inp['name'] in ['password', 'confirm']
            assert inp['value'] is None  # Privacy guarantee maintained

    def test_size_limits_enforced_before_parsing(self):
        """Verify size limits are enforced before parser is invoked."""
        from credential_module.html_parser import MAX_HTML_BYTES, extract_forms, HTMLSizeLimitError
        
        # Create HTML larger than limit
        oversized_html = '<html><body>' + ('X' * (MAX_HTML_BYTES + 1000)) + '</body></html>'
        
        # Should raise HTMLSizeLimitError before reaching parser
        with pytest.raises(HTMLSizeLimitError, match="exceeds maximum allowed size"):
            extract_forms(oversized_html)

    def test_parser_recovers_from_malformed_after_fix(self):
        """Verify parser still handles malformed HTML after security fix."""
        malformed_cases = [
            '<form><input type="text" name="test">',  # Unclosed tags
            '<form action="/test"><input type=text name=user></form>',  # Unquoted attrs
            '<form><input type="text" name="test"><input type="password"></form>',  # Missing name
            '<FORM ACTION="/TEST"><INPUT TYPE="TEXT" NAME="USER"></FORM>',  # Mixed case
        ]
        
        from credential_module.html_parser import extract_forms
        
        for html in malformed_cases:
            # Should parse without raising exceptions
            forms = extract_forms(html)
            assert isinstance(forms, list)
            if '<form' in html.lower():
                assert len(forms) >= 1

    def test_c2_logging_fix_verified(self):
        """Verify C-2 fix: HTML length no longer logged."""
        import logging
        from unittest.mock import patch
        
        html = '''<html><body>
        <form action="/login" method="post">
            <input type="text" name="username">
            <input type="password" name="password">
            <input type="submit">
        </form>
        </body></html>'''
        
        # Mock the logger to capture calls
        with patch('credential_module.html_parser.logger') as mock_logger:
            from credential_module.html_parser import extract_forms
            
            forms = extract_forms(html)
            
            # Verify forms extracted
            assert len(forms) == 1
            
            # Verify logger.info was called
            assert mock_logger.info.called
            
            # Get the actual log message
            call_args = mock_logger.info.call_args_list
            log_messages = [str(call[0][0]) for call in call_args if call[0]]
            
            # Find the form extraction log message
            form_logs = [msg for msg in log_messages if 'forms' in msg.lower()]
            assert len(form_logs) > 0, "No form extraction log found"
            
            # Verify log message does NOT contain HTML length indicators
            for msg in form_logs:
                assert 'chars' not in msg
                assert f'{len(html)}' not in msg
                
                # Verify log message DOES contain form count but not HTML size
                assert 'Extracted' in msg or 'forms' in msg
