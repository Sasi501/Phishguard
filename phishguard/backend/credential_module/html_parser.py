"""
PhishGuard Aegis — HTML Parser for Credential Guardian

Safely parses untrusted HTML and extracts form elements with security protections.

SECURITY FEATURES:
- Entity expansion protection
- XXE (XML External Entity) prevention
- Network access disabled
- HTML size limits enforced
- No code execution (static parser only)

SUPPORTED:
- All static <form> elements in HTML source
- Empty form actions (submit to current page)
- Relative and absolute form actions
- Protocol-relative URLs (//example.com/path)
- Submit button formaction overrides
- Hidden input fields

NOT SUPPORTED (Static Analysis Limitation):
- JavaScript-injected forms (document.createElement)
- Dynamically set form actions (form.action = ...)
- Forms added after page load
- Form actions set via event handlers
"""

import logging
from typing import TYPE_CHECKING, Optional

if TYPE_CHECKING:
    from bs4 import BeautifulSoup

logger = logging.getLogger("phishguard.credential_guardian")


# Security limits
MAX_HTML_BYTES = 5 * 1024 * 1024  # 5 MB
MAX_FORMS_PER_PAGE = 100
MAX_INPUTS_PER_FORM = 500


class HTMLParseError(Exception):
    """Raised when HTML parsing fails."""
    pass


class HTMLSizeLimitError(Exception):
    """Raised when HTML exceeds size limits."""
    pass


def validate_html_size(html: str | bytes) -> None:
    """
    Validate HTML size is within acceptable limits.
    
    Args:
        html: HTML content as string or bytes
        
    Raises:
        HTMLSizeLimitError: If HTML exceeds MAX_HTML_BYTES
    """
    if isinstance(html, str):
        size = len(html.encode('utf-8'))
    else:
        size = len(html)
    
    if size > MAX_HTML_BYTES:
        raise HTMLSizeLimitError(
            f'HTML size ({size:,} bytes) exceeds maximum allowed size '
            f'({MAX_HTML_BYTES:,} bytes). Large HTML may indicate malicious '
            f'content or HTML bomb attack.'
        )


def parse_html_safely(html: str) -> 'BeautifulSoup':
    """
    Parse HTML safely with security protections.
    
    Uses lxml parser directly with security configuration, then wraps in
    BeautifulSoup for convenient API:
    - no_network=True: Prevents external entity loading (XXE prevention)
    - recover=True: Handles malformed HTML
    - remove_comments=True: Strips HTML comments
    - huge_tree=False: Prevents huge tree/entity expansion attacks
    - no_network=True: Prevents fetching external resources
    
    Args:
        html: HTML content as string
        
    Returns:
        BeautifulSoup object
        
    Raises:
        HTMLParseError: If parsing fails
        ImportError: If BeautifulSoup or lxml not installed
    """
    try:
        from bs4 import BeautifulSoup
        from lxml import etree
    except ImportError as e:
        raise ImportError(
            f"Required HTML parsing libraries not installed: {e}. "
            f"Install with: pip install beautifulsoup4 lxml"
        ) from e
    
    try:
        # Configure lxml parser with security settings
        # These settings are critical for parsing untrusted HTML safely
        parser = etree.HTMLParser(
            recover=True,         # Handle malformed HTML gracefully
            no_network=True,      # Disable network access (XXE prevention)
            remove_comments=True, # Strip HTML comments
            remove_pis=True,      # Strip processing instructions
            huge_tree=False,      # Prevent huge tree/entity expansion attacks
            compact=True          # Memory efficiency
        )
        
        # Handle empty HTML edge case
        if not html or not html.strip():
            # Return minimal valid HTML structure for empty input
            empty_soup = BeautifulSoup('<html><body></body></html>', 'lxml')
            return empty_soup
        
        # Parse HTML with the configured secure parser
        # We must use lxml directly to ensure security settings are applied
        tree = etree.HTML(html, parser=parser)
        
        if tree is None:
            raise HTMLParseError("lxml returned None - HTML may be completely invalid")
        
        # Convert lxml tree to string and parse with BeautifulSoup
        # This ensures we get BeautifulSoup's convenient API while maintaining
        # security properties from the lxml parse
        html_string = etree.tostring(tree, encoding='unicode', method='html')
        soup = BeautifulSoup(html_string, 'lxml')
        
        return soup
        
    except HTMLParseError:
        # Re-raise our own errors without wrapping
        raise
    except Exception as e:
        logger.error(f"HTML parsing error: {e}")
        raise HTMLParseError(f"Failed to parse HTML: {e}") from e


def extract_forms(html: str) -> list[dict]:
    """
    Extract all form elements from HTML with their attributes and child inputs.
    
    Handles:
    - Empty form actions (defaults to current page)
    - Missing form methods (defaults to GET)
    - Submit buttons with formaction attribute (action override)
    - Hidden input fields
    - Multiple forms on a page
    
    Args:
        html: HTML content as string
        
    Returns:
        List of form dictionaries with structure:
        {
            'form_index': int,          # Zero-based form index
            'action': str,              # Form action attribute (empty if missing)
            'method': str,              # 'GET' or 'POST' (uppercase)
            'enctype': str | None,      # Form encoding type
            'target': str | None,       # Form target attribute
            'autocomplete': str | None, # Form autocomplete setting
            'id': str | None,           # Form ID attribute
            'class': list | None,       # Form CSS classes
            'name': str | None,         # Form name attribute
            'inputs': list[dict],       # List of input elements (see below)
            'submit_buttons': list[dict], # Submit buttons with formaction overrides
            '_element': BeautifulSoup   # Reference to BS4 element (for internal use)
        }
        
        Input element structure:
        {
            'type': str,           # Input type (password, text, email, hidden, etc.)
            'name': str | None,    # Input name attribute
            'id': str | None,      # Input ID attribute
            'value': str | None,   # NEVER includes actual password values (security)
            'autocomplete': str | None,  # Autocomplete attribute
            'required': bool,      # Whether input is required
            'is_hidden': bool      # True if hidden via type or CSS
        }
        
        Submit button structure:
        {
            'type': str,           # 'submit' or 'button'
            'formaction': str,     # formaction attribute (overrides form action)
            'name': str | None,
            'value': str | None
        }
        
    Raises:
        HTMLSizeLimitError: If HTML exceeds size limits
        HTMLParseError: If parsing fails
        ValueError: If form count exceeds MAX_FORMS_PER_PAGE
    """
    # Validate HTML size
    validate_html_size(html)
    
    # Parse HTML
    soup = parse_html_safely(html)
    
    # Extract all forms
    form_elements = soup.find_all('form')
    
    # Check form count limit
    if len(form_elements) > MAX_FORMS_PER_PAGE:
        raise ValueError(
            f'Page contains {len(form_elements)} forms, which exceeds maximum '
            f'({MAX_FORMS_PER_PAGE}). This may indicate a credential harvesting '
            f'page or HTML bomb.'
        )
    
    forms = []
    
    for idx, form in enumerate(form_elements):
        # Extract form attributes
        form_dict = {
            'form_index': idx,
            'action': form.get('action', ''),  # Empty string if missing
            'method': (form.get('method') or 'GET').upper(),  # Default to GET
            'enctype': form.get('enctype'),
            'target': form.get('target'),
            'autocomplete': form.get('autocomplete'),
            'id': form.get('id'),
            'class': form.get('class'),  # List of classes or None
            'name': form.get('name'),
            'inputs': [],
            'submit_buttons': [],
            '_element': form  # Keep reference for further processing
        }
        
        # Extract input elements (limit to prevent memory exhaustion)
        input_elements = form.find_all('input', limit=MAX_INPUTS_PER_FORM)
        
        for input_elem in input_elements:
            input_type = (input_elem.get('type') or 'text').lower()
            
            # Skip submit/button inputs (handled separately)
            if input_type in ('submit', 'button', 'reset', 'image'):
                continue
            
            input_dict = {
                'type': input_type,
                'name': input_elem.get('name'),
                'id': input_elem.get('id'),
                'autocomplete': input_elem.get('autocomplete'),
                'required': input_elem.has_attr('required'),
                'is_hidden': _is_input_hidden(input_elem)
            }
            
            # SECURITY: Never include password values
            # Only include value for non-password fields
            if input_type != 'password':
                input_dict['value'] = input_elem.get('value')
            else:
                # Explicitly mark that value is not collected
                input_dict['value'] = None  # Never collected for security
            
            form_dict['inputs'].append(input_dict)
        
        # Extract submit buttons with formaction attribute (action override)
        submit_elements = form.find_all(['input', 'button'], 
                                       type=['submit', 'button'],
                                       limit=50)
        
        for submit_elem in submit_elements:
            formaction = submit_elem.get('formaction')
            if formaction:  # Only include if formaction is present
                form_dict['submit_buttons'].append({
                    'type': submit_elem.get('type', 'submit'),
                    'formaction': formaction,
                    'name': submit_elem.get('name'),
                    'value': submit_elem.get('value')
                })
        
        forms.append(form_dict)
    
    logger.info(f"Extracted {len(forms)} forms from page")
    
    return forms


def _is_input_hidden(input_elem) -> bool:
    """
    Detect if input field is hidden from user view.
    
    Checks multiple hiding techniques:
    1. type="hidden"
    2. display:none in style attribute
    3. visibility:hidden in style attribute
    4. opacity:0 in style attribute
    5. width:0 or height:0 in style attribute
    6. position:absolute with negative coordinates
    
    LIMITATION: Cannot detect hiding via external CSS stylesheets
    (would require full CSS parsing and cascade resolution).
    
    Args:
        input_elem: BeautifulSoup element for input
        
    Returns:
        True if field appears to be hidden, False otherwise
    """
    # Method 1: type="hidden"
    if input_elem.get('type') == 'hidden':
        return True
    
    # Get style attribute (if present)
    style = (input_elem.get('style') or '').lower().replace(' ', '')
    
    if not style:
        return False  # No inline style
    
    # Method 2: display:none
    if 'display:none' in style or 'display=none' in style:
        return True
    
    # Method 3: visibility:hidden
    if 'visibility:hidden' in style:
        return True
    
    # Method 4: opacity:0
    if 'opacity:0' in style or 'opacity=0' in style:
        return True
    
    # Method 5: width:0 or height:0
    if 'width:0' in style or 'height:0' in style:
        return True
    
    # Method 6: position:absolute with off-screen coordinates
    if 'position:absolute' in style:
        if 'left:-' in style or 'top:-' in style or 'right:-' in style:
            return True
    
    return False


def detect_javascript_dependency(html: str) -> dict:
    """
    Detect if page appears to rely on JavaScript for form handling.
    
    This provides a warning when static analysis may be incomplete.
    
    Indicators checked:
    - Inline event handlers on forms (onsubmit, etc.)
    - JavaScript form action URLs
    - Script tags with document.createElement
    - Script tags modifying form.action or calling .submit()
    
    Args:
        html: HTML content as string
        
    Returns:
        {
            'javascript_dependent': bool,
            'indicators': list[str],
            'warning': str | None
        }
    """
    soup = parse_html_safely(html)
    indicators = []
    
    # Check for inline event handlers on forms
    for form in soup.find_all('form'):
        if form.get('onsubmit'):
            indicators.append('Form has onsubmit event handler')
        
        action = form.get('action', '')
        if action.startswith('javascript:'):
            indicators.append('Form has JavaScript action URL')
    
    # Check for script tags modifying forms
    scripts = soup.find_all('script')
    if scripts:
        script_text = ' '.join(s.get_text() for s in scripts).lower()
        
        # Check for dynamic element creation
        if 'document.createelement' in script_text.replace(' ', ''):
            indicators.append('JavaScript creates DOM elements dynamically')
        
        # Check for form manipulation
        if '.action=' in script_text or '.action =' in script_text:
            indicators.append('JavaScript modifies form action')
        
        if '.submit()' in script_text:
            indicators.append('JavaScript calls form.submit()')
        
        if 'new formdata' in script_text.replace(' ', ''):
            indicators.append('JavaScript uses FormData API')
    
    if indicators:
        return {
            'javascript_dependent': True,
            'indicators': indicators,
            'warning': (
                'Page contains JavaScript that may affect form behavior. '
                f'Static analysis may miss: {", ".join(indicators)}. '
                'Manual browser inspection recommended for complete analysis.'
            )
        }
    
    return {
        'javascript_dependent': False,
        'indicators': [],
        'warning': None
    }
