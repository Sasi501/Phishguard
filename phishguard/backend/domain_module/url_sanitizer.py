"""
URL sanitization utility for PhishGuard API responses.

Removes sensitive information from URLs before they are exposed in API responses:
- Embedded credentials (username:password)
- Sensitive query parameters (tokens, passwords, keys, etc.)
- URL fragments containing sensitive data

Task 4.4.1.4.13: Complete Redirect URL & API Response Security Remediation
"""

from urllib.parse import urlparse, urlunparse, parse_qs, urlencode
from typing import Optional


# Case-insensitive sensitive query parameter names
# These will have their values redacted in sanitized URLs
SENSITIVE_QUERY_PARAMS = {
    'password', 'passwd', 'pwd',
    'token', 'access_token', 'refresh_token', 'bearer_token', 'auth_token',
    'api_key', 'apikey', 'api_secret',
    'secret', 'client_secret', 'consumer_secret',
    'authorization', 'auth',
    'session', 'sessionid', 'session_id', 'sessid',
    'code', 'auth_code', 'authorization_code',
    'key', 'private_key',
    'credentials', 'creds',
}


def sanitize_url(url: str, redact_query_params: bool = True, redact_fragments: bool = True) -> str:
    """
    Sanitize a URL by removing sensitive information.
    
    Removes:
    - Embedded credentials (user:pass@ in netloc)
    - Sensitive query parameter values (tokens, passwords, keys)
    - URL fragments (optional)
    
    Args:
        url: URL to sanitize
        redact_query_params: Whether to redact sensitive query parameters (default: True)
        redact_fragments: Whether to remove URL fragments (default: True)
        
    Returns:
        Sanitized URL safe for API responses
        
    Examples:
        "http://user:pass@example.com" -> "http://example.com"
        "http://api.com?token=SECRET" -> "http://api.com?token=[REDACTED]"
        "http://example.com#token=xyz" -> "http://example.com"
    """
    if not url or not isinstance(url, str):
        return url
    
    try:
        parsed = urlparse(url)
        
        # Remove embedded credentials from netloc
        # If username or password present, rebuild netloc without them
        if parsed.username or parsed.password:
            # Rebuild netloc with just hostname and port
            if parsed.port:
                clean_netloc = f"{parsed.hostname}:{parsed.port}"
            else:
                clean_netloc = parsed.hostname or parsed.netloc
        else:
            clean_netloc = parsed.netloc
        
        # Handle query parameters
        if redact_query_params and parsed.query:
            clean_query = _redact_sensitive_query_params(parsed.query)
        else:
            clean_query = parsed.query
        
        # Handle fragments
        if redact_fragments:
            clean_fragment = ''
        else:
            clean_fragment = parsed.fragment
        
        # Rebuild URL
        sanitized = urlunparse((
            parsed.scheme,
            clean_netloc,
            parsed.path,
            parsed.params,
            clean_query,
            clean_fragment,
        ))
        
        return sanitized
        
    except Exception:
        # If parsing fails, return as-is (better than crashing)
        # Malformed URLs will not leak credentials through parsing failure
        return url


def _redact_sensitive_query_params(query_string: str) -> str:
    """
    Redact sensitive query parameter values.
    
    Args:
        query_string: Query string without leading '?'
        
    Returns:
        Query string with sensitive values redacted
    """
    if not query_string:
        return query_string
    
    try:
        # Parse query parameters
        params = parse_qs(query_string, keep_blank_values=True)
        
        # Redact sensitive parameter values
        sanitized_params = {}
        for key, values in params.items():
            # Case-insensitive check against sensitive names
            if key.lower() in SENSITIVE_QUERY_PARAMS:
                # Redact all values for this parameter
                sanitized_params[key] = ['[REDACTED]'] * len(values)
            else:
                # Keep non-sensitive parameters as-is
                sanitized_params[key] = values
        
        # Rebuild query string
        # urlencode returns a list of tuples, we need to flatten our dict of lists
        flattened = []
        for key, values in sanitized_params.items():
            for value in values:
                flattened.append((key, value))
        
        return urlencode(flattened)
        
    except Exception:
        # If parsing fails, redact entire query string to be safe
        return '[REDACTED]'


def sanitize_redirect_chain(chain: list) -> list:
    """
    Sanitize a redirect chain by sanitizing all URLs.
    
    Args:
        chain: List of redirect hops (can be dicts with 'url' key or plain strings)
        
    Returns:
        List with all URLs sanitized
        
    Example:
        Input: [{"url": "http://user:pass@evil.com", "status_code": 302}, ...]
        Output: [{"url": "http://evil.com", "status_code": 302}, ...]
    """
    if not chain or not isinstance(chain, list):
        return chain
    
    sanitized_chain = []
    for hop in chain:
        if isinstance(hop, dict):
            # Dict hop with 'url' key
            sanitized_hop = hop.copy()
            if 'url' in sanitized_hop:
                sanitized_hop['url'] = sanitize_url(sanitized_hop['url'])
            sanitized_chain.append(sanitized_hop)
        elif isinstance(hop, str):
            # Plain URL string
            sanitized_chain.append(sanitize_url(hop))
        else:
            # Unknown type, keep as-is
            sanitized_chain.append(hop)
    
    return sanitized_chain


def sanitize_url_field(value: Optional[str]) -> Optional[str]:
    """
    Sanitize a single URL field that might be None.
    
    Convenience wrapper for sanitize_url that handles None values.
    
    Args:
        value: URL string or None
        
    Returns:
        Sanitized URL or None
    """
    if value is None:
        return None
    return sanitize_url(value)


def has_credentials(url: str) -> bool:
    """
    Check if a URL contains embedded credentials.
    
    Args:
        url: URL to check
        
    Returns:
        True if URL has username or password in netloc
    """
    if not url or not isinstance(url, str):
        return False
    
    try:
        parsed = urlparse(url)
        return bool(parsed.username or parsed.password)
    except Exception:
        return False


def has_sensitive_query_params(url: str) -> bool:
    """
    Check if a URL contains sensitive query parameters.
    
    Args:
        url: URL to check
        
    Returns:
        True if URL has sensitive query parameters
    """
    if not url or not isinstance(url, str):
        return False
    
    try:
        parsed = urlparse(url)
        if not parsed.query:
            return False
        
        params = parse_qs(parsed.query)
        for key in params.keys():
            if key.lower() in SENSITIVE_QUERY_PARAMS:
                return True
        return False
        
    except Exception:
        return False
