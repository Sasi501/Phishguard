"""
Domain Cache Validation Module

Schema-based cache construction for HTML privacy remediation.

Privacy Guarantee:
- Cache construction starts with empty payload
- Only explicitly approved metadata fields are copied
- Each field validated against exact schema (type, structure, content)
- No schema contains HTML fields
- Unknown fields rejected
- Result: HTML cannot enter cache (structural guarantee)

Design Document: docs/phase2/TASK_4.4.1.3_HTML_PRIVACY_REMEDIATION_DESIGN.md
"""

import logging
from typing import Any

logger = logging.getLogger(__name__)


# =============================================================================
# 1. PRIMITIVE FIELD VALIDATORS
# =============================================================================

def validate_float(
    value: Any,
    field_name: str,
    min_val: float = None,
    max_val: float = None,
    required: bool = True
) -> float | None:
    """
    Validate float field.

    Args:
        value: Value to validate
        field_name: Field name (for error messages)
        min_val: Minimum allowed value
        max_val: Maximum allowed value
        required: Whether field is required

    Returns:
        Validated float value or None if not required and absent

    Raises:
        ValueError: If validation fails
    """
    if value is None:
        if required:
            raise ValueError(f"Required field '{field_name}' is None")
        return None

    if not isinstance(value, (int, float)):
        raise ValueError(
            f"Field '{field_name}' must be float, got {type(value).__name__}"
        )

    value = float(value)

    if min_val is not None and value < min_val:
        raise ValueError(
            f"Field '{field_name}' value {value} < minimum {min_val}"
        )

    if max_val is not None and value > max_val:
        raise ValueError(
            f"Field '{field_name}' value {value} > maximum {max_val}"
        )

    return value


def validate_string(
    value: Any,
    field_name: str,
    max_length: int = None,
    required: bool = True
) -> str | None:
    """
    Validate string field.

    Args:
        value: Value to validate
        field_name: Field name (for error messages)
        max_length: Maximum string length
        required: Whether field is required

    Returns:
        Validated string value or None if not required and absent

    Raises:
        ValueError: If validation fails
    """
    if value is None:
        if required:
            raise ValueError(f"Required field '{field_name}' is None")
        return None

    if not isinstance(value, str):
        raise ValueError(
            f"Field '{field_name}' must be str, got {type(value).__name__}"
        )

    if max_length is not None and len(value) > max_length:
        raise ValueError(
            f"Field '{field_name}' length {len(value)} exceeds maximum {max_length}"
        )

    return value


def validate_enum(
    value: Any,
    field_name: str,
    allowed_values: list,
    required: bool = True
) -> str | None:
    """
    Validate enum field.

    Args:
        value: Value to validate
        field_name: Field name (for error messages)
        allowed_values: List of allowed values
        required: Whether field is required

    Returns:
        Validated enum value or None if not required and absent

    Raises:
        ValueError: If validation fails
    """
    if value is None:
        if required:
            raise ValueError(f"Required field '{field_name}' is None")
        return None

    if not isinstance(value, str):
        raise ValueError(
            f"Field '{field_name}' must be str, got {type(value).__name__}"
        )

    if value not in allowed_values:
        raise ValueError(
            f"Field '{field_name}' value '{value}' not in allowed values {allowed_values}"
        )

    return value


def validate_string_list(
    value: Any,
    field_name: str,
    required: bool = True,
    max_items: int = None,
    max_item_length: int = None
) -> list | None:
    """
    Validate list of strings field.

    Args:
        value: Value to validate
        field_name: Field name (for error messages)
        required: Whether field is required
        max_items: Maximum list size
        max_item_length: Maximum string length per item

    Returns:
        Validated list of strings or None if not required and absent

    Raises:
        ValueError: If validation fails
    """
    if value is None:
        if required:
            raise ValueError(f"Required field '{field_name}' is None")
        return None

    if not isinstance(value, list):
        raise ValueError(
            f"Field '{field_name}' must be list, got {type(value).__name__}"
        )

    if max_items is not None and len(value) > max_items:
        raise ValueError(
            f"Field '{field_name}' has {len(value)} items, exceeds maximum {max_items}"
        )

    for i, item in enumerate(value):
        if not isinstance(item, str):
            raise ValueError(
                f"Field '{field_name}[{i}]' must be str, got {type(item).__name__}"
            )

        if max_item_length is not None and len(item) > max_item_length:
            raise ValueError(
                f"Field '{field_name}[{i}]' length {len(item)} exceeds maximum {max_item_length}"
            )

    return value


# =============================================================================
# 2. NESTED SCHEMA VALIDATORS
# =============================================================================

def validate_metadata_schema(value: Any, required: bool = True) -> dict | None:
    """
    Validate metadata nested schema.

    Schema (from domain_intelligence.py:get_domain_metadata()):
    {
        'domain': str,
        'registrable_domain': str,
        'age_days': int | None,
        'created': str | None,         # ISO date
        'registrar': str | None,
        'name_servers': List[str] | None,
        'whois_raw': str | None,       # Plain text, max 10KB
        'ssl_valid': bool,
        'ssl_issuer': str | None,
        'resolved_ips': List[str],
        'mx_records': Any | None,
        'rdns': str | None,
        'ti_summary': str | None,
        'error': str | None,
        'status': str | None,          # For restricted results
        'reason': str | None           # For restricted results
    }

    Args:
        value: Metadata dict to validate
        required: Whether field is required

    Returns:
        Validated metadata dict or None if not required and absent

    Raises:
        ValueError: If validation fails
    """
    if value is None:
        if required:
            raise ValueError("Required field 'metadata' is None")
        return None

    if not isinstance(value, dict):
        raise ValueError(
            f"Field 'metadata' must be dict, got {type(value).__name__}"
        )

    validated = {}

    # domain: str
    if 'domain' in value:
        domain = value['domain']
        if domain is not None:
            if not isinstance(domain, str):
                raise ValueError(
                    f"metadata.domain must be str, got {type(domain).__name__}"
                )
            if len(domain) > 500:
                raise ValueError(
                    f"metadata.domain length {len(domain)} exceeds 500"
                )
        validated['domain'] = domain

    # registrable_domain: str
    if 'registrable_domain' in value:
        registrable_domain = value['registrable_domain']
        if registrable_domain is not None:
            if not isinstance(registrable_domain, str):
                raise ValueError(
                    f"metadata.registrable_domain must be str, got {type(registrable_domain).__name__}"
                )
            if len(registrable_domain) > 500:
                raise ValueError(
                    f"metadata.registrable_domain length {len(registrable_domain)} exceeds 500"
                )
        validated['registrable_domain'] = registrable_domain

    # age_days: int | None
    if 'age_days' in value:
        age_days = value['age_days']
        if age_days is not None:
            if not isinstance(age_days, int):
                raise ValueError(
                    f"metadata.age_days must be int, got {type(age_days).__name__}"
                )
            if age_days < 0:
                raise ValueError(
                    f"metadata.age_days must be >= 0, got {age_days}"
                )
        validated['age_days'] = age_days

    # created: str | None (ISO date)
    if 'created' in value:
        created = value['created']
        if created is not None:
            if not isinstance(created, str):
                raise ValueError(
                    f"metadata.created must be str, got {type(created).__name__}"
                )
            if len(created) > 50:
                raise ValueError(
                    f"metadata.created length {len(created)} exceeds 50"
                )
        validated['created'] = created

    # registrar: str | None
    if 'registrar' in value:
        registrar = value['registrar']
        if registrar is not None:
            if not isinstance(registrar, str):
                raise ValueError(
                    f"metadata.registrar must be str, got {type(registrar).__name__}"
                )
            if len(registrar) > 200:
                raise ValueError(
                    f"metadata.registrar length {len(registrar)} exceeds 200"
                )
        validated['registrar'] = registrar

    # name_servers: List[str] | None
    if 'name_servers' in value:
        name_servers = value['name_servers']
        if name_servers is not None:
            if not isinstance(name_servers, list):
                raise ValueError(
                    f"metadata.name_servers must be list, got {type(name_servers).__name__}"
                )
            if len(name_servers) > 20:
                raise ValueError(
                    f"metadata.name_servers has {len(name_servers)} items, exceeds 20"
                )
            for i, ns in enumerate(name_servers):
                if not isinstance(ns, str):
                    raise ValueError(
                        f"metadata.name_servers[{i}] must be str, got {type(ns).__name__}"
                    )
                if len(ns) > 500:
                    raise ValueError(
                        f"metadata.name_servers[{i}] length {len(ns)} exceeds 500"
                    )
        validated['name_servers'] = name_servers

    # whois_raw: str | None (plain text, max 10KB)
    if 'whois_raw' in value:
        whois_raw = value['whois_raw']
        if whois_raw is not None:
            if not isinstance(whois_raw, str):
                raise ValueError(
                    f"metadata.whois_raw must be str, got {type(whois_raw).__name__}"
                )
            if len(whois_raw) > 10240:  # 10KB limit
                raise ValueError(
                    f"metadata.whois_raw length {len(whois_raw)} exceeds 10KB"
                )
        validated['whois_raw'] = whois_raw

    # ssl_valid: bool | None
    if 'ssl_valid' in value:
        ssl_valid = value['ssl_valid']
        if ssl_valid is not None:
            if not isinstance(ssl_valid, bool):
                raise ValueError(
                    f"metadata.ssl_valid must be bool, got {type(ssl_valid).__name__}"
                )
        validated['ssl_valid'] = ssl_valid

    # ssl_issuer: str | None
    if 'ssl_issuer' in value:
        ssl_issuer = value['ssl_issuer']
        if ssl_issuer is not None:
            if not isinstance(ssl_issuer, str):
                raise ValueError(
                    f"metadata.ssl_issuer must be str, got {type(ssl_issuer).__name__}"
                )
            if len(ssl_issuer) > 200:
                raise ValueError(
                    f"metadata.ssl_issuer length {len(ssl_issuer)} exceeds 200"
                )
        validated['ssl_issuer'] = ssl_issuer

    # resolved_ips: List[str] | None
    if 'resolved_ips' in value:
        resolved_ips = value['resolved_ips']
        if resolved_ips is not None:
            if not isinstance(resolved_ips, list):
                raise ValueError(
                    f"metadata.resolved_ips must be list, got {type(resolved_ips).__name__}"
                )
            if len(resolved_ips) > 50:
                raise ValueError(
                    f"metadata.resolved_ips has {len(resolved_ips)} items, exceeds 50"
                )
            for i, ip in enumerate(resolved_ips):
                if not isinstance(ip, str):
                    raise ValueError(
                        f"metadata.resolved_ips[{i}] must be str, got {type(ip).__name__}"
                    )
                if len(ip) > 100:
                    raise ValueError(
                        f"metadata.resolved_ips[{i}] length {len(ip)} exceeds 100"
                    )
        validated['resolved_ips'] = resolved_ips

    # mx_records: List[str] | None
    if 'mx_records' in value:
        mx_records = value['mx_records']
        if mx_records is not None:
            if not isinstance(mx_records, list):
                raise ValueError(
                    f"metadata.mx_records must be list, got {type(mx_records).__name__}"
                )
            if len(mx_records) > 50:
                raise ValueError(
                    f"metadata.mx_records has {len(mx_records)} items, exceeds 50"
                )
            for i, mx in enumerate(mx_records):
                if not isinstance(mx, str):
                    raise ValueError(
                        f"metadata.mx_records[{i}] must be str, got {type(mx).__name__}"
                    )
                if len(mx) > 500:
                    raise ValueError(
                        f"metadata.mx_records[{i}] length {len(mx)} exceeds 500"
                    )
        validated['mx_records'] = mx_records

    # rdns: str | None
    if 'rdns' in value:
        rdns = value['rdns']
        if rdns is not None:
            if not isinstance(rdns, str):
                raise ValueError(
                    f"metadata.rdns must be str, got {type(rdns).__name__}"
                )
            if len(rdns) > 500:
                raise ValueError(
                    f"metadata.rdns length {len(rdns)} exceeds 500"
                )
        validated['rdns'] = rdns

    # ti_summary: dict | None (TI result from check_url_against_feeds)
    if 'ti_summary' in value:
        ti_summary = value['ti_summary']
        if ti_summary is not None:
            if not isinstance(ti_summary, dict):
                raise ValueError(
                    f"metadata.ti_summary must be dict, got {type(ti_summary).__name__}"
                )
            
            # Validate TI result structure explicitly
            validated_ti = {}
            
            # ti_hits: int
            if 'ti_hits' in ti_summary:
                ti_hits = ti_summary['ti_hits']
                if not isinstance(ti_hits, int):
                    raise ValueError("metadata.ti_summary.ti_hits must be int")
                if ti_hits < 0:
                    raise ValueError("metadata.ti_summary.ti_hits must be >= 0")
                validated_ti['ti_hits'] = ti_hits
            
            # ti_sources: List[str]
            if 'ti_sources' in ti_summary:
                ti_sources = ti_summary['ti_sources']
                if not isinstance(ti_sources, list):
                    raise ValueError("metadata.ti_summary.ti_sources must be list")
                if len(ti_sources) > 20:
                    raise ValueError(
                        f"metadata.ti_summary.ti_sources has {len(ti_sources)} items, exceeds 20"
                    )
                for i, src in enumerate(ti_sources):
                    if not isinstance(src, str):
                        raise ValueError(
                            f"metadata.ti_summary.ti_sources[{i}] must be str"
                        )
                    if len(src) > 100:
                        raise ValueError(
                            f"metadata.ti_summary.ti_sources[{i}] length exceeds 100"
                        )
                validated_ti['ti_sources'] = ti_sources
            
            # is_exact_url_match: bool
            if 'is_exact_url_match' in ti_summary:
                is_exact = ti_summary['is_exact_url_match']
                if not isinstance(is_exact, bool):
                    raise ValueError("metadata.ti_summary.is_exact_url_match must be bool")
                validated_ti['is_exact_url_match'] = is_exact
            
            # details: dict (limited fields)
            if 'details' in ti_summary:
                details = ti_summary['details']
                if not isinstance(details, dict):
                    raise ValueError("metadata.ti_summary.details must be dict")
                
                validated_details = {}
                if 'domain' in details:
                    domain = details['domain']
                    if domain is not None and not isinstance(domain, str):
                        raise ValueError("metadata.ti_summary.details.domain must be str")
                    if domain is not None and len(domain) > 500:
                        raise ValueError("metadata.ti_summary.details.domain length exceeds 500")
                    validated_details['domain'] = domain
                
                if 'matched_sources' in details:
                    matched = details['matched_sources']
                    if not isinstance(matched, list):
                        raise ValueError("metadata.ti_summary.details.matched_sources must be list")
                    for i, src in enumerate(matched):
                        if not isinstance(src, str):
                            raise ValueError(
                                f"metadata.ti_summary.details.matched_sources[{i}] must be str"
                            )
                    validated_details['matched_sources'] = matched
                
                # Reject unknown nested fields in details
                for field in details:
                    if field not in {'domain', 'matched_sources'}:
                        raise ValueError(
                            f"Unknown field 'metadata.ti_summary.details.{field}' not in schema"
                        )
                
                validated_ti['details'] = validated_details
            
            # status: str
            if 'status' in ti_summary:
                status = ti_summary['status']
                if not isinstance(status, str):
                    raise ValueError("metadata.ti_summary.status must be str")
                if len(status) > 50:
                    raise ValueError("metadata.ti_summary.status length exceeds 50")
                validated_ti['status'] = status
            
            # unavailable_sources: List[str]
            if 'unavailable_sources' in ti_summary:
                unavail = ti_summary['unavailable_sources']
                if not isinstance(unavail, list):
                    raise ValueError("metadata.ti_summary.unavailable_sources must be list")
                for i, src in enumerate(unavail):
                    if not isinstance(src, str):
                        raise ValueError(
                            f"metadata.ti_summary.unavailable_sources[{i}] must be str"
                        )
                validated_ti['unavailable_sources'] = unavail
            
            # reason: str (optional)
            if 'reason' in ti_summary:
                reason = ti_summary['reason']
                if reason is not None and not isinstance(reason, str):
                    raise ValueError("metadata.ti_summary.reason must be str")
                if reason is not None and len(reason) > 500:
                    raise ValueError("metadata.ti_summary.reason length exceeds 500")
                validated_ti['reason'] = reason
            
            # Reject unknown top-level fields in ti_summary
            known_ti_fields = {
                'ti_hits', 'ti_sources', 'is_exact_url_match', 'details',
                'status', 'unavailable_sources', 'reason'
            }
            for field in ti_summary:
                if field not in known_ti_fields:
                    raise ValueError(
                        f"Unknown field 'metadata.ti_summary.{field}' not in schema"
                    )
            
            validated['ti_summary'] = validated_ti
        else:
            validated['ti_summary'] = None

    # error: str | None
    if 'error' in value:
        error = value['error']
        if error is not None:
            if not isinstance(error, str):
                raise ValueError(
                    f"metadata.error must be str, got {type(error).__name__}"
                )
            if len(error) > 1000:
                raise ValueError(
                    f"metadata.error length {len(error)} exceeds 1000"
                )
        validated['error'] = error

    # ssl_error: str | None
    if 'ssl_error' in value:
        ssl_error = value['ssl_error']
        if ssl_error is not None:
            if not isinstance(ssl_error, str):
                raise ValueError(
                    f"metadata.ssl_error must be str, got {type(ssl_error).__name__}"
                )
            if len(ssl_error) > 1000:
                raise ValueError(
                    f"metadata.ssl_error length {len(ssl_error)} exceeds 1000"
                )
        validated['ssl_error'] = ssl_error

    # status: str | None (for restricted results)
    if 'status' in value:
        status = value['status']
        if status is not None:
            if not isinstance(status, str):
                raise ValueError(
                    f"metadata.status must be str, got {type(status).__name__}"
                )
            if len(status) > 50:
                raise ValueError(
                    f"metadata.status length {len(status)} exceeds 50"
                )
        validated['status'] = status

    # reason: str | None (for restricted results)
    if 'reason' in value:
        reason = value['reason']
        if reason is not None:
            if not isinstance(reason, str):
                raise ValueError(
                    f"metadata.reason must be str, got {type(reason).__name__}"
                )
            if len(reason) > 500:
                raise ValueError(
                    f"metadata.reason length {len(reason)} exceeds 500"
                )
        validated['reason'] = reason

    # Reject unknown fields (strict schema enforcement)
    known_fields = {
        'domain', 'registrable_domain', 'age_days', 'created', 'registrar',
        'name_servers', 'whois_raw', 'ssl_valid', 'ssl_issuer', 'resolved_ips',
        'mx_records', 'rdns', 'ti_summary', 'error', 'ssl_error', 'status', 'reason'
    }
    for field in value:
        if field not in known_fields:
            raise ValueError(
                f"Unknown field 'metadata.{field}' not in schema"
            )

    return validated


def validate_redirect_analysis_schema(value: Any, required: bool = True) -> dict | None:
    """
    Validate redirect_analysis nested schema.

    Schema (from domain_service.py:_build_redirect_analysis()):
    {
        'resolution_state': str,         # 'success', 'blocked', 'failed'
        'final_url': str,
        'original_url': str,
        'redirect_chain': List[str],
        'num_redirects': int,
        'suspicious_redirects': bool,
        'loop_detected': bool,
        'has_meta_refresh': bool,
        'errors': List[str],
        'blocked_reason': str | None
    }

    Args:
        value: redirect_analysis dict to validate
        required: Whether field is required

    Returns:
        Validated redirect_analysis dict or None if not required and absent

    Raises:
        ValueError: If validation fails
    """
    if value is None:
        if required:
            raise ValueError("Required field 'redirect_analysis' is None")
        return None

    if not isinstance(value, dict):
        raise ValueError(
            f"Field 'redirect_analysis' must be dict, got {type(value).__name__}"
        )

    validated = {}

    # resolution_state: str (enum)
    if 'resolution_state' in value:
        resolution_state = value['resolution_state']
        if not isinstance(resolution_state, str):
            raise ValueError("redirect_analysis.resolution_state must be str")
        # Actual values from redirect_unwrapper.py: completed, blocked, failed, loop, limit_exceeded, unavailable
        if resolution_state not in ['completed', 'blocked', 'failed', 'loop', 'limit_exceeded', 'unavailable']:
            raise ValueError(
                f"redirect_analysis.resolution_state invalid: {resolution_state}"
            )
        validated['resolution_state'] = resolution_state

    # original_url: str
    if 'original_url' in value:
        original_url = value['original_url']
        if not isinstance(original_url, str):
            raise ValueError("redirect_analysis.original_url must be str")
        if len(original_url) > 2048:
            raise ValueError("redirect_analysis.original_url length exceeds 2048")
        validated['original_url'] = original_url

    # final_url: str
    if 'final_url' in value:
        final_url = value['final_url']
        if not isinstance(final_url, str):
            raise ValueError("redirect_analysis.final_url must be str")
        if len(final_url) > 2048:
            raise ValueError("redirect_analysis.final_url length exceeds 2048")
        validated['final_url'] = final_url

    # redirect_chain: List[dict]  (hop objects with strict schema)
    if 'redirect_chain' in value:
        redirect_chain = value['redirect_chain']
        if not isinstance(redirect_chain, list):
            raise ValueError("redirect_analysis.redirect_chain must be list")
        if len(redirect_chain) > 20:
            raise ValueError(
                f"redirect_analysis.redirect_chain has {len(redirect_chain)} items, exceeds 20"
            )
        
        validated_chain = []
        for i, hop in enumerate(redirect_chain):
            # Accept both dict (hop object) and str (URL)
            if isinstance(hop, dict):
                # Validate hop dict structure with strict field allowlist
                validated_hop = {}
                
                # url: str (required)
                if 'url' not in hop:
                    raise ValueError(
                        f"redirect_analysis.redirect_chain[{i}] missing required 'url' field"
                    )
                url = hop['url']
                if not isinstance(url, str):
                    raise ValueError(
                        f"redirect_analysis.redirect_chain[{i}].url must be str, got {type(url).__name__}"
                    )
                if len(url) > 2048:
                    raise ValueError(
                        f"redirect_analysis.redirect_chain[{i}].url length exceeds 2048"
                    )
                validated_hop['url'] = url
                
                # status_code: int | str | None (optional)
                if 'status_code' in hop:
                    status_code = hop['status_code']
                    if status_code is not None:
                        # Explicitly reject boolean (bool is subclass of int in Python)
                        if isinstance(status_code, bool):
                            raise ValueError(
                                f"redirect_analysis.redirect_chain[{i}].status_code must not be boolean, got: {status_code}"
                            )
                        # Accept int or str (browser "JS/Meta" status)
                        if not isinstance(status_code, (int, str)):
                            raise ValueError(
                                f"redirect_analysis.redirect_chain[{i}].status_code must be int or str"
                            )
                        if isinstance(status_code, str) and len(status_code) > 50:
                            raise ValueError(
                                f"redirect_analysis.redirect_chain[{i}].status_code length exceeds 50"
                            )
                    validated_hop['status_code'] = status_code
                
                # note: str | None (optional)
                if 'note' in hop:
                    note = hop['note']
                    if note is not None:
                        if not isinstance(note, str):
                            raise ValueError(
                                f"redirect_analysis.redirect_chain[{i}].note must be str"
                            )
                        if len(note) > 200:
                            raise ValueError(
                                f"redirect_analysis.redirect_chain[{i}].note length exceeds 200"
                            )
                    validated_hop['note'] = note
                
                # Reject unknown fields in hop dict
                known_hop_fields = {'url', 'status_code', 'note'}
                for field in hop:
                    if field not in known_hop_fields:
                        raise ValueError(
                            f"Unknown field 'redirect_analysis.redirect_chain[{i}].{field}' not in schema"
                        )
                
                validated_chain.append(validated_hop)
                
            elif isinstance(hop, str):
                # Accept plain URL string
                if len(hop) > 2048:
                    raise ValueError(
                        f"redirect_analysis.redirect_chain[{i}] length exceeds 2048"
                    )
                validated_chain.append(hop)
            else:
                raise ValueError(
                    f"redirect_analysis.redirect_chain[{i}] must be dict or str, got {type(hop).__name__}"
                )
        
        validated['redirect_chain'] = validated_chain

    # num_redirects: int
    if 'num_redirects' in value:
        num_redirects = value['num_redirects']
        if not isinstance(num_redirects, int):
            raise ValueError("redirect_analysis.num_redirects must be int")
        if num_redirects < 0:
            raise ValueError("redirect_analysis.num_redirects must be >= 0")
        validated['num_redirects'] = num_redirects

    # loop_detected: bool
    if 'loop_detected' in value:
        loop_detected = value['loop_detected']
        if not isinstance(loop_detected, bool):
            raise ValueError("redirect_analysis.loop_detected must be bool")
        validated['loop_detected'] = loop_detected

    # has_meta_refresh: bool
    if 'has_meta_refresh' in value:
        has_meta_refresh = value['has_meta_refresh']
        if not isinstance(has_meta_refresh, bool):
            raise ValueError("redirect_analysis.has_meta_refresh must be bool")
        validated['has_meta_refresh'] = has_meta_refresh

    # suspicious_redirects: bool
    if 'suspicious_redirects' in value:
        suspicious_redirects = value['suspicious_redirects']
        if not isinstance(suspicious_redirects, bool):
            raise ValueError("redirect_analysis.suspicious_redirects must be bool")
        validated['suspicious_redirects'] = suspicious_redirects

    # errors: List[str]
    if 'errors' in value:
        errors = value['errors']
        if not isinstance(errors, list):
            raise ValueError("redirect_analysis.errors must be list")
        if len(errors) > 50:
            raise ValueError(
                f"redirect_analysis.errors has {len(errors)} items, exceeds 50"
            )
        for i, error in enumerate(errors):
            if not isinstance(error, str):
                raise ValueError(
                    f"redirect_analysis.errors[{i}] must be str"
                )
            if len(error) > 500:
                raise ValueError(
                    f"redirect_analysis.errors[{i}] length exceeds 500"
                )
        validated['errors'] = errors

    # blocked_reason: str | None
    if 'blocked_reason' in value:
        blocked_reason = value['blocked_reason']
        if blocked_reason is not None:
            if not isinstance(blocked_reason, str):
                raise ValueError("redirect_analysis.blocked_reason must be str")
            if len(blocked_reason) > 500:
                raise ValueError(
                    "redirect_analysis.blocked_reason length exceeds 500"
                )
        validated['blocked_reason'] = blocked_reason

    # Reject unknown fields
    known_fields = {
        'resolution_state', 'original_url', 'final_url', 'redirect_chain',
        'num_redirects', 'suspicious_redirects', 'loop_detected',
        'has_meta_refresh', 'errors', 'blocked_reason'
    }
    for field in value:
        if field not in known_fields:
            raise ValueError(
                f"Unknown field 'redirect_analysis.{field}' not in schema"
            )

    return validated


def validate_ti_status_schema(value: Any, required: bool = True) -> dict | None:
    """
    Validate ti_status nested schema.

    Schema (from domain_service.py:155-166):
    {
        'status': str,                      # 'available', 'unavailable', 'error'
        'url_scope': str,                   # 'final_url', 'original_url'
        'reason': str | None,
        'unavailable_sources': List[str] | None
    }

    Args:
        value: ti_status dict to validate
        required: Whether field is required

    Returns:
        Validated ti_status dict or None if not required and absent

    Raises:
        ValueError: If validation fails
    """
    if value is None:
        if required:
            raise ValueError("Required field 'ti_status' is None")
        return None

    if not isinstance(value, dict):
        raise ValueError(
            f"Field 'ti_status' must be dict, got {type(value).__name__}"
        )

    validated = {}

    # status: str (enum)
    if 'status' in value:
        status = value['status']
        if not isinstance(status, str):
            raise ValueError("ti_status.status must be str")
        if status not in ['available', 'unavailable', 'error']:
            raise ValueError(f"ti_status.status invalid: {status}")
        validated['status'] = status

    # url_scope: str (enum)
    if 'url_scope' in value:
        url_scope = value['url_scope']
        if not isinstance(url_scope, str):
            raise ValueError("ti_status.url_scope must be str")
        if url_scope not in ['final_url', 'original_url']:
            raise ValueError(f"ti_status.url_scope invalid: {url_scope}")
        validated['url_scope'] = url_scope

    # reason: str | None
    if 'reason' in value:
        reason = value['reason']
        if reason is not None:
            if not isinstance(reason, str):
                raise ValueError("ti_status.reason must be str")
            if len(reason) > 500:
                raise ValueError("ti_status.reason length exceeds 500")
        validated['reason'] = reason

    # unavailable_sources: List[str] | None
    if 'unavailable_sources' in value:
        unavailable_sources = value['unavailable_sources']
        if unavailable_sources is not None:
            if not isinstance(unavailable_sources, list):
                raise ValueError("ti_status.unavailable_sources must be list")
            if len(unavailable_sources) > 10:
                raise ValueError(
                    f"ti_status.unavailable_sources has {len(unavailable_sources)} items, exceeds 10"
                )
            for i, source in enumerate(unavailable_sources):
                if not isinstance(source, str):
                    raise ValueError(
                        f"ti_status.unavailable_sources[{i}] must be str"
                    )
                if len(source) > 100:
                    raise ValueError(
                        f"ti_status.unavailable_sources[{i}] length exceeds 100"
                    )
        validated['unavailable_sources'] = unavailable_sources

    # Reject unknown fields
    known_fields = {'status', 'url_scope', 'reason', 'unavailable_sources'}
    for field in value:
        if field not in known_fields:
            raise ValueError(
                f"Unknown field 'ti_status.{field}' not in schema"
            )

    return validated


def validate_ti_details_schema(value: Any, required: bool = False) -> dict | None:
    """
    Validate ti_details nested schema.

    Schema (from ti_integration.py:check_url_against_feeds()):
    {
        'ti_hits': int,
        'ti_sources': List[str],
        'is_blacklisted': bool,
        'status': str,
        'threat_type': str | None,
        'first_seen': str | None,          # ISO date
        'last_seen': str | None            # ISO date
    }

    Note: This field is conditional (only present if ti_hits > 0)

    Args:
        value: ti_details dict to validate
        required: Whether field is required (False for conditional)

    Returns:
        Validated ti_details dict or None if not required and absent

    Raises:
        ValueError: If validation fails
    """
    if value is None:
        if required:
            raise ValueError("Required field 'ti_details' is None")
        return None

    if not isinstance(value, dict):
        raise ValueError(
            f"Field 'ti_details' must be dict, got {type(value).__name__}"
        )

    validated = {}

    # ti_hits: int
    if 'ti_hits' in value:
        ti_hits = value['ti_hits']
        if not isinstance(ti_hits, int):
            raise ValueError("ti_details.ti_hits must be int")
        if ti_hits < 0:
            raise ValueError("ti_details.ti_hits must be >= 0")
        validated['ti_hits'] = ti_hits

    # ti_sources: List[str]
    if 'ti_sources' in value:
        ti_sources = value['ti_sources']
        if not isinstance(ti_sources, list):
            raise ValueError("ti_details.ti_sources must be list")
        if len(ti_sources) > 20:
            raise ValueError(
                f"ti_details.ti_sources has {len(ti_sources)} items, exceeds 20"
            )
        for i, source in enumerate(ti_sources):
            if not isinstance(source, str):
                raise ValueError(
                    f"ti_details.ti_sources[{i}] must be str"
                )
            if len(source) > 100:
                raise ValueError(
                    f"ti_details.ti_sources[{i}] length exceeds 100"
                )
        validated['ti_sources'] = ti_sources

    # is_blacklisted: bool
    if 'is_blacklisted' in value:
        is_blacklisted = value['is_blacklisted']
        if not isinstance(is_blacklisted, bool):
            raise ValueError("ti_details.is_blacklisted must be bool")
        validated['is_blacklisted'] = is_blacklisted

    # status: str
    if 'status' in value:
        status = value['status']
        if not isinstance(status, str):
            raise ValueError("ti_details.status must be str")
        if len(status) > 50:
            raise ValueError("ti_details.status length exceeds 50")
        validated['status'] = status

    # threat_type: str | None
    if 'threat_type' in value:
        threat_type = value['threat_type']
        if threat_type is not None:
            if not isinstance(threat_type, str):
                raise ValueError("ti_details.threat_type must be str")
            if len(threat_type) > 100:
                raise ValueError(
                    "ti_details.threat_type length exceeds 100"
                )
        validated['threat_type'] = threat_type

    # first_seen: str | None (ISO date)
    if 'first_seen' in value:
        first_seen = value['first_seen']
        if first_seen is not None:
            if not isinstance(first_seen, str):
                raise ValueError("ti_details.first_seen must be str")
            if len(first_seen) > 50:
                raise ValueError(
                    "ti_details.first_seen length exceeds 50"
                )
        validated['first_seen'] = first_seen

    # last_seen: str | None (ISO date)
    if 'last_seen' in value:
        last_seen = value['last_seen']
        if last_seen is not None:
            if not isinstance(last_seen, str):
                raise ValueError("ti_details.last_seen must be str")
            if len(last_seen) > 50:
                raise ValueError(
                    "ti_details.last_seen length exceeds 50"
                )
        validated['last_seen'] = last_seen

    # Reject unknown fields
    known_fields = {
        'ti_hits', 'ti_sources', 'is_blacklisted', 'status',
        'threat_type', 'first_seen', 'last_seen'
    }
    for field in value:
        if field not in known_fields:
            raise ValueError(
                f"Unknown field 'ti_details.{field}' not in schema"
            )

    return validated


# =============================================================================
# 3. CACHE CONSTRUCTION
# =============================================================================

def construct_cache_payload(risk_result: dict) -> dict:
    """
    Construct cache payload from explicit validated metadata fields.

    Privacy Guarantee:
    - Starts with empty payload
    - Copies only validated metadata
    - No HTML fields in any schema
    - Unknown fields rejected

    Args:
        risk_result: Complete domain analysis result

    Returns:
        Validated metadata-only cache payload

    Raises:
        ValueError: If validation fails
    """
    # 1. Start with empty payload (structural guarantee)
    cache_payload = {}

    # 2. Extract and validate each approved field explicitly

    # Primitive fields (direct validation)
    cache_payload['domain_score'] = validate_float(
        risk_result.get('domain_score'),
        field_name='domain_score',
        min_val=0.0, max_val=1.0, required=True
    )

    cache_payload['domain_risk_level'] = validate_enum(
        risk_result.get('domain_risk_level'),
        field_name='domain_risk_level',
        allowed_values=['safe', 'suspicious', 'phishing', 'unavailable'],
        required=True
    )

    cache_payload['status'] = validate_enum(
        risk_result.get('status'),
        field_name='status',
        allowed_values=['available', 'restricted', 'unavailable'],
        required=True
    )

    cache_payload['original_url'] = validate_string(
        risk_result.get('original_url'),
        field_name='original_url',
        max_length=2048,
        required=True
    )

    cache_payload['final_url'] = validate_string(
        risk_result.get('final_url'),
        field_name='final_url',
        max_length=2048,
        required=True
    )

    # List fields (structured validation)
    cache_payload['domain_signals'] = validate_string_list(
        risk_result.get('domain_signals'),
        field_name='domain_signals',
        required=True,
        max_items=100,
        max_item_length=200
    )

    cache_payload['redirect_chain'] = validate_string_list(
        risk_result.get('redirect_chain'),
        field_name='redirect_chain',
        required=True,
        max_items=20,
        max_item_length=2048
    )

    # Nested dict fields (schema validation)
    cache_payload['metadata'] = validate_metadata_schema(
        risk_result.get('metadata'),
        required=True
    )

    cache_payload['redirect_analysis'] = validate_redirect_analysis_schema(
        risk_result.get('redirect_analysis'),
        required=True
    )

    cache_payload['ti_status'] = validate_ti_status_schema(
        risk_result.get('ti_status'),
        required=True
    )

    cache_payload['ti_details'] = validate_ti_details_schema(
        risk_result.get('ti_details'),
        required=False  # Conditional (only if ti_hits > 0)
    )

    # 3. Verify no HTML fields present (defensive check)
    html_fields = {
        'html_content', 'html_size_bytes', 'html_content_type',
        'html_encoding', 'html_capture_status', 'html_capture_error'
    }

    for html_field in html_fields:
        if html_field in cache_payload:
            raise ValueError(
                f"SECURITY VIOLATION: HTML field '{html_field}' in cache payload"
            )

    # 4. Return validated payload
    return cache_payload
