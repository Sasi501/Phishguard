"""PhishGuard network egress security (M37).

Connect-time IP pinning for every protected outbound HTTP path so that the
address validated by DNS checks is the exact address the socket connects to —
closing the DNS-rebinding TOCTOU window identified in the M36 audit.
"""
