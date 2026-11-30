"""Hard resource limits for email intake — defence against parser abuse."""

# Input size
MAX_EML_BYTES = 10 * 1024 * 1024          # 10 MB raw message
MAX_BASE64_CHARS = 14 * 1024 * 1024       # API transport bound

# MIME structure
MAX_MIME_DEPTH = 10
MAX_MIME_PARTS = 200
MAX_HEADER_BYTES = 256 * 1024             # unfolded header block cap
MAX_HEADERS_PER_NAME = 50

# Extracted content
MAX_BODY_TEXT_CHARS = 200_000             # decoded text retained for analysis
MAX_HTML_LINKS = 200                      # (href, anchor_text) pairs kept
MAX_URLS_REPORTED = 50                    # after dedupe
MAX_URLS_ML_SCORED = 25                   # per-URL ML scoring cap
MAX_ATTACHMENTS_REPORTED = 50
MAX_ATTACHMENT_HASH_BYTES = 25 * 1024 * 1024  # hash input cap (msg already ≤10MB)
MAX_SUBJECT_CHARS = 500

# DNS (optional live checks)
DNS_TIMEOUT = 4.0
MAX_DNS_QUERIES = 4                       # spf txt + dmarc txt per message
