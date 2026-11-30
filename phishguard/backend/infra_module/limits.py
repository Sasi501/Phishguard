"""Hard bounds for infrastructure collection.  Every external lookup is
timeout-bounded; collection is rate-limited per registrable domain."""

import os

# Per-query DNS resolver lifetime (seconds).
DNS_LIFETIME = float(os.environ.get("INFRA_DNS_LIFETIME", "1.5"))
# TLS handshake / connect timeout.
TLS_TIMEOUT = float(os.environ.get("INFRA_TLS_TIMEOUT", "3.0"))
# Team Cymru ASN lookup lifetime.
ASN_LIFETIME = float(os.environ.get("INFRA_ASN_LIFETIME", "2.0"))
# Overall wall-clock budget for one collection.
TOTAL_BUDGET = float(os.environ.get("INFRA_TOTAL_BUDGET", "10.0"))

# Freshness window for cached reports.
CACHE_TTL = float(os.environ.get("INFRA_CACHE_TTL", "300"))
# Minimum interval between *live* collections for the same registrable domain.
MIN_COLLECT_INTERVAL = float(os.environ.get("INFRA_MIN_COLLECT_INTERVAL", "30"))

# Collection caps.
MAX_IPS_FOR_ASN = 3
MAX_DNS_ANSWER_CHARS = 4000
MAX_TXT_ANSWERS = 10
MAX_SAN_COUNT = 100
