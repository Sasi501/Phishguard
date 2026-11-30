# PhishGuard Phase I — Security Audit

**Audit date:** 2026-11-19

| # | Severity | File | Lines | Vulnerability | Confidence |
|---|----------|------|-------|---------------|------------|
| 1 | 🟠 HIGH | backend/HITL_ADMIN_GUIDE.md | 8 | Exposed configured admin API key in documentation | 10/10 |
| 2 | 🟠 HIGH | backend/ADMIN_KEY_QUICKREF.txt | 6,19,23,30 | Exposed configured admin API key in commands | 10/10 |
| 3 | 🟡 MEDIUM | extension/src/background.js | removed demo-token initialization | Placeholder authentication token could appear as a valid session | 9/10 |

## Verified controls

- Private, loopback, link-local and RFC1918 destinations are blocked before redirect resolution.
- Live `http://127.0.0.1:8000/` scan returned `restricted`/blocked rather than domain or redirect evidence.
- Screenshot capture validates destinations and defaults to placeholder output.
- MongoDB TLS certificate validation is enabled by default.
- Sensitive admin routes require `X-ADMIN-KEY` and deny when the key is not configured.
- Auth passwords are PBKDF2-HMAC-SHA256 with random salts.
- API and parser test suites cover SSRF and malformed-input cases.

## Remediation performed

- Replaced the exposed admin key in both documentation files with an environment-variable placeholder.
- Removed extension auto-provisioning of `pg_token=demo-token`.
- Verified no known exposed key or demo-token literals remain in the working tree.

## Remaining security work

1. Rotate the exposed key and purge it from Git history if the repository or files were shared.
2. Move secrets to environment/secret-manager provisioning; do not add real `.env` files.
3. Use constant-time or framework-native admin authentication with key rotation support.
4. Test DNS rebinding and add address pinning for redirect/screenshot fetches.
5. Add authentication and authorization tests for every protected endpoint.
6. Replace or constrain CDN-loaded extension runtime to control supply-chain risk.
7. Configure Redis-backed rate limiting for all production deployments.
