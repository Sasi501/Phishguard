# M67 Local Deployment — Credentials Checklist

**Status: Generated at start of deployment**

## Environment Variables Status

| Variable | Present | Required | Feature | Acquisition |
|---|---|---|---|---|
| `MONGODB_URI` | ✓ | **REQUIRED** | All persistence, analytics, dashboard | MongoDB Atlas free tier at mongodb.com/cloud/atlas |
| `MONGODB_TLS_ALLOW_INVALID_CERTIFICATES` | ✓ | Optional | Dev TLS override | Set to `true` only for self-signed certs |
| `APP_SECRET_KEY` | ✓ | **REQUIRED** | Session token signing | Random string: `python -c "import secrets; print(secrets.token_urlsafe(32))"` |
| `ADMIN_API_KEY` | ✓ | **REQUIRED** | Admin bootstrap, analyst registration | Random string (same method) |
| `GEMINI_API_KEY` | ✓ | Optional | NLP deep analysis, vision fallback | Google AI Studio: aistudio.google.com/apikey |
| `GEMINI_API_KEYS` | ✓ | Optional | Multi-key rotation for rate limits | Comma-separated multiple keys |
| `SCREENSHOT_ENABLED` | ✓ | Optional | Live screenshot capture via Selenium | Set to `1` to enable (requires Chrome/webdriver) |
| `DEBUG` | ✓ | Optional | Verbose error traces | `True` for local dev, `False` for production |
| `ALLOWED_HOSTS` | ✓ | Optional | Host header validation | Comma-separated: `localhost,127.0.0.1` |
| `REDIS_URL` | Missing | Optional | Distributed rate limiting | Redis instance URL (falls back to in-memory) |
| `TRUSTED_HOSTS` | Missing | Optional | DNS rebinding protection | Comma-separated trusted hostnames |
| `RATE_LIMIT_WINDOW` | Missing | Optional | Rate limit window seconds | Default: 60 |
| `RATE_LIMIT_REQUESTS` | Missing | Optional | Max requests per window | Default: 60 |
| `DB_RETRY_INTERVAL_SECONDS` | Missing | Optional | MongoDB reconnection interval | Default: 30 |

## Credential Sources

### MongoDB Atlas (REQUIRED)
- **Service**: MongoDB Atlas Free Tier (M0)
- **URL**: https://mongodb.com/cloud/atlas
- **Setup**: Create cluster → Get connection string → Add to `.env`
- **Format**: `mongodb+srv://<user>:<password>@<cluster>.mongodb.net/phishguard?retryWrites=true&w=majority`

### Gemini API (OPTIONAL - NLP/Vision enhancement)
- **Service**: Google AI Studio
- **URL**: https://aistudio.google.com/apikey
- **Free Tier**: 15 requests/minute, 1500 requests/day
- **Impact if missing**: NLP deep analysis unavailable, vision falls back to local ONNX
- **Multiple keys**: Create 3-5 keys for round-robin rate limit bypass

### Selenium/ChromeDriver (OPTIONAL - Screenshots)
- **Purpose**: Live website screenshot capture for vision analysis
- **Install**: `pip install selenium webdriver-manager`
- **Enable**: Set `SCREENSHOT_ENABLED=1`
- **Impact if missing**: Screenshots unavailable, vision analysis works with user-provided images only

## Validation

### Minimum viable configuration:
```bash
MONGODB_URI=mongodb+srv://...
APP_SECRET_KEY=<random-32-bytes>
ADMIN_API_KEY=<random-32-bytes>
DEBUG=True
ALLOWED_HOSTS=localhost,127.0.0.1
```

### Full-feature configuration:
Add Gemini API keys and enable screenshots.

## Security Notes

1. Never commit `.env` files to Git (already in `.gitignore`)
2. MongoDB URI contains credentials - treat as secret
3. `ADMIN_API_KEY` grants analyst registration - rotate after initial setup
4. `APP_SECRET_KEY` invalidates all sessions when rotated
5. `MONGODB_TLS_ALLOW_INVALID_CERTIFICATES=true` is dev-only
6. `DEBUG=True` exposes stack traces - production must use `False`

## Current Configuration Status

**Backend `.env`**: ✓ EXISTS  
**MongoDB**: Atlas (cloud) - no local mongod required  
**Python venv**: ✓ EXISTS at `phishguard/backend/venv`  
**Python version**: 3.13.7  
**Key dependencies**: fastapi, uvicorn, pymongo, motor, torch, transformers - ✓ INSTALLED

**Frontend `.env`**: ✗ MISSING (may not be required - will verify)
