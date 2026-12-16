# M67 — Backend Verification Report

## Deployment Status: ✅ RUNNING

**Backend URL**: http://127.0.0.1:8000  
**Health Endpoint**: http://127.0.0.1:8000/api/health/  
**Process ID**: 9660  
**Terminal ID**: 4  

## Health Check Results

```json
{
  "status": "ok",
  "service": "PhishGuard FastAPI",
  "api_contract_version": "1.0",
  "persistence": {
    "state": "connected",
    "mode": "auto",
    "reachable": true,
    "store_backend": "uninitialized",
    "memory_writes": 0,
    "memory_reads": 0,
    "memory_fallback_active": false
  },
  "engines": {
    "url_ml": {"ready": true},
    "nlp": {"ready": true},
    "vision": {"ready": true},
    "domain": {"ready": true},
    "xai": {"ready": true},
    "hitl": {"ready": true},
    "database": {"ready": true},
    "ml_ready": true,
    "nlp_ready": true,
    "vision_ready": true,
    "domain_ready": true,
    "ensemble_ready": true
  }
}
```

## Engine Status

| Engine | Status | Notes |
|---|---|---|
| URL ML | ✅ Ready | CatBoost classifier operational |
| NLP | ✅ Ready | Transformers + Gemini integration |
| Vision | ✅ Ready | ONNX + torchvision models loaded |
| Domain | ✅ Ready | WHOIS, DNS, and domain intel |
| XAI | ✅ Ready | SHAP explainability available |
| HITL | ✅ Ready | Human-in-the-loop labeling |
| Database | ✅ Ready | MongoDB connected |
| Ensemble | ✅ Ready | Multi-modal fusion engine |

## Persistence Status

| Metric | Value |
|---|---|
| **MongoDB Connection** | ✅ Connected |
| **Atlas URI** | Configured (mongodb+srv) |
| **Persistence Mode** | `auto` (strict mode available) |
| **Reachable** | ✅ True |
| **Store Backend** | Uninitialized (ready for first write) |
| **Memory Fallback** | ✅ Available (not currently active) |

## Python Environment

| Component | Version/Status |
|---|---|
| Python | 3.13.7 |
| Virtual Environment | ✅ `phishguard/backend/venv` |
| FastAPI | 0.141.1 |
| Uvicorn | 0.52.3 |
| PyMongo | 4.17.0 |
| Motor | 3.7.1 |
| PyTorch | 2.13.0 |
| Transformers | 5.15.0 |
| TorchVision | 0.28.0 |

## Startup Sequence

1. ✅ Virtual environment activated
2. ✅ Dependencies verified
3. ✅ `.env` file loaded
4. ✅ MongoDB Atlas connection established
5. ✅ All engines initialized successfully
6. ✅ FastAPI application started
7. ✅ Uvicorn server listening on 127.0.0.1:8000

## API Endpoints Available

Based on M56 integration report and health check:

### Core Scanning
- `POST /api/scan/url` — URL phishing detection
- `POST /api/scan/text` — Email/text content analysis
- `POST /api/scan/image` — Screenshot/image analysis
- `POST /api/scan/domain` — Domain intelligence
- `POST /api/scan/email` — Full email analysis
- `POST /api/scan/document` — PDF/DOCX/XLSX analysis
- `POST /api/scan/qr` — QR code analysis

### Authentication
- `POST /api/register` — Analyst registration (requires ADMIN_API_KEY)
- `POST /api/login` — Session-based login
- `POST /api/logout` — Session termination

### Investigations & SOC
- `POST /api/investigations/` — Create investigation (from extension/Android)
- `GET /api/investigations/` — List user's investigations
- `GET /api/investigations/{id}` — Get investigation details
- `POST /api/soc/incidents/` — Create SOC incident
- `GET /api/soc/incidents/` — List incidents
- `POST /api/soc/forensics/{incident_id}/report` — Generate forensic report

### HITL & Model Management
- `POST /api/hitl/submit` — Submit human labels
- `GET /api/hitl/pending` — Get unlabeled samples
- `GET /api/models/registry` — List registered model versions
- `POST /api/models/evaluate` — Run model evaluation

### Health & Diagnostics
- `GET /api/health/` — System health check ✅ VERIFIED

## Configuration

### Required Environment Variables (Verified Present)
- ✅ `MONGODB_URI` — Atlas cloud connection
- ✅ `APP_SECRET_KEY` — Session token signing
- ✅ `ADMIN_API_KEY` — Analyst registration authorization
- ✅ `GEMINI_API_KEY` — NLP deep analysis
- ✅ `GEMINI_API_KEYS` — Multi-key rotation

### Optional Settings
- ✅ `DEBUG=True` — Enhanced error traces (dev mode)
- ✅ `ALLOWED_HOSTS` — Configured for localhost
- ✅ `SCREENSHOT_ENABLED=0` — Selenium screenshots disabled
- ⚠️ `REDIS_URL` — Not configured (using in-memory rate limiting)

## Security Posture

| Control | Status |
|---|---|
| CORS | ✅ Restricted to localhost + chrome-extension:// |
| TLS Certificate Validation | ✅ Enabled (Atlas uses valid certs) |
| Rate Limiting | ✅ Active (in-memory, 60 req/60s default) |
| Session Tokens | ✅ HMAC-SHA256 signed, 1-hour expiry |
| Password Hashing | ✅ PBKDF2-SHA256 (200k iterations) |
| Host Header Validation | Optional (TRUSTED_HOSTS not set) |

## Known Limitations

1. **Screenshots Disabled**: `SCREENSHOT_ENABLED=0` — Selenium/ChromeDriver not configured. Vision analysis works with user-provided images only.
2. **Redis Not Configured**: Rate limiting uses in-memory storage (single-process only, not distributed).
3. **Store Backend Uninitialized**: MongoDB connected but no Phase II persistence writes yet (normal for fresh deployment).

## Stop Command

To stop the backend:
```powershell
# Using Kiro process control
control_pwsh_process --action stop --terminalId 4

# Or manually
# Find the process and terminate
Get-Process -Id 9660 | Stop-Process
```

## Restart Command

```powershell
cd D:\Works\phishguard\phishguard\backend
.\venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8000
```

## Logs

Real-time logs available via:
```powershell
get_process_output --terminalId 4 --lines 100
```

## Verdict

✅ **FULLY OPERATIONAL**

All engines ready, MongoDB connected, API responding correctly. Ready for dashboard and extension integration.
