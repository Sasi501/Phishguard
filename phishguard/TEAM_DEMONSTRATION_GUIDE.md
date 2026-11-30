# PhishGuard Team Demonstration Guide

## Application Status: ✅ RUNNING

### Access URLs

**Frontend (Web UI):**
- URL: http://localhost:5173/
- Status: ✅ Running on Vite development server
- Features: Full web interface for URL scanning

**Backend API:**
- URL: http://127.0.0.1:8000
- Status: ✅ Running on Uvicorn with auto-reload
- Health Check: http://127.0.0.1:8000/api/health
- API Documentation: http://127.0.0.1:8000/docs (Swagger UI)

### Quick Start for Demo

1. **Open the Web Interface:**
   - Navigate to: http://localhost:5173/
   - The frontend is configured to proxy API requests to the backend

2. **Test URL Analysis:**
   - Enter a URL in the web interface (e.g., `https://example.com`)
   - Click "Analyze" or "Scan"
   - View the multi-engine analysis results

3. **View API Documentation:**
   - Navigate to: http://127.0.0.1:8000/docs
   - Interactive Swagger UI with all API endpoints
   - Try out endpoints directly from the browser

### Key Features to Demonstrate

#### 1. Multi-Engine Analysis
- **URL ML Engine**: Machine learning-based URL feature analysis
- **NLP Engine**: Natural language processing of page content
- **Vision Engine**: Screenshot and visual analysis
- **Domain Intelligence**: Domain reputation, DNS, and threat intelligence
- **XAI**: Explainable AI with feature importance
- **HITL**: Human-in-the-loop for uncertain cases

#### 2. Main API Endpoints

**Primary Scan Endpoint:**
```
POST /api/scan/
Body (form-data): url=https://example.com
```

**Individual Engine Endpoints:**
- POST /api/analyze-domain/ - Domain intelligence only
- POST /api/analyze-text/ - NLP analysis only
- POST /api/analyze-vision/ - Vision analysis only
- POST /api/unwrap-redirect/ - Redirect chain analysis
- POST /api/analyze-ensemble/ - Ensemble fusion

**Threat Intelligence:**
- GET /api/ti/status/ - Check TI feed status
- POST /api/ti/refresh/ - Refresh threat feeds

**HITL (Human-in-the-Loop):**
- POST /api/hitl/submit/ - Submit uncertain case
- GET /api/hitl/pending/ - View pending reviews
- POST /api/hitl/claim/ - Claim case for review (admin)
- POST /api/hitl/resolve/ - Resolve case (admin)

### Safe Test URLs

**Legitimate URLs (should return "safe"):**
- https://example.com
- https://www.google.com
- https://www.microsoft.com
- https://github.com

**Known Phishing URLs (use with caution):**
- Check OpenPhish feed: http://127.0.0.1:8000/api/ti/status/

### Process Management

**Backend Process:**
```powershell
# Location: d:\Works\phishguard\phishguard\backend
# Command: .\venv_win\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8000 --reload
# Terminal ID: 1
```

**Frontend Process:**
```powershell
# Location: d:\Works\phishguard\phishguard\frontend
# Command: npm run dev
# Terminal ID: 2
```

**Stop Services:**
- Use Ctrl+C in each terminal
- Or stop via Kiro process manager

**Restart Services:**
Run from project root (d:\Works\phishguard\phishguard):
```powershell
# Backend
cd backend
.\venv_win\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8000 --reload

# Frontend (in separate terminal)
cd frontend
npm run dev
```

### Architecture Overview

```
User Browser (localhost:5173)
    ↓
Vite Dev Server (Frontend)
    ↓ /api/* proxied to →
FastAPI Backend (127.0.0.1:8000)
    ↓
├─ URL ML Engine (CatBoost)
├─ NLP Engine (DistilBERT)
├─ Vision Engine (Screenshot analysis)
├─ Domain Intelligence (DNS, TI, redirects)
├─ Ensemble Fusion (Meta-learner)
└─ SQLite Database
```

### Health Verification

**Check Backend Health:**
```powershell
curl -UseBasicParsing http://127.0.0.1:8000/api/health
```

Expected response:
```json
{
  "status": "ok",
  "service": "PhishGuard FastAPI",
  "engines": {
    "url_ml": {"ready": true},
    "nlp": {"ready": true},
    "vision": {"ready": true},
    "domain": {"ready": true},
    "xai": {"ready": true},
    "hitl": {"ready": true},
    "database": {"ready": true}
  }
}
```

### Security Demonstration (Optional)

**⚠️ For security audit discussion only - DO NOT FIX during demo**

If demonstrating the credential leakage vulnerability discovered in audit:
1. See: `SECURITY_DEMONSTRATION_REPORT.md`
2. Run: `python SECURITY_DEMONSTRATION.py`
3. Files preserved separately from application

**Vulnerability Summary:**
- Location: `backend/domain_module/domain_service.py`
- Issue: `redirect_analysis.errors` field leaks raw exception messages
- Status: Documented for future remediation
- Impact: Credentials in URLs can be exposed in API responses

### Notes for Team

1. **Read-Only Demonstration**: Application runs with all current code (no modifications made)
2. **Security Findings**: Separate demonstration scripts available
3. **Performance**: First scan may be slower (model loading)
4. **Database**: SQLite at `backend/phishguard.db`
5. **Logs**: Check terminal outputs for detailed logging

### Troubleshooting

**Backend not responding:**
- Check terminal ID 1 for errors
- Verify port 8000 is not in use
- Check `backend/.env` file exists

**Frontend not loading:**
- Check terminal ID 2 for errors
- Verify port 5173 is not in use
- Run `npm install` if dependencies missing

**API calls failing:**
- Verify proxy configuration in `frontend/vite.config.ts`
- Check CORS settings in `backend/main.py`
- Review browser console for errors

---

**Demo prepared by:** Kiro AI
**Date:** November 21, 2026
**Project:** PhishGuard AI Phishing Detection System
**Status:** Both services running and ready for demonstration
