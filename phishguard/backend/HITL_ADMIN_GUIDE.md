# PhishGuard HITL Admin Access Guide

## 🔑 Your Admin API Key

Your HITL (Human-in-the-Loop) admin API key has been configured:

```
ADMIN_API_KEY=<generate-and-store-a-random-admin-key>
```

**⚠️ IMPORTANT**: Keep this key secure! It provides full administrative access to:
- HITL case management (review, resolve cases)
- Model registry operations (promote models)
- Audit log access

---

## 📋 How to Use HITL Admin Endpoints

All admin endpoints require the `X-ADMIN-KEY` header with your admin key.

### 1. View Pending Cases

Get all URLs submitted for human review:

```bash
curl -X GET http://localhost:8000/api/hitl/pending/ \
  -H "X-ADMIN-KEY: ${ADMIN_API_KEY}"
```

**Response:**
```json
[
  {
    "case_id": "507f1f77bcf86cd799439011",
    "url": "https://suspicious-site.com",
    "user_label": "phishing",
    "case_status": "pending",
    "submitted_at": 1234567890.0,
    "evidence_snapshot": { ... }
  }
]
```

---

### 2. Claim a Case for Review

Move a case to "under review" status:

```bash
curl -X POST http://localhost:8000/api/hitl/claim/ \
  -H "X-ADMIN-KEY: ${ADMIN_API_KEY}" \
  -F "url=https://suspicious-site.com" \
  -F "reviewer=admin"
```

---

### 3. Resolve a Case

Make a final verdict on a submitted URL:

```bash
# Mark as phishing
curl -X POST http://localhost:8000/api/hitl/resolve/ \
  -H "X-ADMIN-KEY: ${ADMIN_API_KEY}" \
  -F "url=https://suspicious-site.com" \
  -F "final_label=phishing" \
  -F "reviewer=admin" \
  -F "comment=Confirmed credential harvesting page"

# Mark as safe
curl -X POST http://localhost:8000/api/hitl/resolve/ \
  -H "X-ADMIN-KEY: ${ADMIN_API_KEY}" \
  -F "url=https://legitimate-site.com" \
  -F "final_label=safe" \
  -F "reviewer=admin" \
  -F "comment=False positive - legitimate login page"

# Mark as needs investigation
curl -X POST http://localhost:8000/api/hitl/resolve/ \
  -H "X-ADMIN-KEY: ${ADMIN_API_KEY}" \
  -F "url=https://unclear-site.com" \
  -F "final_label=needs_investigation" \
  -F "reviewer=admin" \
  -F "comment=Requires deeper analysis"
```

**Valid labels:**
- `phishing` - Confirmed malicious
- `safe` - Confirmed legitimate
- `suspicious` - Likely malicious but not confirmed
- `needs_investigation` - Requires more review

---

### 4. View Audit Logs

See all HITL activities:

```bash
curl -X GET http://localhost:8000/api/hitl/audit-logs/ \
  -H "X-ADMIN-KEY: ${ADMIN_API_KEY}"
```

**Response:**
```json
[
  {
    "url": "https://suspicious-site.com",
    "action": "Analyst verdict: phishing",
    "reviewer": "admin",
    "timestamp": 1234567890.0,
    "case_id": "507f1f77bcf86cd799439011",
    "comment": "Confirmed credential harvesting page"
  }
]
```

---

## 🔄 HITL Override Feature

When an admin resolves a case with a final verdict, that verdict **automatically overrides** future AI scans:

```bash
# 1. Admin resolves URL as phishing
curl -X POST http://localhost:8000/api/hitl/resolve/ \
  -H "X-ADMIN-KEY: ${ADMIN_API_KEY}" \
  -F "url=https://evil-site.com" \
  -F "final_label=phishing" \
  -F "reviewer=admin"

# 2. Any future scan of this URL will return:
{
  "ensemble_score_percent": 100.0,
  "confidence": 100.0,
  "ensemble_risk_level": "phishing",
  "xai_summary": "This website has been manually identified as phishing by security administrators.",
  "hitl_override": true
}
```

This ensures human expertise takes precedence over AI predictions.

---

## 🎯 Model Registry Admin Operations

### List All Models

```bash
curl -X GET http://localhost:8000/api/registry/models/
```

### Get Latest Model Version

```bash
curl -X GET http://localhost:8000/api/registry/models/meta_learner/latest
```

### Download Model Artifact (Admin Only)

```bash
curl -X GET http://localhost:8000/api/registry/models/meta_learner/versions/v1/artifact \
  -H "X-ADMIN-KEY: ${ADMIN_API_KEY}" \
  --output meta_learner_v1.pkl
```

### Promote Model to Production (Admin Only)

```bash
curl -X POST http://localhost:8000/api/registry/promote \
  -H "X-ADMIN-KEY: ${ADMIN_API_KEY}" \
  -F "name=meta_learner" \
  -F "version=v2"
```

---

## 🌐 Using with Frontend/Postman

### Headers Setup:
```
X-ADMIN-KEY: ${ADMIN_API_KEY}
Content-Type: multipart/form-data
```

### Example Postman Request:

1. **Method**: `POST`
2. **URL**: `http://localhost:8000/api/hitl/resolve/`
3. **Headers**:
   - `X-ADMIN-KEY`: `${ADMIN_API_KEY}`
4. **Body** (form-data):
   - `url`: `https://test-site.com`
   - `final_label`: `phishing`
   - `reviewer`: `admin`
   - `comment`: `Manual review completed`

---

## 🔒 Security Best Practices

1. **Never commit the `.env` file** - It's already in `.gitignore`
2. **Rotate the key periodically** - Generate a new random key every 90 days
3. **Use HTTPS in production** - Never send the admin key over unencrypted HTTP
4. **Log admin actions** - All HITL operations are automatically logged in `hitl_audit` collection
5. **Restrict access** - Only share this key with authorized security analysts

---

## 🚨 If Your Key is Compromised

1. Generate a new key:
   ```powershell
   -join ((48..57) + (65..90) + (97..122) | Get-Random -Count 32 | ForEach-Object {[char]$_})
   ```

2. Update `.env`:
   ```
   ADMIN_API_KEY=<new-key-here>
   ```

3. Restart the backend server:
   ```bash
   cd phishguard/backend
   uvicorn main:app --reload
   ```

---

## 📊 HITL Workflow Diagram

```
User submits URL for review
         ↓
    [PENDING QUEUE]
         ↓
Admin claims case (under_review)
         ↓
Admin investigates evidence
         ↓
Admin resolves with verdict
    ↓           ↓
[RESOLVED]  [NEEDS_INVESTIGATION]
    ↓
Future scans return
admin verdict override
```

---

## ✅ Quick Test

Test your admin key:

```bash
# Check backend health
curl http://localhost:8000/api/health/

# Submit a test case (no auth required)
curl -X POST http://localhost:8000/api/hitl/submit/ \
  -F "url=https://test-phishing.com" \
  -F "user_label=phishing"

# View pending cases (requires admin key)
curl -X GET http://localhost:8000/api/hitl/pending/ \
  -H "X-ADMIN-KEY: ${ADMIN_API_KEY}"

# If you see the pending case, your admin key is working! ✅
```

---

## 📞 Troubleshooting

### "Admin key not configured"
- Check that `ADMIN_API_KEY` is set in `.env`
- Restart the backend server

### "Forbidden"
- Verify the header name is exactly `X-ADMIN-KEY` (case-sensitive)
- Ensure the key matches exactly (no extra spaces)

### "Database unavailable"
- Check `MONGODB_URI` in `.env`
- Verify MongoDB Atlas connection string is correct
- Check network connectivity to MongoDB

---

**Your HITL system is now ready for admin operations!** 🎉
