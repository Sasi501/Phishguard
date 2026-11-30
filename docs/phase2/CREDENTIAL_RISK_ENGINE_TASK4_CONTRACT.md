# Task 4: Credential Risk Engine - Implementation Contract

**Module**: PhishGuard Aegis Phase II - Module 1 (Credential Submission Guardian)  
**Component**: Credential Risk Engine  
**Version**: 1.0.0-draft  
**Date**: 2025-01-24  
**Status**: Ready for Implementation  
**Prerequisites**: Tasks 1-3 Complete (Commits: 7c74f57, f6e94da, 7612221)

---

## 1. Executive Summary

The **Credential Risk Engine** aggregates evidence from Tasks 1-3 (HTML Parser, Field Detector, URL Analyzer) to assess the phishing risk of credential submission forms. This contract defines the implementation specification, input/output contracts, scoring algorithms, confidence representation, security requirements, and integration architecture.

**Implementation Approach**: Evidence-only contribution to existing XAI pipeline (no meta-learner retraining in Task 4).

**Estimated Effort**: 8-12 hours (solo developer).

---

## 2. Functional Requirements

### 2.1 Core Capabilities

1. **Evidence Aggregation**
   - Accept output from HTML Parser, Field Detector, URL Analyzer
   - Combine structural, semantic, and destination signals
   - Generate unified risk assessment per form

2. **Risk Scoring**
   - Calculate credential_risk_score (0.0-1.0, higher = more suspicious)
   - Provide confidence_score (0.0-1.0, higher = more confident)
   - Identify primary risk factors and their weights

3. **XAI Evidence Generation**
   - Format evidence for existing model_evidence structure
   - Preserve all supporting data for explainability
   - Align with Phase I evidence format (features dict + human explanation)

4. **Multiple Form Support**
   - Process all forms on a page independently
   - Aggregate page-level risk from form-level assessments
   - Identify highest-risk form and justify selection

### 2.2 Out of Scope (Phase II Module 2+)

- Meta-learner retraining with credential guardian features
- Real-time form interception/blocking
- User credential protection (vault integration)
- Dynamic JavaScript form submission tracking

---

## 3. Input Contract

### 3.1 Required Inputs

```python
# Input: Aggregated evidence from Tasks 1-3
class CredentialRiskInput(TypedDict):
    page_url: str                    # Original page URL (for logging/context)
    parsed_forms: List[ParsedForm]   # Output from HTMLParser.parse_forms()
    field_analyses: Dict[str, FieldAnalysis]  # form_identifier -> FieldDetector.analyze_fields()
    url_analyses: Dict[str, URLAnalysis]      # form_identifier -> URLAnalyzer.analyze_form_destination()
```

### 3.2 Input Validation Requirements

- `parsed_forms` must not be empty
- Each form in `field_analyses` must have matching `form_identifier` in `url_analyses`
- Forms with `analysis_status="error"` in URL analysis must be handled gracefully
- Missing or partial data must not crash engine (return partial assessment with low confidence)

### 3.3 Data Flow Diagram

```
HTML Source → HTMLParser → ParsedForm[]
                              ↓
                     FieldDetector → FieldAnalysis{}
                              ↓
                     URLAnalyzer → URLAnalysis{}
                              ↓
                   CredentialRiskEngine → RiskAssessment
                              ↓
                   FastAPI Response (XAI Evidence)
```

---

## 4. Output Contract

### 4.1 Primary Output Structure

```python
class FormRiskAssessment(TypedDict):
    """Risk assessment for a single credential form."""
    form_identifier: str              # Matches field_analyses/url_analyses keys
    risk_score: float                 # 0.0-1.0 (higher = more suspicious)
    confidence: float                 # 0.0-1.0 (higher = more confident in score)
    risk_level: str                   # "critical" | "high" | "medium" | "low" | "minimal"
    primary_risks: List[RiskFactor]   # Top contributing factors (ordered by weight)
    evidence_summary: str             # Human-readable 2-3 sentence explanation
    
    # Detailed evidence for XAI
    field_evidence: Dict[str, Any]    # From FieldDetector
    url_evidence: Dict[str, Any]      # From URLAnalyzer
    structural_evidence: Dict[str, Any]  # From HTMLParser
    
    # Metadata
    assessed_at: str                  # ISO 8601 timestamp
    engine_version: str               # "1.3.0" (version after Task 4)


class RiskFactor(TypedDict):
    """Individual risk contributor."""
    factor_id: str         # e.g., "cross_origin_submit", "password_no_tls"
    weight: float          # Contribution to final score (0.0-1.0)
    severity: str          # "critical" | "high" | "medium" | "low"
    description: str       # Human-readable explanation
    evidence: Dict[str, Any]  # Supporting data


class PageRiskAssessment(TypedDict):
    """Aggregated risk assessment for entire page."""
    page_url: str
    overall_risk_score: float         # Highest form score
    overall_confidence: float         # Weighted average confidence
    total_forms: int
    credential_forms: int             # Forms with detected credentials
    highest_risk_form: Optional[str]  # form_identifier of most suspicious form
    form_assessments: List[FormRiskAssessment]
    assessed_at: str
    engine_version: str
```

### 4.2 XAI Evidence Format

```python
class CredentialGuardianEvidence(TypedDict):
    """Evidence contribution to existing model_evidence structure."""
    source: str  # "credential_guardian_v1.3.0"
    features: Dict[str, Union[float, int, str, bool]]  # Numeric/categorical features
    risk_signals: List[Dict[str, Any]]  # Detected suspicious patterns
    explanation: str  # Human-readable summary (2-3 sentences)
    confidence: float  # 0.0-1.0
    metadata: Dict[str, Any]  # form_count, highest_risk_form, etc.
```

**Integration Point**: Add `credential_guardian` key to existing `model_evidence` dict in FastAPI response.

---

## 5. Risk Scoring Algorithm

### 5.1 Feature Categories and Weights

| Category | Base Weight | Features |
|----------|-------------|----------|
| **Destination Risk** | 0.40 | Cross-origin submit, suspicious domain, IP address destination, brand mismatch, external redirect |
| **Field Security** | 0.30 | Password field present, no autocomplete=off, visible password, autofill enabled, multiple password fields |
| **Structural Anomalies** | 0.20 | Hidden form, no labels, minimal fields, suspicious naming, data URIs |
| **Submit Manipulation** | 0.10 | JavaScript handlers override, multiple submit buttons with different actions, misleading button text |

### 5.2 Individual Risk Factors

#### High-Severity Factors (0.7-1.0)

1. **cross_origin_password_submit**
   - Condition: `has_password_field AND action_origin != page_origin`
   - Weight: 0.9
   - Evidence: `url_analyses[form].origin_comparison.is_cross_origin`

2. **ip_address_destination**
   - Condition: `action_url is IP address (IPv4/IPv6)`
   - Weight: 0.85
   - Evidence: `url_analyses[form].action_analysis.is_ip_address`

3. **brand_impersonation_with_credentials**
   - Condition: `has_credentials AND brand_mismatch detected`
   - Weight: 0.8
   - Evidence: `url_analyses[form].brand_mismatch`

4. **data_uri_credential_form**
   - Condition: `has_credentials AND action starts with data:`
   - Weight: 0.75
   - Evidence: `parsed_forms[i].action`

#### Medium-Severity Factors (0.4-0.6)

5. **external_redirect_detected**
   - Condition: `suspicious_indicators contains external_redirect_parameter`
   - Weight: 0.6
   - Evidence: `url_analyses[form].suspicious_indicators`

6. **password_field_autocomplete_enabled**
   - Condition: `password_field AND autocomplete != "off"`
   - Weight: 0.5
   - Evidence: `field_analyses[form].detected_fields.password`

7. **hidden_credential_form**
   - Condition: `has_credentials AND (form hidden OR all fields hidden)`
   - Weight: 0.55
   - Evidence: Check `parsed_forms[i]` for `style="display:none"`

8. **submit_button_override**
   - Condition: `button_overrides not empty`
   - Weight: 0.45
   - Evidence: `url_analyses[form].button_overrides`

#### Low-Severity Factors (0.1-0.3)

9. **minimal_credential_form**
   - Condition: `has_credentials AND total_fields < 3`
   - Weight: 0.3
   - Evidence: `field_analyses[form].total_fields`

10. **no_field_labels**
    - Condition: `has_credentials AND ≥50% fields missing labels`
    - Weight: 0.25
    - Evidence: Check `parsed_forms[i].inputs` for label attributes

11. **suspicious_field_names**
    - Condition: `field names contain obfuscated patterns (e.g., "x1", "data[]")`
    - Weight: 0.2
    - Evidence: `parsed_forms[i].inputs[].name`

### 5.3 Scoring Formula

```python
def calculate_risk_score(detected_factors: List[RiskFactor]) -> float:
    """
    Weighted sum of detected risk factors, capped at 1.0.
    
    Multiple high-severity factors compound risk.
    """
    if not detected_factors:
        return 0.0
    
    # Sum weighted contributions
    raw_score = sum(factor.weight for factor in detected_factors)
    
    # Apply category cap (prevent single category from dominating)
    category_scores = {}
    for factor in detected_factors:
        category = get_factor_category(factor.factor_id)
        category_scores[category] = category_scores.get(category, 0.0) + factor.weight
    
    # Cap each category at its base weight, then sum
    capped_score = sum(
        min(score, CATEGORY_WEIGHTS[cat]) 
        for cat, score in category_scores.items()
    )
    
    # Final cap at 1.0
    return min(capped_score, 1.0)
```

### 5.4 Confidence Calculation

```python
def calculate_confidence(form_data: dict, detected_factors: List[RiskFactor]) -> float:
    """
    Confidence based on data completeness and signal strength.
    
    Low confidence when:
    - Missing URL analysis (network errors)
    - Ambiguous field detection (no clear username/password)
    - Few detected factors (insufficient evidence)
    """
    confidence = 1.0
    
    # Penalize incomplete data
    if form_data['url_analysis']['analysis_status'] == 'error':
        confidence *= 0.6
    
    if not form_data['field_analysis']['has_credentials']:
        confidence *= 0.7
    
    # Penalize weak signals
    if len(detected_factors) == 0:
        confidence *= 0.5
    elif len(detected_factors) == 1 and detected_factors[0].weight < 0.4:
        confidence *= 0.7
    
    # Boost confidence for multiple corroborating factors
    if len(detected_factors) >= 3:
        confidence = min(confidence * 1.1, 1.0)
    
    return max(confidence, 0.1)  # Minimum 0.1 confidence
```

### 5.5 Risk Level Mapping

```python
def get_risk_level(risk_score: float) -> str:
    if risk_score >= 0.8:
        return "critical"
    elif risk_score >= 0.6:
        return "high"
    elif risk_score >= 0.4:
        return "medium"
    elif risk_score >= 0.2:
        return "low"
    else:
        return "minimal"
```

---

## 6. Implementation Specifications

### 6.1 Module Structure

```
backend/credential_module/
├── __init__.py                   # Update to v1.3.0, export RiskEngine
├── html_parser.py                # Unchanged (Task 1)
├── field_detector.py             # Unchanged (Task 2)
├── url_analyzer.py               # Unchanged (Task 3)
└── risk_engine.py                # NEW - Task 4 implementation
```

### 6.2 Public API

```python
class CredentialRiskEngine:
    """Task 4: Aggregates evidence and assesses credential submission risk."""
    
    def __init__(self, logger: Optional[logging.Logger] = None):
        """Initialize risk engine with optional custom logger."""
        pass
    
    def assess_form(
        self,
        form_data: ParsedForm,
        field_analysis: FieldAnalysis,
        url_analysis: URLAnalysis
    ) -> FormRiskAssessment:
        """
        Assess risk for a single credential form.
        
        Args:
            form_data: Output from HTMLParser.parse_forms()[i]
            field_analysis: Output from FieldDetector.analyze_fields(form_data)
            url_analysis: Output from URLAnalyzer.analyze_form_destination()
        
        Returns:
            FormRiskAssessment with score, confidence, and evidence
        
        Raises:
            ValueError: If inputs are invalid or incompatible
        """
        pass
    
    def assess_page(
        self,
        page_url: str,
        parsed_forms: List[ParsedForm],
        field_analyses: Dict[str, FieldAnalysis],
        url_analyses: Dict[str, URLAnalysis]
    ) -> PageRiskAssessment:
        """
        Assess risk for all credential forms on a page.
        
        Args:
            page_url: Original page URL
            parsed_forms: Output from HTMLParser.parse_forms()
            field_analyses: Dict[form_identifier, FieldAnalysis]
            url_analyses: Dict[form_identifier, URLAnalysis]
        
        Returns:
            PageRiskAssessment with per-form and aggregated risk
        
        Raises:
            ValueError: If inputs are empty or mismatched
        """
        pass
    
    def generate_xai_evidence(
        self,
        page_assessment: PageRiskAssessment
    ) -> CredentialGuardianEvidence:
        """
        Convert page assessment to XAI evidence format.
        
        Args:
            page_assessment: Output from assess_page()
        
        Returns:
            CredentialGuardianEvidence for model_evidence integration
        """
        pass
```

### 6.3 Internal Methods (Private)

```python
def _detect_risk_factors(
    self,
    form_data: ParsedForm,
    field_analysis: FieldAnalysis,
    url_analysis: URLAnalysis
) -> List[RiskFactor]:
    """Identify all applicable risk factors for a form."""
    pass

def _calculate_scores(
    self,
    risk_factors: List[RiskFactor],
    form_data: dict
) -> Tuple[float, float]:
    """Calculate risk_score and confidence. Returns (score, confidence)."""
    pass

def _generate_evidence_summary(
    self,
    risk_factors: List[RiskFactor],
    risk_level: str
) -> str:
    """Generate 2-3 sentence human-readable explanation."""
    pass

def _extract_structural_evidence(self, form_data: ParsedForm) -> Dict[str, Any]:
    """Extract relevant structural features from parsed form."""
    pass

def _aggregate_page_risk(
    self,
    form_assessments: List[FormRiskAssessment]
) -> Tuple[float, float, Optional[str]]:
    """Calculate page-level risk. Returns (score, confidence, highest_risk_form_id)."""
    pass
```

---

## 7. Security Requirements

### 7.1 Critical Requirements

1. **No Network Access**
   - Risk engine must NOT make any network calls
   - All URL analysis must use cached data from Task 3
   - Verify with `@patch('socket.socket')` in tests

2. **Input Validation**
   - Validate all input types and structures
   - Reject None/empty required fields with ValueError
   - Sanitize all string data before logging

3. **Error Handling**
   - Never expose internal paths/stack traces in output
   - Log errors with context but return graceful partial assessments
   - Handle missing/malformed data without crashing

4. **Data Privacy**
   - Never log field values (only field names/types)
   - Sanitize URLs before logging (remove query parameters)
   - No PII in evidence summaries

### 7.2 Secure Coding Patterns

```python
# Input validation
if not parsed_forms:
    raise ValueError("parsed_forms cannot be empty")

if not isinstance(risk_score, (int, float)) or not 0.0 <= risk_score <= 1.0:
    raise ValueError(f"Invalid risk_score: {risk_score}")

# Safe logging
logger.info(f"Assessing form: {form_identifier} (fields: {total_fields})")
# NOT: logger.info(f"Form data: {form_data}")  # Could leak PII

# Graceful degradation
try:
    url_risk = self._assess_url_risk(url_analysis)
except Exception as e:
    logger.warning(f"URL risk assessment failed: {e}")
    url_risk = 0.0  # Default to minimal risk on error
```

---

## 8. Testing Strategy

### 8.1 Unit Tests (Target: 50+ tests)

**Test File**: `backend/tests/test_credential_risk_engine.py`

#### Test Categories

1. **Risk Factor Detection (15 tests)**
   - Test each of 11 risk factors individually
   - Test factor combinations (high+high, high+low, etc.)
   - Test edge cases (missing data, malformed input)

2. **Risk Scoring (10 tests)**
   - Test score calculation with different factor weights
   - Test category capping (prevent single category dominance)
   - Test score boundaries (0.0, 0.5, 1.0)
   - Test multiple factors from same category

3. **Confidence Calculation (8 tests)**
   - Test confidence with complete data
   - Test confidence penalties (missing URL analysis, no credentials)
   - Test confidence boosts (multiple corroborating factors)
   - Test minimum confidence floor (0.1)

4. **Evidence Aggregation (10 tests)**
   - Test single-form assessment
   - Test multi-form page assessment
   - Test highest-risk form identification
   - Test page-level score aggregation

5. **XAI Evidence Generation (5 tests)**
   - Test evidence format compliance
   - Test feature extraction
   - Test explanation generation
   - Test metadata population

6. **Error Handling (5 tests)**
   - Test invalid inputs (None, empty, mismatched identifiers)
   - Test partial data handling (missing URL analysis)
   - Test graceful degradation

7. **Security Tests (5 tests)**
   - Test no network calls (`@patch('socket.socket')`)
   - Test input validation (reject malicious inputs)
   - Test safe logging (no PII leakage)
   - Test error message sanitization

### 8.2 Integration Tests (NEW - Target: 5 tests)

**Test File**: `backend/tests/test_credential_integration.py`

1. **End-to-End Pipeline**
   - HTML source → Parser → Detector → Analyzer → RiskEngine → XAI Evidence
   - Verify data contracts at each stage
   - Test with real-world phishing examples

2. **Multiple Forms Handling**
   - Test page with login + search + comment forms
   - Verify only credential forms assessed
   - Verify correct form identifier propagation

3. **Error Recovery**
   - Test with network-unreachable URL analysis
   - Test with malformed HTML
   - Verify partial assessments with low confidence

4. **Performance**
   - Test with 10+ forms on single page
   - Verify execution time < 100ms per form

5. **XAI Integration**
   - Test evidence format compatibility with existing model_evidence
   - Verify feature names don't conflict with Phase I features

### 8.3 Test Data Requirements

```python
# Fixture: High-risk credential form
HIGH_RISK_FORM = {
    "parsed_form": {
        "form_index": 0,
        "action": "http://192.168.1.1/login",  # IP address
        "method": "POST",
        "inputs": [
            {"name": "user", "type": "text"},
            {"name": "pass", "type": "password", "autocomplete": "on"}  # Bad practice
        ]
    },
    "field_analysis": {
        "has_credentials": True,
        "credential_fields": {"password": 1, "username": 1}
    },
    "url_analysis": {
        "action_analysis": {"is_ip_address": True},
        "origin_comparison": {"is_cross_origin": True}
    }
}

# Expected: risk_score ≥ 0.8, risk_level="critical"
```

---

## 9. Integration Architecture

### 9.1 FastAPI Integration (Recommended Approach)

**Option A: Evidence-Only Contribution (Task 4 Scope)**

```python
# backend/routes/analyze.py
from credential_module import (
    HTMLParser, FieldDetector, URLAnalyzer, CredentialRiskEngine
)

@app.post("/api/analyze")
async def analyze_url(request: AnalyzeRequest):
    # ... existing code to fetch HTML ...
    
    # Initialize Credential Guardian modules
    parser = HTMLParser()
    detector = FieldDetector()
    analyzer = URLAnalyzer(page_url=original_url)
    risk_engine = CredentialRiskEngine()
    
    # Parse forms
    parsed_forms = parser.parse_forms(html_content)
    
    # Analyze each form
    field_analyses = {}
    url_analyses = {}
    for form in parsed_forms:
        # Detect credential fields
        field_analysis = detector.analyze_fields(form)
        if field_analysis['has_credentials']:
            form_id = form.get('id') or form.get('name') or f"form_{form['form_index']}"
            field_analyses[form_id] = field_analysis
            
            # Analyze URL
            url_analysis = analyzer.analyze_form_destination(form, form_id)
            url_analyses[form_id] = url_analysis
    
    # Assess risk (only if credential forms found)
    credential_evidence = None
    if field_analyses:
        page_assessment = risk_engine.assess_page(
            page_url=original_url,
            parsed_forms=parsed_forms,
            field_analyses=field_analyses,
            url_analyses=url_analyses
        )
        credential_evidence = risk_engine.generate_xai_evidence(page_assessment)
    
    # ... existing Phase I ML prediction ...
    prediction = model.predict(features)
    
    # Integrate credential guardian evidence
    response = {
        "url": original_url,
        "prediction": prediction,
        "model_evidence": {
            # Existing Phase I evidence
            "url_features": url_evidence,
            "content_features": content_evidence,
            "visual_features": visual_evidence,
            
            # NEW: Phase II credential guardian evidence
            "credential_guardian": credential_evidence  # None if no credential forms
        }
    }
    
    return response
```

**Benefits**:
- No changes to existing ML pipeline
- Evidence available for manual review and future training
- Backward compatible (credential_guardian=None for pages without forms)
- Enables A/B testing of credential signals

**Future Enhancement (Module 2)**: Retrain meta-learner with credential_guardian features to improve prediction accuracy.

### 9.2 Reusable Components

```python
# Reuse existing HTML fetching logic (DO NOT duplicate)
from backend.utils.html_fetcher import fetch_html  # Hypothetical existing utility

# Reuse existing URL normalization
from backend.utils.url_utils import normalize_url

# Reuse existing logging configuration
from backend.config.logging import get_logger
```

---

## 10. Deliverables Checklist

### 10.1 Code Artifacts

- [ ] `backend/credential_module/risk_engine.py` (600-800 lines)
- [ ] `backend/credential_module/__init__.py` (update version to 1.3.0, export RiskEngine)
- [ ] `backend/tests/test_credential_risk_engine.py` (1000+ lines, 50+ tests)
- [ ] `backend/tests/test_credential_integration.py` (NEW file, 5 integration tests)

### 10.2 Documentation

- [ ] Update `backend/credential_module/README.md` (add Task 4 section)
- [ ] Add docstrings to all public methods (Google style)
- [ ] Add inline comments for complex scoring logic
- [ ] Add type hints to all functions

### 10.3 Testing

- [ ] All unit tests pass (target: 218+ total tests)
- [ ] All integration tests pass
- [ ] Code coverage ≥ 90% for risk_engine.py
- [ ] No network calls verified with mocking
- [ ] Performance: <100ms per form assessment

### 10.4 Git Workflow

- [ ] Verify clean working tree before starting
- [ ] Stage only Task 4 files (4 files: risk_engine.py, __init__.py, 2 test files)
- [ ] Commit message: `feat(credential-guardian): implement credential risk scoring engine (Task 4)`
- [ ] Update README.md in same commit
- [ ] Verify unrelated Phase I files untouched
- [ ] Confirm commit hash and push to `phase2-module1-credential-guardian` branch

---

## 11. Success Criteria

### 11.1 Functional Success

✅ **PASS** if:
1. Risk engine correctly identifies all 11 risk factors
2. Risk scores accurately reflect factor severity and combinations
3. Confidence scores penalize incomplete/ambiguous data
4. Page-level assessment correctly aggregates form-level risks
5. XAI evidence format integrates seamlessly with existing model_evidence
6. All 55+ tests pass with ≥90% code coverage
7. Integration tests verify end-to-end pipeline correctness

❌ **FAIL** if:
- Risk scores inconsistent or illogical (e.g., high-severity factor → low score)
- Engine crashes on valid but edge-case inputs
- XAI evidence format incompatible with existing structure
- Any security test fails (network calls, PII leakage, etc.)
- Performance degrades beyond 100ms per form

### 11.2 Security Success

✅ **PASS** if:
1. Zero network calls (verified with mocking)
2. All inputs validated (reject None/empty/malformed)
3. No PII in logs or evidence summaries
4. Graceful error handling (no stack traces in output)
5. All 5 security tests pass

### 11.3 Integration Success

✅ **PASS** if:
1. FastAPI `/api/analyze` endpoint returns credential_guardian evidence
2. Evidence format matches existing model_evidence structure
3. Backward compatible (pages without credentials return None evidence)
4. No changes required to Phase I ML pipeline
5. Integration tests verify compatibility

---

## 12. Risk Mitigation

### 12.1 Technical Risks

| Risk | Likelihood | Impact | Mitigation |
|------|------------|--------|------------|
| **Scoring formula too sensitive** | Medium | High | Extensive unit tests with edge cases; peer review of weights |
| **Performance degradation** | Low | Medium | Performance tests; optimize scoring calculation |
| **XAI format incompatibility** | Low | High | Integration tests; verify with existing /api/analyze response |
| **False positives** | Medium | Medium | Confidence scoring; document known limitations |

### 12.2 Process Risks

| Risk | Likelihood | Impact | Mitigation |
|------|------------|--------|------------|
| **Scope creep** | High | Medium | Strictly follow contract; defer meta-learner retraining to Module 2 |
| **Incomplete testing** | Medium | High | Test checklist; code coverage enforcement |
| **Merge conflicts** | Low | Low | Isolated file changes; no Phase I modifications |

---

## 13. Post-Task 4 Roadmap

### 13.1 Immediate Next Steps (Phase II Module 2)

1. **Meta-Learner Retraining**
   - Extract credential_guardian features from evidence
   - Retrain existing model with enhanced feature set
   - Validate improved accuracy on test set

2. **Real-World Validation**
   - Test against known phishing kits (PhishTank dataset)
   - Measure false positive/negative rates
   - Tune risk factor weights based on results

### 13.2 Future Enhancements (Phase II Module 3+)

3. **Dynamic Form Tracking**
   - Detect JavaScript-modified form actions
   - Monitor form submission events
   - Integrate with browser extension

4. **User Credential Protection**
   - Warn before submitting credentials to suspicious forms
   - Integrate with password manager vaults
   - Provide safe alternatives (e.g., OAuth)

---

## 14. Approval and Sign-Off

**Contract Status**: ✅ **APPROVED FOR IMPLEMENTATION**

**Prerequisites Verified**:
- ✅ Tasks 1-3 committed (7c74f57, f6e94da, 7612221)
- ✅ 168 unit tests passing
- ✅ Zero critical/high security issues
- ✅ Integration architecture defined
- ✅ Audit document completed

**Implementation Authorization**: Proceed with Task 4 implementation per this contract.

**Estimated Completion**: 8-12 hours (solo developer)

**Review Checkpoints**:
1. After implementing risk factor detection (3-4 hours)
2. After implementing scoring algorithms (6-8 hours)
3. Before final commit (pre-commit review)

---

## Appendix A: Example Assessment Output

```json
{
  "page_url": "https://suspicious-site.com/login",
  "overall_risk_score": 0.87,
  "overall_confidence": 0.85,
  "total_forms": 2,
  "credential_forms": 1,
  "highest_risk_form": "login_form",
  "form_assessments": [
    {
      "form_identifier": "login_form",
      "risk_score": 0.87,
      "confidence": 0.85,
      "risk_level": "critical",
      "primary_risks": [
        {
          "factor_id": "cross_origin_password_submit",
          "weight": 0.9,
          "severity": "critical",
          "description": "Password field submits to different origin (suspicious-site.com → evil.com)",
          "evidence": {
            "page_origin": "suspicious-site.com",
            "action_origin": "evil.com",
            "has_password": true
          }
        },
        {
          "factor_id": "brand_impersonation_with_credentials",
          "weight": 0.8,
          "severity": "high",
          "description": "Form action contains brand keyword 'paypal' but domain is unrelated",
          "evidence": {
            "detected_brand": "paypal",
            "action_domain": "evil.com",
            "mismatch_type": "brand_keyword_in_path"
          }
        }
      ],
      "evidence_summary": "This login form is highly suspicious. It contains a password field but submits credentials to a different domain (evil.com) than the page origin (suspicious-site.com). Additionally, the form action URL contains the brand keyword 'paypal' but the actual destination is unrelated, indicating potential brand impersonation.",
      "assessed_at": "2025-01-24T10:30:00Z",
      "engine_version": "1.3.0"
    }
  ]
}
```

---

## Appendix B: Risk Factor Quick Reference

| Factor ID | Severity | Weight | Detection Condition |
|-----------|----------|--------|---------------------|
| `cross_origin_password_submit` | Critical | 0.90 | Password field + cross-origin action |
| `ip_address_destination` | Critical | 0.85 | Action URL is IP address |
| `brand_impersonation_with_credentials` | High | 0.80 | Credentials + brand mismatch detected |
| `data_uri_credential_form` | High | 0.75 | Credentials + data: URI action |
| `external_redirect_detected` | Medium | 0.60 | Suspicious redirect parameter in action |
| `hidden_credential_form` | Medium | 0.55 | Credentials + hidden form/fields |
| `password_field_autocomplete_enabled` | Medium | 0.50 | Password field + autocomplete enabled |
| `submit_button_override` | Medium | 0.45 | Multiple submit buttons with different actions |
| `minimal_credential_form` | Low | 0.30 | Credentials + <3 total fields |
| `no_field_labels` | Low | 0.25 | ≥50% fields missing labels |
| `suspicious_field_names` | Low | 0.20 | Obfuscated field names detected |

---

**End of Contract**

*This document serves as the complete implementation specification for Task 4. No additional requirements documents are needed. Implementation must strictly follow this contract.*
