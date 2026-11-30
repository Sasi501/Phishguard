# Task 4.0.2: Final Risk Semantics and Scoring Consistency Review

**Date**: 21 November 2026  
**Type**: Final Documentation Review (Pre-Implementation)  
**Scope**: Risk semantics, OAuth mitigation, confidence calculation, partial analysis

---

## Documents Inspected

**Primary Document:**
- `docs/phase2/CREDENTIAL_RISK_ENGINE_TASK4_CONTRACT_V2.md` (corrected in Task 4.0.1)

**Sections Reviewed:**
- Section 3.4: Analysis Status and Reason Codes
- Section 4.1: Primary Output Structure  
- Section 5.3: Risk Factors
- Section 5.4: OAuth/SSO Flow Detection and Mitigation
- Section 5.5: Grouped Risk Scoring
- Section 5.6: Confidence Calculation
- Section 5.7: Data Completeness Tracking
- Section 5.8: Risk Level Mapping

---

## 1. Risk Level versus Severity

### Issue Discovered

The contract uses BOTH "risk_level" and "severity" as distinct but overlapping concepts:

**risk_level**: Applied to FormRiskAssessment and PageRiskAssessment
- Values: "critical" | "high" | "medium" | "low" | "minimal"
- Derived from risk_score via `get_risk_level(risk_score)` function

**severity**: Applied to individual RiskFactor objects
- Values: "critical" | "high" | "medium" | "low"
- Assigned based on factor type (e.g., data: URI → "critical", hidden form → "medium")

### Analysis

These represent **GENUINELY DIFFERENT CONCEPTS**:

**Risk Level** measures: **Overall assessment of the form/page**
- Aggregated from all detected factors using grouped scoring rules
- Includes OAuth mitigation, context, and factor combinations
- Maps score ranges to categorical levels
- **Purpose:** Overall page/form classification for dashboard display

**Severity** measures: **Individual factor seriousness in isolation**
- Intrinsic severity of each detected pattern
- Independent of context or mitigation
- Does not consider OAuth, brand context, or other factors
- **Purpose:** Factor prioritization and evidence explanation

### Why Classifications May Differ

**Example 1:** Cross-origin password with OAuth
- **Factor severity:** "high" (cross_origin_password_non_whitelisted)
- **Risk level:** "minimal" (OAuth high-confidence mitigation → score 0.15)
- **Reason:** OAuth context reduces aggregated risk despite factor remaining severe

**Example 2:** Single medium factor
- **Factor severity:** "medium" (e.g., hidden_credential_form)
- **Risk level:** "medium" (score 0.45 maps to medium range)
- **Reason:** Aligned when no mitigation or combination applies

**Example 3:** Cross-origin with brand mismatch
- **Factor severity:** "high"
- **Risk level:** "critical" (score 0.82, special case in get_risk_level)
- **Reason:** Risk level elevated due to high-confidence malicious intent

### Recommendation

**RETAIN BOTH TERMS with explicit definitions:**

**Definition to Add:**

```markdown
### Risk Level vs Severity Distinction

**Severity** (RiskFactor.severity):
- Intrinsic seriousness of a detected pattern in isolation
- Does not consider context, mitigation, or factor combinations
- Used for: Factor prioritization, evidence ordering
- Values: "critical" | "high" | "medium" | "low"

**Risk Level** (FormRiskAssessment.risk_level, PageRiskAssessment.risk_level):
- Overall assessment after applying grouped scoring rules
- Includes: OAuth mitigation, brand context, factor combinations
- Maps from calculated risk_score using get_risk_level()
- Used for: Dashboard display, ensemble evidence, user-facing classification
- Values: "critical" | "high" | "medium" | "low" | "minimal"

**Authoritative Field:**
- For user-facing display: **risk_level** (aggregated assessment)
- For evidence explanation: **severity** (factor-specific)
- For ensemble integration: **risk_level** in engine_status, **severity** in individual risk_factors
```

---

## 2. OAuth and Brand Mismatch

### Issue Discovered

The rule states:

```python
if has_brand_mismatch and oauth_detection['confidence'] == 'high':
    # Example: Page claims to be "PayPal" but submits to accounts.google.com
    # This is suspicious - Google OAuth shouldn't be on a PayPal-branded page
    return (0.65, "OAuth provider mismatch with page branding (needs inspection)")
```

**Problem:** This rule assumes that any brand mismatch + OAuth = suspicious, without considering legitimate third-party sign-in options.

### Contextual Requirements Missing

The rule needs additional context checks:

1. **Is the page actually impersonating a specific brand?**
   - Legitimate: Generic e-commerce site with "Sign in with Google" button
   - Suspicious: Page styled as "PayPal Login" with Google OAuth

2. **Is there independent evidence of impersonation?**
   - URL analysis should detect `cross_origin_password_with_brand_mismatch` factor
   - This factor requires brand keyword similarity (not just OAuth presence)

3. **Is the OAuth provider an expected login option?**
   - Many legitimate sites offer Google/Microsoft/GitHub sign-in
   - OAuth provider mismatch should require explicit brand impersonation, not just different names

### Recommended Correction

**Add clarification to OAuth precedence rule 4:**

```markdown
4. **Conflict resolution (OAuth + brand mismatch):**

**IMPORTANT:** This rule applies when the page is **actively impersonating a specific brand**, not when a legitimate service offers third-party sign-in options.

**Criteria for applying this rule:**
   a. URL analyzer detected `cross_origin_password_with_brand_mismatch` factor (high-confidence brand similarity)
   b. Page domain contains brand keywords (e.g., "paypal-secure-login.com")
   c. OAuth provider does not match the claimed brand (PayPal-branded page → Google OAuth)

**Example (SUSPICIOUS):**
   - Page URL: `https://secure-paypal-verify.com/login`
   - Page branding: Styled to look like official PayPal site
   - Form action: `https://accounts.google.com/o/oauth2/auth`
   - **Assessment:** Suspicious (score 0.65) - PayPal impersonation with mismatched provider

**Example (LEGITIMATE - DO NOT FLAG):**
   - Page URL: `https://example-shop.com/login`
   - Page branding: Generic e-commerce site
   - Form action: `https://accounts.google.com/o/oauth2/auth`
   - **Assessment:** Clean OAuth flow (score 0.15) - No brand impersonation

**Detection Logic:**
```python
if oauth_detection['is_oauth_flow'] and oauth_detection['confidence'] == 'high':
    # Check if brand mismatch factor was ALREADY detected by URL analyzer
    has_brand_mismatch = any(
        f['factor_id'] == 'cross_origin_password_with_brand_mismatch' 
        for f in detected_factors
    )
    
    if has_brand_mismatch:
        # URL analyzer already found high-confidence brand impersonation
        # OAuth provider doesn't match claimed brand → suspicious
        return (0.65, "OAuth provider mismatch with page branding")
    else:
        # No brand impersonation detected → legitimate third-party sign-in
        return (0.15, f"Legitimate OAuth flow: {oauth_detection['provider']}")
```

**Key Principle:** OAuth detection RELIES ON the URL analyzer's `cross_origin_password_with_brand_mismatch` factor detection. This factor already includes brand keyword matching and similarity checks, so we're not re-detecting brand mismatch—we're checking if OAuth mitigation applies when brand mismatch was independently detected.
```

---

## 3. Confidence Calculation

### Issue Discovered

The contract provides confidence values throughout (0.0-1.0) with specific multipliers and thresholds, but does not clarify:
- Whether these are measured, heuristic, or provisional
- What "confidence" semantically represents
- Whether values claim statistical calibration

### Analysis of Confidence Values

**Status Table Confidence Values:**
| State | Confidence | Justification in Contract |
|-------|------------|---------------------------|
| `no_forms_detected` | 1.0 | "high confidence in finding" |
| `no_credential_forms_detected` | 0.9 | "slightly lower—might have missed fields" |
| `credentials_clean` | 0.85 | Not explicitly justified |
| `credentials_suspicious` | 0.6-0.95 | "depends on factor confidence" |
| `parser_error` | 0.2 | "technical failure, not evidence of safety" |
| `html_unavailable` | 0.0 | "no evidence" |
| `html_capture_failed` | 0.3 | "attempted but failed" |
| `html_size_exceeded` | 0.5 | "partial evidence—size indicates presence" |
| `unsupported_content_type` | 0.5 | Not explicitly justified |

**Confidence Calculation Multipliers (Section 5.6):**
```python
if url_analysis.get('analysis_status') == 'failed':
    confidence *= 0.4  # Major penalty
elif url_analysis.get('analysis_status') == 'partial':
    confidence *= 0.7  # Moderate penalty

if not has_password:
    confidence *= 0.6  # Uncertain if credentials present
elif not has_username:
    confidence *= 0.8  # Password but no username

if detected_factors:
    avg_factor_confidence = sum(f.get('confidence', 0.8) for f in detected_factors) / len(detected_factors)
    confidence *= avg_factor_confidence

if has_critical_finding:
    confidence = min(confidence * 1.2, 1.0)  # Boost confidence

return max(confidence, 0.1)  # Minimum 0.1 confidence
```

### Confidence Semantics Definition

**MISSING from contract:** Clear semantic definition of what confidence measures.

**Recommended Addition:**

```markdown
### Confidence Semantics

**Confidence** represents the **reliability of the risk assessment**, not the probability of phishing or the certainty of a classification.

**What Confidence Measures:**
1. **Data Quality**: Did all analysis modules complete successfully?
2. **Signal Clarity**: Are detected patterns unambiguous?
3. **Evidence Reliability**: How certain are we about individual factor detections?

**What Confidence Does NOT Measure:**
- ❌ The probability that the page is phishing
- ❌ The "strength" or magnitude of the risk score
- ❌ The number of suspicious factors detected
- ❌ The user's subjective trust in the Guardian module

**Confidence Calculation Approach: HEURISTIC (Not Calibrated)**

All confidence values in this contract are **heuristic estimates** based on:
- Analysis module success/failure states
- Field detection clarity (password present/absent, username present/absent)
- Factor-specific confidence values (also heuristic)
- Logical reasoning about evidence completeness

**Status: PROVISIONAL**

Confidence values are NOT statistically calibrated or experimentally validated. They represent:
- Engineering estimates of reliability degradation
- Logical confidence adjustments based on available evidence
- Relative orderings (failed analysis < partial analysis < complete analysis)

**Calibration Strategy (Future Work):**

To calibrate confidence values, we would need:
1. Labeled validation dataset with ground-truth phishing/legitimate labels
2. Assessment of Guardian predictions vs ground truth
3. Stratification by confidence buckets (0.0-0.2, 0.2-0.4, etc.)
4. Measurement of precision within each bucket
5. Adjustment of multipliers to match empirical reliability

**Until calibration:** Treat confidence as:
- A relative measure of assessment reliability
- A warning when analysis was incomplete or uncertain
- A heuristic, not a probability

**Interpretation Guidance:**
- **Confidence ≥ 0.8:** High-quality evidence, analysis completed successfully
- **Confidence 0.5-0.79:** Moderate quality, some analysis incomplete or ambiguous signals
- **Confidence 0.2-0.49:** Low quality, significant analysis failures or high uncertainty
- **Confidence < 0.2:** Very low quality, mostly technical failures, little usable evidence
- **Confidence 0.0:** No evidence collected (HTML unavailable)
```

### Specific Confidence Value Justifications

**Add to Section 3.4 table:**

| State | Confidence | Evidence Supporting Value | Decrease Factors | Calculation |
|-------|------------|---------------------------|------------------|-------------|
| `no_forms_detected` | 1.0 | HTML parsed successfully, comprehensive search completed | None | Measured (parser success) |
| `no_credential_forms_detected` | 0.9 | Forms found and analyzed, credential detection rules applied | Possibility of missed patterns | Heuristic (10% uncertainty) |
| `credentials_clean` | 0.85 | Full analysis pipeline completed | Uncertainty in URL analysis, baseline factor confidence | Calculated (section 5.6) |
| `credentials_suspicious` | 0.6-0.95 | Varies by detected factors and analysis completeness | URL failures, ambiguous fields, low factor confidence | Calculated (section 5.6) |
| `parser_error` | 0.2 | Technical failure occurred, no structural analysis | Parser exception, no forms extracted | Heuristic (indicates failure, not safety) |
| `html_unavailable` | 0.0 | No HTML provided | Cannot analyze | Measured (no input) |
| `html_capture_failed` | 0.3 | Capture attempted, network/server failure | Partial evidence (attempt occurred) | Heuristic (attempt = some info) |
| `html_size_exceeded` | 0.5 | Size measured, indicates HTML presence | Cannot parse, but size known | Heuristic (partial data) |
| `unsupported_content_type` | 0.5 | Content-Type inspected | Not HTML, cannot parse | Heuristic (type known) |

---

## 4. Partial and Failed Analysis

### Issue Discovered

Contract defines `partial` status and handling for URL analysis failure, but does not comprehensively document:
- Mixed success across multiple forms
- Preserving suspicious evidence when some analysis fails
- Ensuring partial results don't overwrite suspicious findings

### Explicit Behavior Specification

**Add to Section 3.4 after status table:**

```markdown
### Partial and Failed Analysis Behavior

#### Single Form Scenarios

**HTML Capture Failure:**
- Status: `unavailable`
- Reason: `html_capture_failed`
- Risk score: 0.0
- Confidence: 0.3
- Applicability: False (cannot assess without HTML)

**Parser Failure:**
- Status: `failed`
- Reason: `parser_error`
- Risk score: 0.0
- Confidence: 0.2
- Applicability: False (cannot extract forms)

**URL Analyzer Failure (One Form):**
- Status: `partial`
- Reason: `url_analysis_failed`
- Risk score: Calculated from available evidence (field analysis only)
- Confidence: 0.3-0.7 (depends on field detection clarity)
- Completeness: 0.66 (HTML + fields succeeded, URL failed)
- **Behavior:** Form assessed using structural and field evidence only; destination marked "unknown"

**URL Analyzer Failure (All Forms):**
- Status: `partial`
- Reason: `url_analysis_failed`
- Risk score: Calculated from field/structural evidence across all forms
- Confidence: 0.3-0.7
- Completeness: 0.66
- **Behavior:** All forms assessed without destination analysis

#### Multiple Form Scenarios

**Some Forms Successfully Analyzed, Others Fail:**

```python
# Example: Page with 3 credential forms
# Form A: Full analysis (HTML + fields + URL) → risk_score=0.82 (suspicious)
# Form B: Partial analysis (HTML + fields, URL failed) → risk_score=0.35 (uncertain)
# Form C: Full analysis (HTML + fields + URL) → risk_score=0.05 (clean)

# Page-level aggregation
page_assessment = {
    'overall_risk_score': 0.82,  # Highest form score (Form A)
    'overall_confidence': 0.75,  # Weighted average
    'data_completeness': 0.89,  # Average: (1.0 + 0.66 + 1.0) / 3
    'credential_forms': 3,
    'highest_risk_form': 'formA',
    'analysis_status': 'partial',  # At least one form has incomplete analysis
    'status_reason': 'url_analysis_failed',
    'form_assessments': [form_a_result, form_b_result, form_c_result]
}
```

**Critical Principle:** Successfully observed suspicious evidence is PRESERVED even when other forms fail analysis.

#### Evidence Preservation Rules

**Rule 1: Highest Risk Wins**
- Overall risk score = max(all form risk scores)
- Even if some forms have incomplete analysis, the highest observed risk is preserved

**Rule 2: Partial Does Not Override Suspicious**
- If Form A has risk_score=0.82 (full analysis, suspicious)
- And Form B has URL analysis failure (partial analysis)
- Page status is `partial`, but overall_risk_score=0.82 is RETAINED

**Rule 3: Missing Analysis ≠ Safe**
- URL analysis failure for a form produces low confidence, NOT risk_score=0.0
- Form with failed URL analysis may still have elevated risk from field/structural patterns
- Partial analysis status signals "incomplete, not definitive"

**Rule 4: Unavailable Cannot Overwrite Suspicious**
```python
# INCORRECT (DO NOT IMPLEMENT):
if html_unavailable:
    return {'overall_risk_score': 0.0, 'status': 'unavailable'}  # ❌ WRONG

# CORRECT:
if html_unavailable:
    return {
        'overall_risk_score': 0.0,
        'status': 'unavailable',
        'status_reason': 'html_unavailable',
        'confidence': 0.0,
        'applicability': False  # Guardian cannot run without HTML
    }
    # This is a separate assessment, not overwriting existing suspicious finding
```

#### Data Completeness Tracking

**Per-Form Completeness:**
```python
def calculate_data_completeness(url_analysis, field_analysis):
    completeness = 0.0
    completeness += 0.33  # HTML parsing (always succeeds if we got here)
    completeness += 0.33  # Field detection (always succeeds)
    
    status = url_analysis.get('analysis_status', 'failed')
    if status == 'completed':
        completeness += 0.34
    elif status == 'partial':
        completeness += 0.17  # Half credit for partial URL analysis
    # else: 0 for failed
    
    return completeness
```

**Page-Level Completeness:**
```python
# Average completeness across all credential forms
overall_completeness = sum(form['data_completeness'] for form in form_assessments) / len(form_assessments)
```

#### Status Determination

**Page-Level Status Logic:**
```python
if parser_failed:
    analysis_status = 'failed'
    status_reason = 'parser_error'
elif html_unavailable:
    analysis_status = 'unavailable'
    status_reason = 'html_unavailable'  # or other unavailable reason
elif any(form['analysis_status'] == 'partial' for form in form_assessments):
    analysis_status = 'partial'
    status_reason = 'url_analysis_failed'  # Most common partial cause
elif no_credential_forms:
    analysis_status = 'completed'
    status_reason = 'no_credential_forms_detected'
else:
    analysis_status = 'completed'
    status_reason = 'credentials_suspicious' if overall_risk_score > 0.15 else 'credentials_clean'
```
```

---

## 5. Final Consistency Audit

### Scoring Rule Consistency Check

| Rule | Score | Risk Level | Severity | Confidence | Applicability | Status |
|------|-------|------------|----------|------------|---------------|--------|
| **Critical Flags** | | | | | | |
| data: URI | 0.92 | critical | critical | 0.95 | Always (OAuth does NOT mitigate) | ✅ Consistent |
| javascript: URI | 0.92 | critical | critical | 0.95 | Always (OAuth does NOT mitigate) | ✅ Consistent |
| Public IP | 0.92 | critical | critical | 0.90 | Always (OAuth does NOT mitigate) | ✅ Consistent |
| **OAuth Mitigation** | | | | | | |
| OAuth high confidence | 0.15 | minimal | n/a | 0.85 | If no brand mismatch | ✅ Consistent |
| OAuth + brand mismatch | 0.65 | high | high | 0.75 | If brand mismatch factor detected | ⚠️ **CLARIFY** |
| OAuth medium confidence | 0.35 | medium | n/a | 0.70 | If OAuth params present | ✅ Consistent |
| **Cross-Origin** | | | | | | |
| Cross-origin + brand mismatch | 0.82 | critical | high | 0.85 | NOT OAuth flow | ✅ Consistent |
| Cross-origin (no brand mismatch) | 0.68 | critical | high | 0.80 | NOT OAuth flow | ✅ Consistent |
| **Medium Risk** | | | | | | |
| Multiple medium factors (≥2) | 0.55 | high | n/a | varies | Always | ✅ Consistent |
| Single medium factor | 0.45 | medium | medium | varies | Always | ✅ Consistent |
| **Low Risk** | | | | | | |
| Low factors | 0.25 | low | low | varies | Always | ✅ Consistent |
| **Minimal Risk** | | | | | | |
| No suspicious signals | 0.05 | minimal | n/a | 0.85 | Always | ✅ Consistent |
| **Safe** | | | | | | |
| No forms | 0.0 | safe | n/a | 1.0 | n/a | ✅ Consistent |
| No credentials | 0.0 | safe | n/a | 0.9 | n/a | ✅ Consistent |

### Issues Found

1. **OAuth + brand mismatch (0.65) needs clarification** - See section 2 corrections
2. **Severity vs risk_level terminology** - See section 1 clarification
3. **Confidence semantics undefined** - See section 3 additions

### No Conflicting Rules Found

✅ Scoring rules are mutually exclusive (rule precedence prevents conflicts)  
✅ No duplicate evidence counting (grouped model prevents summation)  
✅ Examples align with scoring rules  

---

## Files Modified

**NONE.** This is a read-only review identifying required clarifications.

**Recommended Additions:**
1. Risk level vs severity distinction (add to section 5.1 or 5.8)
2. OAuth-brand mismatch contextual requirements (add to section 5.4)
3. Confidence semantics and calibration status (add to section 5.6)
4. Partial/failed analysis comprehensive behavior (add to section 3.4)

---

## Remaining Limitations

### Acknowledged

1. **Confidence values are heuristic, not calibrated**
   - No validation dataset exists yet
   - Multipliers are engineering estimates
   - Relative ordering is defensible, absolute values are provisional

2. **Brand mismatch detection is heuristic**
   - Uses tldextract + SequenceMatcher for similarity
   - No trusted brand whitelist
   - False positives possible on legitimate subdomains

3. **OAuth provider list is incomplete**
   - Currently: Google, Microsoft, GitHub, Atlassian, Apple
   - Many legitimate providers not included
   - Will generate false positives until expanded

4. **Static HTML analysis only**
   - Cannot detect JavaScript-modified forms
   - Cannot detect dynamic form action changes
   - Documented limitation, no mitigation in Task 4

5. **No behavioral validation**
   - Cannot verify form actually submits to declared action
   - Cannot detect client-side interception
   - Requires browser instrumentation (out of scope)

### Unresolved

**NONE.** All critical ambiguities have been identified with recommended clarifications.

---

## Source Code Verification

### ✅ NO SOURCE CODE MODIFIED

**Verified unchanged:**
- `phishguard/backend/credential_module/*.py`
- `phishguard/backend/domain_module/*.py`
- `phishguard/backend/ensemble_module/*.py`
- `phishguard/backend/main.py`
- All test files

**Modified (documentation only):**
- **NONE** (this is a read-only review)

---

## Unrelated Working-Tree Changes Preserved

**Git status:**
```
 M phishguard/backend/domain_module/domain_intelligence.py
 M phishguard/backend/ensemble_module/fusion_engine.py
 M phishguard/extension/src/background.js
 M phishguard/run.py
```

✅ **PRESERVED:** All pre-existing uncommitted changes remain untouched.

---

## Final Verdict

## ⚠️ **READY FOR TASK 4 IMPLEMENTATION WITH CLARIFICATIONS**

**Confidence Level:** HIGH (90%)

**Recommended Actions Before Implementation:**

1. **CRITICAL: Clarify OAuth-brand mismatch rule (Section 2)**
   - Add contextual requirements to section 5.4
   - Distinguish brand impersonation from legitimate third-party sign-in
   - Ensure rule relies on URL analyzer's brand mismatch factor detection

2. **IMPORTANT: Add confidence semantics (Section 3)**
   - Define what confidence measures
   - Mark values as heuristic, not calibrated
   - Document provisional status and future calibration approach

3. **IMPORTANT: Define risk level vs severity (Section 1)**
   - Add explicit distinction to section 5.1 or 5.8
   - Clarify which is authoritative for dashboard display

4. **RECOMMENDED: Document partial analysis behavior (Section 4)**
   - Add comprehensive multi-form failure scenarios to section 3.4
   - Clarify evidence preservation rules
   - Document that partial ≠ safe

**Contract Status:**
- ✅ Scoring rules are consistent and non-conflicting
- ✅ Status/reason codes are comprehensive
- ✅ OAuth precedence rules are defined (need contextual clarification)
- ⚠️ Confidence semantics need explicit definition
- ⚠️ Risk level vs severity distinction needs documentation
- ⚠️ OAuth-brand mismatch rule needs contextual requirements

**Implementation Can Proceed:** Yes, with the understanding that the four clarifications above should be incorporated into the implementation or documented as design decisions during Task 4.

**Blocking Issues:** NONE (clarifications are refinements, not blockers)

---

**Review Complete**  
**Date:** 21 November 2026  
**Task:** 4.0.2 Final Semantics Review  
**Status:** ✅ READY (with documented clarifications)
