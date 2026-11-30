# PhishGuard — Faculty Zeroth Review Summary

**Date:** 2026-11-19

## Achievements

PhishGuard has a working FastAPI backend, React dashboard, MV3 browser extension, CatBoost URL classifier, domain/redirect/threat-intelligence integration, weighted/meta-learner fusion, SHAP-based evidence, multilingual NLP infrastructure, vision infrastructure and HITL APIs. The repository has 181 passing backend tests and 9 passing frontend status tests.

Live verification showed that `https://example.com` completed safely at 2.65% ensemble risk, while `http://127.0.0.1:8000/` was correctly restricted by SSRF controls. The frontend build and extension syntax checks pass.

## Honest limitations

- URL ML metrics are model-only and cannot be presented as overall system accuracy.
- NLP lacks a meaningful fine-tuning and validation record.
- Vision is placeholder-based unless real screenshot capture is enabled and isolated.
- Ensemble accuracy and calibration are not evaluated.
- MongoDB/HITL runtime was unavailable.
- Managed policy prevented Chrome unpacked loading; Edge runtime verification is available.
- Threat feeds vary and URLhaus was unavailable during audit.

## Defects fixed

The audit removed an exposed admin key from documentation and removed the extension's fake `demo-token` auto-provisioning behavior.

## Phase II proposal

The strongest next phase is evidence-driven improvement: documented datasets, independent ensemble and model evaluation, meaningful NLP and vision training, durable HITL, isolated screenshot infrastructure, reproducible deployment and adversarial security testing. Phase II should strengthen existing systems rather than add unrelated features.
