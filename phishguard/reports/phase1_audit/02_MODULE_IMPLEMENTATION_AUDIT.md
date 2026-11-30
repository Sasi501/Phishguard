# PhishGuard Phase I — Module Implementation Audit

**Audit date:** 2026-11-19

| Module | Status | Priority | Evidence | Defects / limitations | Required action |
|---|---|---|---|---|---|
| CatBoost URL ML | VERIFIED WORKING | P2 | Live inference; 181-test suite; held-out metrics | Dataset provenance incomplete; no cross-validation | Document dataset and perform temporal/adversarial validation |
| NLP / DistilBERT | WORKING WITH LIMITATIONS | P1 | 255 MB local artefact; live service tests | Only 9 logged training steps; no quality metrics | Retrain and evaluate on documented multilingual dataset |
| Vision / EfficientNet-B3 | PARTIALLY IMPLEMENTED | P1 | Model loads; screenshot tests | Screenshot is placeholder by default; no held-out metrics | Configure isolated real capture and evaluate |
| Domain intelligence | VERIFIED WORKING | P2 | Live example and loopback checks | WHOIS/DNS/SSL services vary; SSL false on example due environment | Improve source status observability |
| Threat intelligence | WORKING WITH LIMITATIONS | P1 | OpenPhish/URLhaus status tested | URLhaus unavailable; live feed availability variable | Add stale-data and source-health semantics |
| Redirect resolver | VERIFIED WORKING | P1 | 19 redirect tests; live loopback protection | DNS rebinding remains a threat-model limitation | Revalidate every hop and pin resolved address |
| Fusion/meta-learner | VERIFIED WORKING | P1 | Real registry artefact executes; live complete/partial scans | No ensemble held-out calibration dataset | Evaluate ensemble accuracy and calibration |
| XAI/SHAP | VERIFIED WORKING | P2 | Live score reconciliation; truthfulness tests | Not causal; Gemini summaries can depend on external API | Preserve evidence provenance and fallback text |
| HITL | PARTIALLY IMPLEMENTED | P1 | Unit and endpoint tests | MongoDB unavailable at runtime | Run database-backed workflow with integration database |
| React dashboard | VERIFIED WORKING | P2 | Build, lint, 9 status tests, live UI/API evidence | Session-only history/analytics | Add optional durable history |
| Chrome extension | IMPLEMENTED BUT NOT INTEGRATED | P1 | Syntax and Edge runtime evidence | Chrome policy blocked; demo auth removed | Complete Chrome runtime and authentication test |
| Backend API | VERIFIED WORKING | P2 | 181 passing tests; live health/scan endpoints | Admin key rotation needed; deprecation warning | Lifecycle migration and secret manager |
| MongoDB persistence | WORKING WITH LIMITATIONS | P1 | Client/retry tests; unavailable local DNS | Real database workflow not verified | Run integration tests against disposable MongoDB |
| Model registry | WORKING WITH LIMITATIONS | P2 | Registry tests | Filesystem prototype | Define immutable promotion and rollback policy |

## Overall assessment

The core URL, domain, redirect, fusion, XAI, dashboard and extension surfaces execute. NLP and vision are loadable but not sufficiently evaluated. HITL and persistence are implementation-complete in code but environment-blocked for a definitive database verification.
