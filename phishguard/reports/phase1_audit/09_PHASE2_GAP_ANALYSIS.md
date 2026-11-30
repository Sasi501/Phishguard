# PhishGuard Phase I — Phase II Gap Analysis

**Audit date:** 2026-11-19

## Existing limitations

1. No held-out NLP, vision or ensemble evaluation.
2. Vision screenshot acquisition is disabled and external capture is not production-hardened.
3. MongoDB-backed HITL workflows are not runtime-verified.
4. Threat-feed truth is source-dependent and stale-data handling needs stronger semantics.
5. Dataset provenance for CatBoost is undocumented.
6. Production deployment, TLS, secret rotation and monitoring are not verified.
7. Extension authentication is now blocked by removal of the demo token; a real login flow requires database availability.
8. Scans and analytics are mainly session or in-memory based.
9. DNS rebinding and redirect address pinning require stronger adversarial testing.
10. No measured end-to-end p50/p95 latency or sustained-load baseline.

## Recommended realistic Phase II work

1. Build a documented, de-duplicated and split-safe URL dataset, then retrain and benchmark.
2. Create an independently labeled ensemble test set and report calibration/confusion matrices.
3. Retrain NLP on sufficient multilingual phishing and legitimate text.
4. Train/evaluate vision with reproducible website screenshots and attackable brands.
5. Deploy screenshot capture in an isolated worker with strict resource limits.
6. Complete MongoDB-backed HITL with durable cases, evidence and audit review.
7. Implement model versioning, signed registry promotion and rollback drills.
8. Add browser-extension authentication, secure storage and revocation.
9. Build managed threat-feed caching, source health and stale-evidence controls.
10. Add deployment observability, red-team tests and a repeatable benchmark suite.
