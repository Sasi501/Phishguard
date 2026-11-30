# M35 — Known Limitations Register

Consolidated across M24–M35. Items marked **[BLOCKER]** prevent a production-readiness claim.

## Security / operational

1. **[BLOCKER] Dependency vulnerabilities** — 102 advisories in 11 packages (`pillow`, `aiohttp`, `filelock`, `pip`, `dnspython`, `pymongo`, `djangorestframework`, `certifi`, `multidict`, `pyasn1`, `setuptools`). Fix versions identified; upgrade + retest required.
2. **[BLOCKER] Android unverified** — M34 Kotlin never compiled (no Gradle toolchain on audit machine); no device/emulator acceptance. Room v2 migration untested against real DB.
3. **[BLOCKER] SIEM connectors untested live** — Sentinel/Splunk presets `tested:false`; generic NDJSON connector verified only against mock.
4. **MongoDB unverified in audit** — all persistence evidence is the memory backend; Mongo paths share ops but were not exercised live.
5. Analyst tokens: stateless, 1 h expiry, **no revocation list** — a stolen token is valid until expiry.
6. `APP_SECRET_KEY` unset → random per-boot key (tokens invalidate on restart; safe but disruptive).
7. Rate limiting is per-IP global (60/60 s) — no per-endpoint or per-user buckets; shared-NAT users share a bucket.
8. Extension token in `chrome.storage.local` (plaintext, profile-local); `<all_urls>` host permissions and ONNX model world-readable via `web_accessible_resources`.
9. Android backend URL user-configurable + no cert pinning — acceptable for dev, must be locked/pinned for production.
10. Extension has **no package-lock.json** — `npm audit` cannot run; dependency integrity unverifiable.

## Functional

11. **Email OCR does not exist** — email attachments are metadata-only by design; OCR applies to direct document/image uploads only.
12. QR risk classification depends on payload URL analysis — benign-looking payloads score clean (observed in E2E-B).
13. SOC list is a shared org queue — no per-analyst queues/teams; SLA timers not enforced.
14. Webhook retries are on-demand (`redeliver`), no background scheduler; delivery best-effort at emit time.
15. Investigation `report` stores a bounded full modality payload — richer than evidence refs (privacy trade-off, bounded).
16. Web UI (InvestigationsPanel, SocPanel) build-verified but not browser-tested; extension report flow node-tested but not run in a real browser.

## AI / research

17. **No trained predictive model** — heuristic only; no approved time-separated labelled dataset exists (deliberate gate).
18. **Temporal validation unproven on real data** — dataset lacks timestamps; leakage guards unit-tested on synthetic data only.
19. **NLP classifier effectively unbenchmarked** — 7-row training CSV; multilingual tests cover routing/detection, not classification quality.
20. **No formal ablation study** — feature/SHAP importance exists; leave-one-out ablation not run.
21. **No adversarial evasion suite** — chaos/malformed tests pass; homoglyph/padding attacks on URL features untested.
22. URL ML metrics are URL-only — no equivalent measured accuracy for email/document/QR pipelines (fixture-level tests only).
23. M28 benchmark is 7 synthetic fixtures — behaviour measurement, not accuracy evidence.
24. PhishTank+Tranco base-rate skew — FPR may not transfer to long-tail benign domains.

## Platform coverage

25. iOS/Desktop clients: none.
26. Real-device Android acceptance, real-browser extension acceptance, and cross-client visual verification of shared investigation IDs remain outstanding (contract-level verification done — E2E-E).
