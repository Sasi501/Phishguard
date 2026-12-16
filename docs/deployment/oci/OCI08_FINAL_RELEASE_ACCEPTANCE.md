# OCI08 — PhishGuard AI Oracle Cloud Beta Release Acceptance

Date: 2026-12-14 · Role: independent release engineering review
**Prerequisite check: OCI05–OCI07 are BLOCKED (no OCI infrastructure). Per the
milestone's own prerequisite ("OCI01–OCI07 completed with all mandatory
acceptance criteria satisfied"), this release CANNOT be accepted.** The audit
below classifies every category on actual evidence — nothing is assumed.

## Per-category verdicts

| Category | Verdict | Basis |
|----------|---------|-------|
| Infrastructure (OCI A1, networking, TLS) | **FAIL — not deployed** | No VM exists; OCI05 blocked on credentials |
| AI/ML engines | **CONDITIONAL** | All engines verified on Windows (real inference, models load, honest degraded states); ARM64 inference unverified |
| Web application | **CONDITIONAL** | Production build passes; compose+nginx proxy authored; never run in container |
| Chrome extension | **CONDITIONAL PASS (local)** | 23/23 tests, beta zip built, HTTPS-enforced cloud config; cloud connectivity untested |
| Android Aegis | **FAIL — not deployable yet** | No device (adb empty), no Gradle → fresh APK impossible; only stale Nov/Dec APKs; cloud config ready |
| Security | **CONDITIONAL PASS** | OCI04 audit: 2 P0s fixed, pip-audit clean, authz matrix verified, SSRF pinned; container/infra checks pending |
| Performance | **FAIL — unmeasured natively** | Windows baseline only; no ARM64/p50-p99/cloud numbers |
| Reliability | **CONDITIONAL** | restart policies/healthchecks/volumes authored; restart/recovery tests pending on VM |
| Free-tier compliance | **CONDITIONAL** | Design fits Always Free (A1 2 OCPU/12 GB, 50 GB boot, ₹0 services); live limit verification never performed |

## Overall release verdict: **NOT READY**

Not "conditional beta" — the deployment target does not exist. What IS ready:
the complete, audited, locally-verified codebase plus a full production
deployment kit (compose, Dockerfiles, Caddy TLS, env templates, model
manifest, benchmark harness, ops docs). The gap is purely infrastructural.

## Release artifacts status

| Artifact | Status |
|----------|--------|
| Versioned beta | backend API contract `1.0`; extension `2.0.0`; Android `1.0.0` (versionCode 1); frontend `0.0.0` (unversioned — recommend stamping a version before release) |
| Website URL | PENDING — `frontend/dist/` built; serve via compose nginx or Cloudflare Pages+Function |
| Backend health URL | PENDING — `https://<domain>/api/health/` once deployed |
| Extension package | READY — `reports/PhishGuard-extension-oci06-beta.zip`, sha256 `8af29a038255013191362b14606c66fc36ab1b0e19657ae6d8baf143d48e2084` |
| Android signed beta APK | **BLOCKED** — no Gradle/Android Studio on build host; unsigned stale APK exists; signing keys must stay off-repo regardless |
| Install instructions | `deploy/oci/README.md` + `release/USER_GUIDE.md` |
| Admin guide | `release/ADMIN_GUIDE.md` |
| Privacy/data doc | `release/USER_GUIDE.md` §Privacy + OCI04 §5 |
| Known limitations | `release/KNOWN_LIMITATIONS.md` (12 items) |
| Troubleshooting | `release/KNOWN_LIMITATIONS.md` matrix |
| Backup/recovery | `release/ADMIN_GUIDE.md` §Backup/§Restore |
| Rollback | `release/ADMIN_GUIDE.md` §Rollback + compose image tags |
| Demo checklist | `release/KNOWN_LIMITATIONS.md` §Conference demo |

## Evidence index (all verified this engagement)

- OCI01: full audit, 4 deliverables, live Windows benchmarks
- OCI02: 162/162 aarch64 wheels, Dockerfile+`.dockerignore` fixed
- OCI03: compose/nginx/Caddy/manifest/README authored (unbuilt)
- OCI04: authz matrix (172 routes), 2 P0 fixes, pip-audit 0 vulns, 36 tests pass
- OCI05: BLOCKED — runbook ready
- OCI06: frontend build PASS, ext 23/23 + beta zip, Android config-ready
- OCI07: benchmark harness delivered + verified; Windows baseline extended

## Path to READY (exact remaining work)

1. **User**: OCI CLI config or manual runbook → VM exists (OCI05).
2. Build+deploy compose on ARM64; run `benchmark.py`; verify ARM inference
   parity ±0.5 pp vs Windows baseline (OCI05/07 acceptance).
3. Set `TRUSTED_HOSTS`, `CORS_ORIGINS`, secrets; enable TLS profile + domain.
4. Android: build signed beta on a machine with Android Studio; physical-
   device QA (QR camera, permissions, mobile-data).
5. Re-run OCI04 §4 on-VM security checklist; OCI08 re-audit → then, and
   only then, consider controlled private beta.

**No public registration, no store publication, no production-reliability
claims are made or implied by this report.**
