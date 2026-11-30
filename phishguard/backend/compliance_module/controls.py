"""M52 — Control inventory & framework mapping.

Static, versioned mapping of *implemented* PhishGuard controls to common
assurance frameworks (SOC 2 Trust Services Criteria, ISO/IEC 27001:2022
Annex A, and privacy-control themes).

IMPORTANT — epistemic status
-----------------------------
Every entry is marked ``implemented`` (code exists and is tested) or
``partial``.  **Nothing here is independently certified or audited.**
This mapping is an engineering self-assessment aid, not an attestation.
Issuers must engage an independent assessor before claiming compliance.
"""

CONTROLS_VERSION = "controls-1.0.0"

# status: implemented | partial
CONTROLS = [
    {
        "id": "PG-C-01", "title": "Tenant isolation (org-scoped data)",
        "status": "implemented",
        "evidence": ["enterprise_module/context.py",
                     "phase2_store org_id filters",
                     "tests/test_compliance.py tenant isolation"],
        "soc2": ["CC6.1", "CC6.3"],
        "iso27001": ["A.5.15", "A.8.2"],
        "privacy": ["data_minimization", "purpose_limitation"],
        "notes": "org_id derived server-side from membership records; "
                 "cross-tenant access denied on all scoped endpoints.",
    },
    {
        "id": "PG-C-02", "title": "Role-based access control",
        "status": "implemented",
        "evidence": ["enterprise_module/context.py MEMBER_ROLES",
                     "require_org_role checks in main.py"],
        "soc2": ["CC6.1", "CC6.3"],
        "iso27001": ["A.5.15", "A.8.2", "A.5.18"],
        "privacy": [],
        "notes": "org_admin/analyst/viewer roles; SOC lead role separate; "
                 "role changes are audit-logged.",
    },
    {
        "id": "PG-C-03", "title": "Append-only administrative audit log",
        "status": "implemented",
        "evidence": ["enterprise_module/audit.py — no update/delete path",
                     "admin_audit collection"],
        "soc2": ["CC7.2", "CC4.1"],
        "iso27001": ["A.8.15", "A.8.16"],
        "privacy": ["accountability"],
        "notes": "Every admin action recorded with actor/target/detail; "
                 "no mutation API exists.",
    },
    {
        "id": "PG-C-04", "title": "API key lifecycle management",
        "status": "implemented",
        "evidence": ["enterprise_module/api_keys.py — salted SHA-256, "
                     "show-once, revoke/rotate, scope enforcement"],
        "soc2": ["CC6.1", "CC6.7"],
        "iso27001": ["A.5.17", "A.8.5"],
        "privacy": [],
        "notes": "Raw keys never persisted; lifecycle events audit-logged.",
    },
    {
        "id": "PG-C-05", "title": "Webhook integrity & delivery audit",
        "status": "implemented",
        "evidence": ["enterprise_module/webhooks.py — HMAC signatures, "
                     "SSRF re-validation, idempotent deliveries"],
        "soc2": ["CC6.7", "CC7.2"],
        "iso27001": ["A.8.16", "A.8.20"],
        "privacy": [],
        "notes": "Signed payloads, bounded retries, per-delivery records.",
    },
    {
        "id": "PG-C-06", "title": "SIEM export of security events",
        "status": "implemented",
        "evidence": ["enterprise_module/siem.py — NDJSON HTTP export, "
                     "export history"],
        "soc2": ["CC7.2", "CC4.1"],
        "iso27001": ["A.8.15", "A.8.16"],
        "privacy": [],
        "notes": "Org-scoped event + audit export to configured SIEM.",
    },
    {
        "id": "PG-C-07", "title": "Incident management workflow",
        "status": "implemented",
        "evidence": ["soc_module/service.py — states, notes, timeline, "
                     "evidence refs, org scoping"],
        "soc2": ["CC4.1", "CC7.3"],
        "iso27001": ["A.5.24", "A.5.26", "A.8.16"],
        "privacy": ["incident_response"],
        "notes": "State machine, analyst actions, immutable event timeline.",
    },
    {
        "id": "PG-C-08", "title": "Evidence provenance & integrity",
        "status": "implemented",
        "evidence": ["intel_evidence collection — engine/source/timestamp",
                     "compliance_module/exports.py sha256 manifests"],
        "soc2": ["CC7.2"],
        "iso27001": ["A.8.15", "A.8.16"],
        "privacy": ["accountability"],
        "notes": "Every evidence record carries provenance; exports are "
                 "hash-verifiable.",
    },
    {
        "id": "PG-C-09", "title": "Threat-hunt audit trail",
        "status": "implemented",
        "evidence": ["hunt_module/engine.py — hunt_audit per search"],
        "soc2": ["CC7.2"],
        "iso27001": ["A.8.15"],
        "privacy": [],
        "notes": "Sensitive searches audited with actor/filters/counts.",
    },
    {
        "id": "PG-C-10", "title": "Retention policy management",
        "status": "implemented",
        "evidence": ["compliance_module/retention.py — archive-only, "
                     "immutable-collection blocklist"],
        "soc2": ["CC6.5", "CC6.7"],
        "iso27001": ["A.8.10", "A.5.33"],
        "privacy": ["storage_limitation"],
        "notes": "Volatile collections archivable; audit/evidence "
                 "collections cannot be targeted; nothing auto-deleted.",
    },
    {
        "id": "PG-C-11", "title": "Export integrity verification",
        "status": "implemented",
        "evidence": ["compliance_module/exports.py — canonical sha256, "
                     "verify endpoint"],
        "soc2": ["CC7.2"],
        "iso27001": ["A.8.15"],
        "privacy": [],
        "notes": "Tamper-evident item hashes; verification recomputes.",
    },
    {
        "id": "PG-C-12", "title": "Prompt-injection defence for AI copilot",
        "status": "implemented",
        "evidence": ["soc_module/copilot.py — sanitisation, untrusted-data "
                     "wrapping, read-only"],
        "soc2": ["CC6.1", "CC6.8"],
        "iso27001": ["A.8.28"],
        "privacy": [],
        "notes": "Deterministic fallback; no containment actions; every "
                 "response grounded in cited evidence.",
    },
    {
        "id": "PG-C-13", "title": "Unsafe-content analysis boundaries",
        "status": "implemented",
        "evidence": ["document_module/file_intel.py — static only, "
                     "no execution", "email_module/attachment_content.py"],
        "soc2": ["CC6.8", "CC7.1"],
        "iso27001": ["A.8.7", "A.8.8"],
        "privacy": [],
        "notes": "Files/macros/scripts never executed; bounded resources.",
    },
    {
        "id": "PG-C-14", "title": "SSRF / egress controls on collectors",
        "status": "implemented",
        "evidence": ["infra_module collectors — pinned transports, "
                     "URL validation", "webhooks SSRF re-validation"],
        "soc2": ["CC6.6", "CC6.7"],
        "iso27001": ["A.8.20", "A.8.21"],
        "privacy": [],
        "notes": "Outbound fetches validated; passive-DNS provider is "
                 "optional and pinned.",
    },
    {
        "id": "PG-C-15", "title": "Secrets handling",
        "status": "partial",
        "evidence": ["API keys salted-hash only", "webhook secrets stored "
                     "for signing", "env-based provider keys"],
        "soc2": ["CC6.1", "CC6.7"],
        "iso27001": ["A.5.17", "A.8.24"],
        "privacy": ["security_safeguards"],
        "notes": "Webhook signing secrets and SIEM tokens are stored "
                 "(needed for operation) — encryption-at-rest depends on "
                 "deployment; not independently verified.",
    },
    {
        "id": "PG-C-16", "title": "Backup & disaster recovery",
        "status": "partial",
        "evidence": ["MongoDB deployment-dependent"],
        "soc2": ["A1.2", "CC7.5"],
        "iso27001": ["A.8.13", "A.5.30"],
        "privacy": [],
        "notes": "No application-level backup mechanism; relies on "
                 "infrastructure — must be verified per deployment.",
    },
    {
        "id": "PG-C-17", "title": "Vulnerability management & patching",
        "status": "partial",
        "evidence": ["dependency manifests"],
        "soc2": ["CC7.1"],
        "iso27001": ["A.8.8"],
        "privacy": [],
        "notes": "No in-app vuln scanning; process is organisational.",
    },
    {
        "id": "PG-C-18", "title": "Privacy notice / consent management",
        "status": "partial",
        "evidence": ["org-scoped data model limits exposure"],
        "soc2": ["C1.1", "C1.2"],
        "iso27001": ["A.5.34"],
        "privacy": ["transparency", "lawful_basis"],
        "notes": "Product does not implement consent/notice workflows — "
                 "organisational responsibility.",
    },
]


def inventory() -> dict:
    return {
        "version": CONTROLS_VERSION,
        "generated_for": "PhishGuard Aegis",
        "disclaimer": (
            "Engineering self-assessment of implemented controls mapped "
            "to common framework categories. NOT independently certified, "
            "audited, or attested. Framework references are indicative "
            "mappings, not compliance determinations."),
        "counts": {
            "total": len(CONTROLS),
            "implemented": sum(1 for c in CONTROLS
                               if c["status"] == "implemented"),
            "partial": sum(1 for c in CONTROLS
                           if c["status"] == "partial"),
        },
        "controls": CONTROLS,
    }
