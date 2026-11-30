# M52 — Control Mapping (SOC 2 / ISO 27001 / Privacy)

Versioned inventory: `compliance_module/controls.py`, `controls-1.0.0` —
18 controls: **14 implemented, 4 partial**.

## Mapping summary

| Control | Status | SOC 2 (CC) | ISO 27001 (Annex A) | Privacy theme |
|---|---|---|---|---|
| PG-C-01 Tenant isolation | implemented | CC6.1, CC6.3 | A.5.15, A.8.2 | data minimization |
| PG-C-02 RBAC | implemented | CC6.1, CC6.3 | A.5.15, A.8.2, A.5.18 | — |
| PG-C-03 Append-only audit | implemented | CC7.2, CC4.1 | A.8.15, A.8.16 | accountability |
| PG-C-04 API key lifecycle | implemented | CC6.1, CC6.7 | A.5.17, A.8.5 | — |
| PG-C-05 Webhook integrity | implemented | CC6.7, CC7.2 | A.8.16, A.8.20 | — |
| PG-C-06 SIEM export | implemented | CC7.2, CC4.1 | A.8.15, A.8.16 | — |
| PG-C-07 Incident mgmt | implemented | CC4.1, CC7.3 | A.5.24, A.5.26, A.8.16 | incident response |
| PG-C-08 Evidence provenance | implemented | CC7.2 | A.8.15, A.8.16 | accountability |
| PG-C-09 Hunt audit | implemented | CC7.2 | A.8.15 | — |
| PG-C-10 Retention mgmt | implemented | CC6.5, CC6.7 | A.8.10, A.5.33 | storage limitation |
| PG-C-11 Export integrity | implemented | CC7.2 | A.8.15 | — |
| PG-C-12 Copilot injection defence | implemented | CC6.1, CC6.8 | A.8.28 | — |
| PG-C-13 Unsafe-content boundaries | implemented | CC6.8, CC7.1 | A.8.7, A.8.8 | — |
| PG-C-14 SSRF/egress controls | implemented | CC6.6, CC6.7 | A.8.20, A.8.21 | — |
| PG-C-15 Secrets handling | **partial** | CC6.1, CC6.7 | A.5.17, A.8.24 | security safeguards |
| PG-C-16 Backup/DR | **partial** | A1.2, CC7.5 | A.8.13, A.5.30 | — |
| PG-C-17 Vulnerability mgmt | **partial** | CC7.1 | A.8.8 | — |
| PG-C-18 Privacy notice/consent | **partial** | C1.1, C1.2 | A.5.34 | transparency |

## Honest-status rules

- `implemented` = code exists, is wired, and is covered by tests. It does
  **not** mean independently verified.
- `partial` = some elements exist but a deployment or organisational
  process is required.
- Framework IDs are indicative mappings for assessor navigation — they
  are not compliance determinations.
- The inventory response carries an explicit disclaimer: *"NOT
  independently certified, audited, or attested."*
