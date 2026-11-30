# M42 — Source Inventory

| Source | Kind | Records emitted | Fetch path | Reliability inputs |
|---|---|---|---|---|
| openphish | commercial feed | domain indicators (from `_TI_SOURCE_MAP`) | existing `ti_integration` (M37 pinned) | feed_health telemetry + ingestion stats |
| phishtank | community feed | domain indicators | existing | same |
| urlhaus | abuse.ch | domain indicators | existing | same |
| campaign_dna | first_party | campaign, domain, brand, nameserver, cert_fp | `campaign_observations.dna` | ingestion stats only |
| infra_observation | first_party | domain, ip, asn, cert_fp, nameserver | `infra_observations.signature` | ingestion stats only |
| email_investigation | first_party | (schema-ready; adapter not yet wired) | investigations | — |

## Known limitations (honest)

- **URL-level fidelity**: the TI index stores exact URLs in
  `_TI_URL_INDEX` but only domain→sources in `_TI_SOURCE_MAP`. The
  adapter emits domain indicators; exact-URL indicators would require
  indexing `_TI_URL_INDEX` per source (not currently attributable
  per-source without re-parsing feed payloads). Documented gap.
- **PhishTank CSV**: only online-valid CSV is indexed; verified-online
  status is not preserved as a verdict (all feed hits are `malicious`).
- **No push/webhook sources** yet — ingestion is pull/batch only.
- `email_investigation` indicators are supported by schema but no
  adapter ingests investigation payloads yet (investigations already
  flow through hunt/SOC; adding bulk email→indicator ingest is a
  follow-up).
