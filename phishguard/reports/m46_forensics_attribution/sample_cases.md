# M46 — Sample Forensic Cases

## Case A — single-domain reconstruction

Input: `domain=paypa1.com` → timeline (infra obs + campaign obs +
indicator matches) → reconstruction edges (in_campaign,
nameserver/cert relations) → report with manifest. Actor: unknown.

## Case B — incident-scoped timeline

Input: `incident_id=inc-…` → merges incident lifecycle (soc_audit),
notes, linked investigations, approval events (orch), evidence
records → chronological chain-of-events for the SOC case file.

## Case C — hash pivot

Input: `hash=<sha256>` → finds document_reports containing the hash →
links file evidence to campaigns/domains via shared hash edges
(strong_technical confidence).

## Case D — campaign reconstruction

Input: `campaign_id=camp-1` → all observed domains in campaign →
pairwise signature comparison → capped-confidence edge set with
per-edge evidence refs and limitations.
