# M54 — Analyst Workflow

## Daily flow

1. **Detection runs** — `POST /api/earlywarn/scan/` (or scheduled caller;
   currently manual/API-triggered). Scans the trailing 72 h of campaign
   observations, infra observations and email investigations; upserts
   candidates; emits `earlywarn.candidate` realtime events for new
   score ≥0.6 candidates.
2. **Triage** — analyst opens the **Early Warn** panel (nav toggle):
   dashboard summary (label counts, top-10 by score) + candidate table
   (score, label, domain count, corroboration, trajectory, last seen).
3. **Inspect** — candidate detail shows member domains, per-indicator
   evidence (type, weight, domain count, provenance, campaign IDs),
   growth metrics, linked incidents, and the explicit prediction block
   (`is_verified_threat: false`, 168 h horizon).
4. **Verdict** — analyst submits `confirmed` / `dismissed` / `watching`
   with an optional note. Verdicts are org-scoped; only `org_admin`
   verdicts mutate the shared candidate's global status/label. All
   verdicts are audit-logged (`earlywarn.<verdict>` in `admin_audit`).
5. **Escalation** — `confirmed` candidates should be cross-referenced
   via Hunt (`/api/hunt/`) and SOC incident creation; `linked_incidents`
   already surfaces existing links. The early-warning label never
   replaces investigation — it prioritises it.

## What the analyst is explicitly NOT asked to do

- Treat a candidate as verified phishing. The UI and every API response
  carry the "emerging suspicion" disclaimer; `label` field distinguishes
  `emerging_suspicion`, `emerging_suspicion_with_incident_link`,
  `confirmed_by_analyst_or_link`, `dismissed_by_analyst`.
- Act on `score` alone — score is corroboration-weighted suspicion, not
  a probability of malice.

## Feedback semantics

| Verdict | Effect |
|---|---|
| `watching` | Recorded per-org; no status change; appears as `my_feedback` |
| `confirmed` (analyst) | Recorded per-org; no global change |
| `confirmed` (org_admin) | Global `status=confirmed`, label updated, `confirmed_by/at` stamped |
| `dismissed` (org_admin) | Global `status=dismissed`, label updated |

Cross-tenant visibility: candidates and their evidence are global
(shared threat surface); feedback is private to the submitting org —
one tenant's dismissal cannot suppress another tenant's view.

## Audit & evaluation hooks

- Every scan result is inspectable via candidate `scan_count`,
  `first_seen`/`last_seen`, `growth.trajectory`.
- `GET /api/earlywarn/evaluate/` replays history (exploratory metrics).
- Feedback + audit events enable future precision/lead-time measurement
  on live data (see historical_evaluation.md "what would make this real").
