# M54 — Detection Architecture

## Pipeline

```
campaign_observations (DNA v2) ──┐
infra_observations (M48 sigs) ───┼─► compute_clusters() ─► bundles ─► candidates
investigations kind=email ───────┘        (pure fn)      (greedy    (upsert,
                                                        domain     score,
                                                        overlap)   growth,
                                                                   prediction)
```

`detect(window_hours=72)` in `earlywarn_module/engine.py`:

1. **Load** — bounded scans: ≤2000 campaign observations, ≤1000 infra
   observations, ≤500 email investigations, all filtered to the window.
2. **Cluster** — `compute_clusters()` is a pure function over the three
   document sets; each doc contributes `(indicator_type, cluster_key,
   domain, evidence, ts)` tuples via `_obs_keys`/`_infra_keys`/`_email_keys`.
3. **Bundle** — clusters sharing ≥2 domains merge into candidate bundles
   (corroboration across independent sources).
4. **Score** — noisy-or composite + corroboration bonus, gated by
   `MIN_CANDIDATE_SCORE` and `STRONG_INDICATORS`.
5. **Upsert** — stable `signature` = SHA-256 of sorted member domains;
   `candidate_id = ew-<sig16>`. Repeat scans update `scan_count`,
   `last_seen`, `growth` — never duplicate.
6. **Link check** — member `campaign_id`s are looked up in
   `soc_incidents`; a hit sets `linked_incidents` and label
   `emerging_suspicion_with_incident_link`.
7. **Emit** — new candidates scoring ≥0.6 publish `earlywarn.candidate`
   on the M53 realtime bus (best-effort, dedup-windowed 1h).

## Storage

| Collection | Scope | Contents |
|---|---|---|
| `earlywarn_candidates` | global (shared threat surface) | signature, score, label, status, indicators, member_domains, growth, prediction block, linked_incidents |
| `earlywarn_feedback` | org-scoped | verdict (`confirmed`/`dismissed`/`watching`), note, actor, ts |

## Epistemic model — suspicion vs verified

Every candidate carries:

```json
"label": "emerging_suspicion" | "emerging_suspicion_with_incident_link"
         | "confirmed_by_analyst_or_link" | "dismissed_by_analyst",
"prediction": {"is_verified_threat": false, "horizon_hours": 168, ...}
```

- The **detector never self-confirms**. `status=confirmed|dismissed` is
  written only by `org_admin` feedback (`engine.feedback`).
- Non-admin feedback is recorded per-org (`my_feedback`) without
  mutating the shared candidate.
- `linked_incidents` is *evidence of linkage*, not a verdict — label
  becomes `emerging_suspicion_with_incident_link`, still not "confirmed".
- Every API response includes the disclaimer: candidates are emerging
  suspicion, not verified threats.

## Prediction horizon & outcomes

`HORIZON_HOURS = 168` (7 days). A candidate's measurable outcome is
analyst confirmation, incident linkage, or campaign reaching established
size within the horizon — tracked by `evaluate()`, not asserted.

## Bounds & safety

- All scans capped (2000/1000/500 docs); candidates capped at 100;
  member domains capped at 200; indicators' domain lists capped at 50.
- Cluster keys are hashes/normalized tokens — raw evidence values are
  truncated (`cert[:24]`, `mx` count only) in stored evidence.
- No network calls; detection is pure store reads + arithmetic.
- Realtime emission wrapped in try/except — bus outage cannot break
  detection.
