# M43 — Residual Risks & Known Gaps

1. **Synchronous execution** — runs execute inside the request; a
   degraded store could stall a request up to the 30s deadline. A
   background job queue is future work.
2. **Recommendation quality is heuristic** — findings derive from
   indicator matches, shared context terms, and severity; no ML
   ranking. Confidence labels are coarse (low/medium/high).
3. **`notify_soc_channel` is internal-only** — emits an M53 event;
   external webhooks/SIEM forwarding is not wired (deliberate: no
   external side-effects without a separate approved channel).
4. **`create_followup` records a stub** — no ticket-system integration.
5. **Approval TTL fixed at 1h** — not per-action configurable yet.
6. **No scheduled/triggered workflows** — trigger is manual only;
   event-driven starts (e.g., auto-triage on high-risk incident) are
   possible via M53 but not enabled (would need loop-prevention design).
7. **Copilot integration is explain-only** — `explain_run` output can
   be fed to M50 copilot; copilot cannot act on it (by design).
8. **Playbook system untouched** — M33 playbooks remain the
   destructive-action path with their own approval model; orchestration
   deliberately does not execute playbook steps.
9. **Memory-store perf** — same quadratic caveat as M42 on the
   fallback backend; Mongo recommended for production.
