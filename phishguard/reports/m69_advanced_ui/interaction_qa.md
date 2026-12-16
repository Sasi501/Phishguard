# M69 — Interaction QA

Method: real browser (Devin IDE browser tab) against live backend :8000 +
vite :5173. Screenshot capture unavailable in this environment (image payload
not viewable) — QA performed via accessibility tree + DOM evaluation.
Honest limitation: no pixel screenshots were captured.

## Verified interactions (Investigations)
- Sign-in gate → analyst login (`/api/login/`) → workspace renders. PASS
- Kind tabs switch URL/Email/Document/QR; file input `accept` changes per kind. PASS
- Investigate button disabled until URL/file present; busy label "Analyzing…". PASS
- Table filter box narrows rows; "1 of 1" count updates. PASS
- Sort buttons on all sortable columns (aria-sort set). PASS (DOM-verified)
- Row click → detail pane; selected row highlighted. PASS
- Detail: meta grid, reasons, factors, classified URLs, evidence toggles
  (`aria-expanded` flips ▸/▾). PASS
- SOC handoff: typed title → POST `/incident/` → `inc-04dbccb7afa1` created,
  message + "Linked to incident" state; list SOC column shows LINKED. PASS
- Sign out returns to auth gate. PASS

## Verified interactions (Global Dashboard)
- Separate sign-in gate → overview + KPI strip with live `/api/dashboard/overview/`
  data; range selector 24h/7d/30d + Export JSON present (pre-existing). PASS

## Error/empty states
- Auth gate shows invalid-credential error path (code-verified; not triggered live).
- DataTable empty state (`pg-empty`) and skeleton loading implemented;
  empty investigations list not reproducible (1 real record exists).
- 401 handling clears token and re-gates panel.

## Not functionally tested
Scan submission end-to-end via UI (M67 verified `/api/scan/` directly);
email/document/QR file submissions; SOC incident detail actions; hunt queries.
