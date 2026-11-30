# M51 — Frontend Report

## HuntPanel (`frontend/src/components/HuntPanel.tsx`)

New dashboard panel wired into the Advanced-mode toolbar as **Hunt**
(between Investigations and Evaluation), following the existing
NavigationBar toggle + `App.tsx` render pattern.

### Features

- **Analyst auth** — same `/api/login/` + `Authorization: Bearer` flow as
  SocPanel; 401 clears the session.
- **Query builder** — entity selector (11 entities), free-text `q`,
  dynamic filter rows (field dropdown populated per entity, 7 operators,
  `in` accepts comma-separated values), limit control.
- **Results table** — collection, document ref, key fields, per-leg
  status chips (`collection:status:count`), `partial` warning banner,
  prev/next pagination.
- **Pivot** — one-click pivot per result row calls `/api/hunt/pivot/`
  and renders typed related items with their source module.
- **Saved searches** — save current spec with a name, run, archive;
  spec summary + run count shown. All org-scoped server-side.

### API surface used

`POST /api/hunt/search/` · `POST/GET /api/hunt/searches/` ·
`POST /api/hunt/searches/{id}/run/` · `DELETE /api/hunt/searches/{id}/` ·
`POST /api/hunt/pivot/`

### Verification

- `npx tsc -b` — clean
- `npx vite build` — clean (598 ms)
- No new dependencies; reuses `SocPanel.css` classes for consistent styling.
