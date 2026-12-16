# M71 DataTable Adoption Audit

## Keyboard/a11y audit of DataTable itself — PASS
- Sort headers: native `<button>` inside `<th>`; `aria-sort` on active column; Enter/Space work.
- Rows: `tabIndex` + Enter when `onRowClick` provided; selected state via `dt__row--selected` class + `selectedKey` prop.
- Filter input: `aria-label="Filter table rows"`; clear button has `aria-label`.
- Loading: `aria-busy="true"` + skeleton rows; empty state uses `.pg-empty` semantics.
- Pagination: native buttons, disabled states correct. No positive tabindex. No nested interactive elements (sort button is the only control per cell).

## Adoption status across panels
| Panel | Table style | DataTable? | Rationale |
|---|---|---|---|
| Investigations | master-detail grid | YES (M69) | sortable/filterable/paginated — canonical use |
| Threat Intelligence | feeds table | YES (M70) | adopted |
| SOC Incidents | incident queue | custom `.pg-table` | row-click + status actions; DataTable lacks row-action slot — kept custom, keyboard-fixed instead |
| HITL pending queue | custom list | NO | queue is a selection list, not a data grid; keyboard-fixed |
| Compliance exports | `.pg-table` | NO | 3-column audit list; sorting adds no value |
| Hunt results | `.pg-table` | NO | result cards + pivot refs; different interaction model |
| Campaign members | custom | NO | nested evidence lists, not tabular |

Decision rule applied: DataTable adopted where sorting/filtering/pagination genuinely help; forced adoption rejected where it would flatten richer interactions.
