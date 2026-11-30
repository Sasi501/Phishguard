# M51 — Hunt Query Language

## Spec schema (POST /api/hunt/search/)

```json
{
  "entity": "domain|ip|hash|campaign|brand|email|infra|investigation|incident|url|any",
  "q": "free text (case-insensitive regex-escaped contains across leg text fields)",
  "filters": [{"field": "severity", "op": "eq", "value": "high"}],
  "date": {"gte": 1730000000, "lte": 1735000000},
  "limit": 50, "offset": 0,
  "timeout_ms": 3000,
  "or": [ {alternative spec}, ... ]
}
```

## Operators

`eq`, `ne`, `contains` (case-insensitive substring), `in` (≤50 values),
`gte`, `lte`, `exists`. All other operators are rejected at validation.

## Semantics

- Filters are **ANDed**; `or` branches are independent sub-searches whose
  results are merged and deduplicated by (collection, _id). OR nesting is
  capped at depth 1, ≤4 branches.
- A filter field must be declared for the chosen entity. If a leg cannot
  evaluate a filter it contributes **zero hits** (conservative — never an
  over-broad match).
- `date` applies per-leg to that leg's canonical timestamp field.
- Results are sorted by timestamp descending; `total` counts all hits
  before pagination.

## Safety properties

- User input never becomes a Mongo field name or operator — fields are
  resolved through the per-leg whitelist registry; values are scalar-only
  (dicts/lists rejected except `in` lists) and `$`-prefixed values are
  rejected as operator injection.
- `contains`/`q` values are `re.escape`d before becoming `$regex`.
- Limits: `limit` ≤ 200, `offset` ≤ 100 000, per-leg fetch ≤ 500,
  `timeout_ms` 200–10 000 (default 3 000). Oversized specs are rejected,
  not silently truncated.
- `entity: any` requires `q` or `filters` — no unbounded fan-out.
