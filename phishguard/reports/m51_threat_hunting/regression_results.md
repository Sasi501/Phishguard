# M51 — Regression Results

## Full backend suite

```
venv_win/Scripts/python.exe -m pytest tests -q
1169 passed, 12 skipped, 88 warnings, 11 subtests passed in 217.16s
```

- **0 failures.** Includes the 26 new `test_hunt_module.py` tests.
- Skips are the same pre-existing environment-dependent skips as prior
  milestones (live-network / optional-dependency tests).

## Targeted suites

| Suite | Result |
|---|---|
| `test_hunt_module.py` (new) | 26/26 pass |
| `test_hunt_module + test_soc_copilot + test_file_intel` | 67/67 pass |

## Frontend

- `npx tsc -b` — clean
- `npx vite build` — clean (~600 ms)

## Notes

- `phase2_store._mem_find_many/_mem_find_one` were extended (dotted paths,
  operator dicts, `$or`/`$and`, array-contains). The full suite passing
  confirms no regression in existing memory-store consumers — the new
  matcher is a strict superset of the old flat-equality behaviour.
- One bug found and fixed during development: `$options` inside a
  `$regex` condition was initially treated as an operator and failed
  closed; corrected before tests were written.
- Nothing staged or committed.
