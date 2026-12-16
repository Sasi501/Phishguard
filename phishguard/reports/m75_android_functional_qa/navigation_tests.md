# M75 Navigation & UX Tests

| Test | Result |
|---|---|
| System back button | PASS — closes dialogs, returns home, exits detail screens correctly (used throughout session) |
| Screen rotation | PASS — forced landscape re-rendered home correctly; restored portrait |
| Keyboard open/close | PASS — IME opens on field focus, closes on back |
| Input focus | PASS — EditText receives focus, cursor placed |
| Scroll | PASS — home list + investigations scrollable |
| Loading indicators | PASS — "Analyzing…" state during scan; "Checking…" during health check |
| Empty states | PASS — scan button disabled when field empty/whitespace |
| Error states | PASS — inline "URL must start with http:// or https://"; "Offline · check Settings" + Retry; investigations "HTTP 401 … set token in Settings" + Retry |
| Toasts/snackbars | not observed in tested flows |
| Dialogs | PASS — URL/deep-scan dialogs modal, back dismisses |

## UX findings
- Compose fields lack resource-ids — accessibility labels exist via hint text; TalkBack untested.
- "Backend connection" badge is the single health indicator — clear and honest.
- Investigation rows are **display-only** (not clickable) — no drill-down to evidence on device; finding documented in defects.md.
