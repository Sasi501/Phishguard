# M75 Defects

## D1 — Investigation rows not tappable (LOW)
- Steps: Settings → add analyst token → INVESTIGATIONS → rows render (`inv-…`, verdict, SOC link) but tapping does nothing (uiautomator: only back button clickable).
- Expected: drill into investigation detail/evidence like web panel.
- Impact: device users can't review evidence; list is read-only summary.
- Reproducible: yes. Severity: low (workaround = web dashboard).

## D2 — Missing accessibility identifiers (LOW)
- Compose nodes expose `text` but no `content-desc`/resource-id on key controls; TalkBack traversal unverified.
- Severity: low-medium for a11y posture.

## D3 — No defects causing crashes or data loss found.
- Zero FATAL in logcat across ~15 min of mixed workflow testing.

## Test-harness notes (NOT app defects)
- `adb shell input text` truncates at ~123 chars — long-URL and JWT-entry tests limited by tooling.
- Self-inflicted prefs truncation in M74 was restored; not an app bug.
