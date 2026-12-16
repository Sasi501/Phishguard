# M74 Reliability & Security

## Verified
- **Timeouts**: dead-port health check resolved to "Offline" state in ~20s with Retry — no hang.
- **Crashes**: zero FATAL in logcat crash buffer across install/launch/2 scans/offline cycle.
- **Token persistence**: app stores optional analyst token in DataStore; scan path is unauthenticated by design (matches extension contract).
- **Cleartext**: release config denies cleartext; debug allows only LAN/loopback domains — appropriate.
- **Sensitive data**: alerts setting notes "sanitized URL — never page content or credentials"; no tokens/passwords in logs or reports.
- **Background/foreground**: force-stop + relaunch preserved settings & history correctly.
- **Duplicate submissions**: SCAN button disables during "Analyzing…" state (observed state transition; button re-enabled after).

## Concerns noted (not fixed — out of scope)
- `input keyevent` text entry appended rather than replaced in the Compose field during testing — a test-harness limitation, not an app bug (real users select-all natively).
- No certificate pinning observed; debug cleartext is dev-scoped.
