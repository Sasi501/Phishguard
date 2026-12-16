# M76 — Lifecycle Reliability Tests

Device: Realme RMX3870, Android 16. All tests on the physical device via adb + uiautomator.

| Test | Procedure | Result |
|---|---|---|
| Background → foreground | HOME key → relaunch via monkey | PASS — state preserved, no crash |
| Process kill → relaunch (online) | `am force-stop` → relaunch | PASS (M74) |
| Process kill → relaunch (**offline**) | wifi+data disabled → force-stop → relaunch | PASS — "Offline · check Settings" + Retry; RECENT SCANS intact; **no fabricated results** |
| Network loss → restore | `svc wifi disable`+`svc data disable` → scan attempt → re-enable | PARTIAL — offline banner correct; **scan POST hung indefinitely (see D1)**; health Retry recovered to "Online · engines ready" |
| Activity recreation / rotation | config change | PASS (M75) |
| Screen lock/unlock | not exercised this milestone | — |
| Phone reboot | not exercised | — |
| Low-memory recovery | not safely reproducible | — |
| Interrupted scan → fabricated result? | offline scan observed >8 min | **No fabricated result** — but also no error surfaced (D1) |

## Key observations

1. **Offline launch is exemplary**: correct degraded state, honest status, preserved history.
2. **Recovery works for health checks** but the in-flight scan request never resolves (D1).
3. App survives force-stop with clean state; SharedPreferences + Room history persist correctly.
4. `launchMode="singleTask"` + share/open-with intent filters behave correctly (share-confirm requires explicit tap — verified in source `MainActivity.kt:65`).

## Findings

- **L-1**: covered by defect D1 — scan coroutine can remain in `loading=true` indefinitely; the disabled SCAN button gives no timeout/error feedback.
