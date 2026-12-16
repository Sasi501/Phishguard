# M77 — Performance Results (physical device)

Device: Realme RMX3870, Android 16 (API 36), 1080x2400 @480dpi, Wi-Fi LAN to backend `192.168.1.4:8000`. Debug build.
Conditions: device idle-ish, screen on, Wi-Fi RSSI ~-25, backend healthy (curl POST /api/scan/ → 200 in ~1.2s from PC).

## Measured

| Metric | Method | Result |
|---|---|---|
| Cold launch | `am start -W` after force-stop ×3 | **1664 ms, 1454 ms, 1448 ms** (TotalTime) |
| Warm/hot launch | `am start -W` while backgrounded ×3 | **0 ms (foreground), 108 ms, 104 ms** (HOT) |
| Dashboard/home load | uiautomator after launch | content rendered within the ~5s settle window incl. health check; health GET confirmed live |
| Scan submission→completion | timed uiautomator poll | **BLOCKED — see D1**: POST never completes; zero packets emitted; spinner indefinitely |
| Screen navigation | tap-through tiles | responsive; no jank observed in dumps |
| Memory (idle home) | `dumpsys meminfo` | TOTAL PSS **121.5 MB**, RSS 152 MB, Java Heap 9.7 MB, Native Heap 5.1 MB — reasonable for Compose |
| CPU (idle sample) | `dumpsys cpuinfo` | ~5.5% brief sample (includes system attribution noise) |
| Network usage | netstat during tests | only expected :8000 flows; no unexpected endpoints |
| Battery during repeated scans | — | **not measurable** — scans never complete (D1); no abnormal drain observed during launch/nav loops |

## Notes

- Cold start ~1.5s is acceptable for a Compose app on this mid-range device; no splash-time regression seen vs M74.
- The scan pipeline's client-side hang (D1) makes scan latency, battery-during-scan, and repeated-scan stability **unmeasurable** — this is the milestone's central blocker, not a missing metric.
