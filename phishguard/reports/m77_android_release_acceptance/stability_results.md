# M77 — Stability Results

## Executed on device

| Test | Iterations | Result |
|---|---|---|
| Cold launch → home → background → relaunch | 10 cycles | **0 crashes, 0 ANRs** |
| Navigation taps (home tiles, back) | within loop | stable |
| Force-stop + relaunch | 10× | clean every time |
| Device reboot → launch | 1× | clean; Wi-Fi auto-reassociated; app online |
| Background/foreground | multiple | stable |
| Rotation | covered M75 (config-change safe) | PASS |
| Extended session | ~45 min of interactive testing across M76/M77 | no crash; only defect is D1 hang |
| Backend disconnect/reconnect | M76: full radio kill + restore | health recovers; scan POST still hangs (D1) |

## Crash evidence

`logcat -d` after the 10-cycle loop: **zero FATAL EXCEPTION, zero ANR**. The only "app died" entries correlate exactly with my own `am force-stop` commands (expected, self-inflicted).

## Blocked stability dimensions

- **Repeated URL scans**: cannot complete — every scan POST hangs (D1). Stability under scan load is unverifiable.
- **Repeated Deep Scans**: same blocker.
- Scan-history growth stress: untested (scans never persist new results).

## Verdict

Launch/navigation lifecycle stability: **PASS**. Scan-path stability: **FAIL — blocked by D1**, which is deterministic and survives process death and full device reboot.
