# M76 — Defects

## D1 — Scan POST hangs indefinitely after network interruption (HIGH, reliability)

**Severity**: High (core function silently fails; no user feedback, no recovery short of leaving screen).

**Reproduction** (physical device, Realme RMX3870):
1. Launch app, verify "Online · engines ready".
2. Disable all connectivity: `adb shell svc wifi disable` + `adb shell svc data disable` (verified: `Active default network: none`, `ping 8.8.8.8` → unreachable).
3. Open SCAN URL → enter `https://example.com` → tap SCAN.
4. **Observed**: spinner/disabled SCAN button persists **>8 minutes**. `netstat` on PC shows **zero TCP packets** from `192.168.1.6` to `:8000` — the request never reaches the network stack. No error text ever rendered.
5. Re-enable radios → health check recovers ("Online") but the hung scan still never resolves.
6. `am force-stop` + relaunch + resubmit → **still hangs** (not stale in-memory state).

**Evidence that it is client-side, not backend/environment**:
- `curl -X POST /api/scan/ -F url=... -F record_investigation=1` from PC → **200 in 1.2s** during the hang.
- Device Settings → "Test connection" → **"Connected — backend status: ok"** (live GET through same OkHttp client).
- `total_scans` unchanged — app POST never arrived.

**Expected**: `connectTimeout(15s)`/`callTimeout(200s)` should produce `ApiResult.Error` → visible error message.

**Actual**: coroutine remains in `loading=true` indefinitely; SCAN button disabled (`enabled=false` confirmed via uiautomator); no error surfaced; exceeds all configured timeouts.

**Suspected area**: `ScanViewModel.scan()` (`ui/scan/ScanScreen.kt:61-85`) — no `finally`/timeout wrapper around `repo.scan()`; if the Retrofit/OkHttp call neither completes nor throws (observed: no socket ever opened), `loading` never resets. Possibly an OkHttp dispatcher/connect stall triggered by the earlier dead-network attempt poisoning subsequent calls — `retryOnConnectionFailure(true)` may interact badly here.

**Recommended fix**: wrap scan in `withTimeout` (e.g., 210s aligned to callTimeout) + `try/finally { loading=false }` so the UI always recovers; consider `await` on connectivity or explicit `ConnectivityManager` gate before dispatch.

## D2 — Investigation rows display-only (LOW, carried from M75)

No drill-down from investigation list on device. Functional gap, not security.

## D3 — Compose controls lack accessibility identifiers (LOW, carried from M75)

TalkBack traversal unverified; no `contentDescription`/`semantics` on key controls.

## Resolved / verified-clean

- Offline cold-start: correct degraded UI, no fabricated results.
- Duplicate submission guard: verified M75 (one POST per rapid double-tap).
- Token cleared → 401 enforced by backend (M75).
