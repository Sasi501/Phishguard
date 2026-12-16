# M76 — Network Failure Scenarios

| Scenario | Method | Observed result |
|---|---|---|
| Backend unavailable (radio off) | `svc wifi disable` + `svc data disable` | Home → "Offline · check Settings" + Retry. Scan submit → **hangs, no error** (D1) |
| DNS resolution failure | not separately induced (IP-literal base URL — DNS not used for backend) | n/a — backend URL is an IP literal, so DNS failure mode doesn't apply to the configured endpoint |
| Connection timeout | total network loss (no route) | **Defect D1**: request hangs >8 min, zero packets, exceeds configured 15s connect / 200s call timeouts |
| Server 500 / invalid response | not injected this milestone (would require backend fault injection; backend verified healthy: `POST /api/scan/ -F url=... -F record_investigation=1` → 200 in 1.2s) | code path exists: `ApiResult.Error` → `state.error` rendered as text (`ScanScreen.kt:133-134`); `kindOf()` maps IOException/HttpException/timeout kinds |
| Slow response | Phase II read timeout is 180s by design | not separately tested |
| Duplicate submission | verified M75: rapid double-tap → exactly one POST | PASS |
| Connection loss mid-scan | covered by D1 scenario | hangs without error |

## Backend health cross-check during "hang"

While the app showed an indefinite spinner:
- `curl POST /api/scan/` from PC → **200 in ~1.2s** (with `record_investigation=1`, identical contract)
- `curl GET /api/stats/` → responding normally
- Settings → "Test connection" on device → **"Connected — backend status: ok"** (live GET through the same OkHttp client cache)
- `netstat` on PC → **zero packets** from phone `192.168.1.6` to `:8000` during the hang

Conclusion: failure is client-side — the request never reaches the network stack.

## Findings

- **D1 (high)**: see defects.md — primary failure-mode defect.
- Error-display code paths exist and are correct by inspection; they simply never trigger because the call never completes or fails.
