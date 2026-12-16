# M74 PC-to-Phone Networking

## What was done
- Backend was bound to `127.0.0.1:8000` (loopback only — unreachable from phone).
- Restarted uvicorn as `--host 0.0.0.0 --port 8000` → now listens on all interfaces.
- Verified locally: `curl http://192.168.1.4:8000/api/health/` → 200 with Mongo `connected`.
- Verified from phone: `nc -z 192.168.1.4 8000` → TCP_OK; app health check `GET /api/health/` logged from `192.168.1.6`.

## Exposure assessment
- `0.0.0.0` binds LAN + any interface, but the host is behind NAT — **not publicly reachable**. Windows Firewall did not block inbound 8000 (connection succeeded).
- No secrets in reports; dev-only.
- App-side base URL is device-local SharedPreferences (`backend_base_url`), **not** hardcoded into production config — the `10.0.2.2` default remains the emulator path; physical devices set LAN IP via Settings UI. I did write the pref directly via `run-as` for testing and restored it afterward — device state, not source.

## Incidents during testing (self-inflicted, resolved)
- A failed `run-as` heredoc truncated `phishguard_settings.xml` to 0 bytes → app fell back to `10.0.2.2` default. Detected via Settings screen showing the default; restored correct XML via `printf` (no temp file) and re-verified "Online · engines ready".
