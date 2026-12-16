# M74 Device Connection

```
$ adb devices -l
EYZTYTNVDMLFBU6X  device  product:RMX3870IN model:RMX3870 device:RE5C86L1
```

- Model: **Realme RMX3870** (realme UI / ColorOS, MediaTek)
- Android **16**, API level **36** — matches app's compileSdk/targetSdk 36
- State `device` = USB debugging authorized (no `unauthorized`)
- Phone WLAN: `192.168.1.6/24`; PC LAN: `192.168.1.4` — same subnet
- `adb shell nc -z 192.168.1.4 8000` → **TCP_OK** (ICMP ping blocked by firewall; TCP path verified)
- Backend evidence: uvicorn logged `GET /api/health/` and `POST /api/scan/` from `192.168.1.6`
