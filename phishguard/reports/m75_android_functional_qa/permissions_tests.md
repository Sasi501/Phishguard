# M75 Permissions Tests

Manifest permissions: INTERNET, ACCESS_NETWORK_STATE, POST_NOTIFICATIONS, CAMERA (+ debug receiver).

| Permission | State on device | Assessment |
|---|---|---|
| INTERNET | normal | required |
| ACCESS_NETWORK_STATE | normal | required for health badge |
| CAMERA | **granted** (USER_SET) | required for QR scanner live preview |
| POST_NOTIFICATIONS | **granted** (USER_SET) | for phishing alerts (alerts_enabled pref) |

- No dangerous-permission prompts appeared during testing — grants were already in place from prior use.
- Denied-permission behavior not exercised (would require revoking; not done to preserve device state).
- Permissions are proportionate — no contacts/location/storage overreach.
- Debug `network_security_config` permits cleartext only for loopback/LAN dev hosts — release denies all cleartext.
