# M45 — Android Limitations (explicit)

- **No physical-device testing performed.** The Android app submits
  to `/api/investigations/` with `client=android` +
  `client_request_id` (M56 change, additive Kotlin). It has NOT been
  compiled or run on hardware in this milestone — no acceptance claim.
- QR decode happens client-side; the decoded value is submitted as a
  document/image investigation reusing the M30/M49 pipeline — no
  separate QR engine exists or was added.
- Share intents map to the same multipart endpoint; SMS text shared
  to the app benefits from M45 extraction automatically once the app
  sends `kind=text` + `text` payload.
- Token expiry UX on Android remains absent (1h tokens, no refresh
  flow) — documented since M56.
