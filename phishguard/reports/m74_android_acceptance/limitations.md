# M74 Limitations — Honest List

1. **Gradle wrapper still absent** — I used a manually installed Gradle 8.13 (`D:/Works/tools/`). Recommend committing `gradlew` + `gradle-wrapper.jar` + `gradle-wrapper.properties` so future builds don't depend on this machine's tooling.
2. **Build was UP-TO-DATE, not clean-rebuilt** — Gradle's input verification confirms outputs match sources, but a `clean assembleDebug` under memory pressure was not attempted.
3. **Host is resource-starved** — 7.7 GB RAM, C: was 100% full; builds barely fit. CI or a healthier machine recommended.
4. **UI automation via `input` taps** — worked but coarse; Compose semantics limited (no resource-ids). Screenshots + uiautomator used as evidence.
5. **Not exercised on device**: Deep Scan, message/QR/document scanners, investigations-with-token, push alerts, token expiry.
6. **Prefs file incident** — self-inflicted truncation during testing, detected and fully restored; device left in correct state (base URL `http://192.168.1.4:8000`).
7. **ICP ping blocked** — only TCP verified; irrelevant to app function.
