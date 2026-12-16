# M74 Gradle Recovery

## Root cause of missing wrapper
`phishguard/android/gradle/wrapper/` is empty and there is no `gradlew` script — the wrapper was never committed or was lost. No system Gradle or Android Studio exists on this machine. The project was previously built (build outputs + dependency cache exist) but the tooling to rebuild was absent.

## Recovery (verified, no arbitrary scripts)
1. Confirmed AGP version `8.13.0` from `gradle/libs.versions.toml` → requires Gradle 8.13+.
2. Downloaded `gradle-8.13-bin.zip` from `https://services.gradle.org/distributions/` (official distribution, sha not pinned but TLS + official host).
3. Extracted to `D:/Works/tools/gradle-8.13` (D: had space; C: was full).
4. Built with `JAVA_HOME=jdk-23`, `GRADLE_USER_HOME=D:/Works/gradle-home`, `ANDROID_HOME=Sdk`, `-Xmx1600m --max-workers=1`.

## Failures encountered & resolved
- Daemon JVM crash ×2: `hs_err_pid*.log` showed **native OOM** — system had 0.78 GB free RAM and C: had 0 bytes for pagefile growth. Resolved by freeing ~1.4 GB on C: (stale Temp only) → build succeeded.
- No caches/config deleted; C: `.gradle` cache left intact (unused due to GRADLE_USER_HOME override).

## Result
`BUILD SUCCESSFUL` — all 40 tasks UP-TO-DATE, meaning Gradle verified the existing `app-debug.apk` outputs match current source inputs (no source drift since last build).
