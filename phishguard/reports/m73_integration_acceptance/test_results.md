# M73 Test Results — exact counts

| Suite | Command | Result |
|---|---|---|
| Backend | live API probes (curl) | all checks PASS (see backend_acceptance.md) |
| Frontend unit | `node --experimental-strip-types --test` | 9/9 PASS |
| Frontend build | `npm run build` + `tsc -b` | PASS (M72, unchanged since) |
| Lint | `npm run lint` | 0 errors, 1 pre-existing warning |
| Extension unit | `npm test` (node --test) | **23/23 PASS** |
| Extension E2E | Playwright Chromium + `--load-extension` | **PASS** — real SW, popup render, live scan→backend→stored verdict |
| Web E2E | Playwright workflow (M72) | PASS, 0 console errors |
| Android unit | — | BLOCKED (no gradle) |
| Android instrumentation | — | BLOCKED (no device/emulator) |
| Android fresh APK build | — | BLOCKED (no wrapper/system gradle) |
| Backend pytest | — | not run as suite; live endpoint probes used instead |

Totals: 32 automated unit tests pass; 1 real-browser extension E2E pass; Android fully blocked by environment.
