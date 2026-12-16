# M75 URL Scan Functional Tests (all verified vs backend log)

| Input | Client validation | Backend | Verdict shown | Match |
|---|---|---|---|---|
| `https://example.com` | ok | POST /api/scan 200 | SAFE 2.65% | identical to web/extension |
| `https://www.wikipedia.org` | ok | POST 200 | SAFE 7.30% | — |
| `http://example.com` (+trailing spaces) | ok, trimmed | POST 200 | SAFE 2.69% | scheme correctly differentiates score |
| `notaurl` | **client-side reject** "URL must start with http:// or https://" | no call | inline error | good — saves backend call |
| empty field | SCAN button `enabled=false` | no call | — | correct |
| whitespace-only | SCAN stays disabled | no call | — | correct |
| 123-char URL path | ok | POST 200 | SAFE 2.69% | — |
| message-extracted link `…/track` | n/a (auto) | POST 200 | safe 2.7% | full loop works |
| duplicate rapid taps | 2nd tap ignored during "Analyzing" | **exactly 1 POST** | — | duplicate-submit guard works |

## Deep Scan (Phase II) — `POST /api/phase2/scan/ 200`
Result rendered: Campaign DNA (`camp-07dc9b2fcd94`, 0 possible links, heuristic-not-attribution caveat), Behaviour Change (none, depth 6), Predictive Risk LOW 0.08 moderate-confidence, Forensic Report `fr-58df7f94f063` overall "suspicious" w/ 1 lower-severity indicator — **honest uncertainty labels throughout**.

## Not tested
- IDN/unicode domains (adb `input text` can't inject reliably)
- >~500-char URLs (input method truncates ~123 chars)
- QR live decode & document file scan (no test assets pushed)
