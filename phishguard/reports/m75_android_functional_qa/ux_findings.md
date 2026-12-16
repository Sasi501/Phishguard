# M75 UX Findings

## Strengths
- Consistent "Backend connection" health badge with honest states (Checking/Online/Offline+Retry)
- Input validation is client-side where cheap (URL scheme) and server-side where needed
- Loading states clear ("Analyzing…"), buttons disable during submission
- Error messages are actionable ("check Settings", "set token in Settings")
- Honest ML language ("heuristic association — not confirmed attribution", "Model prediction — NOT confirmed threat intelligence")

## Findings / minor defects
1. **Investigation rows not clickable** — list is display-only; no way to open evidence detail on device. Web has full detail pane. → defects.md D1
2. **Compose fields lack resource-ids/content-desc** — TalkBack support uncertain; hint text exists. → D2
3. **URL field retains trailing whitespace** from earlier input during testing — app tolerated it (trimmed server-side or accepted); cosmetic.
4. **No pull-to-refresh observed** on investigations; manual Retry exists — acceptable.
5. Keyboard covers lower tiles on small landscape — standard Android behavior, mitigated by scroll.
