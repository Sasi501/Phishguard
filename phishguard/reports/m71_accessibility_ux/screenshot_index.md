# M71 Screenshot Index — Human Visual Review

## Directory layout
- `shots/` — M71-specific captures (post-redesign):
  - `HITL_Review_desktop.png` — redesigned HITL labeling workspace (1920×1080)
  - `XAI_result_desktop.png` — XAI panel in scan-result context (1920×1080, full page)
- `contact_sheets/` — one montage per viewport, all 17 panels, generated from the M70 corpus:
  - `contact_1920x1080.png`, `contact_1440x900.png`, `contact_1366x768.png`,
    `contact_1024x768.png`, `contact_768x1024.png`, `contact_390x844.png`
- Full-resolution per-panel shots remain in `../m70_full_ui_completion/shots/`
  (named `{WxH}_{panel}.png`, 105 files + `layout_metrics.jsonl`).

## Filename → panel map (contact sheets)
landing, command_center, global_dashboard, email_intelligence, threat_intelligence,
early_warning, investigations, soc_incidents, threat_hunting, campaigns,
relation_graph, deep_scan, scan_analytics, model_evaluation, registry,
hitl_review, compliance_audit — 17 entries per sheet.

## Before/after for redesigned panels
- HITL: compare `contact_*_hitl_review.png` (M70 themed-but-legacy) vs `shots/HITL_Review_desktop.png` (M71 rebuild).
- XAI: `shots/XAI_result_desktop.png` — first dedicated capture of the explainability panel.
