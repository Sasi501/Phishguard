# M70 — Screenshot Index & Visual QA Method

## Method (real screenshots, real browser)
- **Tool**: Playwright (Python, `backend/venv_win`) launching installed
  Chrome via `channel='chrome'`, headless.
- **Script**: `backend/qa_m70.py` — iterates all 16 nav panels × 6 viewports,
  auto-fills analyst credentials (`qa_analyst_m69`) on gated panels, captures
  PNG + records DOM layout metrics.
- **Backend**: live FastAPI :8000 (Mongo connected) + Vite :5173.

## IMPORTANT honesty note
Screenshots were **captured** (104 PNGs in `shots/`) but this model **cannot
view image content** — pixel-level visual inspection was NOT possible.
Visual QA was performed via:
1. DOM/accessibility-tree inspection (browser_tab tool).
2. Programmatic layout metrics per panel×viewport (below).
3. File-size sanity (non-trivial PNGs = rendered content).
A human should review `shots/` for pixel polish.

## Coverage
96 panel×viewport captures + landing + workflow scan result.
Viewport matrix: 1920×1080, 1440×900, 1366×768, 1024×768, 768×1024, 390×844.
Panels: Command Center, Global Dashboard, Email Intelligence, Threat
Intelligence, Early Warning, Investigations, SOC Incidents, Threat Hunting,
Campaigns, Relation Graph, Deep Scan, Scan Analytics, Model Evaluation,
Registry, HITL Review, Compliance & Audit.

## Layout metrics result (`shots/layout_metrics.jsonl`)
- **96/96 captures: `overflowX = False`** — zero horizontal page overflow at
  every panel and every required viewport, including 390×844.
- Two refinement passes performed: (1) baseline run found 390px overflow on
  14 panels (stacked-panel bug + unstyled tables) → fixed; (2) re-run → all
  pass. A third targeted 390px pass confirmed after final CSS tweaks.

## Key screenshots for human review
- `1920x1080_command_center.png`, `1440x900_soc_incidents.png`,
  `1440x900_threat_hunting.png`, `390x844_investigations.png`,
  `390x844_soc_incidents.png`, `workflow_scan_result.png`
