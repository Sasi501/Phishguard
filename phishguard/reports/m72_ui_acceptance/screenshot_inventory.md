# M72 Screenshot Inventory

## Verified locations
| Location | Files | Contents |
|---|---|---|
| `../m70_full_ui_completion/shots/` | 104 PNG + `layout_metrics.jsonl` | 16 panels + landing × 6 viewports (1920×1080, 1440×900, 1366×768, 1024×768, 768×1024, 390×844) |
| `../m71_accessibility_ux/contact_sheets/` | 6 PNG | Per-viewport montages, 17 panels each |
| `../m71_accessibility_ux/shots/` | 2 PNG | HITL redesign, XAI result (desktop) |
| `./scan_result.png` | 1 PNG | M72 scan-result capture (risk card + advanced XAI) |

All files verified present on disk. Filename convention: `{WxH}_{panel}.png`.
Machine-readable layout metrics: `../m70_full_ui_completion/shots/layout_metrics.jsonl` (96/96 zero-overflow).

## Human review checklist
See `../m71_accessibility_ux/visual_review_checklist.md` (M71) — covers typography, spacing, density, alignment, contrast, navigation, table readability, chart clarity, modal/drawer appearance, responsive layouts. Recommended review order: `contact_sheets/contact_1920x1080.png` → spot-check `contact_390x844.png` → `shots/HITL_Review_desktop.png`, `shots/XAI_result_desktop.png`, `scan_result.png`.

## Honesty note
The agent cannot inspect image pixels; all QA is DOM/metrics/axe based. Human pixel review is still required for final sign-off.
