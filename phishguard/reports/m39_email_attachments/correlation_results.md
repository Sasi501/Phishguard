# M39 — Cross-Modal Correlation Results

## Correlation implemented

| Signal source | Correlated with | Mechanism |
|---|---|---|
| Attachment-extracted URL hosts | Threat graph (`graph_module.investigation_summary`) | Hosts merged (dedup, ≤8) into `correlate_email(sender_domain, hosts)` alongside body-URL hosts |
| QR payload URLs | Same path — `qr.payloads` with `classification=url` feed `_analyzer_urls` | Included in attachment URL set |
| Attachment brand references | Sender domain | `att_brand_reference` fires only when brand ∉ sender domain |
| Declared vs detected type | Filename extension | `att_declared_type_mismatch` (medium) + `att_extension_mismatch` (low) |
| Attachment content signals | Email fusion | Merged into `attachment_risk` category (weight cap 0.10) — cannot inflate risk beyond the category cap |
| SPF/DKIM/DMARC, header forensics, BEC, body URLs | Unchanged | Existing detectors untouched |

## Duplicate-signal prevention

- Content signals deduplicated against metadata signals by
  `(id, evidence)` key before merge.
- Attachment URLs deduplicated per attachment and globally;
  `metrics.urls_also_in_body` counts overlap with `body_urls_raw`.
- Graph correlation host list deduplicated before query.

## Verdict-safety verification

`fusion.fuse_email_risk` semantics preserved:
- Content signals enter only via `attachment_risk` (cap 0.10 of index).
- `phishing` verdict still requires either a high/critical factor or
  index ≥0.55 or auth-fail + corroborating medium — attachment content
  alone contributes at most its capped category share plus whatever
  severity its signals carry (same rule as pre-existing metadata signals).
- Authentication failure alone still caps at `suspicious`
  (`auth_failure_uncorroborated` flag retained).

## Live check

`test_analyze_email_includes_attachment_content` confirms:
`report["attachment_content"]` populated, metrics `inspected≥1`, signals
merged into `report["attachments"]["signals"]`, and
`_summary_for("email")` exposes the compact block for investigations.
