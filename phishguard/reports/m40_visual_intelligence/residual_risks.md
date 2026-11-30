# M40 — Residual Risks & Limitations

## Accuracy risks

1. **Synthetic-only benchmark.** All evaluation is on PIL-rendered pages.
   Real phishing screenshots introduce noise, compression, obfuscation,
   device fragmentation and adversarial design that this dataset does not
   cover. Perfect benchmark scores must not be read as production accuracy.
2. **Hostname dependence.** The strongest discriminator in the benchmark is
   brand-token/impersonation hostname evidence. Phishing on clean,
   compromised or bulletproof-registered domains will score lower — by
   design, since a logo match alone never produces a verdict.
3. **Short brand tokens.** `brand_token_in_hostname` uses whole-segment
   matching; tokens like `dhl` still rely on segment boundaries and can be
   evaded by concatenated labels (`dhlsecure.evil.com` — no segment match)
   though `brand_intel` substring rules partially cover ≥4-char cases.
4. **Reference dataset coverage.** `brand_references.json` covers a small
   brand set (paypal, microsoft, netflix, dhl, …). Brands absent from the
   dataset produce `no_brand` — a coverage gap, not a false negative in the
   scoring sense, but impersonation of uncovered brands is undetected.
5. **Third-party embed ambiguity.** A hostile page that perfectly mimics an
   official brand layout on an unrelated domain may still score below
   verdict threshold if OCR text is sparse — intended conservative behaviour,
   but a real recall gap.

## Safety / privacy risks

6. **OCR text retention.** Extracted OCR text is stored as evidence; like
   all OCR output it is untrusted content. Redaction is inherited from the
   shared evidence pipeline but page text may contain PII — retention policy
   applies.
7. **No remote rendering.** Analysis requires an already-captured screenshot.
   The Selenium/Chrome capture path (when enabled) performs its own DNS —
   the M37 SSRF pinning does not cover browser-driven navigation; visual
   intel inherits that documented limitation.
8. **Resource bounds.** Image decode reuses `open_image` guards; OCR runs
   under existing timeouts. Extremely large valid images within pixel limits
   can still be slow — bounded, not eliminated.

## Integration risks

9. **Evidence-only by design.** Visual intel does not feed the central
   fusion score. Downstream consumers must treat its `verdict_hint` as
   advisory; a UI that surfaces it as authoritative would misrepresent it.
10. **Version drift.** Brand references and detector version are recorded in
    every result for reproducibility, but upgrading the reference dataset
    changes scores for identical inputs — expected, but must be communicated
    in forensic comparisons across versions.

## What is NOT claimed

- No production-grade visual phishing accuracy.
- No claim that logo similarity alone detects phishing (explicitly prevented
  and tested).
- No coverage of uncovered brands, video, canvas-rendered or heavily
  obfuscated imagery.
