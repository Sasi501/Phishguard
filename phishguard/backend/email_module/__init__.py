"""
PhishGuard Aegis — M29 Email Security Intelligence.

Unified email phishing / BEC analysis subsystem:

* ``mime_parser``         — safe .eml parsing (stdlib ``email``, bounded)
* ``header_forensics``    — sender/reply-to/return-path/display-name analysis
* ``auth_results``        — SPF/DKIM/DMARC evaluation (header + optional DNS)
* ``bec_detect``          — business-email-compromise / executive impersonation
* ``url_extract``         — URL extraction + classification from bodies/links
* ``attachment_analysis`` — attachment metadata risk (never executes content)
* ``attachment_content``  — M39 bounded static content inspection (PDF/OCR/QR/
                            HTML/DOCX/text via document_module; never executes)
* ``campaign_correlation``— threat-graph linkage for sender/URL hosts
* ``fusion``              — evidence-weighted email risk assessment
* ``service``             — orchestration + investigation report

SECURITY MODEL
---------------
* Email is untrusted input. Attachments are NEVER executed, unpacked,
  rendered or fetched — M39 permits bounded static inspection of supported
  formats (PDF, images via OCR/QR, HTML, DOCX, text) with strict byte,
  count and time limits; everything else remains metadata-only.
* Hard limits on message size, MIME depth, part count, extracted text,
  URLs and attachments (see ``limits``).
* No external resource loading: the parser performs zero network I/O;
  optional DNS checks are explicit, bounded and reported as such.
* Authentication results distinguish pass/fail/neutral/none/softfail/
  unavailable; an SPF/DKIM/DMARC failure alone never means phishing.
"""
