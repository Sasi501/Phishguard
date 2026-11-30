"""
PhishGuard Aegis — M28 Advanced Detection Module.

Static, evidence-producing detectors that augment (never replace) the
existing URL ML / NLP / vision / domain / Guardian pipeline:

* ``dom_analyzer``        — DOM behaviour analysis (forms, hidden fields,
                            iframes, base-tag hijack, obfuscated attributes)
* ``js_analyzer``         — static JavaScript risk analysis (patterns only;
                            untrusted JavaScript is NEVER executed)
* ``brand_signals``       — visual/textual brand similarity on captured pages
* ``redirect_intel``      — redirect-chain intelligence over existing
                            ``redirect_analysis`` evidence
* ``credential_behavior`` — credential-harvesting behaviour correlation
                            across Guardian + DOM + JS evidence

Every detector returns the shared evidence contract documented in
``contract.py``. Detectors make no verdicts and contribute no fusion score;
they emit labelled signals that downstream consumers (forensics, discovery,
future fusion weights) may weigh with full provenance.
"""
