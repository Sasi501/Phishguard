"""M34 — Unified investigation records across web, extension and Android.

Every submission through ``/api/investigations/`` (or an opt-in
``record_investigation`` flag on the modality endpoints) produces one
normalized investigation document with a stable ``inv-`` id, an org scope
derived from the authenticated principal, a normalized risk summary, and
references back to the modality-level report ids (``eml-``, ``doc-``).

Investigation records are metadata + bounded sanitized summaries — raw
message bodies, document bytes and credentials are never stored here; the
modality pipelines remain the evidence stores.
"""
