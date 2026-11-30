"""PhishGuard — Infrastructure Intelligence module (M31).

Collects DNS / ASN / TLS infrastructure evidence for a hostname with strict
provenance: every field carries ``value``, ``state``
(``present``/``absent``/``confirmed``/``unavailable``/``error``/``blocked``),
``source`` and ``observed_at``.  Unavailable data is reported as unavailable —
never fabricated.
"""
