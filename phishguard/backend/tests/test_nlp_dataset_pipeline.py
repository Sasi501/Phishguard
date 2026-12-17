import os
import sys

import pytest

BACKEND = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BACKEND)

from nlp.dataset_engineering.pipeline import (  # noqa: E402
    Record, clean_text, cluster_near_duplicates, normalize_for_dedup,
    prepare_record, redact_pii,
)
from nlp.dataset_engineering.sources import RawRecord, Source  # noqa: E402

SRC = Source(name="t", kind="csv", urls=(), local_paths=(), license="test",
             version="v", release_date="d", role="core", parser="nazario_csv")


def _raw(body, subject="Subject", label=1, sender="a@example.com", category="phishing", source="t"):
    return RawRecord(source=source, source_file="f", source_id="1", subject=subject,
                     sender=sender, date="", body=body, category=category, label=label,
                     synthetic="no", extra={})


def test_redact_pii_tokens():
    s = ("mail a@example.com or b @ c.org see https://x.test/p?q=1 ip 10.1.2.3 "
         "call +1 (555) 123-4567 card 4111 1111 1111 1111 acct 123456789")
    out = redact_pii(s)
    for token in ("<EMAIL>", "<URL>", "<IP>", "<PHONE>", "<CARD>"):
        assert token in out
    assert "a@example.com" not in out and "4111" not in out and "123456789" not in out


def test_normalize_for_dedup_ignores_cosmetic_variation():
    a = normalize_for_dedup("Verify now! Go to https://a.com/x?id=1 or mail bob@example.com")
    b = normalize_for_dedup("verify now go to http://b.net/y?r=2 or mail carol@test.org")
    assert a == b


def test_prepare_record_drops_corrupt_and_redacts():
    good = prepare_record(_raw("Please verify your account immediately at https://bad.example/login"), SRC)
    assert good is not None and good.label == 1
    assert "<URL>" in good.text and "bad.example" not in good.text
    corrupt = prepare_record(_raw("This text is part of the internal format of your mail folder"), SRC)
    assert corrupt is None


def test_near_duplicate_cluster_and_conflict():
    base = "URGENT verify your account now " + "please click the secure link to confirm your identity " * 8
    r1 = prepare_record(_raw(base, label=1), SRC)
    r2 = prepare_record(_raw(base + " extra trailing words here", label=1), SRC)
    r3 = prepare_record(_raw("completely different legitimate newsletter about gardening tips and recipes", label=0, category="ham", sender="n@example.com"), SRC)
    recs = [r for r in (r1, r2, r3) if r]
    clusters, stats = cluster_near_duplicates(recs, threshold=0.80)
    assert clusters[0] == clusters[1]
    assert clusters[2] != clusters[0]
    assert stats["clusters"] == 2
