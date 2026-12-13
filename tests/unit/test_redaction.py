"""Global redaction pass applied to every result at the engine boundary (REQUIREMENTS §8.4, §15)."""
from __future__ import annotations

import pytest

from app.engine.redaction import MASK, mask_aws_key, scrub_evidence, scrub_text


def test_mask_aws_key_keeps_first_four_characters():
    assert mask_aws_key("AKIAIOSFODNN7EXAMPLE") == "AKIA****************"
    assert len(mask_aws_key("AKIAIOSFODNN7EXAMPLE")) == 20


def test_secret_named_keys_are_fully_masked():
    out = scrub_evidence({"password": "x-fake", "nested": {"api_token": "t", "ok": 1}})
    assert out == {"password": MASK, "nested": {"api_token": MASK, "ok": 1}}


def test_secret_looking_values_are_masked_anywhere():
    out = scrub_evidence({"v": "prefix AKIAIOSFODNN7EXAMPLE suffix", "k": ["-----BEGIN RSA PRIVATE KEY-----"]})
    assert out == {"v": "prefix AKIA**************** suffix", "k": [MASK]}


def test_non_json_values_are_replaced_and_strings_truncated():
    class Opaque:
        def __repr__(self):
            return "Opaque(secret-ish)"

    out = scrub_evidence({"o": Opaque(), "s": "y" * 1000, "n": None, "b": True, "f": 1.5})
    assert out["o"] == "<non-literal>"
    assert len(out["s"]) <= 130 and out["s"].endswith("…")
    assert (out["n"], out["b"], out["f"]) == (None, True, 1.5)


def test_explanation_text_is_scrubbed():
    assert "AKIAIOSFODNN7EXAMPLE" not in scrub_text("value AKIAIOSFODNN7EXAMPLE seen")


def test_scrub_does_not_mutate_input():
    data = {"password": "x"}
    scrub_evidence(data)
    assert data == {"password": "x"}


@pytest.mark.parametrize(("text", "expected"), [
    ('found password = "hunter2-fake" here', "found password = ******** here"),
    ("db_password=hunter2-fake;", "db_password=********;"),
    ("api_key: 'fake-key-value'", "api_key: ********"),
    ('SECRET_TOKEN="unterminated', "SECRET_TOKEN=********"),
    ("ingress[0] allows protocol tcp on port 22 from 0.0.0.0/0", "ingress[0] allows protocol tcp on port 22 from 0.0.0.0/0"),
    ("publicly_accessible equals True", "publicly_accessible equals True"),
])
def test_secret_named_assignments_in_text_are_masked(text, expected):
    """D111: global redaction masks the value of a secret-named assignment anywhere in text."""
    assert scrub_text(text) == expected
