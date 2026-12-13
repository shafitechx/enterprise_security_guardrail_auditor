"""Aggregate control outcome (REQUIREMENTS §9) and within-resource precedence (§7.5)."""
from __future__ import annotations

import pytest

from app.engine.aggregation import aggregate_outcome
from app.engine.results import precedence


@pytest.mark.parametrize(("outcomes", "expected"), [
    (["PASS", "FAIL", "INCONCLUSIVE"], "FAIL"),         # 1. any FAIL
    (["PASS", "INCONCLUSIVE"], "INCONCLUSIVE"),         # 2. otherwise any INCONCLUSIVE
    (["PASS", "PASS"], "PASS"),                         # 3. applicable results, all PASS
    ([], "NOT_APPLICABLE"),                             # 4. nothing in scope
    (["INCONCLUSIVE"], "INCONCLUSIVE"),
    (["FAIL"], "FAIL"),
])
def test_aggregate_outcome(outcomes, expected):
    assert aggregate_outcome(outcomes) == expected


def test_aggregate_rejects_unknown_outcomes():
    with pytest.raises(ValueError):
        aggregate_outcome(["MAYBE"])


@pytest.mark.parametrize(("parts", "expected"), [
    (["FAIL", "INCONCLUSIVE", "PASS"], "FAIL"), (["INCONCLUSIVE", "PASS"], "INCONCLUSIVE"), (["PASS"], "PASS"),
])
def test_within_resource_precedence(parts, expected):
    assert precedence(parts) == expected


def test_precedence_needs_at_least_one_part():
    with pytest.raises(ValueError):
        precedence([])
