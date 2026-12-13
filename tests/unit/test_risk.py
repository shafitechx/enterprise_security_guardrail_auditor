"""Risk score, coverage and highest failed severity (REQUIREMENTS §10) — pure function tests."""
from __future__ import annotations

import pytest

from app.engine.risk import display_score, risk_summary


def agg(key: str, outcome: str, weight: float = 10, severity: str = "CRITICAL") -> dict:
    return {"control_key": key, "outcome": outcome, "weight_used": weight, "severity": severity}


def test_formula_is_weighted_failure_ratio():
    r = risk_summary([agg("A", "FAIL", 10), agg("B", "PASS", 5, "HIGH"), agg("C", "PASS", 2, "MEDIUM")])
    assert (r["numerator"], r["denominator"]) == (10, 17)
    assert r["risk_score"] == pytest.approx(100 * 10 / 17)
    assert r["risk_score_display"] == 59


def test_exact_score_is_stored_and_only_display_is_rounded():
    r = risk_summary([agg("A", "FAIL", 10)] + [agg(f"P{i}", "PASS", 6) for i in range(9)])
    assert r["risk_score"] == 100 * 10 / 64 == 15.625
    assert r["risk_score_display"] == 16


@pytest.mark.parametrize(("score", "shown"), [(None, "N/A"), (0.0, 0), (12.5, 13), (15.625, 16), (49.4999, 49),
                                              (100.0, 100), (2.5, 3)])
def test_display_rounds_half_up(score, shown):
    """D89: half rounds up (Python's round() would give 12 and 2)."""
    assert display_score(score) == shown


def test_inconclusive_not_applicable_are_excluded_from_numerator_and_denominator():
    r = risk_summary([agg("A", "FAIL", 10), agg("B", "INCONCLUSIVE", 10), agg("C", "NOT_APPLICABLE", 10),
                      agg("D", "PASS", 10)])
    assert (r["numerator"], r["denominator"], r["risk_score"]) == (10, 20, 50.0)
    assert (r["included_controls"], r["excluded_controls"]) == (2, 2)


def test_zero_denominator_is_not_available_not_zero():
    r = risk_summary([agg("A", "INCONCLUSIVE"), agg("B", "NOT_APPLICABLE")])
    assert r["risk_score"] is None and r["risk_score_display"] == "N/A"
    assert risk_summary([])["risk_score"] is None


def test_all_pass_scores_zero():
    assert risk_summary([agg("A", "PASS")])["risk_score"] == 0.0


def test_each_control_contributes_once_duplicate_aggregates_are_rejected():
    with pytest.raises(ValueError):
        risk_summary([agg("A", "FAIL"), agg("A", "FAIL")])


def test_weight_used_is_taken_as_given_not_from_severity():
    r = risk_summary([agg("A", "FAIL", 20, "CRITICAL"), agg("B", "PASS", 7, "LOW")])
    assert (r["numerator"], r["denominator"]) == (20, 27)


def test_coverage_counts_pass_and_fail_over_pass_fail_inconclusive():
    r = risk_summary([agg("A", "PASS"), agg("B", "FAIL"), agg("C", "INCONCLUSIVE"), agg("D", "NOT_APPLICABLE")])
    assert r["coverage"] == {"conclusive": 2, "applicable": 3, "ratio": pytest.approx(2 / 3),
                             "display": "2 of 3 applicable controls conclusively assessed"}


def test_coverage_not_available_when_nothing_applicable():
    assert risk_summary([agg("A", "NOT_APPLICABLE")])["coverage"]["display"] == "N/A"


@pytest.mark.parametrize(("aggs", "expected"), [
    ([agg("A", "FAIL", 2, "MEDIUM"), agg("B", "FAIL", 5, "HIGH"), agg("C", "PASS", 10, "CRITICAL")], "HIGH"),
    ([agg("A", "FAIL", 1, "LOW")], "LOW"),
    ([agg("A", "PASS"), agg("B", "INCONCLUSIVE", 10, "CRITICAL")], "None"),   # INCONCLUSIVE is not a failure
    ([], "None"),
])
def test_highest_failed_severity(aggs, expected):
    assert risk_summary(aggs)["highest_failed_severity"] == expected


def test_outcome_counts():
    r = risk_summary([agg("A", "PASS"), agg("B", "FAIL"), agg("C", "FAIL"), agg("D", "NOT_APPLICABLE")])
    assert r["outcome_counts"] == {"PASS": 1, "FAIL": 2, "INCONCLUSIVE": 0, "NOT_APPLICABLE": 1}
