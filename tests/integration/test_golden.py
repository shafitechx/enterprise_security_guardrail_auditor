"""Golden-file tests (REQUIREMENTS §16.1, §16.2): secure.tf, insecure.tf and ambiguous.tf are uploaded through
POST /api/scans under every seeded policy and must match tests/fixtures/expected_results.json EXACTLY:
the same resource-level (control, resource, outcome) set with no extras, the same aggregates, findings and scores.

expected_results.json was derived by hand from Appendix A and the rules; each entry cites its row.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from app.engine.aggregation import aggregate_outcome
from app.seed.data import SEED_CONTROLS, SEED_POLICIES
from tests.helpers import upload

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
EXPECTED = json.loads((FIXTURES / "expected_results.json").read_text())["fixtures"]
POLICY_CONTROLS = {p["policy_key"]: set(p["control_keys"]) for p in SEED_POLICIES}
ALL_CONTROLS = {c["control_key"] for c in SEED_CONTROLS}
CASES = [(fixture, policy) for fixture in EXPECTED for policy in EXPECTED[fixture]["scores"]]


def scan(client, fixture: str, policy: str) -> tuple[dict, dict, list]:
    response = upload(client, (FIXTURES / fixture).read_bytes(), policy, filename=fixture)
    assert response.status_code == 201, response.text
    summary = response.json()
    detail = client.get(f"/api/scans/{summary['scan_id']}").json()
    findings = client.get(f"/api/scans/{summary['scan_id']}/findings").json()
    return summary, detail, findings


def expected_for(fixture: str, policy: str) -> tuple[list[dict], dict[str, str]]:
    keys = POLICY_CONTROLS[policy]
    results = [r for r in EXPECTED[fixture]["results"] if r["control_key"] in keys]
    aggregates = {k: v for k, v in EXPECTED[fixture]["aggregates"].items() if k in keys}
    return results, aggregates


@pytest.mark.parametrize(("fixture", "policy"), CASES)
def test_golden_results_aggregates_findings_and_score(client, fixture, policy):
    summary, detail, findings = scan(client, fixture, policy)
    expected_results, expected_aggregates = expected_for(fixture, policy)

    actual = sorted((r["control_key"], r["resource_address"], r["outcome"]) for r in detail["results"])
    assert actual == sorted((r["control_key"], r["resource_address"], r["outcome"]) for r in expected_results)

    by_pair = {(r["control_key"], r["resource_address"]): r for r in detail["results"]}
    for exp in expected_results:
        got = by_pair[(exp["control_key"], exp["resource_address"])]
        if "source_location" in exp:
            assert got["source_location"] == exp["source_location"], exp
        if "pattern_set" in exp:
            assert (got["evidence"]["pattern_set"], got["evidence"]["masked_value"]) == (
                exp["pattern_set"], exp["masked_value"])

    assert {a["control_key"]: a["outcome"] for a in summary["aggregates"]} == expected_aggregates
    assert detail["aggregates"] == summary["aggregates"]

    expected_fails = sorted((r["control_key"], r["resource_address"]) for r in expected_results if r["outcome"] == "FAIL")
    assert sorted((f["control_key"], f["resource_address"]) for f in findings) == expected_fails

    score = EXPECTED[fixture]["scores"][policy]
    assert (summary["numerator"], summary["denominator"]) == (score["numerator"], score["denominator"])
    assert summary["risk_score"] == pytest.approx(score["risk_score"])
    assert summary["risk_score_display"] == score["risk_score_display"]
    assert summary["highest_failed_severity"] == score["highest_failed_severity"]
    assert summary["coverage"]["display"] == score["coverage"]


# ----------------------------------------------------------------------------- §16.1 fixture contracts

def test_insecure_fixture_fails_every_seeded_control_at_least_once(client):
    summary, detail, _ = scan(client, "insecure.tf", "AWS-PRODUCTION")
    failing = {r["control_key"] for r in detail["results"] if r["outcome"] == "FAIL"}
    assert failing == ALL_CONTROLS
    assert {a["outcome"] for a in summary["aggregates"]} == {"FAIL"}


def test_secure_fixture_passes_every_applicable_control(client):
    summary, detail, _ = scan(client, "secure.tf", "AWS-PRODUCTION")
    assert {a["control_key"]: a["outcome"] for a in summary["aggregates"]} == {k: "PASS" for k in ALL_CONTROLS}
    assert {r["outcome"] for r in detail["results"]} == {"PASS"}


@pytest.mark.parametrize(("construct", "pattern"), [
    ("unresolved var reference", r"=\s*var\.\w+"),
    ("conditional count", r"count\s*=\s*var\.\w+\s*\?\s*1\s*:\s*0"),
    ("for_each", r"for_each\s*="),
    ('dynamic "ingress"', r'dynamic\s+"ingress"'),
    ("unsupported jsonencode form", r"jsonencode\(\{[^}]*\[\s*for\s"),
    ("aws_security_group_rule", r'resource\s+"aws_security_group_rule"'),
    ("aws_iam_role inline_policy", r'resource\s+"aws_iam_role"\s+"\w+"\s*\{(?:(?!\nresource\s).)*?\n\s*inline_policy\s*\{'),
    ("data.aws_iam_policy_document reference", r"=\s*data\.aws_iam_policy_document\.\w+\.json"),
])
def test_ambiguous_fixture_contains_required_constructs(construct, pattern):
    assert re.search(pattern, (FIXTURES / "ambiguous.tf").read_text(), re.S), construct


def test_ambiguous_fixture_is_mostly_inconclusive_and_never_fails(client):
    summary, _, findings = scan(client, "ambiguous.tf", "AWS-PRODUCTION")
    assert summary["outcome_counts"]["INCONCLUSIVE"] == 8 and findings == []


def test_fixture_secrets_are_documented_examples_or_obviously_fake():
    for name in ("secure.tf", "insecure.tf", "ambiguous.tf"):
        text = (FIXTURES / name).read_text()
        assert set(re.findall(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b", text)) <= {"AKIAIOSFODNN7EXAMPLE"}
        assert "PRIVATE KEY" not in text
        for value in re.findall(r'(?i)password\s*=\s*"([^"]*)"', text):
            assert "fake" in value or "${" in value, value


# ----------------------------------------------------------------------------- golden-file self-consistency

@pytest.mark.parametrize("fixture", list(EXPECTED))
def test_expected_file_is_internally_consistent(fixture):
    """The hand-derived aggregates follow §9 from the hand-derived results, and findings = FAIL results."""
    exp = EXPECTED[fixture]
    by_control: dict[str, list[str]] = {}
    for r in exp["results"]:
        by_control.setdefault(r["control_key"], []).append(r["outcome"])
        assert r.get("rule"), r
    assert set(exp["aggregates"]) == ALL_CONTROLS
    for key, outcome in exp["aggregates"].items():
        assert aggregate_outcome(by_control.get(key, [])) == outcome, key
    assert exp["findings"] == sum(r["outcome"] == "FAIL" for r in exp["results"])
