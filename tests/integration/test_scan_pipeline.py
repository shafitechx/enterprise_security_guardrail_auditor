"""Scan pipeline end to end: resource results, §9 aggregation, findings and §10 scoring (R1–R4, R6).

R5 (weight change after a scan) and the snapshot are in test_history.py.
"""
from __future__ import annotations

import pytest
from sqlalchemy import select

from app.models import ControlResult, Finding
from tests.helpers import ALL_PASS_EXCEPT_SG, control_id, policy_id, sg_open, upload

SSH = "TF-AWS-SG-SSH-OPEN"


def aggregates(summary) -> dict[str, str]:
    return {a["control_key"]: a["outcome"] for a in summary["aggregates"]}


def r1_source(groups: int = 1) -> bytes:
    return ("".join(sg_open(f"web{i}") for i in range(groups)) + ALL_PASS_EXCEPT_SG).encode()


# ----------------------------------------------------------------------------- R rows

def test_R1_ssh_fail_all_other_nine_pass(client):
    s = upload(client, r1_source()).json()
    outcomes = aggregates(s)
    assert outcomes.pop(SSH) == "FAIL"
    assert set(outcomes.values()) == {"PASS"} and len(outcomes) == 9
    assert (s["numerator"], s["denominator"]) == (10, 64)
    assert s["risk_score"] == 15.625 and s["risk_score_display"] == 16
    assert s["highest_failed_severity"] == "CRITICAL"
    assert s["coverage"]["display"] == "10 of 10 applicable controls conclusively assessed"


def test_R2_ssh_failing_on_three_groups_counts_once_with_three_findings(client):
    s = upload(client, r1_source(groups=3)).json()
    assert aggregates(s)[SSH] == "FAIL"
    assert (s["numerator"], s["denominator"], s["risk_score"]) == (10, 64, 15.625)  # still one contribution
    assert s["affected_resources_by_control"][SSH] == 3
    findings = client.get(f"/api/scans/{s['scan_id']}/findings").json()
    ssh_findings = [f for f in findings if f["control_key"] == SSH]
    assert len(ssh_findings) == 3
    assert sorted(f["resource_address"] for f in ssh_findings) == [
        "aws_security_group.web0", "aws_security_group.web1", "aws_security_group.web2"]
    assert len({f["control_result_id"] for f in ssh_findings}) == 3   # distinct results, never collapsed


def test_R3_all_applicable_controls_inconclusive_scores_not_available(client):
    src = ('resource "aws_ebs_volume" "v" {\n  encrypted = var.enc\n}\n'
           'resource "aws_s3_bucket" "b" {\n  for_each = var.names\n}\n').encode()
    s = upload(client, src, "AWS-STORAGE").json()
    assert set(aggregates(s).values()) == {"INCONCLUSIVE"}
    assert (s["risk_score"], s["risk_score_display"]) == (None, "N/A")
    assert s["coverage"]["display"] == "0 of 4 applicable controls conclusively assessed"
    assert s["highest_failed_severity"] == "None"


def test_R4_no_fail_anywhere_has_highest_failed_severity_none(client):
    s = upload(client, ALL_PASS_EXCEPT_SG.encode()).json()
    assert "FAIL" not in aggregates(s).values()
    assert s["highest_failed_severity"] == "None" and s["risk_score"] == 0.0


def test_R6_inactive_control_is_skipped_and_excluded_from_score_and_coverage(client):
    client.put(f"/api/controls/{control_id(client, 'TF-AWS-RDS-PUBLIC')}", json={"status": "INACTIVE"})
    s = upload(client, r1_source()).json()
    assert "TF-AWS-RDS-PUBLIC" not in aggregates(s)
    assert s["skipped"] == [{"control_key": "TF-AWS-RDS-PUBLIC", "reason": "skipped (inactive)"}]
    assert s["skipped_count"] == 1
    assert (s["numerator"], s["denominator"]) == (10, 59)
    assert s["coverage"]["display"] == "9 of 9 applicable controls conclusively assessed"
    detail = client.get(f"/api/scans/{s['scan_id']}").json()
    assert all(r["control_key"] != "TF-AWS-RDS-PUBLIC" for r in detail["results"])
    assert detail["skipped"] == s["skipped"]


def test_archived_control_in_policy_is_skipped_with_reason(client):
    """L5: a policy that already contains a since-archived control still scans; the control is skipped."""
    client.post(f"/api/controls/{control_id(client, 'TF-AWS-CLOUDTRAIL')}/archive")
    s = upload(client, r1_source()).json()
    assert {"control_key": "TF-AWS-CLOUDTRAIL", "reason": "skipped (archived)"} in s["skipped"]
    assert "TF-AWS-CLOUDTRAIL" not in aggregates(s)


# ----------------------------------------------------------------------------- results, findings, aggregation

def test_one_result_per_control_resource_pair_including_file_scoped(app, client):
    s = upload(client, r1_source(groups=2)).json()
    with app.state.session_factory() as db:
        rows = db.scalars(select(ControlResult).where(ControlResult.scan_id == s["scan_id"])).all()
    pairs = [(r.control_key, r.resource_address) for r in rows]
    assert len(pairs) == len(set(pairs))
    assert ("TF-GENERIC-SECRET", "main.tf") in pairs                       # file-level PASS
    assert {a for k, a in pairs if k == SSH} == {"aws_security_group.web0", "aws_security_group.web1"}
    assert sum(1 for k, _ in pairs if k == "TF-AWS-S3-PUBLIC-BLOCK") == 1   # one per anchor, companions excluded


def test_exactly_one_finding_per_fail_result_and_none_otherwise(app, client):
    s = upload(client, r1_source(groups=2) + b'resource "aws_ebs_volume" "x" {\n  encrypted = false\n}\n').json()
    with app.state.session_factory() as db:
        rows = db.scalars(select(ControlResult).where(ControlResult.scan_id == s["scan_id"])).all()
        for r in rows:
            assert (r.finding is not None) == (r.outcome == "FAIL"), (r.control_key, r.outcome)
        findings = db.scalars(select(Finding)).all()
        assert len(findings) == sum(r.outcome == "FAIL" for r in rows) == 3
        f = next(f for f in findings if f.control_result.control_key == "TF-AWS-EBS-ENCRYPT")
        assert (f.status, f.severity, f.weight_used) == ("OPEN", "HIGH", 5.0)
        assert f.remediation and f.title


def test_multiple_failing_controls_and_resources_contribute_once_per_control(client):
    src = r1_source(groups=2) + sg_open("rdp", 3389).encode() + sg_open("rdp2", 3389).encode()
    s = upload(client, src).json()
    assert aggregates(s)[SSH] == aggregates(s)["TF-AWS-SG-RDP-OPEN"] == "FAIL"
    assert (s["numerator"], s["denominator"]) == (20, 64)
    assert s["affected_resources_by_control"][SSH] == 2
    assert s["affected_resources_by_control"]["TF-AWS-SG-RDP-OPEN"] == 2
    assert len(client.get(f"/api/scans/{s['scan_id']}/findings").json()) == 4


def test_secret_fail_is_conclusive_and_scored(client):
    s = upload(client, b'# AKIAIOSFODNN7EXAMPLE\n', "AWS-BASELINE").json()
    assert aggregates(s)["TF-GENERIC-SECRET"] == "FAIL"
    assert (s["numerator"], s["denominator"], s["risk_score"]) == (10, 10, 100.0)


def test_inconclusive_control_is_never_presented_as_clean(client):
    s = upload(client, b'resource "aws_security_group_rule" "r" {\n  type = "ingress"\n}\n', "AWS-BASELINE").json()
    assert aggregates(s)[SSH] == "INCONCLUSIVE"
    assert s["outcome_counts"]["INCONCLUSIVE"] == 2
    assert s["coverage"]["display"] == "1 of 3 applicable controls conclusively assessed"


def test_detail_recomputed_aggregates_match_stored_summary(client):
    s = upload(client, r1_source(groups=2)).json()
    detail = client.get(f"/api/scans/{s['scan_id']}").json()
    assert detail["aggregates"] == detail["summary"]["aggregates"] == s["aggregates"]


def test_aggregation_is_deterministic_across_identical_scans(client):
    a = upload(client, r1_source(groups=3)).json()
    b = upload(client, r1_source(groups=3)).json()
    assert a["aggregates"] == b["aggregates"] and a["risk_score"] == b["risk_score"]


def test_history_is_newest_first_and_includes_failed_scans(client):
    first = upload(client, b"# a\n").json()["scan_id"]
    failed = upload(client, b"resource {{{").json()["error"]["scan_id"]
    third = upload(client, b"# c\n").json()["scan_id"]
    assert [h["scan_id"] for h in client.get("/api/scans").json()] == [third, failed, first]


@pytest.mark.parametrize("policy", ["AWS-PRODUCTION", "AWS-BASELINE", "AWS-STORAGE"])
def test_every_seeded_policy_scans(client, policy):
    r = upload(client, r1_source(), policy)
    assert r.status_code == 201
    assert len(r.json()["aggregates"]) == {"AWS-PRODUCTION": 10, "AWS-BASELINE": 4, "AWS-STORAGE": 4}[policy]


def test_scan_uses_policy_by_id(client):
    pid = policy_id(client, "AWS-STORAGE")
    assert upload(client, b"# x\n", pid=pid).json()["policy_key"] == "AWS-STORAGE"
