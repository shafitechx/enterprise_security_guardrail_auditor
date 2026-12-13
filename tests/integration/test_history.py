"""Immutable snapshots and historical interpretation (REQUIREMENTS §13.1, R5)."""
from __future__ import annotations

import copy

from app.version import APP_VERSION, hcl2_version
from tests.helpers import ALL_PASS_EXCEPT_SG, control_id, leak_check_lines, policy_id, sg_open, upload

SSH = "TF-AWS-SG-SSH-OPEN"
SOURCE = (sg_open("web") + ALL_PASS_EXCEPT_SG).encode()


def test_R5_weight_change_after_scan_does_not_change_old_scan(client):
    old = upload(client, SOURCE).json()
    before = client.get(f"/api/scans/{old['scan_id']}").json()
    assert client.put(f"/api/controls/{control_id(client, SSH)}", json={"risk_weight": 20}).status_code == 200

    after = client.get(f"/api/scans/{old['scan_id']}").json()
    assert after == before                                          # nothing about the old scan moved
    ssh_rows = [r for r in after["results"] if r["control_key"] == SSH]
    assert {r["weight_used"] for r in ssh_rows} == {10.0}
    assert next(c for c in after["snapshot"]["controls"] if c["control_key"] == SSH)["weight_used"] == 10.0
    assert (after["risk_score"], after["summary"]["risk_score_display"]) == (15.625, 16)
    assert client.get(f"/api/scans/{old['scan_id']}/findings").json()[0]["weight_used"] == 10.0

    new = upload(client, SOURCE).json()                             # a new scan uses the edited weight
    assert (new["numerator"], new["denominator"]) == (20, 74)


def test_snapshot_unchanged_after_policy_control_and_parameter_edits(client):
    s = upload(client, SOURCE).json()
    snapshot = copy.deepcopy(client.get(f"/api/scans/{s['scan_id']}").json()["snapshot"])

    ssh = control_id(client, SSH)
    client.put(f"/api/controls/{ssh}", json={"name": "renamed", "severity": "LOW", "risk_weight": 1,
                                             "parameters_json": {"port": 2222, "protocols": ["tcp"]},
                                             "remediation": "changed", "status": "INACTIVE"})
    pid = policy_id(client, "AWS-PRODUCTION")
    client.put(f"/api/policies/{pid}", json={"name": "Renamed policy", "description": "changed"})
    client.post(f"/api/controls/{control_id(client, 'TF-AWS-CLOUDTRAIL')}/archive")
    client.put("/api/settings", json={"severity_weights": {"CRITICAL": 99}, "max_upload_bytes": 4096})

    assert client.get(f"/api/scans/{s['scan_id']}").json()["snapshot"] == snapshot


def test_snapshot_contents(client):
    client.put(f"/api/controls/{control_id(client, 'TF-AWS-RDS-PUBLIC')}", json={"status": "INACTIVE"})
    s = upload(client, SOURCE, filename="../prod/main.tf").json()
    snap = client.get(f"/api/scans/{s['scan_id']}").json()["snapshot"]

    assert snap["schema_version"] == "1"
    assert snap["app"]["version"] == APP_VERSION and snap["app"]["python_hcl2"] == hcl2_version() == "8.2.0"
    assert snap["app"]["normalizer_schema"] == "1" and snap["app"]["evaluator_schema"] == "1"
    assert "git_commit" in snap["app"]
    assert snap["source"] == {"filename": "main.tf", "sha256": s["sha256"], "byte_size": len(SOURCE)}

    policy = snap["policy"]
    assert (policy["policy_key"], policy["status"], len(policy["control_keys"])) == ("AWS-PRODUCTION", "ACTIVE", 10)
    assert policy["id"] == policy_id(client, "AWS-PRODUCTION") and policy["name"] and "description" in policy

    controls = {c["control_key"]: c for c in snap["controls"]}
    assert len(controls) == 10
    ssh = controls[SSH]
    assert ssh["parameters_json"] == {"port": 22, "protocols": ["tcp", "6", "-1"]}
    assert (ssh["severity"], ssh["risk_weight"], ssh["weight_used"], ssh["status_at_scan"]) == (
        "CRITICAL", 10, 10, "ACTIVE")
    for field in ("name", "description", "resource_types", "evaluator_type", "remediation"):
        assert field in ssh
    rds = controls["TF-AWS-RDS-PUBLIC"]
    assert (rds["status_at_scan"], rds["weight_used"]) == ("INACTIVE", None)   # not evaluated
    assert snap["skipped"] == [{"control_key": "TF-AWS-RDS-PUBLIC", "reason": "skipped (inactive)"}]

    assert snap["settings"]["max_upload_bytes"] == 1_048_576
    assert snap["settings"]["severity_weights"]["CRITICAL"] == 10
    assert snap["scan"]["status"] == "COMPLETED" and snap["scan"]["error_code"] is None
    assert snap["scan"]["created_at"] and snap["scan"]["completed_at"]


def test_failed_scan_has_a_snapshot_too(client):
    body = upload(client, b"resource {{{").json()
    snap = client.get(f"/api/scans/{body['error']['scan_id']}").json()["snapshot"]
    assert snap["scan"]["status"] == "FAILED" and snap["scan"]["error_code"] == "PARSE_ERROR"
    assert snap["policy"]["policy_key"] == "AWS-PRODUCTION" and len(snap["controls"]) == 10


def test_snapshot_never_contains_source_or_raw_block(client):
    src = SOURCE + b'resource "aws_db_instance" "x" {\n  password = "hunter2-fake-snapshot"\n}\n'
    s = upload(client, src).json()
    text = str(client.get(f"/api/scans/{s['scan_id']}").json()["snapshot"])
    assert "raw_block" not in text and "hunter2" not in text
    lines, excluded = leak_check_lines(src.decode())
    assert excluded == {"publicly_accessible = false", "encrypted = true", "enable_logging = true"}  # seed text, pinned
    for line in lines:
        assert line not in text, line
