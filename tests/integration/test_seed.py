"""Seeding: exactly ten controls (§11.2 parameters), three policies (§6), settings defaults; idempotent (L8)."""
from __future__ import annotations

from fastapi.testclient import TestClient
from sqlalchemy import func, select

from app.main import create_app
from app.models import Policy, SecurityControl, SystemSetting
from tests.helpers import control_id, policy_id

# Written out independently from REQUIREMENTS §11 / §11.2 (not imported from app.seed) so a typo in the
# seed data cannot make this test pass by construction.
EXPECTED_PARAMETERS = {
    "TF-AWS-SG-SSH-OPEN": {"port": 22, "protocols": ["tcp", "6", "-1"]},
    "TF-AWS-SG-RDP-OPEN": {"port": 3389, "protocols": ["tcp", "6", "-1"]},
    "TF-AWS-IAM-WILDCARD": {"policy_attributes": {"aws_iam_policy": "policy", "aws_iam_role_policy": "policy",
                                                  "aws_iam_user_policy": "policy", "aws_iam_group_policy": "policy"}},
    "TF-GENERIC-SECRET": {"pattern_sets": ["aws_access_key", "generic_password_assignment", "private_key_block"]},
    "TF-AWS-RDS-PUBLIC": {"attribute": "publicly_accessible", "fail_when": {"operator": "equals", "value": True},
                          "on_missing": "PASS"},
    "TF-AWS-EBS-ENCRYPT": {"attribute": "encrypted", "fail_when": {"operator": "not_equals", "value": True},
                           "on_missing": "FAIL"},
    "TF-AWS-S3-PUBLIC-BLOCK": {"anchor_type": "aws_s3_bucket", "inline": None, "companions": [
        {"type": "aws_s3_bucket_public_access_block", "kind": "all_true",
         "attributes": ["block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets"]}],
        "on_missing": "FAIL"},
    "TF-AWS-S3-PUBLIC-ACL": {"anchor_type": "aws_s3_bucket",
                             "inline": {"kind": "value_in_fails", "attribute": "acl",
                                        "values": ["public-read", "public-read-write"]},
                             "companions": [{"type": "aws_s3_bucket_acl", "kind": "value_in_fails", "attribute": "acl",
                                             "values": ["public-read", "public-read-write"]}],
                             "on_missing": "PASS"},
    "TF-AWS-S3-ENCRYPT-INTENT": {"anchor_type": "aws_s3_bucket",
                                 "inline": {"kind": "present", "block": "server_side_encryption_configuration"},
                                 "companions": [{"type": "aws_s3_bucket_server_side_encryption_configuration",
                                                 "kind": "present"}],
                                 "on_missing": "FAIL"},
    "TF-AWS-CLOUDTRAIL": {"attribute": "enable_logging", "fail_when": {"operator": "equals", "value": False},
                          "on_missing": "PASS"},
}
EXPECTED_META = {  # evaluator, severity, weight, resource_types (§11)
    "TF-AWS-SG-SSH-OPEN": ("network_exposure", "CRITICAL", 10,
                           ["aws_security_group", "aws_security_group_rule", "aws_vpc_security_group_ingress_rule"]),
    "TF-AWS-SG-RDP-OPEN": ("network_exposure", "CRITICAL", 10,
                           ["aws_security_group", "aws_security_group_rule", "aws_vpc_security_group_ingress_rule"]),
    "TF-AWS-IAM-WILDCARD": ("iam_wildcard", "CRITICAL", 10,
                            ["aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy",
                             "aws_iam_role"]),
    "TF-GENERIC-SECRET": ("secret_pattern", "CRITICAL", 10, ["*"]),
    "TF-AWS-RDS-PUBLIC": ("attribute_match", "HIGH", 5, ["aws_db_instance"]),
    "TF-AWS-EBS-ENCRYPT": ("attribute_match", "HIGH", 5, ["aws_ebs_volume"]),
    "TF-AWS-S3-PUBLIC-BLOCK": ("related_resource", "HIGH", 5, ["aws_s3_bucket", "aws_s3_bucket_public_access_block"]),
    "TF-AWS-S3-PUBLIC-ACL": ("related_resource", "HIGH", 5, ["aws_s3_bucket", "aws_s3_bucket_acl"]),
    "TF-AWS-S3-ENCRYPT-INTENT": ("related_resource", "MEDIUM", 2,
                                 ["aws_s3_bucket", "aws_s3_bucket_server_side_encryption_configuration"]),
    "TF-AWS-CLOUDTRAIL": ("attribute_match", "MEDIUM", 2, ["aws_cloudtrail"]),
}
EXPECTED_POLICIES = {
    "AWS-PRODUCTION": ("AWS Production Security Policy", set(EXPECTED_PARAMETERS)),
    "AWS-BASELINE": ("AWS Baseline (Development) Policy",
                     {"TF-AWS-SG-SSH-OPEN", "TF-AWS-SG-RDP-OPEN", "TF-AWS-IAM-WILDCARD", "TF-GENERIC-SECRET"}),
    "AWS-STORAGE": ("AWS Storage Security Policy",
                    {"TF-AWS-S3-PUBLIC-BLOCK", "TF-AWS-S3-PUBLIC-ACL", "TF-AWS-S3-ENCRYPT-INTENT", "TF-AWS-EBS-ENCRYPT"}),
}


def test_exactly_ten_controls_with_exact_parameters(client):
    controls = {c["control_key"]: c for c in client.get("/api/controls").json()}
    assert set(controls) == set(EXPECTED_PARAMETERS) and len(controls) == 10
    for key, params in EXPECTED_PARAMETERS.items():
        c = controls[key]
        assert c["parameters_json"] == params, key
        assert (c["evaluator_type"], c["severity"], c["risk_weight"], c["resource_types"]) == EXPECTED_META[key], key
        assert c["status"] == "ACTIVE" and c["remediation"] and c["description"]


def test_production_total_weight_is_64(client):
    assert sum(c["risk_weight"] for c in client.get("/api/controls").json()) == 64


def test_exactly_three_policies_with_exact_controls_and_reuse(client):
    policies = {p["policy_key"]: p for p in client.get("/api/policies").json()}
    assert set(policies) == set(EXPECTED_POLICIES)
    for key, (name, control_keys) in EXPECTED_POLICIES.items():
        assert policies[key]["name"] == name
        assert {c["control_key"] for c in policies[key]["controls"]} == control_keys
        assert policies[key]["status"] == "ACTIVE"
    # reuse: the same control row belongs to several policies (no duplicated definitions)
    ssh = control_id(client, "TF-AWS-SG-SSH-OPEN")
    assert ssh in policies["AWS-PRODUCTION"]["control_ids"] and ssh in policies["AWS-BASELINE"]["control_ids"]


def test_on_missing_rationale_is_in_descriptions(client):
    controls = {c["control_key"]: c for c in client.get("/api/controls").json()}
    assert "provider default of false" in controls["TF-AWS-RDS-PUBLIC"]["description"]
    assert "Account-level default EBS encryption" in controls["TF-AWS-EBS-ENCRYPT"]["description"]
    assert "April 2023" in controls["TF-AWS-S3-PUBLIC-BLOCK"]["description"]
    assert "January 2023" in controls["TF-AWS-S3-ENCRYPT-INTENT"]["description"]
    assert "provider default of true" in controls["TF-AWS-CLOUDTRAIL"]["description"]


def _counts(app) -> tuple[int, int, int]:
    with app.state.session_factory() as s:
        return (s.scalar(select(func.count()).select_from(SecurityControl)),
                s.scalar(select(func.count()).select_from(Policy)),
                s.scalar(select(func.count()).select_from(SystemSetting)))


def test_L8_restart_twice_preserves_counts_edits_and_removed_associations(settings):
    """L8: restart the app twice → still 10 controls, 3 policies; user edits and removed associations kept."""
    app1 = create_app(settings)
    with TestClient(app1) as c:
        ssh = control_id(c, "TF-AWS-SG-SSH-OPEN")
        rdp = control_id(c, "TF-AWS-SG-RDP-OPEN")
        assert c.put(f"/api/controls/{ssh}", json={"risk_weight": 20, "name": "Edited SSH"}).status_code == 200
        baseline = policy_id(c, "AWS-BASELINE")
        kept = [cid for cid in c.get(f"/api/policies/{baseline}").json()["control_ids"] if cid != rdp]
        assert c.put(f"/api/policies/{baseline}", json={"control_ids": kept, "name": "Edited baseline"}).status_code == 200
        assert c.put("/api/settings", json={"severity_weights": {"HIGH": 6}}).status_code == 200
    for _ in range(2):
        app_n = create_app(settings)
        with TestClient(app_n) as c:
            assert _counts(app_n) == (10, 3, 2)
            ctl = c.get(f"/api/controls/{ssh}").json()
            assert (ctl["risk_weight"], ctl["name"]) == (20, "Edited SSH")
            pol = c.get(f"/api/policies/{baseline}").json()
            assert rdp not in pol["control_ids"] and pol["name"] == "Edited baseline"
            assert len(pol["control_ids"]) == 3
            assert c.get("/api/settings").json()["severity_weights"]["HIGH"] == 6


def test_L11_fresh_start_settings(client):
    """L11: fresh start → CRITICAL 10, HIGH 5, MEDIUM 2, LOW 1 and a 1 MB (1,048,576 bytes) upload limit."""
    body = client.get("/api/settings").json()
    assert body["severity_weights"] == {"CRITICAL": 10, "HIGH": 5, "MEDIUM": 2, "LOW": 1}
    assert body["max_upload_bytes"] == 1_048_576
    assert body["effective_max_upload_bytes"] == 1_048_576 and body["max_upload_bytes_source"] == "db"


def test_seed_function_is_idempotent_when_called_repeatedly(app, client):
    from app.seed.run import seed_database

    with app.state.session_factory() as s:
        assert seed_database(s) == {"controls": 0, "policies": 0, "settings": 0}
        assert seed_database(s) == {"controls": 0, "policies": 0, "settings": 0}
    assert _counts(app) == (10, 3, 2)


def test_seed_inserts_only_missing_settings_keys(app, client):
    from app.seed.run import seed_database

    with app.state.session_factory() as s:
        s.delete(s.get(SystemSetting, "max_upload_bytes"))
        s.commit()
        assert seed_database(s)["settings"] == 1
    assert client.get("/api/settings").json()["max_upload_bytes"] == 1_048_576
