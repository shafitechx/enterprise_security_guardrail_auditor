"""Controls API: list/filter, create, update, lifecycle and status transitions (REQUIREMENTS §5, §14.1)."""
from __future__ import annotations

import pytest

from tests.helpers import assert_error, control_id, new_control_payload


# --- read -------------------------------------------------------------------------------------

def test_list_and_filters(client):
    assert len(client.get("/api/controls").json()) == 10
    crit = client.get("/api/controls", params={"severity": "CRITICAL"}).json()
    assert {c["control_key"] for c in crit} == {"TF-AWS-SG-SSH-OPEN", "TF-AWS-SG-RDP-OPEN", "TF-AWS-IAM-WILDCARD",
                                                "TF-GENERIC-SECRET"}
    rel = client.get("/api/controls", params={"evaluator_type": "related_resource"}).json()
    assert len(rel) == 3
    named = client.get("/api/controls", params={"name": "s3 BUCKET"}).json()  # case-insensitive substring
    assert {c["control_key"] for c in named} == {"TF-AWS-S3-PUBLIC-BLOCK", "TF-AWS-S3-PUBLIC-ACL",
                                                 "TF-AWS-S3-ENCRYPT-INTENT"}
    assert client.get("/api/controls", params={"status": "ARCHIVED"}).json() == []


@pytest.mark.parametrize("query", [{"severity": "SEVERE"}, {"status": "DELETED"}, {"evaluator_type": "nope"}])
def test_invalid_filter_values_return_validation_error(client, query):
    assert_error(client.get("/api/controls", params=query), 422, "VALIDATION_ERROR")


def test_get_control_and_not_found(client):
    cid = control_id(client, "TF-AWS-RDS-PUBLIC")
    body = client.get(f"/api/controls/{cid}").json()
    assert body["evaluator_type"] == "attribute_match" and body["remediation"]
    assert_error(client.get("/api/controls/99999"), 404, "NOT_FOUND")
    assert_error(client.get("/api/controls/not-a-number"), 422, "VALIDATION_ERROR")


# --- create -----------------------------------------------------------------------------------

def test_create_control_with_explicit_weight(client):
    r = client.post("/api/controls", json=new_control_payload(risk_weight=3.5))
    assert r.status_code == 201
    assert r.json()["risk_weight"] == 3.5 and r.json()["status"] == "ACTIVE"
    assert len(client.get("/api/controls").json()) == 11


def test_create_control_defaults_weight_from_severity_setting(client):
    r = client.post("/api/controls", json=new_control_payload(severity="LOW"))
    assert r.status_code == 201 and r.json()["risk_weight"] == 1


def test_create_duplicate_control_key(client):
    assert_error(client.post("/api/controls", json=new_control_payload(control_key="TF-AWS-RDS-PUBLIC")),
                 422, "VALIDATION_ERROR")


def test_create_unknown_evaluator(client):
    assert_error(client.post("/api/controls", json=new_control_payload(evaluator_type="python_exec")),
                 422, "UNKNOWN_EVALUATOR")


def test_create_invalid_parameters(client):
    assert_error(client.post("/api/controls", json=new_control_payload(parameters_json={"attribute": "x"})),
                 422, "INVALID_PARAMETERS")


def test_create_rejects_user_regex_for_secret_pattern(client):
    payload = new_control_payload(control_key="TF-CUSTOM-SECRET", evaluator_type="secret_pattern",
                                  resource_types=["*"], parameters_json={"pattern_sets": ["(a+)+$"]})
    assert_error(client.post("/api/controls", json=payload), 422, "INVALID_PARAMETERS")


def test_create_related_resource_types_must_be_listed(client):
    payload = new_control_payload(
        control_key="TF-CUSTOM-S3", evaluator_type="related_resource", resource_types=["aws_s3_bucket"],
        parameters_json={"anchor_type": "aws_s3_bucket", "inline": None,
                         "companions": [{"type": "aws_s3_bucket_versioning", "kind": "present"}], "on_missing": "FAIL"})
    assert_error(client.post("/api/controls", json=payload), 422, "INVALID_PARAMETERS")


@pytest.mark.parametrize(("evaluator", "types", "params"), [
    ("secret_pattern", ["aws_db_instance"], {"pattern_sets": ["aws_access_key"]}),
    ("attribute_match", ["*"], {"attribute": "x", "fail_when": {"operator": "equals", "value": 1}, "on_missing": "PASS"}),
    ("attribute_match", ["aws_db_instance", "aws_db_instance"],
     {"attribute": "x", "fail_when": {"operator": "equals", "value": 1}, "on_missing": "PASS"}),
])
def test_create_resource_types_scope_rules(client, evaluator, types, params):
    payload = new_control_payload(evaluator_type=evaluator, resource_types=types, parameters_json=params)
    assert_error(client.post("/api/controls", json=payload), 422, "VALIDATION_ERROR")


@pytest.mark.parametrize("override", [
    {"control_key": "lower-case"}, {"control_key": "AB"}, {"severity": "SEVERE"}, {"risk_weight": 0},
    {"risk_weight": -1}, {"resource_types": []}, {"status": "ARCHIVED"}, {"unexpected": True},
    {"resource_types": ["../etc/passwd"]},
])
def test_create_schema_validation(client, override):
    assert_error(client.post("/api/controls", json=new_control_payload(**override)), 422, "VALIDATION_ERROR")


# --- update: immutability, parameters, lifecycle ----------------------------------------------

@pytest.mark.parametrize(("field", "value"), [
    ("evaluator_type", "related_resource"),
    ("control_key", "TF-RENAMED"),
    ("resource_types", ["aws_db_instance", "aws_rds_cluster"]),
])
def test_L1_put_changing_immutable_field(client, field, value):
    """L1: PUT changing evaluator_type (and the other immutable fields) → 422 IMMUTABLE_FIELD."""
    cid = control_id(client, "TF-AWS-RDS-PUBLIC")
    assert_error(client.put(f"/api/controls/{cid}", json={field: value}), 422, "IMMUTABLE_FIELD")


def test_put_with_unchanged_immutable_fields_is_accepted(client):
    cid = control_id(client, "TF-AWS-RDS-PUBLIC")
    current = client.get(f"/api/controls/{cid}").json()
    r = client.put(f"/api/controls/{cid}", json={k: current[k] for k in ("control_key", "evaluator_type",
                                                                         "resource_types")} | {"name": "Renamed"})
    assert r.status_code == 200 and r.json()["name"] == "Renamed"


def test_L2_put_with_unregistered_evaluator(client):
    """L2: PUT control with an unregistered evaluator → 422 UNKNOWN_EVALUATOR."""
    cid = control_id(client, "TF-AWS-RDS-PUBLIC")
    assert_error(client.put(f"/api/controls/{cid}", json={"evaluator_type": "shell_command"}), 422, "UNKNOWN_EVALUATOR")


def test_L3_put_with_invalid_parameters(client):
    """L3: PUT control with invalid parameters_json → 422 INVALID_PARAMETERS."""
    cid = control_id(client, "TF-AWS-SG-SSH-OPEN")
    assert_error(client.put(f"/api/controls/{cid}", json={"parameters_json": {"port": "twenty-two"}}),
                 422, "INVALID_PARAMETERS")
    assert client.get(f"/api/controls/{cid}").json()["parameters_json"]["port"] == 22  # unchanged


def test_put_valid_parameters_and_metadata(client):
    cid = control_id(client, "TF-AWS-SG-SSH-OPEN")
    r = client.put(f"/api/controls/{cid}", json={"parameters_json": {"port": 2222, "protocols": ["tcp"]},
                                                 "risk_weight": 12, "remediation": "Close it."})
    assert r.status_code == 200
    assert r.json()["parameters_json"] == {"port": 2222, "protocols": ["tcp"]} and r.json()["risk_weight"] == 12


def test_severity_change_does_not_change_weight(client):
    cid = control_id(client, "TF-AWS-CLOUDTRAIL")
    r = client.put(f"/api/controls/{cid}", json={"severity": "CRITICAL"})
    assert r.json()["severity"] == "CRITICAL" and r.json()["risk_weight"] == 2  # D24


def test_put_active_inactive_transitions(client):
    cid = control_id(client, "TF-AWS-CLOUDTRAIL")
    assert client.put(f"/api/controls/{cid}", json={"status": "INACTIVE"}).json()["status"] == "INACTIVE"
    assert client.put(f"/api/controls/{cid}", json={"status": "ACTIVE"}).json()["status"] == "ACTIVE"


def test_put_cannot_archive_a_control(client):
    cid = control_id(client, "TF-AWS-CLOUDTRAIL")
    assert_error(client.put(f"/api/controls/{cid}", json={"status": "ARCHIVED"}), 422, "INVALID_STATUS_TRANSITION")


def test_archive_action_is_terminal_and_idempotent(client):
    cid = control_id(client, "TF-AWS-CLOUDTRAIL")
    assert client.post(f"/api/controls/{cid}/archive").json()["status"] == "ARCHIVED"
    assert client.post(f"/api/controls/{cid}/archive").json()["status"] == "ARCHIVED"
    assert client.get(f"/api/controls/{cid}").status_code == 200  # never hard-deleted
    assert_error(client.post("/api/controls/99999/archive"), 404, "NOT_FOUND")


@pytest.mark.parametrize("target", ["ACTIVE", "INACTIVE"])
def test_L6_archived_control_cannot_be_reactivated(client, target):
    """L6: archived control → PUT status ACTIVE (or INACTIVE) → 422 INVALID_STATUS_TRANSITION."""
    cid = control_id(client, "TF-AWS-CLOUDTRAIL")
    client.post(f"/api/controls/{cid}/archive")
    assert_error(client.put(f"/api/controls/{cid}", json={"status": target}), 422, "INVALID_STATUS_TRANSITION")
    assert client.get(f"/api/controls/{cid}").json()["status"] == "ARCHIVED"


def test_put_unknown_control_and_unknown_fields(client):
    assert_error(client.put("/api/controls/99999", json={"name": "x"}), 404, "NOT_FOUND")
    cid = control_id(client, "TF-AWS-CLOUDTRAIL")
    assert_error(client.put(f"/api/controls/{cid}", json={"python": "print(1)"}), 422, "VALIDATION_ERROR")


def test_no_delete_endpoint(client):
    cid = control_id(client, "TF-AWS-CLOUDTRAIL")
    assert_error(client.delete(f"/api/controls/{cid}"), 405, "VALIDATION_ERROR")
