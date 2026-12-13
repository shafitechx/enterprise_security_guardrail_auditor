"""Policies API (REQUIREMENTS §6, §5 status transitions)."""
from __future__ import annotations

import pytest

from tests.helpers import assert_error, control_id, policy_id


def _payload(client, **kw):
    base = {"policy_key": "CUSTOM-POLICY", "name": "Custom", "description": "d",
            "control_ids": [control_id(client, "TF-AWS-RDS-PUBLIC"), control_id(client, "TF-GENERIC-SECRET")]}
    base.update(kw)
    return base


def test_get_policy_detail_includes_full_controls(client):
    pid = policy_id(client, "AWS-STORAGE")
    body = client.get(f"/api/policies/{pid}").json()
    assert len(body["control_details"]) == 4
    assert {"parameters_json", "remediation", "risk_weight"} <= set(body["control_details"][0])
    assert_error(client.get("/api/policies/99999"), 404, "NOT_FOUND")


def test_create_policy_reuses_controls(client):
    r = client.post("/api/policies", json=_payload(client))
    assert r.status_code == 201
    body = r.json()
    assert {c["control_key"] for c in body["controls"]} == {"TF-AWS-RDS-PUBLIC", "TF-GENERIC-SECRET"}
    assert len(client.get("/api/controls").json()) == 10  # referenced, never duplicated


def test_create_policy_deduplicates_control_ids(client):
    cid = control_id(client, "TF-AWS-RDS-PUBLIC")
    r = client.post("/api/policies", json=_payload(client, control_ids=[cid, cid]))
    assert r.status_code == 201 and r.json()["control_ids"] == [cid]


def test_L7_policy_with_zero_controls(client):
    """L7: save a policy with zero controls → 422 POLICY_EMPTY (create and update)."""
    assert_error(client.post("/api/policies", json=_payload(client, control_ids=[])), 422, "POLICY_EMPTY")
    pid = policy_id(client, "AWS-BASELINE")
    assert_error(client.put(f"/api/policies/{pid}", json={"control_ids": []}), 422, "POLICY_EMPTY")
    assert_error(client.put(f"/api/policies/{pid}", json={"control_ids": None}), 422, "POLICY_EMPTY")
    assert len(client.get(f"/api/policies/{pid}").json()["control_ids"]) == 4


def test_unknown_control_id(client):
    assert_error(client.post("/api/policies", json=_payload(client, control_ids=[99999])), 404, "NOT_FOUND")


def test_L4_newly_adding_archived_control(client):
    """L4: newly add an ARCHIVED control to a policy → 422 CONTROL_ARCHIVED (create and update)."""
    trail = control_id(client, "TF-AWS-CLOUDTRAIL")
    client.post(f"/api/controls/{trail}/archive")
    assert_error(client.post("/api/policies", json=_payload(client, control_ids=[trail])), 422, "CONTROL_ARCHIVED")
    pid = policy_id(client, "AWS-BASELINE")
    current = client.get(f"/api/policies/{pid}").json()["control_ids"]
    assert_error(client.put(f"/api/policies/{pid}", json={"control_ids": current + [trail]}), 422, "CONTROL_ARCHIVED")


def test_L5_rename_policy_containing_since_archived_control(client):
    """L5: renaming a policy that already contains a since-archived control is accepted; association kept."""
    trail = control_id(client, "TF-AWS-CLOUDTRAIL")
    pid = policy_id(client, "AWS-PRODUCTION")
    client.post(f"/api/controls/{trail}/archive")
    r = client.put(f"/api/policies/{pid}", json={"name": "Renamed production"})
    assert r.status_code == 200 and trail in r.json()["control_ids"]
    current = r.json()["control_ids"]
    r2 = client.put(f"/api/policies/{pid}", json={"control_ids": current})  # keeping it is also allowed
    assert r2.status_code == 200 and trail in r2.json()["control_ids"]
    r3 = client.put(f"/api/policies/{pid}", json={"control_ids": [c for c in current if c != trail]})  # or removing
    assert r3.status_code == 200 and trail not in r3.json()["control_ids"]


def test_inactive_controls_may_be_included(client):
    trail = control_id(client, "TF-AWS-CLOUDTRAIL")
    client.put(f"/api/controls/{trail}", json={"status": "INACTIVE"})
    assert client.post("/api/policies", json=_payload(client, control_ids=[trail])).status_code == 201


def test_update_replaces_control_list(client):
    pid = policy_id(client, "AWS-BASELINE")
    rds = control_id(client, "TF-AWS-RDS-PUBLIC")
    r = client.put(f"/api/policies/{pid}", json={"control_ids": [rds]})
    assert r.json()["control_ids"] == [rds]


def test_policy_key_is_immutable(client):
    pid = policy_id(client, "AWS-BASELINE")
    assert_error(client.put(f"/api/policies/{pid}", json={"policy_key": "NEW-KEY"}), 422, "IMMUTABLE_FIELD")
    assert client.put(f"/api/policies/{pid}", json={"policy_key": "AWS-BASELINE"}).status_code == 200


def test_policy_status_transitions(client):
    pid = policy_id(client, "AWS-BASELINE")
    assert client.put(f"/api/policies/{pid}", json={"status": "INACTIVE"}).json()["status"] == "INACTIVE"
    assert client.put(f"/api/policies/{pid}", json={"status": "ACTIVE"}).json()["status"] == "ACTIVE"
    assert client.put(f"/api/policies/{pid}", json={"status": "ARCHIVED"}).json()["status"] == "ARCHIVED"
    for target in ("ACTIVE", "INACTIVE"):
        assert_error(client.put(f"/api/policies/{pid}", json={"status": target}), 422, "INVALID_STATUS_TRANSITION")
    assert client.put(f"/api/policies/{pid}", json={"status": "ARCHIVED"}).status_code == 200  # no-op


@pytest.mark.parametrize("override", [{"status": "ARCHIVED"}, {"policy_key": "bad key"}, {"name": ""},
                                      {"extra": 1}, {"control_ids": "1,2"}])
def test_create_policy_schema_validation(client, override):
    assert_error(client.post("/api/policies", json=_payload(client, **override)), 422, "VALIDATION_ERROR")


def test_duplicate_policy_key(client):
    assert_error(client.post("/api/policies", json=_payload(client, policy_key="AWS-STORAGE")), 422, "VALIDATION_ERROR")


def test_update_unknown_policy(client):
    assert_error(client.put("/api/policies/99999", json={"name": "x"}), 404, "NOT_FOUND")
