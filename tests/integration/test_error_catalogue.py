"""Error-code catalogue (REQUIREMENTS §14.1, §16.2): EVERY code in the catalogue is produced through the API in
the single structured shape. Phase 3 pinned the upload/scan codes as deferred; Phase 5 produces them, so the
deferred set is now empty and the partition test proves full coverage.
"""
from __future__ import annotations

import pytest
from fastapi import Depends
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.errors import INTERNAL_ERROR_MESSAGE, ErrorCode
from app.models import ControlResult, Policy, Scan, utcnow
from app.services.scan_persistence import persist_completed_scan
from tests.helpers import assert_error, control_id, new_control_payload, policy_id, upload

DEFERRED_TO_PHASE_5: set[str] = set()  # all seven upload/scan codes are produced since Phase 5


def trigger(client, code: str):
    rds = control_id(client, "TF-AWS-RDS-PUBLIC")
    baseline = policy_id(client, "AWS-BASELINE")
    if code == "VALIDATION_ERROR":
        return client.post("/api/controls", content=b"{bad json", headers={"content-type": "application/json"})
    if code == "UNKNOWN_EVALUATOR":
        return client.post("/api/controls", json=new_control_payload(evaluator_type="not_registered"))
    if code == "INVALID_PARAMETERS":
        return client.put(f"/api/controls/{rds}", json={"parameters_json": {"attribute": 5}})
    if code == "IMMUTABLE_FIELD":
        return client.put(f"/api/controls/{rds}", json={"control_key": "TF-CHANGED"})
    if code == "INVALID_STATUS_TRANSITION":
        return client.put(f"/api/controls/{rds}", json={"status": "ARCHIVED"})
    if code == "CONTROL_ARCHIVED":
        client.post(f"/api/controls/{rds}/archive")
        return client.post("/api/policies", json={"policy_key": "P-ARCH", "name": "p", "control_ids": [rds]})
    if code == "POLICY_EMPTY":
        return client.put(f"/api/policies/{baseline}", json={"control_ids": []})
    if code == "NOT_FOUND":
        return client.get("/api/policies/31337")
    if code == "INTERNAL_ERROR":
        return client.get("/_test/forged-invariant-violation")
    if code == "POLICY_NOT_ACTIVE":
        client.put(f"/api/policies/{baseline}", json={"status": "INACTIVE"})
        return upload(client, b"# x\n", pid=baseline)
    if code == "POLICY_NO_ACTIVE_CONTROLS":
        for key in ("TF-AWS-SG-SSH-OPEN", "TF-AWS-SG-RDP-OPEN", "TF-AWS-IAM-WILDCARD", "TF-GENERIC-SECRET"):
            client.put(f"/api/controls/{control_id(client, key)}", json={"status": "INACTIVE"})
        return upload(client, b"# x\n", pid=baseline)
    if code == "INVALID_EXTENSION":
        return upload(client, b"# x\n", filename="main.tf.json")
    if code == "EMPTY_FILE":
        return upload(client, b"")
    if code == "INVALID_ENCODING":
        return upload(client, b"\xe9\xff")
    if code == "FILE_TOO_LARGE":
        return upload(client, b"#" * (1_048_576 + 1))
    if code == "PARSE_ERROR":
        return upload(client, b"resource {{{")
    raise AssertionError(code)


@pytest.fixture
def cat_client(app):
    @app.get("/_test/forged-invariant-violation")
    def forged(db: Session = Depends(get_db)):
        """A pipeline bug (FAIL without Finding) must surface as a generic 500 and persist nothing."""
        pid = db.scalar(select(Policy.id))
        scan = Scan(policy_id=pid, filename="x.tf", sha256="0" * 64, byte_size=1, status="COMPLETED",
                    created_at=utcnow(), summary_json={}, snapshot_json={})
        fail = ControlResult(control_key="K", resource_address="a.b", outcome="FAIL", severity="LOW", weight_used=1,
                             evidence_json={}, explanation="", evaluated_at=utcnow())
        persist_completed_scan(db, scan, [fail], [])
        return {}

    with TestClient(app, raise_server_exceptions=False) as c:
        yield c


PHASE3_CODES = sorted({c.value for c in ErrorCode} - DEFERRED_TO_PHASE_5)


@pytest.mark.parametrize("code", PHASE3_CODES)
def test_each_phase3_error_code_is_produced_in_structured_shape(cat_client, code):
    status = {"NOT_FOUND": 404, "INTERNAL_ERROR": 500}.get(code, 422)
    body = assert_error(trigger(cat_client, code), status, code)
    if code == "INTERNAL_ERROR":
        assert body["error"]["message"] == INTERNAL_ERROR_MESSAGE
        assert cat_client.get("/api/scans").json() == []  # whole transaction rolled back
    if code == "PARSE_ERROR":
        assert isinstance(body["error"]["scan_id"], int)
    else:
        assert "scan_id" not in body["error"]


def test_catalogue_partition_is_complete():
    assert set(PHASE3_CODES) | DEFERRED_TO_PHASE_5 == {c.value for c in ErrorCode}
    assert len(ErrorCode) == 16
