"""Small helpers shared by integration tests."""
from __future__ import annotations

from typing import Any


def assert_error(resp, status: int, code: str) -> dict[str, Any]:
    """Assert the single structured error shape and that FastAPI's default `detail` never appears."""
    assert resp.status_code == status, (resp.status_code, resp.text)
    body = resp.json()
    assert set(body) == {"error"}, body
    assert body["error"]["code"] == code, body
    assert isinstance(body["error"]["message"], str) and body["error"]["message"]
    assert '"detail"' not in resp.text and "Traceback" not in resp.text
    return body


def control_id(client, key: str) -> int:
    for c in client.get("/api/controls").json():
        if c["control_key"] == key:
            return c["id"]
    raise KeyError(key)


def policy_id(client, key: str) -> int:
    for p in client.get("/api/policies").json():
        if p["policy_key"] == key:
            return p["id"]
    raise KeyError(key)


def new_control_payload(**overrides: Any) -> dict[str, Any]:
    payload = {
        "control_key": "TF-CUSTOM-RDS-MULTIAZ",
        "name": "RDS without Multi-AZ",
        "description": "Custom control used by tests.",
        "resource_types": ["aws_db_instance"],
        "evaluator_type": "attribute_match",
        "parameters_json": {"attribute": "multi_az", "fail_when": {"operator": "equals", "value": False},
                            "on_missing": "PASS"},
        "severity": "HIGH",
        "remediation": "Enable multi_az.",
    }
    payload.update(overrides)
    return payload
