"""Settings API (REQUIREMENTS §5, §10, §12; L11, L12)."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app
from tests.helpers import assert_error, control_id, new_control_payload


def test_L12_settings_change_survives_restart_and_only_affects_new_controls(settings):
    """L12: PUT HIGH=6, restart → HIGH still 6; existing controls keep risk_weight; new HIGH control gets 6."""
    with TestClient(create_app(settings)) as c:
        r = c.put("/api/settings", json={"severity_weights": {"HIGH": 6}})
        assert r.status_code == 200 and r.json()["severity_weights"]["HIGH"] == 6
        assert r.json()["severity_weights"]["CRITICAL"] == 10  # partial update keeps the others
    with TestClient(create_app(settings)) as c:
        assert c.get("/api/settings").json()["severity_weights"]["HIGH"] == 6
        assert c.get(f"/api/controls/{control_id(c, 'TF-AWS-RDS-PUBLIC')}").json()["risk_weight"] == 5
        created = c.post("/api/controls", json=new_control_payload(severity="HIGH"))
        assert created.status_code == 201 and created.json()["risk_weight"] == 6


def test_put_max_upload_bytes(client):
    r = client.put("/api/settings", json={"max_upload_bytes": 2048})
    assert r.json()["max_upload_bytes"] == 2048 and r.json()["effective_max_upload_bytes"] == 2048


def test_env_max_upload_bytes_takes_precedence(test_db_url):
    s = Settings(_env_file=None, DATABASE_URL=test_db_url, MAX_UPLOAD_BYTES=4096)
    with TestClient(create_app(s)) as c:
        body = c.put("/api/settings", json={"max_upload_bytes": 2048}).json()
        assert body["max_upload_bytes"] == 2048  # stored value updated (and never overwritten by seeding)
        assert body["effective_max_upload_bytes"] == 4096 and body["max_upload_bytes_source"] == "env"


@pytest.mark.parametrize("body", [
    {"severity_weights": {"HIGH": 0}}, {"severity_weights": {"HIGH": -2}}, {"severity_weights": {"SEVERE": 3}},
    {"max_upload_bytes": 0}, {"max_upload_bytes": 10_485_761}, {"unknown": 1}, {"severity_weights": {"HIGH": "six"}},
])
def test_invalid_settings_rejected(client, body):
    assert_error(client.put("/api/settings", json=body), 422, "VALIDATION_ERROR")
    assert client.get("/api/settings").json()["severity_weights"]["HIGH"] == 5
