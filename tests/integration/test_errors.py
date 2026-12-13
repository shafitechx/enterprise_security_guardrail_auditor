"""Structured error shape everywhere; FastAPI's default {"detail": ...} never leaks (REQUIREMENTS §14.1, L9)."""
from __future__ import annotations

import logging

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import BaseModel

from app.core.errors import HTTP_STATUS, INTERNAL_ERROR_MESSAGE, AppError, ErrorCode

FAKE_SECRET = "hunter2-fake-in-exception"


class Body(BaseModel):
    name: str
    weight: int


@pytest.fixture
def err_client(app: FastAPI):
    """Mount test-only routes on an isolated app instance to exercise each handler."""

    @app.post("/_test/body")
    def body_route(body: Body) -> dict:
        return {"ok": True}

    @app.get("/_test/boom")
    def boom() -> dict:
        raise RuntimeError(f"internal failure with {FAKE_SECRET}")

    @app.get("/_test/app-error")
    def app_error() -> dict:
        raise AppError(ErrorCode.PARSE_ERROR, "HCL syntax error at line 1", extra={"scan_id": 7})

    with TestClient(app, raise_server_exceptions=False) as c:
        yield c


def _assert_shape(resp, code: str):
    body = resp.json()
    assert set(body) == {"error"}, body
    assert body["error"]["code"] == code
    assert isinstance(body["error"]["message"], str) and body["error"]["message"]
    assert "detail" not in resp.text
    assert "Traceback" not in resp.text
    return body


def test_L9_malformed_json_body_returns_validation_error_shape(err_client):
    """L9: malformed JSON request body → 422 VALIDATION_ERROR, no `detail` key."""
    r = err_client.post("/_test/body", content=b'{"name": "x", "weight": ', headers={"content-type": "application/json"})
    assert r.status_code == 422
    _assert_shape(r, "VALIDATION_ERROR")


def test_validation_error_message_does_not_echo_input_values(err_client):
    r = err_client.post("/_test/body", json={"name": "x", "weight": FAKE_SECRET})
    assert r.status_code == 422
    body = _assert_shape(r, "VALIDATION_ERROR")
    assert FAKE_SECRET not in r.text
    assert "weight" in body["error"]["message"]


def test_unknown_route_returns_not_found_shape(err_client):
    r = err_client.get("/does-not-exist")
    assert r.status_code == 404
    _assert_shape(r, "NOT_FOUND")


def test_method_not_allowed_uses_structured_shape(err_client):
    r = err_client.delete("/health")
    assert r.status_code == 405
    _assert_shape(r, "VALIDATION_ERROR")


def test_unhandled_exception_returns_generic_internal_error(err_client, caplog):
    caplog.set_level(logging.DEBUG)
    r = err_client.get("/_test/boom")
    assert r.status_code == 500
    body = _assert_shape(r, "INTERNAL_ERROR")
    assert body["error"]["message"] == INTERNAL_ERROR_MESSAGE
    assert FAKE_SECRET not in r.text
    assert FAKE_SECRET not in caplog.text  # handler logs the exception type only


def test_app_error_includes_extra_fields(err_client):
    r = err_client.get("/_test/app-error")
    assert r.status_code == 422
    body = _assert_shape(r, "PARSE_ERROR")
    assert body["error"]["scan_id"] == 7


def test_error_catalogue_matches_requirements_section_14_1():
    expected = {
        "VALIDATION_ERROR": 422, "UNKNOWN_EVALUATOR": 422, "INVALID_PARAMETERS": 422, "IMMUTABLE_FIELD": 422,
        "INVALID_STATUS_TRANSITION": 422, "CONTROL_ARCHIVED": 422, "POLICY_EMPTY": 422, "POLICY_NOT_ACTIVE": 422,
        "POLICY_NO_ACTIVE_CONTROLS": 422, "INVALID_EXTENSION": 422, "EMPTY_FILE": 422, "INVALID_ENCODING": 422,
        "FILE_TOO_LARGE": 422, "PARSE_ERROR": 422, "NOT_FOUND": 404, "INTERNAL_ERROR": 500,
    }
    assert {c.value: HTTP_STATUS[c] for c in ErrorCode} == expected
