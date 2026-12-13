"""§15 security and reliability pass (Phase 8): tests for the items not already proven elsewhere. The full map of
§15 item → proving test is in docs/ARCHITECTURE.md §27.
"""
from __future__ import annotations

import builtins
import io
import os
import re
from pathlib import Path

import pytest
from pydantic import BaseModel
from starlette.datastructures import UploadFile as StarletteUploadFile

from app.engine import registry, runner
from app.engine.normalizer import normalize
from app.engine.parser import parse_hcl
from app.engine.results import ControlSpec, Evaluation, ScanContext
from app.schemas import api as api_schemas
from app.schemas import evaluator_params
from tests.helpers import assert_error, control_id, policy_id, upload

REPO_ROOT = Path(__file__).resolve().parents[2]
VALID_TF = b'resource "aws_ebs_volume" "v" {\n  encrypted = true\n}\n'


# ----------------------------------------------------------------------------- uploads: cleanup in finally

@pytest.fixture
def closed(monkeypatch):
    calls: list[str | None] = []
    original = StarletteUploadFile.close

    async def spy(self):
        calls.append(self.filename)
        await original(self)
    monkeypatch.setattr(StarletteUploadFile, "close", spy)
    return calls


@pytest.mark.parametrize(("name", "content", "status"), [
    ("main.tf", VALID_TF, 201),                                    # success
    ("main.txt", VALID_TF, 422),                                   # INVALID_EXTENSION
    ("main.tf", b"", 422),                                         # EMPTY_FILE
    ("main.tf", b"\xff\xfe bad", 422),                             # INVALID_ENCODING
    ("main.tf", b'resource "aws_s3_bucket" "x" {', 422),          # PARSE_ERROR
])
def test_upload_is_closed_in_finally_on_every_handler_path(client, closed, name, content, status):
    """§15: end to end (handler and framework), the spooled upload is released on success and on every failure.
    The handler's own finally is proven independently by the direct-call tests below."""
    assert upload(client, content, filename=name).status_code == status
    assert closed.count(name) >= 1


def test_every_file_part_is_closed_when_two_files_are_sent(client, closed):
    pid = policy_id(client, "AWS-PRODUCTION")
    r = client.post("/api/scans", data={"policy_id": str(pid)},
                    files=[("file", ("a.tf", VALID_TF)), ("file", ("b.tf", VALID_TF))])
    assert_error(r, 422, "VALIDATION_ERROR")
    assert {"a.tf", "b.tf"} <= set(closed)


def _direct_call(monkeypatch, outcome):
    """Call the route function itself, outside FastAPI's request teardown, with two in-memory upload parts."""
    import anyio
    from starlette.datastructures import FormData

    from app.api.routes import scans as route
    from app.core.errors import AppError, ErrorCode

    parts = [StarletteUploadFile(io.BytesIO(VALID_TF), filename=n) for n in ("a.tf", "b.tf")]

    class FakeRequest:
        class app:  # noqa: N801
            class state:  # noqa: N801
                settings = None

        async def form(self):
            return FormData([("file", parts[0])] if outcome != "two" else [("file", p) for p in parts])

    def fake_run_scan(*args):
        if outcome == "crash":
            raise AppError(ErrorCode.PARSE_ERROR, "sanitised")
        return {"scan_id": 1}
    monkeypatch.setattr(route, "run_scan", fake_run_scan)

    async def go():
        return await route.create_scan(FakeRequest(), parts[0], 1, db=None)
    try:
        anyio.run(go)
    except AppError:
        pass
    return parts


@pytest.mark.parametrize("outcome", ["ok", "crash", "two"])
def test_handler_closes_every_upload_part_in_finally(monkeypatch, outcome):
    """D110: the handler itself closes every file part on success, on an error raised during the scan and on the
    two-files rejection, without relying on the framework's teardown."""
    parts = _direct_call(monkeypatch, outcome)
    assert parts[0].file.closed
    if outcome == "two":
        assert parts[1].file.closed


def test_upload_filename_never_reaches_the_filesystem(client, monkeypatch):
    """Path traversal (§15): a hostile file name is display data only. No open() during the request uses it."""
    hostile = "../../../../tmp/guardrail-evil.tf"
    opened: list[str] = []
    real_open, real_io_open, real_os_open = builtins.open, io.open, os.open

    def record(path):
        opened.append(os.fspath(path) if isinstance(path, (str, bytes, os.PathLike)) else repr(path))

    def spy_open(path, *a, **k):
        record(path)
        return real_open(path, *a, **k)

    def spy_os_open(path, *a, **k):
        record(path)
        return real_os_open(path, *a, **k)
    monkeypatch.setattr(builtins, "open", spy_open)
    monkeypatch.setattr(io, "open", spy_open)
    monkeypatch.setattr(os, "open", spy_os_open)
    r = upload(client, VALID_TF, filename=hostile)
    monkeypatch.setattr(builtins, "open", real_open)
    monkeypatch.setattr(io, "open", real_io_open)
    monkeypatch.setattr(os, "open", real_os_open)
    assert r.status_code == 201 and r.json()["filename"] == "guardrail-evil.tf"
    assert not [p for p in opened if "guardrail-evil" in str(p) or ".." in str(p)]
    assert not Path("/tmp/guardrail-evil.tf").exists()


# ----------------------------------------------------------------------------- global redaction at the runner

def test_runner_redacts_output_of_any_evaluator(monkeypatch):
    """Global redaction (§15): the runner scrubs evidence and explanations whatever an evaluator returns, so even a
    careless future evaluator cannot leak a secret value through results."""
    def leaky(params, resources, ctx):
        return [Evaluation(r.address, "FAIL",
                           {"password": "hunter2-fake-leak", "note": "key AKIAIOSFODNN7EXAMPLE here",
                            "nested": {"secret_token": "fake-token-value"}},
                           "found AKIAIOSFODNN7EXAMPLE and password = \"hunter2-fake-leak\" " + "x" * 2000, r.line)
                for r in resources]
    real = registry.get_spec("attribute_match")
    fake = registry.EvaluatorSpec(name=real.name, params_model=real.params_model, evaluate=leaky,
                                  result_types=real.result_types)
    monkeypatch.setattr(runner, "get_spec", lambda name: fake)
    spec = ControlSpec("TEST", "attribute_match", ("aws_ebs_volume",),
                       {"attribute": "encrypted", "fail_when": {"operator": "not_equals", "value": True},
                        "on_missing": "FAIL"}, "HIGH", 5.0)
    src = VALID_TF.decode()
    (rec,) = runner.run_control(spec, normalize(parse_hcl(src)), ScanContext(filename="main.tf", source=src))
    text = repr(rec)
    for secret in ("hunter2-fake-leak", "AKIAIOSFODNN7EXAMPLE", "fake-token-value"):
        assert secret not in text
    assert rec.evidence["password"] == "********" and "AKIA****************" in rec.evidence["note"]
    assert len(rec.explanation) <= runner.MAX_EXPLANATION + 1


# ----------------------------------------------------------------------------- strict schemas

def _subclasses(base: type) -> list[type]:
    out, todo = [], [base]
    while todo:
        for sub in todo.pop().__subclasses__():
            out.append(sub)
            todo.append(sub)
    return out


def test_every_request_schema_forbids_unknown_fields():
    models = [m for m in _subclasses(api_schemas.RequestModel) if m.__module__ == api_schemas.__name__]
    assert len(models) >= 6
    assert all(m.model_config.get("extra") == "forbid" for m in models), models


def test_every_evaluator_parameter_schema_is_strict_and_closed():
    models = [m for m in vars(evaluator_params).values()
              if isinstance(m, type) and issubclass(m, BaseModel) and m.__module__ == evaluator_params.__name__]
    assert len(models) >= 10
    for m in models:
        assert m.model_config.get("extra") == "forbid" and m.model_config.get("strict") is True, m
    assert {s.params_model for s in registry.REGISTRY.values()} <= set(models)


@pytest.mark.parametrize("method,path,body", [
    ("post", "/api/controls", "new_control"),
    ("put", "/api/controls/{cid}", {"name": "x"}),
    ("post", "/api/policies", {"policy_key": "P-NEW", "name": "n", "control_ids": []}),
    ("put", "/api/policies/{pid}", {"name": "x"}),
    ("put", "/api/settings", {"severity_weights": {"HIGH": 5}}),
])
def test_every_write_endpoint_rejects_unknown_fields(client, method, path, body):
    from tests.helpers import new_control_payload

    payload = dict(new_control_payload() if body == "new_control" else body)
    payload["unexpected_field"] = 1
    url = path.format(cid=control_id(client, "TF-AWS-CLOUDTRAIL"), pid=policy_id(client, "AWS-BASELINE"))
    r = getattr(client, method)(url, json=payload)
    assert_error(r, 422, "VALIDATION_ERROR")


def test_unknown_nested_parameter_field_is_rejected(client):
    cid = control_id(client, "TF-AWS-SG-SSH-OPEN")
    r = client.put(f"/api/controls/{cid}", json={"parameters_json": {"port": 22, "extra": True}})
    assert_error(r, 422, "INVALID_PARAMETERS")


# ----------------------------------------------------------------------------- localhost binding

RUN_CONFIG = ["Makefile", ".streamlit/config.toml", ".env.example", "app/core/config.py", "dashboard/api_client.py",
              ".github/workflows/tests.yml"]


@pytest.mark.parametrize("rel", RUN_CONFIG)
def test_no_run_configuration_binds_beyond_loopback(rel):
    """§15: bound to localhost. No run configuration names 0.0.0.0, :: or a non-loopback host."""
    text = (REPO_ROOT / rel).read_text()
    assert not re.search(r"(host|address|HOST|ADDRESS)\W{0,6}(0\.0\.0\.0|::|\[::\])", text), rel
    assert "--host 0.0.0.0" not in text and "--server.address 0.0.0.0" not in text
