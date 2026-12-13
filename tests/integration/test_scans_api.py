"""POST /api/scans: upload validation U1–U12, the upload-size middleware and request shape (REQUIREMENTS §12)."""
from __future__ import annotations

import tempfile

import pytest
import starlette.formparsers as formparsers
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from app.core.config import Settings
from app.core.errors import AppError
from app.main import create_app
from app.models import ControlResult, Finding, Scan
from app.services.scans import has_tf_extension, sanitize_filename, validate_upload
from tests.helpers import assert_error, control_id, policy_id, sg_open, upload

ONE_MIB = 1_048_576
COMMENT_ONLY = b"# nothing here\n// still nothing\n"


def counts(app) -> tuple[int, int, int]:
    with app.state.session_factory() as s:
        return tuple(s.scalar(select(func.count()).select_from(m)) for m in (Scan, ControlResult, Finding))


@pytest.fixture
def parser_calls(monkeypatch):
    """Records whether Starlette's multipart parser started (it must not for a rejected oversized upload)."""
    calls = []
    original = formparsers.MultiPartParser.parse

    async def instrumented(self):
        calls.append(1)
        return await original(self)

    monkeypatch.setattr(formparsers.MultiPartParser, "parse", instrumented)
    return calls


# ----------------------------------------------------------------------------- Appendix A U1–U12

def test_U1_zero_byte_file_is_rejected_without_scan_record(app, client):
    assert_error(upload(client, b""), 422, "EMPTY_FILE")
    assert counts(app) == (0, 0, 0)


def test_U2_comment_only_with_production_policy(client):
    r = upload(client, COMMENT_ONLY)
    assert r.status_code == 201, r.text
    s = r.json()
    assert s["status"] == "COMPLETED"
    by_key = {a["control_key"]: a["outcome"] for a in s["aggregates"]}
    assert by_key.pop("TF-GENERIC-SECRET") == "PASS"
    assert set(by_key.values()) == {"NOT_APPLICABLE"} and len(by_key) == 9
    assert (s["risk_score"], s["risk_score_display"]) == (0.0, 0)
    assert s["coverage"]["display"] == "1 of 1 applicable controls conclusively assessed"


def test_U3_comment_only_with_storage_policy(client):
    s = upload(client, COMMENT_ONLY, "AWS-STORAGE").json()
    assert s["status"] == "COMPLETED"
    assert {a["outcome"] for a in s["aggregates"]} == {"NOT_APPLICABLE"}
    assert (s["risk_score"], s["risk_score_display"], s["coverage"]["display"]) == (None, "N/A", "N/A")


@pytest.mark.parametrize("name", ["main.tf.json", "main.json", "main", "main.tfvars", "main.tf.bak", ".tf"])
def test_U4_other_extensions_are_rejected(app, client, name):
    assert_error(upload(client, b"# x\n", filename=name), 422, "INVALID_EXTENSION")
    assert counts(app) == (0, 0, 0)


def test_part_with_empty_filename_is_not_a_file(app, client):
    """D95: Starlette does not treat a part with filename="" as a file, so no file was uploaded."""
    assert_error(upload(client, b"# x\n", filename=""), 422, "VALIDATION_ERROR")
    assert counts(app) == (0, 0, 0)


@pytest.mark.parametrize("name", ["MAIN.TF", "main.Tf", "a.tf"])
def test_U5_extension_is_case_insensitive(client, name):
    r = upload(client, COMMENT_ONLY, filename=name)
    assert r.status_code == 201 and r.json()["filename"] == name


def test_U6_latin1_bytes_are_rejected(app, client):
    assert_error(upload(client, b'# caf\xe9 \xff\n'), 422, "INVALID_ENCODING")
    assert counts(app) == (0, 0, 0)


def test_U7_utf8_bom_is_accepted_and_stripped(client):
    body = sg_open("w").encode()
    r = upload(client, b"\xef\xbb\xbf" + body)
    assert r.status_code == 201, r.text
    s = r.json()
    assert s["byte_size"] == len(body) + 3          # metadata describes the uploaded bytes
    ssh = next(a for a in s["aggregates"] if a["control_key"] == "TF-AWS-SG-SSH-OPEN")
    assert ssh["outcome"] == "FAIL"                  # parsed normally: the BOM did not break line 1
    detail = client.get(f"/api/scans/{s['scan_id']}").json()
    assert next(r for r in detail["results"] if r["control_key"] == "TF-AWS-SG-SSH-OPEN")["source_location"] == "1"


def test_U7_bom_only_in_the_middle_is_not_stripped(client):
    r = upload(client, b"# a\n\xef\xbb\xbf# b\n")
    assert r.status_code in (201, 422)  # valid UTF-8 (U+FEFF); never INVALID_ENCODING
    if r.status_code == 422:
        assert r.json()["error"]["code"] == "PARSE_ERROR"


def test_U8_one_mib_plus_one_byte_is_rejected_before_multipart_parsing(app, client, parser_calls):
    r = upload(client, b"#" * (ONE_MIB + 1))
    assert_error(r, 422, "FILE_TOO_LARGE")
    assert parser_calls == []
    assert counts(app) == (0, 0, 0)


def test_U8_exactly_one_mib_is_accepted(client, parser_calls):
    r = upload(client, b"#" * ONE_MIB)
    assert r.status_code == 201, r.text
    assert parser_calls == [1]


def test_U9_parse_error_creates_failed_scan_with_sanitised_message(app, client):
    src = b'resource "aws_db_instance" "db" {\n  password = "hunter2-fake-near-error"\n  {{{ broken\n}\n'
    r = upload(client, src)
    body = assert_error(r, 422, "PARSE_ERROR")
    scan_id = body["error"]["scan_id"]
    assert isinstance(scan_id, int)
    message = body["error"]["message"]
    assert "hunter2" not in message and "broken" not in message and "{{{" not in message
    assert message.startswith("HCL syntax error")
    history = client.get("/api/scans").json()
    assert [(h["scan_id"], h["status"], h["error_code"]) for h in history] == [(scan_id, "FAILED", "PARSE_ERROR")]
    detail = client.get(f"/api/scans/{scan_id}").json()
    assert detail["results"] == [] and detail["risk_score"] is None
    assert detail["snapshot"]["scan"]["status"] == "FAILED"
    assert counts(app) == (1, 0, 0)


def test_U10_inactive_policy_is_rejected_without_scan_record(app, client):
    pid = policy_id(client, "AWS-BASELINE")
    assert client.put(f"/api/policies/{pid}", json={"status": "INACTIVE"}).status_code == 200
    assert_error(upload(client, COMMENT_ONLY, pid=pid), 422, "POLICY_NOT_ACTIVE")
    assert counts(app) == (0, 0, 0)


def test_U10_archived_policy_is_not_active(client):
    pid = policy_id(client, "AWS-BASELINE")
    client.put(f"/api/policies/{pid}", json={"status": "ARCHIVED"})
    assert_error(upload(client, COMMENT_ONLY, pid=pid), 422, "POLICY_NOT_ACTIVE")


def test_U11_policy_whose_controls_are_all_inactive_is_rejected(app, client):
    pid = policy_id(client, "AWS-BASELINE")
    for key in ("TF-AWS-SG-SSH-OPEN", "TF-AWS-SG-RDP-OPEN", "TF-AWS-IAM-WILDCARD", "TF-GENERIC-SECRET"):
        assert client.put(f"/api/controls/{control_id(client, key)}", json={"status": "INACTIVE"}).status_code == 200
    assert_error(upload(client, COMMENT_ONLY, pid=pid), 422, "POLICY_NO_ACTIVE_CONTROLS")
    assert counts(app) == (0, 0, 0)


def test_U12_unknown_policy_is_not_found(app, client):
    assert_error(upload(client, COMMENT_ONLY, pid=424242), 404, "NOT_FOUND")
    assert counts(app) == (0, 0, 0)


# ----------------------------------------------------------------------------- validation order (D18)

def test_policy_checks_come_before_file_checks(client):
    pid = policy_id(client, "AWS-BASELINE")
    client.put(f"/api/policies/{pid}", json={"status": "INACTIVE"})
    assert_error(upload(client, b"", filename="x.json", pid=pid), 422, "POLICY_NOT_ACTIVE")
    assert_error(upload(client, b"", filename="x.json", pid=424242), 404, "NOT_FOUND")


def test_extension_checked_before_emptiness_and_emptiness_before_encoding(client):
    assert_error(upload(client, b"", filename="x.json"), 422, "INVALID_EXTENSION")
    assert_error(upload(client, b"\xff", filename="x.json"), 422, "INVALID_EXTENSION")


# ----------------------------------------------------------------------------- request shape

def test_missing_file_or_policy_or_non_integer_policy_is_validation_error(client):
    assert_error(client.post("/api/scans", data={"policy_id": "1"}), 422, "VALIDATION_ERROR")
    assert_error(client.post("/api/scans", files={"file": ("main.tf", b"# x")}), 422, "VALIDATION_ERROR")
    assert_error(client.post("/api/scans", files={"file": ("main.tf", b"# x")}, data={"policy_id": "abc"}),
                 422, "VALIDATION_ERROR")
    assert_error(client.post("/api/scans", json={"policy_id": 1}), 422, "VALIDATION_ERROR")


def test_two_files_are_rejected(app, client):
    pid = policy_id(client, "AWS-PRODUCTION")
    r = client.post("/api/scans", files=[("file", ("a.tf", b"# a")), ("file", ("b.tf", b"# b"))],
                    data={"policy_id": str(pid)})
    assert_error(r, 422, "VALIDATION_ERROR")
    assert counts(app) == (0, 0, 0)


def test_successful_scan_returns_201_with_summary(client):
    r = upload(client, sg_open("w").encode())
    assert r.status_code == 201
    s = r.json()
    for key in ("scan_id", "status", "risk_score", "risk_score_display", "highest_failed_severity",
                "outcome_counts", "coverage", "numerator", "denominator", "included_controls", "excluded_controls",
                "skipped_count", "affected_resources_by_control", "aggregates", "skipped", "sha256", "byte_size",
                "filename", "policy_key", "created_at", "completed_at"):
        assert key in s, key
    assert s["status"] == "COMPLETED" and s["highest_failed_severity"] == "CRITICAL"


@pytest.mark.parametrize(("raw", "shown"), [("../../etc/passwd.tf", "passwd.tf"), ("C:\\x\\evil.tf", "evil.tf"),
                                            ("my file.tf", "upload.tf"), ("ünï.tf", "upload.tf"),
                                            ("a" * 130 + ".tf", "upload.tf"), ("ok-name_1.tf", "ok-name_1.tf")])
def test_filename_is_sanitised_for_display(client, raw, shown):
    r = upload(client, COMMENT_ONLY, filename=raw)
    assert r.status_code == 201 and r.json()["filename"] == shown
    assert sanitize_filename(raw) == shown


def test_sha256_and_byte_size_describe_the_upload(client):
    import hashlib
    body = sg_open("w").encode()
    s = upload(client, body).json()
    assert (s["sha256"], s["byte_size"]) == (hashlib.sha256(body).hexdigest(), len(body))


@pytest.mark.parametrize(("name", "ok"), [("a.tf", True), ("A.TF", True), ("x.tf.json", False), (None, False)])
def test_has_tf_extension(name, ok):
    assert has_tf_extension(name) is ok


# ----------------------------------------------------------------------------- size limit: middleware and handler

def _multipart(file_bytes: bytes, pid: int, boundary: str = "guardrailboundary") -> tuple[bytes, str]:
    head = (f'--{boundary}\r\nContent-Disposition: form-data; name="policy_id"\r\n\r\n{pid}\r\n'
            f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="main.tf"\r\n'
            "Content-Type: application/octet-stream\r\n\r\n").encode()
    return head + file_bytes + f"\r\n--{boundary}--\r\n".encode(), f"multipart/form-data; boundary={boundary}"


def test_oversized_chunked_upload_without_content_length_is_rejected(app, client, parser_calls):
    body, ctype = _multipart(b"#" * (ONE_MIB + 1), policy_id(client, "AWS-PRODUCTION"))

    def chunks():
        for i in range(0, len(body), 64 * 1024):
            yield body[i:i + 64 * 1024]

    r = client.post("/api/scans", content=chunks(), headers={"content-type": ctype})
    assert_error(r, 422, "FILE_TOO_LARGE")
    assert parser_calls == [] and counts(app) == (0, 0, 0)


def test_chunked_upload_within_limit_is_accepted(client):
    body, ctype = _multipart(b"# fine\n", policy_id(client, "AWS-PRODUCTION"))
    r = client.post("/api/scans", content=iter([body[:10], body[10:]]), headers={"content-type": ctype})
    assert r.status_code == 201, r.text


def test_lying_small_content_length_does_not_bypass_the_limit(app, client, parser_calls):
    """The body is counted as received; Content-Length is never trusted (§12)."""
    body, ctype = _multipart(b"#" * (ONE_MIB + 1), policy_id(client, "AWS-PRODUCTION"))

    def gen():
        yield body

    r = client.post("/api/scans", content=gen(), headers={"content-type": ctype, "content-length": "100"})
    assert r.status_code == 422
    assert parser_calls == [] and counts(app) == (0, 0, 0)


def test_environment_limit_takes_precedence(test_db_url):
    app = create_app(Settings(_env_file=None, DATABASE_URL=test_db_url, MAX_UPLOAD_BYTES=1024))
    with TestClient(app, raise_server_exceptions=False) as c:
        assert upload(c, b"#" * 1024).status_code == 201
        assert_error(upload(c, b"#" * 1025), 422, "FILE_TOO_LARGE")


def test_stored_setting_limit_applies_per_request(client):
    assert client.put("/api/settings", json={"max_upload_bytes": 2048}).status_code == 200
    assert upload(client, b"#" * 2048).status_code == 201
    assert_error(upload(client, b"#" * 2049), 422, "FILE_TOO_LARGE")


def test_handler_recheck_rejects_oversized_data_behind_the_middleware(app, client):
    """Defence in depth: validate_upload re-checks the decoded size even if the middleware were bypassed."""
    pid = policy_id(client, "AWS-PRODUCTION")
    with app.state.session_factory() as s, pytest.raises(AppError) as exc:
        validate_upload(s, app.state.settings, pid, "main.tf", b"#" * (ONE_MIB + 1))
    assert exc.value.code == "FILE_TOO_LARGE"
    assert counts(app) == (0, 0, 0)


def test_middleware_is_scoped_to_post_api_scans(client):
    """R-U2: other routes are not buffered or limited by the upload middleware."""
    big = "x" * (ONE_MIB + 10)
    r = client.put(f"/api/controls/{control_id(client, 'TF-AWS-RDS-PUBLIC')}", json={"description": big})
    body = assert_error(r, 422, "VALIDATION_ERROR")   # reached the app: schema length check, not the middleware
    assert "description" in body["error"]["message"]
    assert client.get("/api/scans").status_code == 200


def test_one_mib_upload_is_not_spooled_to_disk(client, monkeypatch):
    """Assumption 3 (ARCHITECTURE §15): Starlette's SpooledTemporaryFile must not roll over to disk at the limit."""
    rolled = []
    original = tempfile.SpooledTemporaryFile.rollover

    def spy(self):
        rolled.append(1)
        return original(self)

    monkeypatch.setattr(tempfile.SpooledTemporaryFile, "rollover", spy)
    assert upload(client, b"#" * ONE_MIB).status_code == 201
    assert rolled == []
