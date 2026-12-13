"""Whole-scan atomic write through the real pipeline (REQUIREMENTS §13.2, §16.2).

The direct persistence-service tests (FAIL without Finding, Finding on PASS, duplicate Finding, rollback) stay in
test_scan_persistence.py. Here each violation is forged at the boundary between the pipeline and
``persist_completed_scan``: the request must fail with a generic 500 and leave no scan, result or finding row,
while scans committed earlier are untouched.
"""
from __future__ import annotations

import pytest
from sqlalchemy import func, select

import app.services.scans as scans_service
from app.core.errors import INTERNAL_ERROR_MESSAGE
from app.models import ControlResult, Finding, Scan
from tests.helpers import ALL_PASS_EXCEPT_SG, assert_error, sg_open, upload

SOURCE = (sg_open("a") + sg_open("b") + ALL_PASS_EXCEPT_SG).encode()   # two SSH FAIL results


def counts(app) -> tuple[int, int, int]:
    with app.state.session_factory() as s:
        return tuple(s.scalar(select(func.count()).select_from(m)) for m in (Scan, ControlResult, Finding))


@pytest.fixture
def baseline(app, client):
    """One good scan committed first; a failed write must not disturb it."""
    assert upload(client, SOURCE).status_code == 201
    before = counts(app)
    assert before[0] == 1 and before[2] == 2
    return before


def forge(monkeypatch, mutate):
    real = scans_service.persist_completed_scan

    def wrapper(session, scan, rows, findings):
        return real(session, scan, rows, mutate(rows, findings))

    monkeypatch.setattr(scans_service, "persist_completed_scan", wrapper)


def assert_rejected_and_rolled_back(app, client, before):
    body = assert_error(upload(client, SOURCE), 500, "INTERNAL_ERROR")
    assert body["error"]["message"] == INTERNAL_ERROR_MESSAGE
    assert counts(app) == before                              # nothing from the failed scan remains
    assert len(client.get("/api/scans").json()) == before[0]  # no scan-completion state either


def test_fail_result_without_finding_rejects_and_rolls_back_whole_scan(app, client, baseline, monkeypatch):
    """Mandatory §13.2 test, end to end: a FAIL ControlResult without its Finding is never committed."""
    forge(monkeypatch, lambda rows, findings: findings[1:])
    assert_rejected_and_rolled_back(app, client, baseline)


def test_all_findings_missing_rejects(app, client, baseline, monkeypatch):
    forge(monkeypatch, lambda rows, findings: [])
    assert_rejected_and_rolled_back(app, client, baseline)


def test_finding_on_non_fail_result_rejects_and_rolls_back(app, client, baseline, monkeypatch):
    def add_finding_to_pass(rows, findings):
        passing = next(r for r in rows if r.outcome == "PASS")
        return findings + [(passing, Finding(title="t", description="d", severity="LOW", weight_used=1,
                                             remediation="r"))]

    forge(monkeypatch, add_finding_to_pass)
    assert_rejected_and_rolled_back(app, client, baseline)


def test_duplicate_finding_violates_unique_constraint_and_rolls_back(app, client, baseline, monkeypatch):
    def duplicate(rows, findings):
        row, _ = findings[0]
        return findings + [(row, Finding(title="dup", description="d", severity="LOW", weight_used=1,
                                         remediation="r"))]

    forge(monkeypatch, duplicate)
    assert_rejected_and_rolled_back(app, client, baseline)


def test_error_after_rows_are_flushed_rolls_back(app, client, baseline, monkeypatch):
    import app.services.scan_persistence as persistence

    def boom(session, scan_id):
        raise RuntimeError("simulated failure after flush")

    monkeypatch.setattr(persistence, "assert_finding_invariant", boom)
    assert_rejected_and_rolled_back(app, client, baseline)


def test_evaluator_crash_persists_nothing(app, client, baseline, monkeypatch):
    real = scans_service.run_control

    def crash_on_iam(spec, doc, ctx):
        if spec.control_key == "TF-AWS-IAM-WILDCARD":
            raise RuntimeError("simulated evaluator bug")
        return real(spec, doc, ctx)

    monkeypatch.setattr(scans_service, "run_control", crash_on_iam)
    assert_rejected_and_rolled_back(app, client, baseline)


def test_internal_error_message_and_log_are_generic(app, client, baseline, monkeypatch, caplog):
    forge(monkeypatch, lambda rows, findings: [])
    with caplog.at_level("DEBUG"):
        body = upload(client, SOURCE).json()
    assert body == {"error": {"code": "INTERNAL_ERROR", "message": INTERNAL_ERROR_MESSAGE}}
    assert "ScanIntegrityError" in caplog.text            # the type only
    assert "FAIL ControlResult" not in caplog.text        # never the exception message


def test_validation_failures_never_create_rows(app, client):
    for content, name in [(b"", "main.tf"), (b"# x", "main.json"), (b"\xff\xfe", "main.tf")]:
        assert upload(client, content, filename=name).status_code == 422
    assert counts(app) == (0, 0, 0)
