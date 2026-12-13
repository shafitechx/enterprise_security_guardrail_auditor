"""Finding invariant and atomic scan write (REQUIREMENTS §13.2).

UNIQUE(findings.control_result_id) enforces AT MOST one Finding per ControlResult. The application-level
pre-commit invariant enforces that every FAIL result has exactly one Finding and every non-FAIL result has
none. Any violation rolls back the WHOLE scan transaction: no scan, result or finding rows remain.
"""
from __future__ import annotations

import pytest
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from app.models import ControlResult, Finding, Policy, Scan, utcnow
from app.services.scan_persistence import (
    ScanIntegrityError,
    assert_finding_invariant,
    persist_completed_scan,
    persist_failed_scan,
)


@pytest.fixture
def session(app, client):  # client fixture → lifespan ran → tables created and seeded
    with app.state.session_factory() as s:
        yield s


def _policy_id(session) -> int:
    return session.scalar(select(Policy.id).where(Policy.policy_key == "AWS-PRODUCTION"))


def _scan(session, **kw) -> Scan:
    now = utcnow()
    base = dict(policy_id=_policy_id(session), filename="main.tf", sha256="0" * 64, byte_size=10,
                status="COMPLETED", created_at=now, completed_at=now, risk_score=None, summary_json={}, snapshot_json={})
    base.update(kw)
    return Scan(**base)


def _result(outcome: str, address: str = "aws_security_group.web") -> ControlResult:
    return ControlResult(control_key="TF-AWS-SG-SSH-OPEN", resource_address=address, outcome=outcome,
                         severity="CRITICAL", weight_used=10, evidence_json={}, explanation="x", evaluated_at=utcnow())


def _finding() -> Finding:
    return Finding(title="SSH open", description="d", severity="CRITICAL", weight_used=10, remediation="r")


def _row_counts(session) -> tuple[int, int, int]:
    return tuple(session.scalar(select(func.count()).select_from(m)) for m in (Scan, ControlResult, Finding))


def test_valid_scan_commits_with_one_finding_per_fail(session):
    fail, ok, inc = _result("FAIL"), _result("PASS", "aws_security_group.b"), _result("INCONCLUSIVE", "aws_x.y")
    scan = persist_completed_scan(session, _scan(session), [fail, ok, inc], [(fail, _finding())])
    assert _row_counts(session) == (1, 3, 1)
    assert fail.finding is not None and ok.finding is None
    assert_finding_invariant(session, scan.id)


def test_MANDATORY_fail_result_without_finding_is_rejected_and_rolled_back(session):
    """Mandatory (§13.2): committing a FAIL ControlResult without a Finding is rejected; nothing is persisted."""
    fail, ok = _result("FAIL"), _result("PASS", "aws_security_group.b")
    with pytest.raises(ScanIntegrityError, match="FAIL ControlResult has no Finding"):
        persist_completed_scan(session, _scan(session), [fail, ok], [])
    assert _row_counts(session) == (0, 0, 0)


def test_MANDATORY_duplicate_finding_violates_unique_constraint_and_rolls_back(session):
    """Mandatory (§13.2): a second Finding for one ControlResult violates UNIQUE; the whole scan rolls back."""
    fail = _result("FAIL")
    with pytest.raises(IntegrityError):
        persist_completed_scan(session, _scan(session), [fail], [(fail, _finding()), (fail, _finding())])
    assert _row_counts(session) == (0, 0, 0)


def test_finding_on_non_fail_result_is_rejected_and_rolled_back(session):
    for outcome in ("PASS", "INCONCLUSIVE", "NOT_APPLICABLE"):
        res = _result(outcome)
        with pytest.raises(ScanIntegrityError, match="non-FAIL ControlResult has a Finding"):
            persist_completed_scan(session, _scan(session), [res], [(res, _finding())])
        assert _row_counts(session) == (0, 0, 0)


def test_partial_violation_rolls_back_valid_parts_too(session):
    """One correct FAIL+Finding and one FAIL without Finding → nothing at all is persisted."""
    good, bad = _result("FAIL", "aws_security_group.a"), _result("FAIL", "aws_security_group.b")
    with pytest.raises(ScanIntegrityError):
        persist_completed_scan(session, _scan(session), [good, bad], [(good, _finding())])
    assert _row_counts(session) == (0, 0, 0)


def test_unique_constraint_directly_on_committed_result(session):
    fail = _result("FAIL")
    persist_completed_scan(session, _scan(session), [fail], [(fail, _finding())])
    session.add(Finding(control_result_id=fail.id, title="dup", description="d", severity="CRITICAL",
                        weight_used=10, remediation="r"))
    with pytest.raises(IntegrityError):
        session.commit()
    session.rollback()
    assert _row_counts(session) == (1, 1, 1)


def test_finding_for_result_outside_scan_is_rejected(session):
    stray = _result("FAIL")
    with pytest.raises(ScanIntegrityError):
        persist_completed_scan(session, _scan(session), [], [(stray, _finding())])
    assert _row_counts(session) == (0, 0, 0)


def test_finding_status_must_be_open(session):
    fail = _result("FAIL")
    f = _finding()
    f.status = "CLOSED"
    with pytest.raises(IntegrityError):
        persist_completed_scan(session, _scan(session), [fail], [(fail, f)])
    assert _row_counts(session) == (0, 0, 0)


def test_invalid_outcome_rejected_by_check_constraint(session):
    with pytest.raises(IntegrityError):
        persist_completed_scan(session, _scan(session), [_result("MAYBE")], [])
    assert _row_counts(session) == (0, 0, 0)


def test_failed_scan_persisted_without_results(session):
    persist_failed_scan(session, _scan(session, status="FAILED", error_code="PARSE_ERROR", completed_at=None))
    assert _row_counts(session) == (1, 0, 0)


# --- read routes over persisted scans ----------------------------------------------------------

def test_scan_history_routes(client, session):
    fail = _result("FAIL")
    s1 = persist_completed_scan(session, _scan(session, filename="first.tf"), [fail], [(fail, _finding())])
    s2 = persist_failed_scan(session, _scan(session, filename="second.tf", status="FAILED", error_code="PARSE_ERROR"))
    history = client.get("/api/scans").json()
    assert [h["scan_id"] for h in history] == [s2.id, s1.id]  # newest first
    detail = client.get(f"/api/scans/{s1.id}").json()
    assert detail["results"][0]["outcome"] == "FAIL" and detail["results"][0]["finding_id"] is not None
    findings = client.get(f"/api/scans/{s1.id}/findings").json()
    assert len(findings) == 1 and findings[0]["status"] == "OPEN"
    assert client.get(f"/api/scans/{s2.id}/findings").json() == []


def test_scan_routes_not_found(client):
    from tests.helpers import assert_error

    assert_error(client.get("/api/scans/424242"), 404, "NOT_FOUND")
    assert_error(client.get("/api/scans/424242/findings"), 404, "NOT_FOUND")
