"""Atomic scan persistence with the bidirectional Finding invariant (REQUIREMENTS §13.2).

* ``findings.control_result_id`` is UNIQUE → at most one Finding per ControlResult (database).
* ``assert_finding_invariant`` → every FAIL ControlResult has exactly one Finding and every non-FAIL result
  has none (application), checked after flush and BEFORE commit.
* Scan, results and findings are written in ONE transaction; any violation or error rolls back everything,
  including the Scan row.
"""
from __future__ import annotations

from collections import Counter

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import ControlResult, Finding, Scan


class ScanIntegrityError(Exception):
    """The Finding invariant was violated; the scan transaction was rolled back."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def assert_finding_invariant(session: Session, scan_id: int) -> None:
    rows = session.execute(select(ControlResult.id, ControlResult.outcome).where(ControlResult.scan_id == scan_id)).all()
    fail_ids = {rid for rid, outcome in rows if outcome == "FAIL"}
    non_fail_ids = {rid for rid, outcome in rows if outcome != "FAIL"}
    linked = Counter(session.scalars(
        select(Finding.control_result_id).join(ControlResult, Finding.control_result_id == ControlResult.id)
        .where(ControlResult.scan_id == scan_id)))
    if any(n != 1 for n in linked.values()):
        raise ScanIntegrityError("a ControlResult has more than one Finding")
    if fail_ids - set(linked):
        raise ScanIntegrityError("a FAIL ControlResult has no Finding")
    if non_fail_ids & set(linked):
        raise ScanIntegrityError("a non-FAIL ControlResult has a Finding")


def persist_completed_scan(session: Session, scan: Scan, results: list[ControlResult],
                           findings: list[tuple[ControlResult, Finding]]) -> Scan:
    """Write a scan, its results and its findings in ONE transaction.

    ``findings`` pairs each Finding with the ControlResult it belongs to. The foreign key is set explicitly
    (not via the one-to-one relationship) so that a duplicate Finding reaches the database and is rejected by
    the UNIQUE constraint rather than being silently detached by the ORM.
    """
    try:
        session.add(scan)
        session.flush()
        for result in results:
            result.scan_id = scan.id
            session.add(result)
        session.flush()
        for result, finding in findings:
            if result.id is None:
                raise ScanIntegrityError("a Finding refers to a ControlResult that is not part of this scan")
            finding.control_result_id = result.id
            session.add(finding)
        session.flush()  # UNIQUE(control_result_id) fires here for duplicates
        assert_finding_invariant(session, scan.id)
        session.commit()
    except BaseException:
        session.rollback()
        raise
    return scan


def persist_failed_scan(session: Session, scan: Scan) -> Scan:
    """A file that validated but failed to parse: FAILED scan record, no results (§12)."""
    try:
        session.add(scan)
        session.commit()
    except BaseException:
        session.rollback()
        raise
    return scan
