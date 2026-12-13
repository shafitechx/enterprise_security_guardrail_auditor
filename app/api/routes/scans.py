"""Scan history routes (read side). POST /api/scans (upload + assessment) is added in Phase 5."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.errors import AppError, ErrorCode
from app.models import ControlResult, Finding, Scan

router = APIRouter(prefix="/api/scans", tags=["scans"])


def _get_scan(db: Session, scan_id: int) -> Scan:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise AppError(ErrorCode.NOT_FOUND, f"Scan {scan_id} not found.")
    return scan


def _list_item(scan: Scan) -> dict[str, Any]:
    return {
        "scan_id": scan.id, "policy_id": scan.policy_id, "filename": scan.filename, "sha256": scan.sha256,
        "byte_size": scan.byte_size, "status": scan.status, "error_code": scan.error_code,
        "risk_score": scan.risk_score, "created_at": scan.created_at, "completed_at": scan.completed_at,
        "summary": scan.summary_json,
    }


def _result(r: ControlResult) -> dict[str, Any]:
    return {
        "id": r.id, "control_key": r.control_key, "resource_address": r.resource_address, "outcome": r.outcome,
        "severity": r.severity, "weight_used": r.weight_used, "evidence": r.evidence_json,
        "explanation": r.explanation, "source_location": r.source_location, "evaluated_at": r.evaluated_at,
        "finding_id": r.finding.id if r.finding is not None else None,
    }


def _finding(f: Finding) -> dict[str, Any]:
    return {
        "id": f.id, "control_result_id": f.control_result_id, "title": f.title, "description": f.description,
        "severity": f.severity, "weight_used": f.weight_used, "remediation": f.remediation, "status": f.status,
        "resource_address": f.control_result.resource_address, "control_key": f.control_result.control_key,
        "evidence": f.control_result.evidence_json,
    }


@router.get("")
def list_scans(db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    scans = db.scalars(select(Scan).order_by(Scan.created_at.desc(), Scan.id.desc()))
    return [_list_item(s) for s in scans]


@router.get("/{scan_id}")
def get_scan(scan_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    scan = _get_scan(db, scan_id)
    return {**_list_item(scan), "results": [_result(r) for r in scan.results], "snapshot": scan.snapshot_json}


@router.get("/{scan_id}/findings")
def get_findings(scan_id: int, db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    _get_scan(db, scan_id)
    findings = db.scalars(
        select(Finding).join(ControlResult, Finding.control_result_id == ControlResult.id)
        .where(ControlResult.scan_id == scan_id).order_by(Finding.id))
    return [_finding(f) for f in findings]
