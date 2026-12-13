"""Scan routes: POST /api/scans (upload + synchronous assessment, §12) and the history/detail/findings reads."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, File, Form, Request, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.errors import AppError, ErrorCode
from app.engine.aggregation import aggregate_controls
from app.models import ControlResult, Finding, Scan
from app.services.scans import run_scan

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


def recomputed_aggregates(scan: Scan) -> list[dict[str, Any]]:
    """§13.2: aggregates derived deterministically from the stored rows and the snapshot's evaluated controls
    (weight_used set). Falls back to the result rows' own control keys when there is no snapshot."""
    evaluated = [{"control_key": c["control_key"], "severity": c["severity"], "weight_used": c["weight_used"]}
                 for c in scan.snapshot_json.get("controls", []) if c.get("weight_used") is not None]
    if not evaluated:
        seen: dict[str, ControlResult] = {}
        for r in scan.results:
            seen.setdefault(r.control_key, r)
        evaluated = [{"control_key": k, "severity": r.severity, "weight_used": r.weight_used} for k, r in seen.items()]
    names = {c["control_key"]: c.get("name") for c in scan.snapshot_json.get("controls", [])}
    aggregates = aggregate_controls(evaluated, scan.results)
    for a in aggregates:
        a["name"] = names.get(a["control_key"])
    return aggregates


@router.post("", status_code=201)
async def create_scan(request: Request, file: UploadFile = File(...), policy_id: int = Form(...),
                      db: Session = Depends(get_db)) -> JSONResponse:
    """Upload exactly one .tf file and assess it synchronously against an ACTIVE policy."""
    form = await request.form()  # already parsed by FastAPI (cached); used only to count file parts
    try:
        if len(form.getlist("file")) != 1:
            raise AppError(ErrorCode.VALIDATION_ERROR, "Exactly one file must be uploaded in the 'file' field.")
        data = await file.read()
        summary = await run_in_threadpool(run_scan, db, request.app.state.settings, policy_id, file.filename, data)
    finally:
        await close_uploads(form, file)  # §15: release every spooled upload on every path (D110)
    return JSONResponse(status_code=201, content=summary)


async def close_uploads(form: Any, file: UploadFile) -> None:
    """Close the handler's file and every file part of the form. The upload's file name is display data only: it is
    never used as a filesystem path, and the only buffer is Starlette's anonymous SpooledTemporaryFile."""
    parts = [v for _, v in form.multi_items() if hasattr(v, "close") and hasattr(v, "filename")]
    for part in {id(p): p for p in [file, *parts]}.values():
        await part.close()


@router.get("/{scan_id}")
def get_scan(scan_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    scan = _get_scan(db, scan_id)
    return {**_list_item(scan), "aggregates": recomputed_aggregates(scan),
            "skipped": scan.summary_json.get("skipped", []),
            "results": [_result(r) for r in scan.results], "snapshot": scan.snapshot_json}


@router.get("/{scan_id}/findings")
def get_findings(scan_id: int, db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    _get_scan(db, scan_id)
    findings = db.scalars(
        select(Finding).join(ControlResult, Finding.control_result_id == ControlResult.id)
        .where(ControlResult.scan_id == scan_id).order_by(Finding.id))
    return [_finding(f) for f in findings]
