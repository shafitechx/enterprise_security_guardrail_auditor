from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.schemas.api import ControlCreate, ControlOut, ControlUpdate, Severity, Status
from app.services import controls as service

router = APIRouter(prefix="/api/controls", tags=["controls"])
EvaluatorName = Literal["attribute_match", "network_exposure", "iam_wildcard", "secret_pattern", "related_resource"]


@router.get("", response_model=list[ControlOut])
def list_controls(
    name: str | None = Query(default=None, max_length=200, description="Case-insensitive substring of the name"),
    evaluator_type: EvaluatorName | None = None,
    severity: Severity | None = None,
    status_: Status | None = Query(default=None, alias="status"),
    db: Session = Depends(get_db),
):
    return service.list_controls(db, name=name, evaluator_type=evaluator_type, severity=severity, status=status_)


@router.post("", response_model=ControlOut, status_code=status.HTTP_201_CREATED)
def create_control(body: ControlCreate, db: Session = Depends(get_db)):
    return service.create_control(db, body)


@router.get("/{control_id}", response_model=ControlOut)
def get_control(control_id: int, db: Session = Depends(get_db)):
    return service.get_control(db, control_id)


@router.put("/{control_id}", response_model=ControlOut)
def update_control(control_id: int, body: ControlUpdate, db: Session = Depends(get_db)):
    return service.update_control(db, control_id, body)


@router.post("/{control_id}/archive", response_model=ControlOut)
def archive_control(control_id: int, db: Session = Depends(get_db)):
    return service.archive_control(db, control_id)
