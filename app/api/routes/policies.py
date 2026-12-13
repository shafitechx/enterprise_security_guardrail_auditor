from __future__ import annotations

from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models import Policy
from app.schemas.api import ControlOut, PolicyCreate, PolicyDetail, PolicyOut, PolicyUpdate
from app.services import policies as service

router = APIRouter(prefix="/api/policies", tags=["policies"])


def to_out(policy: Policy) -> dict:
    return {
        "id": policy.id, "policy_key": policy.policy_key, "name": policy.name, "description": policy.description,
        "status": policy.status, "created_at": policy.created_at, "updated_at": policy.updated_at,
        "control_ids": [c.id for c in policy.controls],
        "controls": [{"id": c.id, "control_key": c.control_key, "status": c.status} for c in policy.controls],
    }


def to_detail(policy: Policy) -> dict:
    return {**to_out(policy), "control_details": [ControlOut.model_validate(c) for c in policy.controls]}


@router.get("", response_model=list[PolicyOut])
def list_policies(db: Session = Depends(get_db)):
    return [to_out(p) for p in service.list_policies(db)]


@router.post("", response_model=PolicyDetail, status_code=status.HTTP_201_CREATED)
def create_policy(body: PolicyCreate, db: Session = Depends(get_db)):
    return to_detail(service.create_policy(db, body))


@router.get("/{policy_id}", response_model=PolicyDetail)
def get_policy(policy_id: int, db: Session = Depends(get_db)):
    return to_detail(service.get_policy(db, policy_id))


@router.put("/{policy_id}", response_model=PolicyDetail)
def update_policy(policy_id: int, body: PolicyUpdate, db: Session = Depends(get_db)):
    return to_detail(service.update_policy(db, policy_id, body))
