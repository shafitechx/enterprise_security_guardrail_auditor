"""Policy service (REQUIREMENTS §6, §5 status transitions)."""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.errors import AppError, ErrorCode
from app.models import Policy, SecurityControl, utcnow
from app.schemas.api import PolicyCreate, PolicyUpdate


def get_policy(session: Session, policy_id: int) -> Policy:
    policy = session.get(Policy, policy_id)
    if policy is None:
        raise AppError(ErrorCode.NOT_FOUND, f"Policy {policy_id} not found.")
    return policy


def list_policies(session: Session) -> list[Policy]:
    return list(session.scalars(select(Policy).order_by(Policy.id)))


def _resolve_controls(session: Session, control_ids: list[int], existing_ids: set[int]) -> list[SecurityControl]:
    ids = list(dict.fromkeys(control_ids))  # de-duplicate, keep order
    if not ids:
        raise AppError(ErrorCode.POLICY_EMPTY, "A policy must contain at least one control.")
    controls = {c.id: c for c in session.scalars(select(SecurityControl).where(SecurityControl.id.in_(ids)))}
    unknown = [i for i in ids if i not in controls]
    if unknown:
        raise AppError(ErrorCode.NOT_FOUND, "Unknown control id(s): " + ", ".join(map(str, unknown)))
    newly_archived = [controls[i].control_key for i in ids
                      if controls[i].status == "ARCHIVED" and i not in existing_ids]
    if newly_archived:
        raise AppError(ErrorCode.CONTROL_ARCHIVED,
                       "Archived controls cannot be added to a policy: " + ", ".join(newly_archived))
    return [controls[i] for i in ids]


def create_policy(session: Session, data: PolicyCreate) -> Policy:
    if session.scalar(select(Policy.id).where(Policy.policy_key == data.policy_key)):
        raise AppError(ErrorCode.VALIDATION_ERROR, "policy_key already exists.")  # D23
    controls = _resolve_controls(session, data.control_ids, existing_ids=set())
    now = utcnow()
    policy = Policy(policy_key=data.policy_key, name=data.name, description=data.description,
                    status=data.status, created_at=now, updated_at=now)
    policy.controls = controls
    session.add(policy)
    session.commit()
    return policy


def _check_status_transition(current: str, requested: str) -> None:
    """ACTIVE <-> INACTIVE; ACTIVE/INACTIVE -> ARCHIVED via PUT; ARCHIVED is terminal."""
    if requested == current:
        return
    if current in ("ACTIVE", "INACTIVE") and requested in ("ACTIVE", "INACTIVE", "ARCHIVED"):
        return
    raise AppError(ErrorCode.INVALID_STATUS_TRANSITION,
                   f"Status change {current} -> {requested} is not allowed for policies.")


def update_policy(session: Session, policy_id: int, data: PolicyUpdate) -> Policy:
    policy = get_policy(session, policy_id)
    fields = data.model_dump(exclude_unset=True)
    if "policy_key" in fields and fields["policy_key"] != policy.policy_key:
        raise AppError(ErrorCode.IMMUTABLE_FIELD, "policy_key cannot be changed.")
    if fields.get("status") is not None:
        _check_status_transition(policy.status, fields["status"])
    if "control_ids" in fields:
        if fields["control_ids"] is None:
            raise AppError(ErrorCode.POLICY_EMPTY, "A policy must contain at least one control.")
        policy.controls = _resolve_controls(session, fields["control_ids"], {c.id for c in policy.controls})
    for name in ("name", "description", "status"):
        if fields.get(name) is not None:
            setattr(policy, name, fields[name])
    policy.updated_at = utcnow()
    session.commit()
    return policy
