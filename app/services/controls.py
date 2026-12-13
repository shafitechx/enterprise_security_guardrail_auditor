"""Control service: lifecycle, immutability and parameter validation (REQUIREMENTS §5, §7.1, §8)."""
from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.errors import AppError, ErrorCode
from app.engine.registry import InvalidParameters, UnknownEvaluator, validate_parameters
from app.models import SecurityControl, utcnow
from app.schemas.api import ControlCreate, ControlUpdate
from app.schemas.evaluator_params import referenced_resource_types
from app.services import settings as settings_service

FILE_SCOPE = ["*"]
FILE_SCOPED_EVALUATORS = {"secret_pattern"}
IMMUTABLE_CONTROL_FIELDS = ("control_key", "evaluator_type", "resource_types")


def get_control(session: Session, control_id: int) -> SecurityControl:
    control = session.get(SecurityControl, control_id)
    if control is None:
        raise AppError(ErrorCode.NOT_FOUND, f"Control {control_id} not found.")
    return control


def list_controls(session: Session, *, name: str | None = None, evaluator_type: str | None = None,
                  severity: str | None = None, status: str | None = None) -> list[SecurityControl]:
    stmt = select(SecurityControl).order_by(SecurityControl.id)
    if name:
        stmt = stmt.where(func.lower(SecurityControl.name).contains(name.lower()))
    if evaluator_type:
        stmt = stmt.where(SecurityControl.evaluator_type == evaluator_type)
    if severity:
        stmt = stmt.where(SecurityControl.severity == severity)
    if status:
        stmt = stmt.where(SecurityControl.status == status)
    return list(session.scalars(stmt))


def _validated_params(evaluator_type: str, parameters: dict, resource_types: list[str]) -> None:
    try:
        params = validate_parameters(evaluator_type, parameters)
    except UnknownEvaluator:
        raise AppError(ErrorCode.UNKNOWN_EVALUATOR, "evaluator_type is not a registered evaluator.") from None
    except InvalidParameters as exc:
        raise AppError(ErrorCode.INVALID_PARAMETERS, f"parameters_json is invalid: {exc.summary}") from None
    missing = referenced_resource_types(evaluator_type, params) - set(resource_types)
    if missing:
        raise AppError(ErrorCode.INVALID_PARAMETERS,
                       "parameters_json refers to resource types not listed in resource_types: "
                       + ", ".join(sorted(missing)))


def _check_scope(evaluator_type: str, resource_types: list[str]) -> None:
    if len(set(resource_types)) != len(resource_types):
        raise AppError(ErrorCode.VALIDATION_ERROR, "resource_types must not contain duplicates.")
    if evaluator_type in FILE_SCOPED_EVALUATORS:
        if resource_types != FILE_SCOPE:
            raise AppError(ErrorCode.VALIDATION_ERROR, 'File-scoped evaluators require resource_types ["*"].')
    elif "*" in resource_types:
        raise AppError(ErrorCode.VALIDATION_ERROR, '["*"] is only allowed for file-scoped controls.')


def create_control(session: Session, data: ControlCreate) -> SecurityControl:
    _validated_params(data.evaluator_type, data.parameters_json, data.resource_types)
    _check_scope(data.evaluator_type, data.resource_types)
    if session.scalar(select(SecurityControl.id).where(SecurityControl.control_key == data.control_key)):
        raise AppError(ErrorCode.VALIDATION_ERROR, "control_key already exists.")  # D23
    weight = data.risk_weight
    if weight is None:  # severity default initialises a new control's weight only (§10, L12)
        weight = settings_service.severity_weights(session)[data.severity]
    now = utcnow()
    control = SecurityControl(
        control_key=data.control_key, name=data.name, description=data.description,
        resource_types=list(data.resource_types), evaluator_type=data.evaluator_type,
        parameters_json=dict(data.parameters_json), severity=data.severity, risk_weight=float(weight),
        remediation=data.remediation, status=data.status, created_at=now, updated_at=now,
    )
    session.add(control)
    session.commit()
    return control


def _check_status_transition(current: str, requested: str) -> None:
    """PUT may switch ACTIVE <-> INACTIVE only. ARCHIVED is set only by the archive action and is terminal."""
    if requested == current:
        return
    if current in ("ACTIVE", "INACTIVE") and requested in ("ACTIVE", "INACTIVE"):
        return
    raise AppError(ErrorCode.INVALID_STATUS_TRANSITION,
                   f"Status change {current} -> {requested} is not allowed for controls.")


def update_control(session: Session, control_id: int, data: ControlUpdate) -> SecurityControl:
    control = get_control(session, control_id)
    fields = data.model_dump(exclude_unset=True)
    # Unregistered evaluator names are rejected first (L2), then any change to an immutable field (L1).
    if "evaluator_type" in fields and fields["evaluator_type"] is not None:
        try:
            validate_parameters(fields["evaluator_type"], {})
        except UnknownEvaluator:
            raise AppError(ErrorCode.UNKNOWN_EVALUATOR, "evaluator_type is not a registered evaluator.") from None
        except InvalidParameters:
            pass
    for name in IMMUTABLE_CONTROL_FIELDS:
        if name in fields and fields[name] != getattr(control, name):
            raise AppError(ErrorCode.IMMUTABLE_FIELD, f"{name} cannot be changed.")
    if "status" in fields and fields["status"] is not None:
        _check_status_transition(control.status, fields["status"])
    if fields.get("parameters_json") is not None:
        _validated_params(control.evaluator_type, fields["parameters_json"], control.resource_types)
    for name in ("name", "description", "parameters_json", "severity", "risk_weight", "remediation", "status"):
        if fields.get(name) is not None:
            setattr(control, name, fields[name])  # severity change never alters risk_weight (D24)
    control.updated_at = utcnow()
    session.commit()
    return control


def archive_control(session: Session, control_id: int) -> SecurityControl:
    """Archive (never hard-delete). Idempotent on an already archived control."""
    control = get_control(session, control_id)
    if control.status != "ARCHIVED":
        control.status = "ARCHIVED"
        control.updated_at = utcnow()
        session.commit()
    return control
