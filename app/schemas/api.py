"""Pydantic v2 API schemas (REQUIREMENTS §14.1). Requests forbid unknown fields."""
from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field

Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
Status = Literal["ACTIVE", "INACTIVE", "ARCHIVED"]
CreatableStatus = Literal["ACTIVE", "INACTIVE"]
Key = Annotated[str, Field(pattern=r"^[A-Z0-9-]{3,64}$")]
Name = Annotated[str, Field(min_length=1, max_length=200)]
Text = Annotated[str, Field(min_length=1, max_length=5000)]
ResourceTypeOrStar = Annotated[str, Field(pattern=r"^(\*|[a-z][a-z0-9]*_[a-z0-9_]{1,80})$")]
PositiveWeight = Annotated[float, Field(gt=0, le=1000)]


class RequestModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


# --- controls ---------------------------------------------------------------------------------

class ControlCreate(RequestModel):
    control_key: Key
    name: Name
    description: Text
    resource_types: Annotated[list[ResourceTypeOrStar], Field(min_length=1, max_length=20)]
    evaluator_type: Annotated[str, Field(min_length=1, max_length=64)]
    parameters_json: dict[str, Any]
    severity: Severity
    risk_weight: PositiveWeight | None = None  # None → severity default from settings (L12)
    remediation: Text
    status: CreatableStatus = "ACTIVE"


class ControlUpdate(RequestModel):
    """All fields optional. Immutable fields are accepted only when unchanged (else 422 IMMUTABLE_FIELD)."""

    control_key: str | None = None
    evaluator_type: str | None = None
    resource_types: list[str] | None = None
    name: Name | None = None
    description: Text | None = None
    parameters_json: dict[str, Any] | None = None
    severity: Severity | None = None
    risk_weight: PositiveWeight | None = None
    remediation: Text | None = None
    status: Status | None = None


class ControlOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    control_key: str
    name: str
    description: str
    resource_types: list[str]
    evaluator_type: str
    parameters_json: dict[str, Any]
    severity: Severity
    risk_weight: float
    remediation: str
    status: Status
    created_at: datetime
    updated_at: datetime


# --- policies ---------------------------------------------------------------------------------

class PolicyCreate(RequestModel):
    policy_key: Key
    name: Name
    description: Annotated[str, Field(max_length=5000)] = ""
    status: CreatableStatus = "ACTIVE"
    control_ids: Annotated[list[int], Field(max_length=200)]  # empty → 422 POLICY_EMPTY (service)


class PolicyUpdate(RequestModel):
    policy_key: str | None = None
    name: Name | None = None
    description: Annotated[str, Field(max_length=5000)] | None = None
    status: Status | None = None
    control_ids: Annotated[list[int], Field(max_length=200)] | None = None  # full replacement (D21)


class PolicyControlRef(BaseModel):
    id: int
    control_key: str
    status: Status


class PolicyOut(BaseModel):
    id: int
    policy_key: str
    name: str
    description: str
    status: Status
    created_at: datetime
    updated_at: datetime
    control_ids: list[int]
    controls: list[PolicyControlRef]


class PolicyDetail(PolicyOut):
    control_details: list[ControlOut]


# --- settings ---------------------------------------------------------------------------------

class SeverityWeightsUpdate(RequestModel):
    CRITICAL: PositiveWeight | None = None
    HIGH: PositiveWeight | None = None
    MEDIUM: PositiveWeight | None = None
    LOW: PositiveWeight | None = None


class SettingsUpdate(RequestModel):
    severity_weights: SeverityWeightsUpdate | None = None
    max_upload_bytes: Annotated[int, Field(ge=1, le=10_485_760)] | None = None  # D26


class SettingsOut(BaseModel):
    severity_weights: dict[Severity, float]
    max_upload_bytes: int
    effective_max_upload_bytes: int
    max_upload_bytes_source: Literal["env", "db"]
