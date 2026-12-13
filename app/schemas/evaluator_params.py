"""Evaluator parameter schemas (REQUIREMENTS §8, §11.2; ARCHITECTURE §4.1).

Shared by the API (control create/update) and the engine (evaluation). All models are strict and forbid
unknown fields, so no Python code, raw regex, shell commands or extra keys can be smuggled in.
Field names follow §11.2 verbatim (D9).
"""
from __future__ import annotations

from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

AttrName = Annotated[str, Field(pattern=r"^[a-z0-9_]{1,64}$")]
ResourceType = Annotated[str, Field(pattern=r"^aws_[a-z0-9_]{1,80}$")]
Scalar = bool | int | float | str
OnMissing = Literal["PASS", "FAIL"]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


# --- attribute_match (§8.1) ------------------------------------------------------------------

class FailWhen(StrictModel):
    operator: Literal["equals", "not_equals", "in", "not_in"]
    value: Scalar | list[Scalar]

    @model_validator(mode="after")
    def _value_shape(self) -> FailWhen:
        is_list = isinstance(self.value, list)
        if self.operator in ("in", "not_in") and (not is_list or not self.value):
            raise ValueError("operators 'in'/'not_in' require a non-empty list value")
        if self.operator in ("equals", "not_equals") and is_list:
            raise ValueError("operators 'equals'/'not_equals' require a scalar value")
        return self


class AttributeMatchParams(StrictModel):
    attribute: AttrName
    fail_when: FailWhen
    on_missing: OnMissing
    quantifier: Literal["any", "all"] = "any"


# --- network_exposure (§8.2) -----------------------------------------------------------------

class NetworkExposureParams(StrictModel):
    port: Annotated[int, Field(ge=0, le=65535)]
    protocols: Annotated[list[Annotated[str, Field(pattern=r"^(-1|[A-Za-z0-9]{1,16})$")]], Field(min_length=1)]


# --- iam_wildcard (§8.3) ---------------------------------------------------------------------

class IamWildcardParams(StrictModel):
    policy_attributes: Annotated[dict[ResourceType, AttrName], Field(min_length=1)]


# --- secret_pattern (§8.4) — named built-in pattern sets only (no user regex) -----------------

PatternSet = Literal["aws_access_key", "generic_password_assignment", "private_key_block"]


class SecretPatternParams(StrictModel):
    pattern_sets: Annotated[list[PatternSet], Field(min_length=1)]

    @field_validator("pattern_sets")
    @classmethod
    def _unique(cls, v: list[str]) -> list[str]:
        if len(set(v)) != len(v):
            raise ValueError("pattern_sets must be unique")
        return v


# --- related_resource (§8.5) -----------------------------------------------------------------

class ValueInFailsInline(StrictModel):
    kind: Literal["value_in_fails"]
    attribute: AttrName
    values: Annotated[list[str], Field(min_length=1)]


class AllTrueInline(StrictModel):
    kind: Literal["all_true"]
    attributes: Annotated[list[AttrName], Field(min_length=1)]


class PresentInline(StrictModel):
    kind: Literal["present"]
    block: AttrName


class ValueInFailsCompanion(ValueInFailsInline):
    type: ResourceType


class AllTrueCompanion(AllTrueInline):
    type: ResourceType


class PresentCompanion(StrictModel):
    type: ResourceType
    kind: Literal["present"]


InlineCheck = Annotated[ValueInFailsInline | AllTrueInline | PresentInline, Field(discriminator="kind")]
CompanionCheck = Annotated[ValueInFailsCompanion | AllTrueCompanion | PresentCompanion, Field(discriminator="kind")]


class RelatedResourceParams(StrictModel):
    anchor_type: ResourceType
    inline: InlineCheck | None
    companions: list[CompanionCheck]
    on_missing: OnMissing

    @model_validator(mode="after")
    def _something_to_check(self) -> RelatedResourceParams:
        if self.inline is None and not self.companions:
            raise ValueError("at least one of 'inline' or 'companions' is required")
        return self


PARAMS_BY_EVALUATOR: dict[str, type[StrictModel]] = {
    "attribute_match": AttributeMatchParams,
    "network_exposure": NetworkExposureParams,
    "iam_wildcard": IamWildcardParams,
    "secret_pattern": SecretPatternParams,
    "related_resource": RelatedResourceParams,
}


def referenced_resource_types(evaluator_type: str, params: StrictModel) -> set[str]:
    """Resource types a control's parameters refer to; they must be listed in the control's resource_types."""
    if isinstance(params, RelatedResourceParams):
        return {params.anchor_type, *(c.type for c in params.companions)}
    if isinstance(params, IamWildcardParams):
        return set(params.policy_attributes)
    return set()


def safe_error_summary(errors: list[dict[str, Any]]) -> str:
    """Pydantic errors → locations and error types only (never the submitted values)."""
    parts = []
    for err in errors[:10]:
        loc = ".".join(str(p) for p in err.get("loc", ())) or "parameters"
        parts.append(f"{loc}: {err.get('type', 'invalid')}")
    return "; ".join(parts)
