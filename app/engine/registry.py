"""Explicit, typed evaluator registry (REQUIREMENTS §7.1).

A fixed mapping — no plugin discovery, entry points or dynamic imports from user data. Unknown evaluator
names are rejected by the API (422 UNKNOWN_EVALUATOR) and at engine load. Phase 4 attaches the evaluate
functions; the parameter schemas are shared with the API now.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any

from pydantic import ValidationError

from app.engine.evaluators import (
    attribute_match,
    iam_wildcard,
    network_exposure,
    related_resource,
    secret_pattern,
)
from app.schemas.evaluator_params import PARAMS_BY_EVALUATOR, StrictModel, safe_error_summary


@dataclass(frozen=True)
class EvaluatorSpec:
    name: str
    params_model: type[StrictModel]
    evaluate: Callable[..., Any] | None = None  # None until the evaluator is implemented (Phase 4)
    # Resource types that produce results (existence guard applies). None → all of the control's resource_types.
    result_types: Callable[[Any, tuple[str, ...]], set[str]] | None = None


_IMPLEMENTED: dict[str, Callable[..., Any]] = {
    "attribute_match": attribute_match.evaluate,
    "network_exposure": network_exposure.evaluate,
    "iam_wildcard": iam_wildcard.evaluate,
    "secret_pattern": secret_pattern.evaluate,
    "related_resource": related_resource.evaluate,
}
_RESULT_TYPES: dict[str, Callable[[Any, tuple[str, ...]], set[str]]] = {
    "iam_wildcard": iam_wildcard.result_types,
    "related_resource": related_resource.result_types,
}

REGISTRY: Mapping[str, EvaluatorSpec] = MappingProxyType(
    {name: EvaluatorSpec(name, model, evaluate=_IMPLEMENTED.get(name), result_types=_RESULT_TYPES.get(name))
     for name, model in PARAMS_BY_EVALUATOR.items()}
)


class UnknownEvaluator(Exception):
    def __init__(self, name: str) -> None:
        super().__init__("unknown evaluator")
        self.name = name


class InvalidParameters(Exception):
    def __init__(self, summary: str) -> None:
        super().__init__(summary)
        self.summary = summary


def get_spec(evaluator_type: str) -> EvaluatorSpec:
    spec = REGISTRY.get(evaluator_type)
    if spec is None:
        raise UnknownEvaluator(evaluator_type)
    return spec


def validate_parameters(evaluator_type: str, parameters: Any) -> StrictModel:
    """Validate ``parameters`` against the evaluator's schema. Raises UnknownEvaluator / InvalidParameters."""
    spec = get_spec(evaluator_type)
    if not isinstance(parameters, dict):
        raise InvalidParameters("parameters_json: must be an object")
    try:
        return spec.params_model.model_validate(parameters)
    except ValidationError as exc:
        raise InvalidParameters(safe_error_summary(exc.errors())) from None
