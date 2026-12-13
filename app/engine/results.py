"""Engine result types and the within-resource precedence rule (REQUIREMENTS §7.5, §9)."""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

Outcome = Literal["PASS", "FAIL", "INCONCLUSIVE", "NOT_APPLICABLE"]
OUTCOMES: tuple[str, ...] = ("PASS", "FAIL", "INCONCLUSIVE", "NOT_APPLICABLE")


@dataclass(frozen=True)
class ControlSpec:
    """The engine's view of a control (built from a DB row or the scan snapshot)."""

    control_key: str
    evaluator_type: str
    resource_types: tuple[str, ...]
    parameters: dict[str, Any]
    severity: str = "LOW"
    risk_weight: float = 1.0

    @classmethod
    def from_mapping(cls, m: Mapping[str, Any]) -> ControlSpec:
        return cls(control_key=m["control_key"], evaluator_type=m["evaluator_type"],
                   resource_types=tuple(m["resource_types"]), parameters=dict(m["parameters_json"]),
                   severity=m.get("severity", "LOW"), risk_weight=float(m.get("risk_weight", 1.0)))


@dataclass(frozen=True)
class ScanContext:
    filename: str
    source: str = field(default="", repr=False)  # in-memory only; read by secret_pattern exclusively


@dataclass(frozen=True)
class Evaluation:
    """What an evaluator returns for one resource (or file location) before the runner finalises it."""

    resource_address: str
    outcome: Outcome
    evidence: dict[str, Any]
    explanation: str
    line: int | None = None


@dataclass(frozen=True)
class ResultRecord:
    """A resource-level result after the global redaction pass. Safe to persist and return."""

    control_key: str
    resource_address: str
    outcome: Outcome
    evidence: dict[str, Any]
    explanation: str
    source_location: str | None


def precedence(outcomes: Iterable[str]) -> Outcome:
    """§7.5: any FAIL → FAIL; otherwise any INCONCLUSIVE → INCONCLUSIVE; otherwise PASS."""
    items = list(outcomes)
    if not items:
        raise ValueError("precedence() needs at least one partial outcome")
    if "FAIL" in items:
        return "FAIL"
    if "INCONCLUSIVE" in items:
        return "INCONCLUSIVE"
    if all(o == "PASS" for o in items):
        return "PASS"
    raise ValueError("unexpected partial outcome")
