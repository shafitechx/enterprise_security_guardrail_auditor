"""Aggregate control outcome from resource-level outcomes (REQUIREMENTS §9)."""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from app.engine.results import OUTCOMES, Outcome


def aggregate_outcome(outcomes: Iterable[str]) -> Outcome:
    """1. any FAIL → FAIL; 2. any INCONCLUSIVE → INCONCLUSIVE; 3. ≥1 result, all PASS → PASS;
    4. nothing in scope → NOT_APPLICABLE."""
    items = list(outcomes)
    unknown = [o for o in items if o not in OUTCOMES]
    if unknown:
        raise ValueError("unknown outcome")
    if "FAIL" in items:
        return "FAIL"
    if "INCONCLUSIVE" in items:
        return "INCONCLUSIVE"
    applicable = [o for o in items if o != "NOT_APPLICABLE"]
    if applicable and all(o == "PASS" for o in applicable):
        return "PASS"
    return "NOT_APPLICABLE"


def aggregate_controls(controls: Sequence[Mapping[str, Any]], results: Iterable[Any]) -> list[dict[str, Any]]:
    """One aggregate per evaluated control (§9), in policy order. ``controls`` items carry ``control_key``,
    ``severity`` and ``weight_used``; ``results`` items carry ``control_key`` and ``outcome`` (engine records or
    ControlResult rows). Deterministic: depends only on its inputs."""
    by_control: dict[str, list[str]] = {}
    for r in results:
        by_control.setdefault(r.control_key, []).append(r.outcome)
    aggregates = []
    for c in controls:
        outcomes = by_control.get(c["control_key"], [])
        aggregates.append({
            "control_key": c["control_key"],
            "severity": c["severity"],
            "weight_used": c["weight_used"],
            "outcome": aggregate_outcome(outcomes),
            "result_counts": {o: outcomes.count(o) for o in ("PASS", "FAIL", "INCONCLUSIVE")},
            "affected_resources": outcomes.count("FAIL"),
        })
    return aggregates
