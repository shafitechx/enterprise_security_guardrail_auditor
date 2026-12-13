"""Aggregate control outcome from resource-level outcomes (REQUIREMENTS §9)."""
from __future__ import annotations

from collections.abc import Iterable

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
