"""Risk score, conclusive coverage and highest failed severity (REQUIREMENTS §10). Pure functions.

score = 100 × Σ weight_used (distinct aggregate-FAIL controls) ÷ Σ weight_used (distinct aggregate-PASS or FAIL
controls). Each control appears once in ``aggregates`` (one aggregate per control, §9), so it contributes at most
once however many resources fail. INCONCLUSIVE, NOT_APPLICABLE and skipped controls are excluded. Denominator 0 →
N/A (None), never 0. The exact value is stored; only the display value is rounded (half up, D89).
"""
from __future__ import annotations

from collections.abc import Sequence
from decimal import ROUND_HALF_UP, Decimal
from typing import Any

SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
NOT_AVAILABLE = "N/A"
NO_FAILED_SEVERITY = "None"


def display_score(score: float | None) -> int | str:
    if score is None:
        return NOT_AVAILABLE
    return int(Decimal(repr(score)).quantize(Decimal("1"), rounding=ROUND_HALF_UP))


def risk_summary(aggregates: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """``aggregates``: one dict per evaluated control with ``control_key``, ``outcome``, ``severity`` and
    ``weight_used`` (the weight snapshotted at scan time). Skipped controls are never passed in."""
    keys = [a["control_key"] for a in aggregates]
    if len(keys) != len(set(keys)):
        raise ValueError("each control must appear exactly once")
    by_outcome: dict[str, list[dict[str, Any]]] = {o: [] for o in ("PASS", "FAIL", "INCONCLUSIVE", "NOT_APPLICABLE")}
    for a in aggregates:
        by_outcome[a["outcome"]].append(a)  # KeyError on an unknown outcome is intended

    numerator = float(sum(a["weight_used"] for a in by_outcome["FAIL"]))
    denominator = numerator + float(sum(a["weight_used"] for a in by_outcome["PASS"]))
    score = 100.0 * numerator / denominator if denominator > 0 else None

    conclusive = len(by_outcome["PASS"]) + len(by_outcome["FAIL"])
    applicable = conclusive + len(by_outcome["INCONCLUSIVE"])
    failed = {a["severity"] for a in by_outcome["FAIL"]}
    highest = next((s for s in SEVERITY_ORDER if s in failed), NO_FAILED_SEVERITY)

    return {
        "risk_score": score,
        "risk_score_display": display_score(score),
        "numerator": numerator,
        "denominator": denominator,
        "included_controls": conclusive,
        "excluded_controls": len(by_outcome["INCONCLUSIVE"]) + len(by_outcome["NOT_APPLICABLE"]),
        "outcome_counts": {o: len(v) for o, v in by_outcome.items()},
        "coverage": {
            "conclusive": conclusive,
            "applicable": applicable,
            "ratio": conclusive / applicable if applicable else None,
            "display": (f"{conclusive} of {applicable} applicable controls conclusively assessed"
                        if applicable else NOT_AVAILABLE),
        },
        "highest_failed_severity": highest,
    }
