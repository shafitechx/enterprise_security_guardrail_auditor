"""Immutable scan snapshot (REQUIREMENTS §13.1; ARCHITECTURE §7).

Built once, at scan time, from the live rows, then deep-copied through JSON so later edits to policies, controls,
parameters or weights can never alias or alter it. It never contains source text, ``raw_block`` or parser output:
only metadata and definitions are passed in.
"""
from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from app.models import Policy, SecurityControl
from app.version import APP_VERSION, EVALUATOR_SCHEMA_VERSION, NORMALIZER_SCHEMA_VERSION, git_commit, hcl2_version

SNAPSHOT_SCHEMA_VERSION = "1"


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def control_definition(c: SecurityControl, weight_used: float | None) -> dict[str, Any]:
    return {
        "control_key": c.control_key, "name": c.name, "description": c.description,
        "resource_types": list(c.resource_types), "evaluator_type": c.evaluator_type,
        "parameters_json": c.parameters_json, "severity": c.severity, "risk_weight": c.risk_weight,
        "weight_used": weight_used, "remediation": c.remediation, "status_at_scan": c.status,
    }


def build_snapshot(*, policy: Policy, evaluated: list[SecurityControl], skipped: list[dict[str, str]],
                   settings: dict[str, Any], filename: str, sha256: str, byte_size: int, status: str,
                   error_code: str | None, created_at: datetime, completed_at: datetime | None) -> dict[str, Any]:
    evaluated_keys = {c.control_key for c in evaluated}
    snapshot = {
        "schema_version": SNAPSHOT_SCHEMA_VERSION,
        "app": {"version": APP_VERSION, "git_commit": git_commit(), "python_hcl2": hcl2_version(),
                "normalizer_schema": NORMALIZER_SCHEMA_VERSION, "evaluator_schema": EVALUATOR_SCHEMA_VERSION},
        "source": {"filename": filename, "sha256": sha256, "byte_size": byte_size},
        "policy": {"id": policy.id, "policy_key": policy.policy_key, "name": policy.name,
                   "description": policy.description, "status": policy.status,
                   "created_at": _iso(policy.created_at), "updated_at": _iso(policy.updated_at),
                   "control_keys": [c.control_key for c in policy.controls]},
        "controls": [control_definition(c, c.risk_weight if c.control_key in evaluated_keys else None)
                     for c in policy.controls],
        "skipped": skipped,
        "settings": settings,
        "scan": {"status": status, "error_code": error_code, "created_at": _iso(created_at),
                 "completed_at": _iso(completed_at)},
    }
    return json.loads(json.dumps(snapshot))  # detached deep copy, JSON-safe
