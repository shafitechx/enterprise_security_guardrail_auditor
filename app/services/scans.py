"""Synchronous scan pipeline (REQUIREMENTS §9, §10, §12, §13; ARCHITECTURE §2).

validate (D18 order; no scan row on failure) → decode → parse (failure → FAILED scan + 422 PARSE_ERROR) →
normalise → evaluate every ACTIVE control → aggregate (§9) → risk (§10) → snapshot (§13.1) →
ONE transaction: Scan(COMPLETED) + ControlResults + one Finding per FAIL result → invariant → commit.

The source text exists only in local variables of ``run_scan`` and the engine call. It is registered with the
log filter (``sensitive_values``) while held, and never stored, returned, logged or put in an exception.
"""
from __future__ import annotations

import hashlib
import logging
import re
from dataclasses import dataclass
from typing import Any, NoReturn

from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.errors import AppError, ErrorCode
from app.core.logging import sensitive_values
from app.engine.aggregation import aggregate_controls
from app.engine.normalizer import normalize
from app.engine.parser import ParseFailure, parse_hcl
from app.engine.results import ControlSpec, ResultRecord, ScanContext
from app.engine.risk import risk_summary
from app.engine.runner import run_control
from app.models import ControlResult, Finding, Policy, Scan, SecurityControl, utcnow
from app.services.scan_persistence import persist_completed_scan, persist_failed_scan
from app.services.settings import effective_max_upload_bytes, severity_weights
from app.services.snapshot import build_snapshot

logger = logging.getLogger("guardrail.scans")

UTF8_BOM = b"\xef\xbb\xbf"
FALLBACK_FILENAME = "upload.tf"
_SAFE_NAME = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
SKIP_REASONS = {"INACTIVE": "skipped (inactive)", "ARCHIVED": "skipped (archived)"}


def sanitize_filename(name: str | None) -> str:
    """D7: basename; only [A-Za-z0-9._-], at most 128 characters; otherwise ``upload.tf``. Display only — never a
    filesystem path."""
    base = re.split(r"[\\/]", name or "")[-1]
    return base if _SAFE_NAME.match(base) and base not in (".", "..") else FALLBACK_FILENAME


def has_tf_extension(name: str | None) -> bool:
    base = re.split(r"[\\/]", name or "")[-1]
    return base.lower().endswith(".tf") and len(base) > len(".tf")


@dataclass(frozen=True)
class ValidatedUpload:
    policy: Policy
    active: list[SecurityControl]
    skipped: list[SecurityControl]
    filename: str
    sha256: str
    byte_size: int


def validate_upload(session: Session, app_settings: Settings, policy_id: int, filename: str | None,
                    data: bytes) -> tuple[ValidatedUpload, str]:
    """D18 order. Returns the metadata and the decoded text (BOM stripped). Raises AppError; creates nothing."""
    policy = session.get(Policy, policy_id)
    if policy is None:
        raise AppError(ErrorCode.NOT_FOUND, f"Policy {policy_id} not found.")
    if policy.status != "ACTIVE":
        raise AppError(ErrorCode.POLICY_NOT_ACTIVE, f"Policy {policy.policy_key} is {policy.status}, not ACTIVE.")
    active = [c for c in policy.controls if c.status == "ACTIVE"]
    if not active:
        raise AppError(ErrorCode.POLICY_NO_ACTIVE_CONTROLS, f"Policy {policy.policy_key} has no ACTIVE controls.")
    if not has_tf_extension(filename):
        raise AppError(ErrorCode.INVALID_EXTENSION, "Upload exactly one Terraform file with the .tf extension.")
    if len(data) == 0:
        raise AppError(ErrorCode.EMPTY_FILE, "The uploaded file is empty (0 bytes).")
    limit, _source = effective_max_upload_bytes(session, app_settings)
    if len(data) > limit:  # handler re-check behind the middleware (§12)
        raise AppError(ErrorCode.FILE_TOO_LARGE, "The uploaded file exceeds the maximum upload size.")
    try:
        text = (data[len(UTF8_BOM):] if data.startswith(UTF8_BOM) else data).decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise AppError(ErrorCode.INVALID_ENCODING, "The uploaded file is not valid UTF-8.") from None
    skipped = [c for c in policy.controls if c.status != "ACTIVE"]
    meta = ValidatedUpload(policy, active, skipped, sanitize_filename(filename),
                           hashlib.sha256(data).hexdigest(), len(data))
    return meta, text


def _spec(c: SecurityControl) -> ControlSpec:
    return ControlSpec(control_key=c.control_key, evaluator_type=c.evaluator_type,
                       resource_types=tuple(c.resource_types), parameters=dict(c.parameters_json),
                       severity=c.severity, risk_weight=float(c.risk_weight))


def _settings_snapshot(session: Session, app_settings: Settings) -> dict[str, Any]:
    limit, source = effective_max_upload_bytes(session, app_settings)
    return {"severity_weights": severity_weights(session), "max_upload_bytes": limit, "max_upload_bytes_source": source}


def build_finding(control: SecurityControl) -> Finding:
    return Finding(title=control.name, description=control.description, severity=control.severity,
                   weight_used=float(control.risk_weight), remediation=control.remediation, status="OPEN")


def run_scan(session: Session, app_settings: Settings, policy_id: int, filename: str | None,
             data: bytes) -> dict[str, Any]:
    meta, text = validate_upload(session, app_settings, policy_id, filename, data)
    created_at = utcnow()
    skipped = [{"control_key": c.control_key, "reason": SKIP_REASONS.get(c.status, f"skipped ({c.status.lower()})")}
               for c in meta.skipped]
    settings_snapshot = _settings_snapshot(session, app_settings)
    common = dict(policy=meta.policy, evaluated=meta.active, skipped=skipped, settings=settings_snapshot,
                  filename=meta.filename, sha256=meta.sha256, byte_size=meta.byte_size, created_at=created_at)

    with sensitive_values([text]):
        failure: ParseFailure | None = None
        try:
            parsed = parse_hcl(text)
        except ParseFailure as exc:
            failure = exc
        if failure is not None:
            _record_parse_failure(session, meta, common, failure)

        doc = normalize(parsed)
        ctx = ScanContext(filename=meta.filename, source=text)
        records: list[ResultRecord] = []
        for control in meta.active:
            records.extend(run_control(_spec(control), doc, ctx))
        del ctx, doc, parsed, text

    completed_at = utcnow()
    controls = [{"control_key": c.control_key, "severity": c.severity, "weight_used": float(c.risk_weight)}
                for c in meta.active]
    aggregates = aggregate_controls(controls, records)
    names = {c.control_key: c.name for c in meta.active}
    for a in aggregates:
        a["name"] = names[a["control_key"]]
    risk = risk_summary(aggregates)
    summary = {
        "status": "COMPLETED", "error_code": None,
        "policy_id": meta.policy.id, "policy_key": meta.policy.policy_key, "policy_name": meta.policy.name,
        "filename": meta.filename, "sha256": meta.sha256, "byte_size": meta.byte_size,
        **risk,
        "skipped_count": len(skipped),
        "affected_resources_by_control": {a["control_key"]: a["affected_resources"] for a in aggregates},
        "aggregates": aggregates,
        "skipped": skipped,
        "created_at": created_at.isoformat(), "completed_at": completed_at.isoformat(),
    }
    snapshot = build_snapshot(**common, status="COMPLETED", error_code=None, completed_at=completed_at)
    scan = Scan(policy_id=meta.policy.id, filename=meta.filename, sha256=meta.sha256, byte_size=meta.byte_size,
                status="COMPLETED", error_code=None, created_at=created_at, completed_at=completed_at,
                risk_score=risk["risk_score"], summary_json=summary, snapshot_json=snapshot)

    by_key = {c.control_key: c for c in meta.active}
    rows: list[ControlResult] = []
    findings: list[tuple[ControlResult, Finding]] = []
    for rec in records:
        control = by_key[rec.control_key]
        row = ControlResult(control_key=rec.control_key, resource_address=rec.resource_address, outcome=rec.outcome,
                            severity=control.severity, weight_used=float(control.risk_weight),
                            evidence_json=rec.evidence, explanation=rec.explanation,
                            source_location=rec.source_location, evaluated_at=completed_at)
        rows.append(row)
        if rec.outcome == "FAIL":
            findings.append((row, build_finding(control)))  # one Finding per FAIL result, never collapsed
    persist_completed_scan(session, scan, rows, findings)
    logger.info("scan completed id=%s policy=%s results=%d findings=%d sha256=%s",
                scan.id, meta.policy.policy_key, len(rows), len(findings), meta.sha256)
    return {"scan_id": scan.id, **summary}


def _record_parse_failure(session: Session, meta: ValidatedUpload, common: dict[str, Any],
                          failure: ParseFailure) -> NoReturn:
    completed_at = utcnow()
    summary = {"status": "FAILED", "error_code": ErrorCode.PARSE_ERROR.value, "policy_id": meta.policy.id,
               "policy_key": meta.policy.policy_key, "policy_name": meta.policy.name, "filename": meta.filename,
               "sha256": meta.sha256, "byte_size": meta.byte_size, "risk_score": None, "risk_score_display": "N/A",
               "created_at": common["created_at"].isoformat(), "completed_at": completed_at.isoformat()}
    snapshot = build_snapshot(**common, status="FAILED", error_code=ErrorCode.PARSE_ERROR.value,
                              completed_at=completed_at)
    scan = Scan(policy_id=meta.policy.id, filename=meta.filename, sha256=meta.sha256, byte_size=meta.byte_size,
                status="FAILED", error_code=ErrorCode.PARSE_ERROR.value, created_at=common["created_at"],
                completed_at=completed_at, risk_score=None, summary_json=summary, snapshot_json=snapshot)
    persist_failed_scan(session, scan)
    logger.info("scan failed id=%s policy=%s error=PARSE_ERROR sha256=%s", scan.id, meta.policy.policy_key, meta.sha256)
    raise AppError(ErrorCode.PARSE_ERROR, failure.message, extra={"scan_id": scan.id})
