"""SQLAlchemy ORM models (REQUIREMENTS §13.2). Importing this package registers every table on Base.metadata."""
from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    CheckConstraint,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Table,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
STATUSES = ("ACTIVE", "INACTIVE", "ARCHIVED")
OUTCOMES = ("PASS", "FAIL", "INCONCLUSIVE", "NOT_APPLICABLE")
SCAN_STATUSES = ("COMPLETED", "FAILED")


def utcnow() -> datetime:
    return datetime.now(UTC)


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN ({', '.join(repr(v) for v in values)})"


policy_controls = Table(
    "policy_controls",
    Base.metadata,
    Column("policy_id", ForeignKey("policies.id"), primary_key=True),
    Column("control_id", ForeignKey("security_controls.id"), primary_key=True),
)


class SecurityControl(Base):
    __tablename__ = "security_controls"
    __table_args__ = (
        CheckConstraint("risk_weight > 0", name="ck_control_weight_positive"),
        CheckConstraint(_in("severity", SEVERITIES), name="ck_control_severity"),
        CheckConstraint(_in("status", STATUSES), name="ck_control_status"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    control_key: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    resource_types: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    evaluator_type: Mapped[str] = mapped_column(String(64), nullable=False)
    parameters_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    risk_weight: Mapped[float] = mapped_column(Float, nullable=False)
    remediation: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="ACTIVE")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)


class Policy(Base):
    __tablename__ = "policies"
    __table_args__ = (CheckConstraint(_in("status", STATUSES), name="ck_policy_status"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    policy_key: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="ACTIVE")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)

    controls: Mapped[list[SecurityControl]] = relationship(
        secondary=policy_controls, order_by=SecurityControl.id, lazy="selectin")


class Scan(Base):
    __tablename__ = "scans"
    __table_args__ = (CheckConstraint(_in("status", SCAN_STATUSES), name="ck_scan_status"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    policy_id: Mapped[int] = mapped_column(ForeignKey("policies.id"), nullable=False)
    filename: Mapped[str] = mapped_column(String(128), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    byte_size: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    error_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    risk_score: Mapped[float | None] = mapped_column(Float, nullable=True)  # NULL = N/A
    summary_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    snapshot_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)

    results: Mapped[list[ControlResult]] = relationship(
        back_populates="scan", order_by="ControlResult.id", lazy="selectin")


class ControlResult(Base):
    __tablename__ = "control_results"
    __table_args__ = (CheckConstraint(_in("outcome", OUTCOMES), name="ck_result_outcome"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), nullable=False, index=True)
    control_key: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_address: Mapped[str] = mapped_column(String(512), nullable=False)
    outcome: Mapped[str] = mapped_column(String(16), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    weight_used: Mapped[float] = mapped_column(Float, nullable=False)
    evidence_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    explanation: Mapped[str] = mapped_column(Text, nullable=False, default="")
    source_location: Mapped[str | None] = mapped_column(String(64), nullable=True)
    evaluated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)

    scan: Mapped[Scan] = relationship(back_populates="results")
    finding: Mapped[Finding | None] = relationship(back_populates="control_result", uselist=False, lazy="selectin")


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (CheckConstraint("status = 'OPEN'", name="ck_finding_status_open"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    # UNIQUE enforces AT MOST one Finding per ControlResult. "At least one per FAIL" and "none for non-FAIL"
    # are enforced by services.scan_persistence.assert_finding_invariant before commit.
    control_result_id: Mapped[int] = mapped_column(
        ForeignKey("control_results.id"), nullable=False, unique=True)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    weight_used: Mapped[float] = mapped_column(Float, nullable=False)
    remediation: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="OPEN")

    control_result: Mapped[ControlResult] = relationship(back_populates="finding")


class SystemSetting(Base):
    __tablename__ = "system_settings"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[Any] = mapped_column(JSON, nullable=False)


__all__ = [
    "OUTCOMES", "SCAN_STATUSES", "SEVERITIES", "STATUSES",
    "ControlResult", "Finding", "Policy", "Scan", "SecurityControl", "SystemSetting", "policy_controls", "utcnow",
]
