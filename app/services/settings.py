"""SystemSetting service (REQUIREMENTS §5, §10, §12). API only in P0 (no Settings screen)."""
from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models import SystemSetting
from app.schemas.api import SettingsUpdate
from app.seed.data import DEFAULT_MAX_UPLOAD_BYTES, DEFAULT_SEVERITY_WEIGHTS, SETTING_MAX_UPLOAD_BYTES, SETTING_SEVERITY_WEIGHTS


def _get(session: Session, key: str, default: Any) -> Any:
    row = session.get(SystemSetting, key)
    return row.value if row is not None else default


def _set(session: Session, key: str, value: Any) -> None:
    row = session.get(SystemSetting, key)
    if row is None:
        session.add(SystemSetting(key=key, value=value))
    else:
        row.value = value


def severity_weights(session: Session) -> dict[str, float]:
    stored = _get(session, SETTING_SEVERITY_WEIGHTS, DEFAULT_SEVERITY_WEIGHTS)
    return {sev: float(stored.get(sev, DEFAULT_SEVERITY_WEIGHTS[sev])) for sev in DEFAULT_SEVERITY_WEIGHTS}


def stored_max_upload_bytes(session: Session) -> int:
    return int(_get(session, SETTING_MAX_UPLOAD_BYTES, DEFAULT_MAX_UPLOAD_BYTES))


def effective_max_upload_bytes(session: Session, app_settings: Settings) -> tuple[int, str]:
    """MAX_UPLOAD_BYTES from the environment takes precedence over the stored setting (§5, D27)."""
    if app_settings.max_upload_bytes is not None:
        return app_settings.max_upload_bytes, "env"
    return stored_max_upload_bytes(session), "db"


def read_settings(session: Session, app_settings: Settings) -> dict[str, Any]:
    effective, source = effective_max_upload_bytes(session, app_settings)
    return {
        "severity_weights": severity_weights(session),
        "max_upload_bytes": stored_max_upload_bytes(session),
        "effective_max_upload_bytes": effective,
        "max_upload_bytes_source": source,
    }


def update_settings(session: Session, app_settings: Settings, update: SettingsUpdate) -> dict[str, Any]:
    if update.severity_weights is not None:
        weights = severity_weights(session)
        for sev, value in update.severity_weights.model_dump(exclude_none=True).items():
            weights[sev] = float(value)
        _set(session, SETTING_SEVERITY_WEIGHTS, weights)
    if update.max_upload_bytes is not None:
        _set(session, SETTING_MAX_UPLOAD_BYTES, int(update.max_upload_bytes))
    session.commit()
    return read_settings(session, app_settings)
