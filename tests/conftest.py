"""Shared fixtures. Every test uses its own temporary SQLite database (REQUIREMENTS §16.2 test isolation).

The application's default database file (./guardrail.db relative to the repo root) is fingerprinted at
session start and verified unchanged at session end (L13).
"""
from __future__ import annotations

import hashlib
import os
import tempfile
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
APP_DB_FILE = REPO_ROOT / "guardrail.db"

# Point any module-level app (app.main:app) at a throwaway DB *before* app modules are imported.
_SESSION_TMP = tempfile.mkdtemp(prefix="guardrail-tests-")
os.environ["DATABASE_URL"] = f"sqlite:///{_SESSION_TMP}/module_level.db"
os.environ.pop("MAX_UPLOAD_BYTES", None)


def db_fingerprint(path: Path = APP_DB_FILE) -> tuple[bool, str | None]:
    if not path.exists():
        return (False, None)
    return (True, hashlib.sha256(path.read_bytes()).hexdigest())


def pytest_sessionstart(session: pytest.Session) -> None:
    session.config._guardrail_app_db_before = db_fingerprint()  # type: ignore[attr-defined]


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    before = getattr(session.config, "_guardrail_app_db_before", None)
    after = db_fingerprint()
    if before is not None and before != after:
        print(f"\nL13 VIOLATION: application database {APP_DB_FILE} changed during the test run")
        session.exitstatus = 1


@pytest.fixture
def test_db_url(tmp_path: Path) -> str:
    return f"sqlite:///{tmp_path / 'test.db'}"


@pytest.fixture
def settings(test_db_url: str):
    from app.core.config import Settings

    return Settings(_env_file=None, DATABASE_URL=test_db_url)


@pytest.fixture
def app(settings):
    from app.main import create_app

    return create_app(settings)


@pytest.fixture
def client(app):
    from fastapi.testclient import TestClient

    with TestClient(app, raise_server_exceptions=False) as c:
        yield c
