"""Configuration via environment (pydantic-settings)."""
from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from app.core.config import DEFAULT_MAX_UPLOAD_BYTES, MAX_UPLOAD_BYTES_CEILING, Settings

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_defaults_bind_localhost_and_use_sqlite(monkeypatch):
    for var in ("DATABASE_URL", "MAX_UPLOAD_BYTES", "API_HOST", "API_BASE_URL"):
        monkeypatch.delenv(var, raising=False)
    s = Settings(_env_file=None)
    assert s.api_host == "127.0.0.1"
    assert s.api_base_url == "http://127.0.0.1:8000"
    assert s.database_url == "sqlite:///./guardrail.db"
    assert s.max_upload_bytes is None  # not set → stored setting (seeded 1 MiB) applies
    assert DEFAULT_MAX_UPLOAD_BYTES == 1_048_576  # D17


def test_environment_overrides(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "sqlite:///./other.db")
    monkeypatch.setenv("MAX_UPLOAD_BYTES", "2048")
    monkeypatch.setenv("API_BASE_URL", "http://127.0.0.1:9000")
    s = Settings(_env_file=None)
    assert s.database_url == "sqlite:///./other.db"
    assert s.max_upload_bytes == 2048
    assert s.api_base_url == "http://127.0.0.1:9000"


@pytest.mark.parametrize("bad", ["0", "-1", str(MAX_UPLOAD_BYTES_CEILING + 1), "abc"])
def test_max_upload_bytes_env_is_validated(monkeypatch, bad):
    monkeypatch.setenv("MAX_UPLOAD_BYTES", bad)
    with pytest.raises(ValidationError):
        Settings(_env_file=None)


def test_env_example_documents_required_variables():
    text = (REPO_ROOT / ".env.example").read_text()
    for key in ("API_BASE_URL=", "DATABASE_URL=", "MAX_UPLOAD_BYTES="):
        assert key in text
    assert "API_HOST=127.0.0.1" in text and "DASHBOARD_HOST=127.0.0.1" in text


def test_gitignore_excludes_local_data():
    lines = set((REPO_ROOT / ".gitignore").read_text().split())
    for pattern in (".env", "*.db", "uploads/", "__pycache__/", ".pytest_cache/", ".venv/"):
        assert pattern in lines


def test_makefile_targets_bind_localhost():
    text = (REPO_ROOT / "Makefile").read_text()
    for target in ("install:", "api:", "dashboard:", "test:"):
        assert target in text
    assert "API_HOST    ?= 127.0.0.1" in text and "DASH_HOST   ?= 127.0.0.1" in text
    assert "--server.headless true" in text  # D33: no interactive first-run prompt


def test_requirements_are_exactly_pinned():
    reqs = [l.strip() for l in (REPO_ROOT / "requirements.txt").read_text().splitlines()
            if l.strip() and not l.startswith("#")]
    assert reqs, "requirements.txt is empty"
    for r in reqs:
        assert "==" in r, f"not exactly pinned: {r}"
    names = {r.split("==")[0].lower() for r in reqs}
    assert {"python-hcl2", "python-multipart", "fastapi", "sqlalchemy", "pydantic", "streamlit", "pytest"} <= names
