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


# ----------------------------------------------------------------------------- release hygiene (PI-6, D118)

def _make_dry_run(target: str, *args: str, **env: str) -> str:
    import os
    import subprocess

    clean = {k: v for k, v in os.environ.items()
             if not k.startswith(("DASH_", "DASHBOARD_", "API_HOST", "API_PORT"))}
    out = subprocess.run(["make", "-n", target, *args], cwd=REPO_ROOT, env={**clean, **env},
                         capture_output=True, text=True, check=True)
    return out.stdout.strip().splitlines()[-1]


def test_env_example_leaves_max_upload_bytes_commented_out():
    lines = (REPO_ROOT / ".env.example").read_text().splitlines()
    assert not any(line.startswith("MAX_UPLOAD_BYTES=") for line in lines)
    assert "# MAX_UPLOAD_BYTES=1048576" in lines  # still documented, opt-in only


def test_makefile_defaults_stay_on_localhost():
    assert "--server.address 127.0.0.1 --server.port 8501" in _make_dry_run("dashboard")
    assert "--host 127.0.0.1 --port 8000" in _make_dry_run("api")


def test_makefile_accepts_the_env_example_dashboard_names_as_aliases():
    assert "--server.port 8599" in _make_dry_run("dashboard", DASHBOARD_PORT="8599")
    assert "--server.port 8598" in _make_dry_run("dashboard", "DASHBOARD_PORT=8598")


def test_explicit_dash_variables_win_over_the_aliases():
    line = _make_dry_run("dashboard", "DASH_PORT=8597", DASHBOARD_PORT="8599")
    assert "--server.port 8597" in line


def test_readme_documents_configuration_and_the_current_decision_log():
    import re

    readme = (REPO_ROOT / "README.md").read_text()
    assert "DASHBOARD_HOST" in readme and "max_upload_bytes_source" in readme
    decisions = re.findall(r"^\| D(\d+) \|", (REPO_ROOT / "docs" / "ARCHITECTURE.md").read_text(), re.M)
    assert f"(D1–D{max(map(int, decisions))})" in readme


def test_make_run_starts_both_servers_on_localhost():
    import os
    import subprocess

    out = subprocess.run(["make", "-n", "run"], cwd=REPO_ROOT, capture_output=True, text=True, check=True,
                         env={k: v for k, v in os.environ.items() if not k.startswith(("DASH", "API_"))}).stdout
    assert "uvicorn app.main:app --host 127.0.0.1 --port 8000" in out
    assert "streamlit run dashboard/app.py --server.address 127.0.0.1 --server.port 8501" in out
