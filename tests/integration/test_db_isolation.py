"""L13: the test suite never reads or writes the application's database file."""
from __future__ import annotations

from tests.conftest import APP_DB_FILE, db_fingerprint


def test_L13_full_app_lifecycle_uses_temp_db_and_leaves_app_db_unchanged(settings, test_db_url):
    """L13: run a complete app startup/shutdown + request; the app DB file is untouched."""
    from fastapi.testclient import TestClient

    from app.main import create_app

    before = db_fingerprint()
    assert settings.database_url == test_db_url
    assert str(APP_DB_FILE) not in settings.database_url
    with TestClient(create_app(settings)) as c:
        assert c.get("/health").status_code == 200
    assert db_fingerprint() == before


def test_L13_module_level_app_points_at_a_temporary_database():
    """L13: importing app.main (module-level app) during tests must not target ./guardrail.db."""
    import app.main as main

    url = main.app.state.settings.database_url
    assert "guardrail-tests-" in url
    assert url != "sqlite:///./guardrail.db"
