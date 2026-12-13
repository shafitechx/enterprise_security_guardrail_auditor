"""FastAPI application factory. Run locally with `make api` (binds 127.0.0.1 by default)."""
from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.api.routes import controls, health, policies, scans, settings as settings_routes
from app.core.config import Settings, get_settings
from app.core.database import init_db, make_engine, make_session_factory
from app.core.errors import register_error_handlers
from app.core.logging import configure_logging
from app.core.upload_limit import UploadLimitMiddleware
from app.seed.run import seed_database
from app.version import APP_VERSION


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.log_level)
    engine = make_engine(settings.database_url)
    session_factory = make_session_factory(engine)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        init_db(engine)  # create_all (no Alembic in P0)
        with session_factory() as session:
            seed_database(session)  # idempotent: inserts missing controls/policies/settings only
        yield
        engine.dispose()

    app = FastAPI(
        title="GuardRail — Enterprise Security Guardrail Auditor",
        version=APP_VERSION,
        description="Local-only static auditor for one Terraform .tf file. No authentication: bind to 127.0.0.1.",
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.engine = engine
    app.state.session_factory = session_factory
    register_error_handlers(app)
    app.add_middleware(UploadLimitMiddleware)  # POST /api/scans only (D4, R-U2)
    app.include_router(health.router)
    app.include_router(controls.router)
    app.include_router(policies.router)
    app.include_router(scans.router)
    app.include_router(settings_routes.router)
    return app


app = create_app()
