"""SQLAlchemy engine/session bootstrap for SQLite. Tables are created with create_all at startup (no Alembic in P0)."""
from __future__ import annotations

from collections.abc import Iterator

from fastapi import Request
from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker


class Base(DeclarativeBase):
    pass


def make_engine(database_url: str) -> Engine:
    connect_args = {}
    if database_url.startswith("sqlite"):
        # FastAPI serves sync endpoints from a worker thread pool (REQUIREMENTS §13.2).
        connect_args["check_same_thread"] = False
    engine = create_engine(database_url, connect_args=connect_args)
    if database_url.startswith("sqlite"):
        @event.listens_for(engine, "connect")
        def _sqlite_pragmas(dbapi_conn, _record):  # noqa: ANN001
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            cur.close()
    return engine


def make_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def init_db(engine: Engine) -> None:
    """Create all tables registered on Base.metadata. Model modules are imported first so they register."""
    import app.models  # noqa: F401  — registers ORM models (populated in Phase 3)

    Base.metadata.create_all(engine)


def get_db(request: Request) -> Iterator[Session]:
    """FastAPI dependency: one session per request from the app's own session factory (app.state).

    Each app instance (create_app) owns its engine, so tests that build an app with a temporary
    DATABASE_URL never touch the application's database file. Tests may also override this dependency.
    """
    session = request.app.state.session_factory()
    try:
        yield session
    finally:
        session.close()
