"""Database bootstrap: create_all at startup, check_same_thread=False, foreign keys enforced."""
from __future__ import annotations

import threading
from pathlib import Path

from sqlalchemy import Column, ForeignKey, Integer, MetaData, Table, inspect, text
from sqlalchemy.exc import IntegrityError

from app.core.database import Base, get_db, init_db, make_engine, make_session_factory


def test_startup_runs_create_all_in_the_configured_database(client, test_db_url):
    path = Path(test_db_url.removeprefix("sqlite:///"))
    assert path.exists(), "lifespan startup should create the SQLite file"


def test_init_db_creates_registered_tables(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'x.db'}")
    md_table = Table("phase1_probe", Base.metadata, Column("id", Integer, primary_key=True))
    try:
        init_db(engine)
        assert "phase1_probe" in inspect(engine).get_table_names()
    finally:
        Base.metadata.remove(md_table)
        engine.dispose()


def test_sqlite_connection_usable_from_another_thread(tmp_path):
    """check_same_thread=False: a connection created in one thread may be used in a worker thread."""
    engine = make_engine(f"sqlite:///{tmp_path / 't.db'}")
    conn = engine.raw_connection()
    errors: list[BaseException] = []

    def worker():
        try:
            cur = conn.cursor()
            cur.execute("SELECT 1")
            cur.fetchall()
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    t = threading.Thread(target=worker)
    t.start()
    t.join()
    conn.close()
    engine.dispose()
    assert errors == []


def test_foreign_keys_pragma_enabled_and_enforced(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'fk.db'}")
    md = MetaData()
    parent = Table("parent", md, Column("id", Integer, primary_key=True))
    Table("child", md, Column("id", Integer, primary_key=True), Column("pid", Integer, ForeignKey(parent.c.id)))
    md.create_all(engine)
    with engine.connect() as conn:
        assert conn.execute(text("PRAGMA foreign_keys")).scalar() == 1
    try:
        with engine.begin() as conn:
            conn.execute(text("INSERT INTO child (id, pid) VALUES (1, 999)"))
        raise AssertionError("FK violation was not enforced")
    except IntegrityError:
        pass
    finally:
        engine.dispose()


def test_get_db_dependency_uses_the_apps_own_session_factory(app, test_db_url):
    class _Req:
        pass

    req = _Req()
    req.app = app
    gen = get_db(req)  # type: ignore[arg-type]
    session = next(gen)
    try:
        assert str(session.get_bind().url) == test_db_url
    finally:
        gen.close()


def test_session_factory_does_not_expire_on_commit(tmp_path):
    factory = make_session_factory(make_engine(f"sqlite:///{tmp_path / 's.db'}"))
    assert factory.kw["expire_on_commit"] is False
