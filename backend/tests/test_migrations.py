import shutil

import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import inspect, text

from unisec import config, db
from unisec.db import init_db, session


@pytest.fixture
def engine():
    return db._engine(config.database_url())


@pytest.fixture
def old_release(engine, monkeypatch, tmp_path):
    """A database with data, as release 0.1.0 left it."""
    only_first = tmp_path / "first"
    shutil.copytree(db.MIGRATIONS, only_first, ignore=shutil.ignore_patterns("__pycache__", "000[2-9]*", "00[1-9]?_*"))
    with monkeypatch.context() as m:
        m.setattr(db, "MIGRATIONS", only_first)
        init_db()
    with engine.begin() as con:
        con.execute(text("DROP TABLE alembic_version"))
    with engine.begin() as con:  # plain SQL: the classes describe the newest tables
        con.execute(text("INSERT INTO users (username, password_hash, role, created_at) VALUES ('ana', 'h', 'admin', '2026-01-01')"))
        con.execute(text("INSERT INTO assets (name, kind, target, authorized, authorized_by, authorization_note, authorized_at, created_at)"
                         " VALUES ('a', 'web', 't', TRUE, 'x', 'n', '2026-01-01', '2026-01-01')"))
    return engine


def names():
    with session() as s:
        return list(s.scalars(text("SELECT username FROM users"))), list(s.scalars(text("SELECT name FROM assets")))


def test_new_database_has_exactly_the_tables_of_the_code(engine):
    init_db()
    init_db()
    with engine.connect() as con:
        assert compare_metadata(MigrationContext.configure(con), db.Base.metadata) == []
        assert db._version(con) == db.HEAD


def test_update_keeps_the_data(old_release):
    assert not inspect(old_release).has_table("threats")
    init_db()
    assert names() == (["ana"], ["a"])
    with old_release.connect() as con:
        assert compare_metadata(MigrationContext.configure(con), db.Base.metadata) == []


def test_failed_update_changes_nothing(old_release, monkeypatch, tmp_path):
    broken = tmp_path / "broken"
    shutil.copytree(db.MIGRATIONS, broken, ignore=shutil.ignore_patterns("__pycache__"))
    with (broken / "versions" / "0002_threats.py").open("a") as f:
        f.write("    op.execute('DELETE FROM users')\n    raise RuntimeError('power cut')\n")
    with monkeypatch.context() as m:
        m.setattr(db, "MIGRATIONS", broken)
        with pytest.raises(RuntimeError, match="power cut"):
            init_db()
    assert names() == (["ana"], ["a"])
    assert not {"threats", "alembic_version"} & set(inspect(old_release).get_table_names())
    init_db()  # and it works once the cause is gone
    assert names() == (["ana"], ["a"])


def test_database_of_a_newer_version_is_refused(engine):
    init_db()
    with engine.begin() as con:
        con.execute(text("UPDATE alembic_version SET version_num = '9999'"))
    with pytest.raises(db.NewerDatabase):
        init_db()
