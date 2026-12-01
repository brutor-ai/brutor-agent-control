# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The move from the Community Edition to the Enterprise Edition keeps the
release: an Enterprise Edition starts on a database the Community Edition
has run only when that database was last run by the same version.

* The check is the Enterprise composition's, and it is made before the
  migrations: a refused start changes nothing, not even the schema.
* A database the Enterprise Edition has run (the edition marker) moves
  between versions as usual: the check is for the first Enterprise start.
* An empty database, or one whose first start never finished, is no move.
* It fails closed: a database it cannot read is a refusal.
* A Community composition is never refused by it (its own check is
  `guard.py`).

Every test runs on SQLite; with `BRUTOR_PG_TESTS=1` also on a throwaway
Postgres database.
"""

from __future__ import annotations

from datetime import datetime, timezone
from unittest import mock

import pytest
from sqlalchemy import text

from app.composition.features import MULTI_TENANT
from app.services.edition import move
from app.services.edition.move import EditionMoveRefusal, check_edition_move
from tests.edition_compositions import empty_every_table, pg_enabled, scratch_database

ENTERPRISE = frozenset({MULTI_TENANT})
COMMUNITY = frozenset()

DIALECTS = [
    "sqlite",
    pytest.param(
        "postgresql",
        marks=pytest.mark.skipif(not pg_enabled(), reason="needs Postgres; set BRUTOR_PG_TESTS=1"),
    ),
]


@pytest.fixture(scope="module", params=DIALECTS)
def engine(request, tmp_path_factory):
    with scratch_database(request.param, tmp_path_factory) as scratch:
        yield scratch


@pytest.fixture
def db(engine):
    empty_every_table(engine)
    yield engine
    empty_every_table(engine)


def _ran(engine, version: str) -> None:
    """The database was last run by `version` (any edition)."""
    now = datetime.now(timezone.utc)
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO schema_version (id, schema_version, app_version, schema_created_at, app_started_at) "
                "VALUES (1, :v, :v, :now, :now)"
            ),
            {"v": version, "now": now},
        )


def _enterprise_ran(engine, version: str) -> None:
    now = datetime.now(timezone.utc)
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO edition_marker (id, enterprise_first_started_at, enterprise_last_started_at, "
                "enterprise_first_version, enterprise_last_version) VALUES (1, :now, :now, :v, :v)"
            ),
            {"v": version, "now": now},
        )


def _check(engine, features=ENTERPRISE, version="1.4.0"):
    with engine.connect() as conn:
        return check_edition_move(conn, features, version)


class TestTheMoveAtOneRelease:
    def test_an_empty_database_is_no_move(self, db):
        assert _check(db) is None

    def test_the_same_release_moves(self, db):
        _ran(db, "1.4.0")
        assert _check(db) == move.Move(from_version="1.4.0", to_version="1.4.0")

    def test_another_release_is_refused(self, db):
        _ran(db, "1.3.2")
        with pytest.raises(EditionMoveRefusal) as caught:
            _check(db)
        message = str(caught.value)
        assert "The Enterprise Edition does not start on this database" in message
        assert "last run by the Community Edition 1.3.2" in message
        assert "this is the Enterprise Edition 1.4.0" in message
        assert "Nothing was changed" in message
        # Both ways forward, each at one release.
        assert "Start the Enterprise Edition 1.3.2 on this database" in message
        assert "Upgrade the Community Edition to 1.4.0 first" in message
        assert move.GUIDE in message
        assert caught.value.from_version == "1.3.2" and caught.value.to_version == "1.4.0"

    def test_a_newer_community_database_is_refused_too(self, db):
        _ran(db, "1.5.0")
        with pytest.raises(EditionMoveRefusal):
            _check(db)

    def test_a_database_the_enterprise_edition_has_run_is_no_move(self, db):
        # An Enterprise installation upgraded as usual: a newer Enterprise
        # Edition on a database an older one ran.
        _ran(db, "1.3.2")
        _enterprise_ran(db, "1.3.2")
        assert _check(db) is None

    def test_a_first_start_that_never_finished_is_no_move(self, db):
        # The schema is there but no start recorded its version.
        assert _check(db) is None

    def test_the_community_composition_is_never_refused_by_it(self, db):
        _ran(db, "1.3.2")
        assert _check(db, features=COMMUNITY) is None


class TestItFailsClosed:
    def test_a_missing_marker_table_is_a_refusal(self, db):
        _ran(db, "1.4.0")
        with db.begin() as conn:
            conn.execute(text("ALTER TABLE edition_marker RENAME TO edition_marker_gone"))
        try:
            with pytest.raises(EditionMoveRefusal) as caught:
                _check(db)
            assert "could not be read" in str(caught.value)
            assert "edition_marker_gone" not in str(caught.value)
        finally:
            with db.begin() as conn:
                conn.execute(text("ALTER TABLE edition_marker_gone RENAME TO edition_marker"))

    def test_a_database_error_names_no_statement(self, db):
        _ran(db, "1.4.0")
        with mock.patch.object(move, "_read_versions", side_effect=RuntimeError("SELECT secret FROM x")):
            with pytest.raises(EditionMoveRefusal) as caught:
                _check(db)
        assert "RuntimeError" in str(caught.value)
        assert "SELECT secret" not in str(caught.value)


class TestTheStart:
    """`init_database` makes the check before the migrations. End to end on
    Postgres (a Community install, then Enterprise starts of another and of
    the same release): `enterprise/tests/test_edition_install_pg.py`."""

    def test_the_check_comes_before_the_migrations(self):
        import inspect

        from app import database

        source = inspect.getsource(database.init_database)
        assert source.index("check_edition_move_at_start(") < source.index("_alembic_upgrade_head()")
