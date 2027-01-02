# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The revision that makes every link one tenant's, on a database with rows in
every table: it keeps each row, refuses a database that breaks the rule with a
text that says where and how often, changes nothing then, can be taken back,
and gets on with a release that still serves. That it builds what the models describe is proved by
`test_alembic_head_is_the_models_schema.py`.
"""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
import sqlalchemy as sa

from tests.admin_endpoint_harness import throwaway_pg_database
from tests.test_tenant_links import METADATA, make_tenants
from tests.two_tenant_world import A, B, fill

ROOT = Path(__file__).resolve().parents[1]
REVISION = "lnk1_one_tenant_links"
PREVIOUS = "exp1_whole_exports"

pytestmark = pytest.mark.skipif(os.environ.get("BRUTOR_PG_TESTS") != "1", reason="needs BRUTOR_PG_TESTS=1")

KEYS = """
SELECT conrelid::regclass::text, conname, pg_get_constraintdef(oid) FROM pg_constraint
 WHERE contype IN ('f', 'u') AND connamespace = 'public'::regnamespace
UNION ALL SELECT tgrelid::regclass::text, tgname, pg_get_triggerdef(oid) FROM pg_trigger WHERE NOT tgisinternal
"""


class Database:
    def __init__(self, url: str):
        self.url = url
        self.engine = sa.create_engine(url, future=True)

    def alembic(self, *arguments: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, "-m", "alembic", *arguments], cwd=ROOT, capture_output=True, text=True,
                              env={**os.environ, "DATABASE_URL": self.url}, timeout=600)

    def to(self, direction: str, revision: str) -> None:
        done = self.alembic(direction, revision)
        assert done.returncode == 0, done.stderr[-4000:]

    def rows(self) -> dict:
        with self.engine.connect() as c:
            return {name: c.execute(sa.text(f'SELECT count(*), md5(string_agg(t::text, \'|\' ORDER BY t::text)) FROM "{name}" t')).one()
                    # Tables of a later revision are not there yet.
                    for name in METADATA.tables if sa.inspect(c).has_table(name)}

    def keys(self) -> set:
        with self.engine.connect() as c:
            return {tuple(row) for row in c.execute(sa.text(KEYS))}

    def write(self, *statements: str) -> None:
        with self.engine.begin() as c:
            c.execute(sa.text("SET LOCAL session_replication_role = replica"))
            for statement in statements:
                c.execute(sa.text(statement))


@pytest.fixture()
def database():
    """At the revision before, with one object of every kind for two tenants."""
    from sqlalchemy.orm import Session

    for url in throwaway_pg_database("one_tenant_links"):
        database = Database(url)
        try:
            database.to("upgrade", PREVIOUS)
            with Session(database.engine) as session:
                make_tenants(session)
                fill(session)
                session.commit()
            yield database
        finally:
            database.engine.dispose()


def test_every_row_is_kept_and_the_revision_can_be_taken_back(database):
    rows, keys = database.rows(), database.keys()
    assert sum(count for count, _ in rows.values()) > 400
    database.to("upgrade", REVISION)
    assert database.rows() == rows
    made = database.keys() - keys
    assert len([k for k in made if "FOREIGN KEY (tenant_id, " in k[2] or "FOREIGN KEY (id, " in k[2]]) > 150
    database.to("downgrade", PREVIOUS)
    assert (database.rows(), database.keys()) == (rows, keys)


def test_a_row_that_joins_two_tenants_stops_it_and_nothing_is_changed(database):
    database.write(
        f"UPDATE api_keys SET group_id = '{B.key}' WHERE id = '{A.key}'",
        f"UPDATE usage_logs SET group_id = '{A.key}' WHERE tenant_id = '{B.tenant}'",
        "INSERT INTO usage_logs SELECT (jsonb_populate_record(u, '{\"id\": 77, \"request_id\": \"second\"}')).* "
        f"FROM usage_logs u WHERE tenant_id = '{B.tenant}'",
        f"UPDATE tenants SET default_judge_model_id = '{A.key}' WHERE id = '{B.tenant}'",
        f"UPDATE resource_group_guardrails SET resource_group_id = '{B.key}' WHERE guardrail_config_id = '{A.key}'",
    )
    rows, keys = database.rows(), database.keys()
    refused = database.alembic("upgrade", REVISION)
    assert refused.returncode != 0
    assert (
        "The database holds rows of one tenant that point to a row of another. Nothing was changed. "
        "Look at each before you delete or repair it, then start again: api_keys.group_id: 1 row; "
        "resource_group_guardrails.guardrail_config_id and resource_group_id: 1 row; "
        "tenants.default_judge_model_id: 1 row; usage_logs.group_id: 2 rows") in refused.stderr
    assert (database.rows(), database.keys()) == (rows, keys)
    assert PREVIOUS in database.alembic("current").stdout

    database.write(
        f"UPDATE api_keys SET group_id = '{A.key}' WHERE id = '{A.key}'",
        f"UPDATE usage_logs SET group_id = NULL WHERE tenant_id = '{B.tenant}'",
        f"UPDATE tenants SET default_judge_model_id = NULL WHERE id = '{B.tenant}'",
        f"DELETE FROM resource_group_guardrails WHERE guardrail_config_id = '{A.key}'",
    )
    database.to("upgrade", REVISION)


def test_a_link_to_a_row_that_is_gone_stops_it_too(database):
    """Only a database whose own key was switched off holds one: Postgres says so."""
    database.write(f"UPDATE api_keys SET group_id = 'nobody' WHERE id = '{A.key}'")
    keys = database.keys()
    refused = database.alembic("upgrade", REVISION)
    assert refused.returncode != 0 and "api_keys_group_id_fkey" in refused.stderr
    assert database.keys() == keys


HOLDS = """
SELECT k.relname FROM pg_locks l JOIN pg_class k ON k.oid = l.relation
 WHERE l.mode = 'AccessExclusiveLock' AND l.granted AND k.relkind = 'r' AND k.relnamespace = 'public'::regnamespace
   AND l.pid <> pg_backend_pid() AND l.database = (SELECT oid FROM pg_database WHERE datname = current_database())
"""


def test_a_release_that_still_serves_does_not_stop_it_and_loses_no_request(database):
    """A request that has read the last of the tables reads the first one next: each would wait for the other for ever,
    and Postgres ends one of the two."""
    with database.engine.connect() as request, database.engine.connect() as look:
        request.execute(sa.text("SELECT count(*) FROM usage_logs"))
        upgrade = subprocess.Popen([sys.executable, "-m", "alembic", "upgrade", REVISION], cwd=ROOT, stderr=subprocess.PIPE,
                                   text=True, env={**os.environ, "DATABASE_URL": database.url})
        try:
            until, held = time.monotonic() + 120, None
            while held is None and upgrade.poll() is None and time.monotonic() < until:
                held = look.execute(sa.text(HOLDS)).scalar()
                look.rollback()
                time.sleep(0.01)
            assert held is not None, upgrade.communicate()[1][-2000:]
            request.execute(sa.text(f"SELECT count(*) FROM {held}"))
            request.commit()
            assert upgrade.wait(120) == 0, upgrade.communicate()[1][-2000:]
        finally:
            upgrade.kill()
            upgrade.communicate()


def test_a_session_that_never_ends_is_named_and_nobody_waits_for_long(database):
    spec = importlib.util.spec_from_file_location("lnk1", next((ROOT / "alembic/versions").glob("*_lnk1_*.py")))
    revision = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(revision)
    with database.engine.connect() as backup, database.engine.connect() as other, database.engine.connect() as upgrade:
        backup.execute(sa.text("SET application_name = 'a backup'"))
        backup.execute(sa.text("SELECT count(*) FROM usage_logs"))
        longest, stop = [0.0], threading.Event()

        def requests():
            while not stop.is_set():
                began = time.monotonic()
                other.execute(sa.text("SELECT count(*) FROM agent_cards"))
                other.commit()
                longest[0] = max(longest[0], time.monotonic() - began)

        beside = threading.Thread(target=requests)
        beside.start()
        try:
            with pytest.raises(RuntimeError, match=r"Nothing was changed.*a backup"):
                revision.take_the_tables(upgrade, give_up_after=4)
        finally:
            stop.set()
            beside.join()
        assert longest[0] < 2  # a try is half a second; the rest is a busy machine
        backup.rollback()
        revision.take_the_tables(upgrade, give_up_after=4)
        assert len(upgrade.execute(sa.text(HOLDS.replace("<>", "="))).all()) > 100
        upgrade.rollback()
