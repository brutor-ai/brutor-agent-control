# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A tenant's own hold limit, in the schema.

* `tenants.acs_response_hold_tenant_bytes` (BIGINT): nullable (NULL is the
  installation's default), CHECKed from 16 MiB to 256 MiB, the bounds the
  route refuses outside of.
* `to_dict` reads it back.

The Postgres-gated class applies the revision's own `upgrade()` to a
database holding only a `tenants` table, probes each bound with the values
it must accept or refuse, then downgrades it and applies it again.
"""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path

import pytest

from app.constants import response_hold
from app.database.models.tenant import Tenant

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "pde_06_tenant_hold_limits"
PREVIOUS = "pde_05_guardrail_revisions"
COLUMNS = (response_hold.TENANT_BYTES_COLUMN,)


def _revision_path() -> Path:
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    return path


def _revision():
    spec = importlib.util.spec_from_file_location(REVISION, _revision_path())
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestRevision:
    def test_it_follows_the_acs_attachments(self):
        module = _revision()
        assert (module.revision, module.down_revision) == (REVISION, PREVIOUS)
        assert len(module.revision) <= 32  # alembic_version.version_num

    def test_no_other_revision_follows_the_same_parent(self):
        children = [
            p.name
            for p in VERSIONS.glob("*.py")
            if f'down_revision: Union[str, None] = "{PREVIOUS}"' in p.read_text()
        ]
        assert children == [_revision_path().name]

    def test_it_migrates_no_data(self):
        text = _revision_path().read_text()
        for verb in ("op.execute", "op.bulk_insert", "INSERT INTO", "UPDATE ", "DELETE FROM"):
            assert verb not in text, verb

    def test_its_checks_are_the_models(self):
        """The revision writes its bounds out; they are the application's."""
        module = _revision()
        assert module.BYTES_CHECK == response_hold.BYTES_CHECK
        from sqlalchemy import CheckConstraint

        checks = {
            c.name: str(c.sqltext) for c in Tenant.__table__.constraints if isinstance(c, CheckConstraint)
        }
        assert checks["ck_tenants_acs_response_hold_tenant_bytes"] == response_hold.BYTES_CHECK

    def test_its_downgrade_drops_what_it_created(self):
        text = _revision_path().read_text()
        down = text[text.index("def downgrade"):]
        for name in COLUMNS:
            assert f'op.drop_column("tenants", "{name}")' in down
            assert f'"ck_tenants_{name}"' in down


class TestModel:
    def test_the_columns_are_nullable_with_their_types_and_comments(self):
        cols = Tenant.__table__.columns
        assert type(cols["acs_response_hold_tenant_bytes"].type).__name__ == "BigInteger"
        for name in COLUMNS:
            assert cols[name].nullable
            assert cols[name].server_default is None and cols[name].default is None
            assert "installation's default" in cols[name].comment

    def test_the_bounds(self):
        """From one whole held stream at its default bound (16 MiB) to the
        default memory budget of a gateway process (256 MiB)."""
        assert (response_hold.TENANT_BYTES_MIN, response_hold.TENANT_BYTES_MAX) == (16777216, 268435456)
        assert response_hold.OUT_OF_BOUNDS == "acs_hold_tenant_bytes_out_of_bounds"

    def test_to_dict_reads_both_back(self):
        t = Tenant(id="t", name="tenant-one", display_name="T", primary_contact_email="t@example.com")
        d = t.to_dict()
        assert d["acs_response_hold_tenant_bytes"] is None
        t.acs_response_hold_tenant_bytes = 33554432
        assert t.to_dict()["acs_response_hold_tenant_bytes"] == 33554432


@pytest.fixture(scope="module")
def engine():
    from alembic.migration import MigrationContext
    from alembic.operations import Operations
    from sqlalchemy import create_engine, inspect, text

    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("pde_p14tl_ctl"):
        engine = create_engine(url, future=True)
        module = _revision()

        def run(step):
            with engine.begin() as c:
                ctx = MigrationContext.configure(c)
                with Operations.context(ctx):
                    step()

        with engine.begin() as c:
            c.execute(text("CREATE TABLE tenants (id VARCHAR(255) PRIMARY KEY)"))
            c.execute(text("INSERT INTO tenants (id) VALUES ('t1')"))
        run(module.upgrade)
        run(module.downgrade)
        engine.after_downgrade = {c["name"] for c in inspect(engine).get_columns("tenants")}
        run(module.upgrade)
        yield engine
        engine.dispose()


@pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)",
)
class TestOnPostgres:
    def _refused(self, engine, column: str, value) -> bool:
        from sqlalchemy import text
        from sqlalchemy.exc import IntegrityError

        with engine.connect() as c:
            tx = c.begin()
            try:
                c.execute(text(f"UPDATE tenants SET {column} = :v WHERE id = 't1'"), {"v": value})
            except IntegrityError:
                tx.rollback()
                return True
            tx.rollback()
            return False

    def test_the_downgrade_removed_the_columns(self, engine):
        assert not set(COLUMNS) & engine.after_downgrade

    def test_an_existing_tenant_states_nothing(self, engine):
        from sqlalchemy import text

        with engine.connect() as c:
            row = c.execute(text(f"SELECT {', '.join(COLUMNS)} FROM tenants WHERE id = 't1'")).one()
        assert tuple(row) == (None,)

    @pytest.mark.parametrize("value,refused", [
        (None, False), (16777216, False), (67108864, False), (268435456, False),
        (16777215, True), (268435457, True), (0, True), (-1, True), (1099511627776, True),
    ])
    def test_the_bounds(self, engine, value, refused):
        assert self._refused(engine, response_hold.TENANT_BYTES_COLUMN, value) is refused
