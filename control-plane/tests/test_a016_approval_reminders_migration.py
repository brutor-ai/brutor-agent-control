# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Reminders and escalation of a pending approval hold, in the schema.

* `resource_groups.approval_reminder_percent` / `approval_escalation_percent`
  and the tenant's two defaults: a percent of a hold's window, 0 for none,
  NULL for not stated; CHECKed to 0..99, and an escalation stated with a
  reminder comes after it.
* `tool_approval_requests.reminded_at` / `escalated_at`: when each was raised.

`tests/test_alembic_head_is_the_models_schema.py` proves the revision and the
models build the same schema; the Postgres-gated class applies the revision
to a fresh database, takes it back to its predecessor, applies it again, and
probes each CHECK with rows it must accept or refuse.
"""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path

import pytest

from app.database.models.resource_group import ResourceGroup
from app.database.models.tenant import Tenant
from app.database.models.tool_approval_request import ToolApprovalRequest

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "a016_approval_reminders"
PREVIOUS = "a015_runtime_hooks"

GROUP_COLUMNS = ("approval_reminder_percent", "approval_escalation_percent")
TENANT_COLUMNS = ("default_approval_reminder_percent", "default_approval_escalation_percent")
HOLD_COLUMNS = ("reminded_at", "escalated_at")
CHECKS = (
    "ck_resource_groups_approval_reminder", "ck_resource_groups_approval_escalation",
    "ck_resource_groups_approval_escalation_after_reminder",
    "ck_tenants_default_approval_reminder", "ck_tenants_default_approval_escalation",
    "ck_tenants_default_approval_escalation_after_reminder",
)


def _revision_path() -> Path:
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    return path


def _revision():
    spec = importlib.util.spec_from_file_location(REVISION, _revision_path())
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestRevision:
    def test_it_follows_run_continuity(self):
        module = _revision()
        assert (module.revision, module.down_revision) == (REVISION, PREVIOUS)

    def test_it_migrates_no_data(self):
        text = _revision_path().read_text()
        for verb in ("op.execute", "op.bulk_insert", "INSERT INTO", "UPDATE "):
            assert verb not in text, verb

    def test_its_downgrade_reverses_the_upgrade_in_reverse_order(self):
        up, down = _revision_path().read_text().split("def downgrade", 1)
        added = [*GROUP_COLUMNS, *CHECKS[:3], *TENANT_COLUMNS, *CHECKS[3:], *HOLD_COLUMNS]
        for name in added:
            assert f'"{name}"' in up, name
            assert f'"{name}"' in down, name

        def order(body: str) -> list:
            return sorted(added, key=lambda name: body.index(f'"{name}"'))

        assert order(up) == added
        assert order(down) == list(reversed(added))


class TestModel:
    @pytest.mark.parametrize("model, columns", [
        (ResourceGroup, GROUP_COLUMNS), (Tenant, TENANT_COLUMNS), (ToolApprovalRequest, HOLD_COLUMNS),
    ])
    def test_the_columns_are_nullable_and_explained(self, model, columns):
        for name in columns:
            column = model.__table__.c[name]
            assert column.nullable is True and column.comment, name

    def test_the_checks_are_on_the_models(self):
        names = {c.name for c in ResourceGroup.__table__.constraints} | {c.name for c in Tenant.__table__.constraints}
        assert set(CHECKS) <= names

    def test_the_dicts_carry_them(self):
        assert {"approval_reminder_percent", "approval_escalation_percent"} <= set(
            ResourceGroup(id="g", tenant_id="t", name="g").to_dict())
        assert {"reminded_at", "escalated_at"} <= set(ToolApprovalRequest(
            id="r", tenant_id="t", capability_type="tool", capability_name="x", requester_type="api_key",
            requester_group_id="g", status="pending", timeout_seconds=60).to_dict())


@pytest.fixture(scope="module")
def engine():
    import subprocess
    import sys

    from sqlalchemy import create_engine, inspect, text

    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("approval_reminders"):
        env = {**os.environ, "DATABASE_URL": url}
        root = Path(__file__).resolve().parents[1]

        def alembic(*args):
            proc = subprocess.run([sys.executable, "-m", "alembic", *args], cwd=root, env=env,
                                  capture_output=True, text=True, timeout=600)
            assert proc.returncode == 0, proc.stderr[-4000:]

        alembic("upgrade", REVISION)
        engine = create_engine(url, future=True)
        with engine.begin() as c:
            c.execute(text(
                "INSERT INTO tenants (id, name, display_name, primary_contact_email, is_active, "
                "is_default, is_trial, suspended, features, settings) VALUES ('t1','t1','T1',"
                "'a@t1.example',true,false,false,false,'{}','{}')"
            ))
            c.execute(text(
                "INSERT INTO resource_groups (id, tenant_id, name, hierarchy_level, inherit_from_parent, "
                "is_active, is_system, group_type, lifecycle_stage) "
                "VALUES ('rg-1','t1','one',0,true,true,false,'AI_SYSTEM','proposed')"
            ))
        alembic("downgrade", PREVIOUS)
        engine.dispose()
        down = inspect(create_engine(url, future=True))
        left = {
            table: set(names) & {c["name"] for c in down.get_columns(table)}
            for table, names in (("resource_groups", GROUP_COLUMNS), ("tenants", TENANT_COLUMNS),
                                 ("tool_approval_requests", HOLD_COLUMNS))
        }
        down.bind.dispose()
        alembic("upgrade", REVISION)
        engine = create_engine(url, future=True)
        engine.left_after_downgrade = left
        yield engine
        engine.dispose()


@pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)",
)
class TestOnPostgres:
    def _refused(self, engine, sql: str) -> bool:
        from sqlalchemy import text
        from sqlalchemy.exc import IntegrityError

        with engine.connect() as c:
            tx = c.begin()
            try:
                c.execute(text(sql))
            except IntegrityError:
                tx.rollback()
                return True
            tx.rollback()
            return False

    def test_the_downgrade_removed_every_column(self, engine):
        assert engine.left_after_downgrade == {"resource_groups": set(), "tenants": set(),
                                               "tool_approval_requests": set()}

    @pytest.mark.parametrize("reminder, escalation, refused", [
        ("NULL", "NULL", False), ("50", "80", False), ("0", "0", False), ("0", "10", False), ("90", "0", False),
        ("80", "50", True), ("50", "50", True), ("100", "NULL", True), ("-1", "NULL", True), ("NULL", "100", True),
    ])
    @pytest.mark.parametrize("table, prefix, key", [
        ("resource_groups", "", "rg-1"), ("tenants", "default_", "t1"),
    ])
    def test_the_checks(self, engine, table, prefix, key, reminder, escalation, refused):
        sql = (f"UPDATE {table} SET {prefix}approval_reminder_percent = {reminder}, "
               f"{prefix}approval_escalation_percent = {escalation} WHERE id = '{key}'")
        assert self._refused(engine, sql) is refused
