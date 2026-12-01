# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The host's content hash of a tool call, stored beside the gateway's own.

* `hook_decisions.content_hash` holds `tool_call.content_hash` as the host's
  context stated it: `sha256:` and 64 lower-case hex characters, or NULL.
  The revision and the model spell one CHECK; the model refuses the same
  values before they reach the database.
* The decisions list of a run answers it beside `args_hash`.

The Postgres-gated class applies the runtime-hooks revision and this one to
a database holding only the tables they refer to, probes the CHECK with
values it must accept or refuse, then downgrades this revision and applies
it again.
"""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path

import pytest

from app.database.models import hook_decision as model
from app.database.models.hook_decision import HookDecision

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "pde_01_runtime_hooks_holds"
HASH = "sha256:" + "0" * 64


def _module(revision: str):
    (path,) = VERSIONS.glob(f"*_{revision}.py")
    spec = importlib.util.spec_from_file_location(revision, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestRevisionAndModel:
    def test_the_check_is_the_models(self):
        assert _module(REVISION).CK_CONTENT_HASH == model.CK_CONTENT_HASH
        checks = {
            c.name: str(c.sqltext)
            for c in HookDecision.__table__.constraints
            if c.__class__.__name__ == "CheckConstraint"
        }
        assert checks["ck_hook_decisions_content_hash"] == model.CK_CONTENT_HASH

    def test_the_column(self):
        column = HookDecision.__table__.c.content_hash
        assert column.nullable is True
        assert column.type.length == len(HASH) == 71
        assert column.comment

    def test_its_downgrade_drops_what_it_added(self):
        text = (next(VERSIONS.glob(f"*_{REVISION}.py"))).read_text()
        down = text[text.index("def downgrade") :]
        assert 'drop_constraint("ck_hook_decisions_content_hash"' in down
        assert 'drop_column("hook_decisions", "content_hash")' in down

    def test_the_model_takes_a_host_hash_or_none(self):
        assert HookDecision(content_hash=None).content_hash is None
        assert HookDecision(content_hash=HASH).content_hash == HASH
        assert HookDecision(content_hash="sha256:" + "a1" * 32).to_dict()["content_hash"] == "sha256:" + "a1" * 32

    @pytest.mark.parametrize(
        "bad",
        [
            "0" * 64,  # the gateway's own spelling is not the host's
            "sha256:" + "0" * 63,
            "sha256:" + "0" * 65,
            "sha256:" + "A" * 64,
            "SHA256:" + "0" * 64,
            "sha512:" + "0" * 64,
            "sha256:" + "g" * 64,
            " sha256:" + "0" * 64,
            "sha256:" + "0" * 64 + "\n",
            "",
            64,
        ],
    )
    def test_the_model_refuses_anything_else(self, bad):
        with pytest.raises(ValueError):
            HookDecision(content_hash=bad)

    def test_the_decisions_list_answers_it(self):
        pytest.importorskip("brutor_enterprise", reason="the decisions list is an Enterprise feature")
        from brutor_enterprise.runtime_hooks.endpoints.runtime_hooks import _decision_row

        row = HookDecision(
            id="d1", point="pre_tool_call", session_id="s", sequence=1, request_hash="0" * 64,
            verdict={"verdict": {"decision": "allow"}}, args_hash="1" * 64, content_hash=HASH,
        )
        out = _decision_row(row)
        assert (out.args_hash, out.content_hash) == ("1" * 64, HASH)


@pytest.fixture(scope="module")
def engine():
    from alembic.migration import MigrationContext
    from alembic.operations import Operations
    from sqlalchemy import create_engine, text

    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("hook_content_hash"):
        engine = create_engine(url, future=True)
        hooks, holds = _module("a015_runtime_hooks"), _module(REVISION)

        def run(step):
            with engine.begin() as c:
                ctx = MigrationContext.configure(c)
                with Operations.context(ctx):
                    step()

        with engine.begin() as c:
            c.execute(text("CREATE TABLE tenants (id VARCHAR(255) PRIMARY KEY)"))
            c.execute(text("CREATE TABLE resource_groups (id VARCHAR(255) PRIMARY KEY)"))
            # The tables the runtime-hooks revision alters, with the checks it replaces.
            c.execute(text("CREATE TABLE agent_grants (action_type VARCHAR(16))"))
            c.execute(text(
                "CREATE TABLE argument_policies (surface VARCHAR(32), "
                "CONSTRAINT ck_argument_policies_surface CHECK (surface IS NOT NULL))"
            ))
            c.execute(text("INSERT INTO tenants (id) VALUES ('t1')"))
        run(hooks.upgrade)
        run(holds.upgrade)
        run(holds.downgrade)
        with engine.connect() as c:
            engine.after_downgrade = {
                r[0]
                for r in c.execute(
                    text("SELECT column_name FROM information_schema.columns WHERE table_name = 'hook_decisions'")
                )
            }
        run(holds.upgrade)
        yield engine
        engine.dispose()


@pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)",
)
class TestOnPostgres:
    _ROW = (
        "INSERT INTO hook_decisions (id, tenant_id, principal_ref, session_id, sequence, request_hash, point, "
        "verdict, args_hash, content_hash) VALUES ('d1', 't1', 'agent:a', 's', 1, :rh, 'pre_tool_call', "
        "'{}'::jsonb, :rh, :content_hash)"
    )

    def _refused(self, engine, content_hash) -> bool:
        from sqlalchemy import text
        from sqlalchemy.exc import DataError, IntegrityError

        with engine.connect() as c:
            tx = c.begin()
            try:
                c.execute(text(self._ROW), {"rh": "0" * 64, "content_hash": content_hash})
            # The CHECK, or the column's length (a value longer than a hash).
            except (IntegrityError, DataError):
                tx.rollback()
                return True
            tx.rollback()
            return False

    def test_the_downgrade_removed_the_column(self, engine):
        assert "content_hash" not in engine.after_downgrade
        assert "args_hash" in engine.after_downgrade

    @pytest.mark.parametrize(
        "value,refused",
        [
            (None, False),
            (HASH, False),
            ("sha256:" + "f" * 64, False),
            ("0" * 64, True),
            ("sha256:" + "0" * 63, True),
            ("sha256:" + "A" * 64, True),
            ("SHA256:" + "0" * 64, True),
            ("sha256:" + "0" * 64 + "\n", True),
            ("", True),
        ],
    )
    def test_the_check(self, engine, value, refused):
        assert self._refused(engine, value) is refused
