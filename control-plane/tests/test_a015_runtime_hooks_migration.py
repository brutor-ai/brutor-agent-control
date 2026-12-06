# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Runtime hooks in the schema.

* `ai_system_runtime_hooks`: one row per AI System, with its runtime hook
  mode (`off` by default, `observe`, `enforce`, `required`), the host tools
  it declares (a JSON array) and its coverage policy (a JSON object).
* `hook_decisions`: one decision per step of a host's session, unique on the
  tenant, the principal, the session and the step's sequence number; the
  sequence is not negative, the point is one of the eight hook points, and
  the two hashes are SHA-256 hex.
* The shared vocabulary: `agent_grants.action_type` and
  `argument_policies.surface` are CHECKed, and each admits the value the
  runtime hooks feature writes beside the Community ones.

`tests/test_alembic_head_is_the_models_schema.py` proves the revision and the
models build the same schema; the Postgres-gated class applies the revision
to a fresh database, downgrades it one step, applies it again, and probes
each rule with rows it must accept or refuse.
"""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path

import pytest

from app.database.models.ai_system_runtime_hooks import RUNTIME_HOOK_MODES, AISystemRuntimeHooks
from app.database.models.hook_decision import RUNTIME_HOOK_POINTS, HookDecision

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "a015_runtime_hooks"
PREVIOUS = "a014_run_continuity"
HASH = "0" * 64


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
        assert len(module.revision) <= 32  # alembic_version.version_num

    def test_the_chain_stays_single_headed_through_it(self):
        from alembic.config import Config
        from alembic.script import ScriptDirectory

        config = Config(str(VERSIONS.parents[1] / "alembic.ini"))
        config.set_main_option("script_location", str(VERSIONS.parent))
        script = ScriptDirectory.from_config(config)
        (head,) = script.get_heads()
        assert REVISION in {r.revision for r in script.iterate_revisions(head, "base")}

    def test_it_migrates_no_data(self):
        text = _revision_path().read_text()
        for verb in ("op.execute", "op.bulk_insert", "INSERT INTO", "UPDATE ", "DELETE FROM"):
            assert verb not in text, verb

    def test_its_checks_are_the_models(self):
        """The revision spells its CHECKs; the models build theirs from the
        edition map. Both are the same text."""
        from app.database.models.agent_identity import AgentGrant
        from app.database.models.argument_policy import ArgumentPolicy

        module = _revision()

        def check(model, name):
            (found,) = [c for c in model.__table__.constraints if c.name == name]
            return str(found.sqltext)

        assert check(AgentGrant, "ck_agent_grants_action_type") == module._ACTION_TYPE_CHECK
        assert check(ArgumentPolicy, "ck_argument_policies_surface") == module._SURFACE_CHECK
        assert module._POINTS == ",".join(f"'{p}'" for p in RUNTIME_HOOK_POINTS)

    def test_its_downgrade_reverses_the_upgrade_in_reverse_order(self):
        up, down = _revision_path().read_text().split("def downgrade", 1)
        steps = ["ai_system_runtime_hooks", "hook_decisions", "ix_hook_decisions_run", "ck_agent_grants_action_type"]
        for name in steps + ["ck_argument_policies_surface"]:
            assert f'"{name}"' in up, name
            assert f'"{name}"' in down, name

        def order(body: str) -> list[str]:
            return sorted(steps, key=lambda name: body.index(f'"{name}"'))

        assert order(down) == list(reversed(order(up)))


class TestModels:
    def test_the_runtime_hook_settings(self):
        table = AISystemRuntimeHooks.__table__
        assert table.c.id.type.length == 64
        assert table.c.mode.server_default.arg == "off"
        for name in ("id", "tenant_id", "group_id", "mode", "created_at", "updated_at"):
            assert table.c[name].nullable is False, name
        for name in ("declared_host_tools", "coverage_policy", "created_by", "updated_by"):
            assert table.c[name].nullable is True, name
        fks = {fk.parent.name: (fk.target_fullname, fk.ondelete) for fk in table.foreign_keys}
        assert fks == {"tenant_id": ("tenants.id", "CASCADE"), "group_id": ("resource_groups.id", "CASCADE")}
        names = {c.name for c in table.constraints}
        assert {
            "uq_ai_system_runtime_hooks_group",
            "ck_ai_system_runtime_hooks_mode",
            "ck_ai_system_runtime_hooks_tools",
            "ck_ai_system_runtime_hooks_coverage",
        } <= names

    def test_the_mode_and_the_json_shapes_are_validated(self):
        for mode in RUNTIME_HOOK_MODES:
            assert AISystemRuntimeHooks(mode=mode).mode == mode
        for bad in ("Off", "audit", "", None):
            with pytest.raises(ValueError):
                AISystemRuntimeHooks(mode=bad)
        assert AISystemRuntimeHooks(declared_host_tools=[{"name": "shell"}]).declared_host_tools == [{"name": "shell"}]
        with pytest.raises(ValueError):
            AISystemRuntimeHooks(declared_host_tools={"name": "shell"})
        with pytest.raises(ValueError):
            AISystemRuntimeHooks(coverage_policy=["all"])

    def test_the_decision_record(self):
        table = HookDecision.__table__
        assert table.c.principal_ref.type.length == 512
        for name in ("root_task_id", "args_hash", "proxy_log_id"):
            assert table.c[name].nullable is True, name
        assert not table.c.proxy_log_id.foreign_keys
        (unique,) = [c for c in table.constraints if c.name == "uq_hook_decisions_key"]
        assert [c.name for c in unique.columns] == ["tenant_id", "principal_ref", "session_id", "sequence"]
        (index,) = [i for i in table.indexes if i.name == "ix_hook_decisions_run"]
        assert [c.name for c in index.columns] == ["tenant_id", "root_task_id", "created_at"]

    def test_the_decision_is_validated(self):
        assert len(RUNTIME_HOOK_POINTS) == 8
        for point in RUNTIME_HOOK_POINTS:
            assert HookDecision(point=point).point == point
        for bad in ("pre_tool", "PRE_TOOL_CALL", None):
            with pytest.raises(ValueError):
                HookDecision(point=bad)
        for bad in (-1, True, "1", None):
            with pytest.raises(ValueError):
                HookDecision(sequence=bad)
        assert HookDecision(sequence=0).sequence == 0
        for bad in ("A" * 64, "0" * 63, "g" * 64, None):
            with pytest.raises(ValueError):
                HookDecision(request_hash=bad)
        assert HookDecision(args_hash=None).args_hash is None
        with pytest.raises(ValueError):
            HookDecision(args_hash="0" * 65)

    def test_every_new_column_has_its_comment(self):
        for model in (AISystemRuntimeHooks, HookDecision):
            assert model.__table__.comment
            for column in model.__table__.columns:
                if column.name in ("created_at", "updated_at"):
                    continue
                assert column.comment, (model.__tablename__, column.name)


@pytest.fixture(scope="module")
def engine():
    import subprocess
    import sys

    from sqlalchemy import create_engine, inspect, text

    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("runtime_hooks"):
        env = {**os.environ, "DATABASE_URL": url}
        root = Path(__file__).resolve().parents[1]

        def alembic(*args):
            proc = subprocess.run(
                [sys.executable, "-m", "alembic", *args],
                cwd=root, env=env, capture_output=True, text=True, timeout=600,
            )
            assert proc.returncode == 0, proc.stderr[-4000:]

        alembic("upgrade", "head")
        alembic("downgrade", PREVIOUS)
        engine = create_engine(url, future=True)
        down = inspect(engine)
        tables = set(down.get_table_names())
        checks = {
            table: {c["name"]: c["sqltext"] for c in down.get_check_constraints(table)}
            for table in ("agent_grants", "argument_policies")
        }
        engine.dispose()
        alembic("upgrade", "head")
        engine = create_engine(url, future=True)
        engine.after_downgrade = (tables, checks)
        with engine.begin() as c:
            c.execute(text(
                "INSERT INTO tenants (id, name, display_name, primary_contact_email, is_active, "
                "is_default, is_trial, suspended, features, settings) VALUES ('t1','t1','T1',"
                "'a@t1.example',true,false,false,false,'{}','{}')"
            ))
            c.execute(text(
                "INSERT INTO resource_groups (id, tenant_id, name, hierarchy_level, "
                "inherit_from_parent, is_active, is_system, group_type, lifecycle_stage) "
                "VALUES ('rg-1','t1','one',0,true,true,false,'AI_SYSTEM','proposed')"
            ))
            c.execute(text("INSERT INTO agent_identities (id, tenant_id, name) VALUES ('agent-1','t1','a')"))
        yield engine
        engine.dispose()


@pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)",
)
class TestOnPostgres:
    def _refused(self, engine, sql: str, **params) -> bool:
        from sqlalchemy import text
        from sqlalchemy.exc import IntegrityError

        with engine.connect() as c:
            tx = c.begin()
            try:
                c.execute(text(sql), params)
            except IntegrityError:
                tx.rollback()
                return True
            tx.rollback()
            return False

    def test_the_downgrade_removed_the_tables_and_restored_the_checks(self, engine):
        tables, checks = engine.after_downgrade
        assert not tables & {"ai_system_runtime_hooks", "hook_decisions"}
        assert "ck_agent_grants_action_type" not in checks["agent_grants"]
        surface = checks["argument_policies"]["ck_argument_policies_surface"]
        assert "skill_input" in surface and "host_tool_input" not in surface

    _HOOKS = (
        "INSERT INTO ai_system_runtime_hooks (id, tenant_id, group_id, mode, declared_host_tools, coverage_policy) "
        "VALUES ('rh-1','t1',:g,:mode,CAST(:tools AS jsonb),CAST(:coverage AS jsonb))"
    )

    @pytest.mark.parametrize(
        "mode,tools,coverage,refused",
        [
            ("off", None, None, False),
            ("observe", "[]", "{}", False),
            ("enforce", '[{"name": "shell", "destructive": true}]', '{"points": ["pre_tool_call"]}', False),
            ("required", None, None, False),
            ("audit", None, None, True),
            ("Off", None, None, True),
            (None, None, None, True),
            ("off", '{"name": "shell"}', None, True),
            ("off", '"shell"', None, True),
            ("off", None, "[]", True),
            ("off", None, '"all"', True),
        ],
    )
    def test_the_settings_rules(self, engine, mode, tools, coverage, refused):
        assert self._refused(engine, self._HOOKS, g="rg-1", mode=mode, tools=tools, coverage=coverage) is refused

    def test_the_mode_defaults_to_off_and_one_row_per_ai_system(self, engine):
        from sqlalchemy import text
        from sqlalchemy.exc import IntegrityError

        with engine.connect() as c:
            tx = c.begin()
            c.execute(text("INSERT INTO ai_system_runtime_hooks (id, tenant_id, group_id) VALUES ('rh-a','t1','rg-1')"))
            mode = c.execute(text("SELECT mode FROM ai_system_runtime_hooks WHERE id = 'rh-a'")).scalar()
            with pytest.raises(IntegrityError):
                with c.begin_nested():
                    c.execute(text(
                        "INSERT INTO ai_system_runtime_hooks (id, tenant_id, group_id) VALUES ('rh-b','t1','rg-1')"
                    ))
            # The settings go with their AI System.
            c.execute(text("DELETE FROM resource_groups WHERE id = 'rg-1'"))
            left = c.execute(text("SELECT count(*) FROM ai_system_runtime_hooks")).scalar()
            tx.rollback()
        assert (mode, left) == ("off", 0)

    _DECISION = (
        "INSERT INTO hook_decisions (id, tenant_id, principal_ref, session_id, sequence, request_hash, "
        "root_task_id, point, verdict, args_hash) VALUES (:id,'t1','agent:agent-1',:session,:seq,:rh,NULL,"
        ":point,CAST(:verdict AS jsonb),:ah)"
    )

    def _decision(self, **over):
        params = {"id": "hd-1", "session": "s-1", "seq": 0, "rh": HASH, "point": "pre_tool_call",
                  "verdict": json.dumps({"decision": "allow"}), "ah": None}
        params.update(over)
        return params

    @pytest.mark.parametrize(
        "over,refused",
        [
            ({}, False),
            ({"ah": "f" * 64}, False),
            ({"seq": 2 ** 40}, False),
            ({"seq": -1}, True),
            ({"point": "pre_tool"}, True),
            ({"point": None}, True),
            ({"rh": "F" * 64}, True),
            ({"rh": "0" * 63}, True),
            ({"ah": "z" * 64}, True),
            ({"verdict": None}, True),
        ],
    )
    def test_the_decision_rules(self, engine, over, refused):
        assert self._refused(engine, self._DECISION, **self._decision(**over)) is refused

    @pytest.mark.parametrize("point", RUNTIME_HOOK_POINTS)
    def test_every_hook_point_is_admitted(self, engine, point):
        assert not self._refused(engine, self._DECISION, **self._decision(point=point))

    def test_a_step_is_decided_once(self, engine):
        from sqlalchemy import text
        from sqlalchemy.exc import IntegrityError

        with engine.connect() as c:
            tx = c.begin()
            c.execute(text(self._DECISION), self._decision())
            with pytest.raises(IntegrityError):
                with c.begin_nested():
                    c.execute(text(self._DECISION), self._decision(id="hd-2"))
            # Another sequence number, another session: other steps.
            c.execute(text(self._DECISION), self._decision(id="hd-3", seq=1))
            c.execute(text(self._DECISION), self._decision(id="hd-4", session="s-2"))
            tx.rollback()

    @pytest.mark.parametrize(
        "action_type,refused",
        [("llm_call", False), ("mcp_tool", False), ("a2a_call", False), ("skill_exec", False),
         ("host_tool", False), ("host", True), ("Host_tool", True), ("", True)],
    )
    def test_the_grant_action_type_check(self, engine, action_type, refused):
        sql = (
            # The target names a server: an mcp_tool row needs one (ck_agent_grants_mcp_target).
            "INSERT INTO agent_grants (id, tenant_id, agent_id, action_type, target, effect) "
            "VALUES ('grant-x','t1','agent-1',:a,'srv-1/*','allow')"
        )
        assert self._refused(engine, sql, a=action_type) is refused

    @pytest.mark.parametrize(
        "surface,refused",
        [("llm_output_tool_calls", False), ("mcp_input", False), ("skill_input", False),
         ("host_tool_input", False), ("host_input", True), ("chat_input", True)],
    )
    def test_the_argument_policy_surface_check(self, engine, surface, refused):
        sql = (
            "INSERT INTO argument_policies (id, tenant_id, name, surface, target, argument_key, analyzer) "
            # The target names a server: an mcp_input row needs one (ck_argument_policies_mcp_target).
            "VALUES ('ap-x','t1','p',:s,'srv-1/*','*','json')"
        )
        assert self._refused(engine, sql, s=surface) is refused
