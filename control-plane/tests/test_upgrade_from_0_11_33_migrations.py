# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The revisions after 0.11.33 on the data an installation of 0.11.33 holds.

An installation of 0.11.33 is upgraded with its data (`./docker-start.sh
--upgrade-from`). Each revision after its head (`rcv1_received_partner_card`)
that adds a rule its rows may break first brings the rows within it
(`app/database/upgrade_backfill.py`):

* `aud1`: the audit rows written before the channel was recorded are
  `unrecorded`;
* `lcs1`: an AI System without a lifecycle stage is `proposed`;
* `cfg1`, `cfg2`, `cfg3`, `cfg4`, `cfg5`: a name two rows shared where the
  new rule makes it unique is made unique (`-2`, ...), the first by id
  keeping it;
* `cfg3`: each fact extractor is named from the action it reads;
* `pc1`: the prompt-cache bindings are kept.

The test builds a database at 0.11.33's head, writes rows of each kind, and
upgrades it to head: every revision runs, and the rows are as described.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from app.database.upgrade_backfill import _free_name

FROM = "rcv1_received_partner_card"
ROOT = Path(__file__).resolve().parents[1]


def _head() -> str:
    """The chain's one head: the upgrade runs every revision there is, not the
    ones there were when this test was written."""
    from alembic.config import Config
    from alembic.script import ScriptDirectory

    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(ROOT / "alembic"))
    (head,) = ScriptDirectory.from_config(config).get_heads()
    return head

pg = pytest.mark.skipif(os.environ.get("BRUTOR_PG_TESTS") != "1", reason="needs Postgres; set BRUTOR_PG_TESTS=1")


def test_a_free_name_takes_the_first_suffix_not_taken_and_fits():
    assert _free_name("ops", {"ops"}, 255) == "ops-2"
    assert _free_name("ops", {"ops", "ops-2"}, 255) == "ops-3"
    assert _free_name("a" * 10, {"a" * 10}, 10) == "a" * 8 + "-2"


def _filler(c, table: str, given: dict) -> dict:
    """`given`, and a value for every other NOT NULL column without a default
    (a row as an earlier release could write it)."""
    from sqlalchemy import text

    row = dict(given)
    for name, data_type, udt, nullable, default in c.execute(text(
        "SELECT column_name, data_type, udt_name, is_nullable, column_default FROM information_schema.columns "
        "WHERE table_name = :t AND table_schema = 'public'"), {"t": table}):
        if name in row or nullable == "YES" or default is not None:
            continue
        if name == "tenant_id":
            row[name] = "t1"
            continue
        if data_type == "USER-DEFINED":
            row[name] = c.execute(text(
                "SELECT e.enumlabel FROM pg_enum e JOIN pg_type t ON t.oid = e.enumtypid "
                "WHERE t.typname = :u ORDER BY e.enumsortorder LIMIT 1"), {"u": udt}).scalar()
        elif data_type in ("integer", "bigint", "smallint", "numeric", "double precision", "real"):
            row[name] = 1
        elif data_type == "boolean":
            row[name] = False
        elif data_type in ("json", "jsonb"):
            row[name] = "{}"
        elif data_type.startswith("timestamp"):
            row[name] = "2026-11-01T00:00:00Z"
        elif data_type == "ARRAY":
            row[name] = "{}"
        else:
            row[name] = f"{table[:8]}-{name}"[:32]
    return row


def _insert(c, table: str, **given) -> None:
    from sqlalchemy import text

    row = _filler(c, table, given)
    columns = ", ".join(f'"{k}"' for k in row)
    values = ", ".join(f":{k}" for k in row)
    c.execute(text(f"INSERT INTO {table} ({columns}) VALUES ({values})"), row)


@pytest.fixture(scope="module")
def upgraded():
    from sqlalchemy import create_engine, text

    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("upgrade_0_11_33"):
        env = {**os.environ, "DATABASE_URL": url}

        def alembic(*args):
            proc = subprocess.run([sys.executable, "-m", "alembic", *args], cwd=ROOT, env=env,
                                  capture_output=True, text=True, timeout=900)
            assert proc.returncode == 0, proc.stderr[-4000:]
            return proc

        alembic("upgrade", FROM)
        engine = create_engine(url, future=True)
        with engine.begin() as c:
            _insert(c, "tenants", id="t1", name="t1", display_name="T1", primary_contact_email="a@t1.example",
                    is_active=True, is_default=False, is_trial=False, suspended=False, features="{}", settings="{}")
            for table in ("tenant_admin_audit_logs", "system_admin_audit_logs"):
                extra = {"tenant_id": "t1"} if table.startswith("tenant") else {}
                _insert(c, table, id=f"before-{table}", action="probe", success=True,
                        timestamp="2026-11-01T00:00:00Z", **extra)
            # Two parents, each with a child named alike; an AI System without a stage.
            for gid, parent, name, gtype in (("g-a", None, "Parent A", "AI_SYSTEM"), ("g-b", None, "Parent B", None),
                                             ("g-c1", "g-a", "Team", None), ("g-c2", "g-b", "Team", None)):
                given = {"id": gid, "tenant_id": "t1", "name": name, "parent_group_id": parent,
                         "lifecycle_stage": None}
                if gtype:
                    given["group_type"] = gtype
                _insert(c, "resource_groups", **given)
            _insert(c, "run_fact_extractors", id="rfx-1", tenant_id="t1", group_id="g-a",
                    action="mcp:mcp-01/Get Customer", phase="response", facts='[{"name": "customer", "path": "id", "type": "string"}]')
            _insert(c, "run_fact_extractors", id="rfx-2", tenant_id="t1", group_id="g-a",
                    action="mcp:mcp-02/get customer", phase="response", facts='[{"name": "customer", "path": "id", "type": "string"}]')
            _insert(c, "llm_providers", id="prov-1")
            for model_id in ("m-1", "m-2"):
                _insert(c, "llm_model", id=model_id, tenant_id="t1", name="gpt", provider_id="prov-1",
                        model_name="gpt", mode="chat")
            for server_id in ("mcp-1", "mcp-2"):
                _insert(c, "mcp_servers", id=server_id, tenant_id="t1", name="tools")
            for vs_id in ("vs-1", "vs-2"):
                _insert(c, "virtual_servers", id=vs_id, tenant_id="t1", name="bundle")
            for sp_id in ("sp-1", "sp-2"):
                _insert(c, "semantic_policies", id=sp_id, tenant_id="t1", name="pii")
            for policy_id in ("pcp-1", "pcp-2"):
                _insert(c, "prompt_cache_policies", id=policy_id, tenant_id="t1", name=policy_id)
            # Two defaults of one group (the earlier key allowed it), and one override.
            for group_id, policy_id, model_id in (("g-a", "pcp-1", None), ("g-a", "pcp-2", None),
                                                  ("g-b", "pcp-2", "m-1")):
                _insert(c, "resource_group_prompt_cache_policies", resource_group_id=group_id,
                        prompt_cache_policy_id=policy_id, model_id=model_id)
        result = alembic("upgrade", "head")
        yield engine, result.stderr
        engine.dispose()


@pg
class TestAnInstallationOf0_11_33IsUpgradedWithItsData:
    def test_every_revision_ran(self, upgraded):
        from sqlalchemy import text

        engine, _ = upgraded
        with engine.connect() as c:
            assert c.execute(text("SELECT version_num FROM alembic_version")).scalar() == _head()

    @pytest.mark.parametrize("table", ("tenant_admin_audit_logs", "system_admin_audit_logs"))
    def test_audit_rows_written_before_are_unrecorded(self, upgraded, table):
        from sqlalchemy import text

        engine, _ = upgraded
        with engine.connect() as c:
            assert c.execute(text(f"SELECT channel FROM {table} WHERE id = :i"),
                             {"i": f"before-{table}"}).scalar() == "unrecorded"

    def test_an_ai_system_without_a_stage_is_proposed(self, upgraded):
        from sqlalchemy import text

        engine, _ = upgraded
        with engine.connect() as c:
            assert c.execute(text("SELECT lifecycle_stage FROM resource_groups WHERE id = 'g-a'")).scalar() == "proposed"

    def test_names_two_rows_shared_are_unique_the_first_keeping_its_own(self, upgraded):
        from sqlalchemy import text

        engine, _ = upgraded
        with engine.connect() as c:
            def names(table, ids):
                return [c.execute(text(f"SELECT name FROM {table} WHERE id = :i"), {"i": i}).scalar() for i in ids]

            assert names("resource_groups", ["g-c1", "g-c2"]) == ["Team", "Team-2"]
            assert names("llm_model", ["m-1", "m-2"]) == ["gpt", "gpt-2"]
            assert names("mcp_servers", ["mcp-1", "mcp-2"]) == ["tools", "tools-2"]
            assert names("virtual_servers", ["vs-1", "vs-2"]) == ["bundle", "bundle-2"]
            assert names("semantic_policies", ["sp-1", "sp-2"]) == ["pii", "pii-2"]

    def test_each_fact_extractor_is_named_from_its_action(self, upgraded):
        from sqlalchemy import text

        engine, _ = upgraded
        with engine.connect() as c:
            rows = dict(c.execute(text("SELECT id, name FROM run_fact_extractors")).all())
        assert rows == {"rfx-1": "mcp-mcp-01-get-customer", "rfx-2": "mcp-mcp-02-get-customer"}

    def test_each_change_is_logged_by_id(self, upgraded):
        _, log = upgraded
        assert "resource_groups g-c2: name 'Team' was another row's too; renamed 'Team-2'" in log
        assert "run_fact_extractors: 2 extractors named from the action each reads" in log

    def test_the_prompt_cache_bindings_are_kept_one_default_per_group(self, upgraded):
        from sqlalchemy import text

        engine, log = upgraded
        with engine.connect() as c:
            rows = sorted(tuple(r) for r in c.execute(text(
                "SELECT resource_group_id, prompt_cache_policy_id, model_id FROM resource_group_prompt_cache_policies")))
        assert rows == [("g-a", "pcp-1", None), ("g-b", "pcp-2", "m-1")]
        assert "2 of 3 bindings kept" in log
