# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The ACS policy attachments of an AI System in the schema.

* `acs_policy_attachments`: customer ACS manifests per AI System, in
  evaluation order. A name and a position are unique per AI System; the
  position constraint is deferred, so a reorder moves every row in one
  transaction.
* `mode` is `enforce` or `evaluate_only`, `scope` is `all` (the default),
  `hooks` or `gateway`; the specification version is one the engine
  accepts; the hash is SHA-256 hex; the JSON members have their shapes.
* `annotator_bindings` (default `{}`) carries a GIN index, so the
  attachments that bind a guardrail config are found without a scan.
* It is an Enterprise-only table: both edition guards list it, and a reset
  deletes its rows.

The Postgres-gated class applies the revision's own `upgrade()` to a
database holding only the tenants and AI Systems it refers to, probes each
rule with rows it must accept or refuse, then downgrades it and applies it
again.
"""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path

import pytest

from app.database.models import acs_policy_attachment as model
from app.database.models.acs_policy_attachment import (
    ACS_MODES,
    ACS_SCOPES,
    ACS_SPEC_VERSIONS,
    AcsPolicyAttachment,
)

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "pde_03_acs_attachments"
PREVIOUS = "pde_02_hook_coverage"
HASH = "a" * 64


def _revision_path() -> Path:
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    return path


def _revision():
    spec = importlib.util.spec_from_file_location(REVISION, _revision_path())
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestRevision:
    def test_it_follows_the_hook_coverage(self):
        module = _revision()
        assert (module.revision, module.down_revision) == (REVISION, PREVIOUS)
        assert len(module.revision) <= 32  # alembic_version.version_num

    def test_another_revision_of_the_same_parent_is_joined_with_it(self):
        """A sibling of the same parent (another branch's revision) leaves two
        heads unless one later revision names both as its parents."""
        children = [
            p.name
            for p in VERSIONS.glob("*.py")
            if f'down_revision: Union[str, None] = "{PREVIOUS}"' in p.read_text()
        ]
        assert _revision_path().name in children
        siblings = [
            n.split("_", 2)[2].removesuffix(".py") for n in children if n != _revision_path().name
        ]
        for sibling in siblings:
            joins = [
                p.name
                for p in VERSIONS.glob("*.py")
                if f'"{REVISION}"' in p.read_text() and f'"{sibling}"' in p.read_text()
                and p.name not in children
            ]
            assert len(joins) == 1, (sibling, joins)

    def test_it_migrates_no_data(self):
        text = _revision_path().read_text()
        for verb in ("op.execute", "op.bulk_insert", "INSERT INTO", "UPDATE ", "DELETE FROM"):
            assert verb not in text, verb

    def test_its_checks_are_the_models(self):
        module = _revision()
        names = ("CK_MODE", "CK_SCOPE", "CK_SPEC", "CK_SHA", "CK_JSON", "CK_COUNTS", "CK_ACKNOWLEDGEMENT")
        for name in names:
            assert getattr(module, name) == getattr(model, name), name
        table = AcsPolicyAttachment.__table__
        checks = {c.name: str(c.sqltext) for c in table.constraints if c.__class__.__name__ == "CheckConstraint"}
        assert checks == {
            "ck_acs_policy_attachments_mode": module.CK_MODE,
            "ck_acs_policy_attachments_scope": module.CK_SCOPE,
            "ck_acs_policy_attachments_spec": module.CK_SPEC,
            "ck_acs_policy_attachments_sha": module.CK_SHA,
            "ck_acs_policy_attachments_json": module.CK_JSON,
            "ck_acs_policy_attachments_counts": module.CK_COUNTS,
            "ck_acs_policy_attachments_acknowledgement": module.CK_ACKNOWLEDGEMENT,
        }

    def test_the_closed_lists(self):
        assert ACS_MODES == ("enforce", "evaluate_only")
        assert ACS_SCOPES == ("all", "hooks", "gateway")
        assert ACS_SPEC_VERSIONS == ("0.4.0-alpha.1", "0.5.0-alpha.1")

    def test_its_downgrade_drops_what_it_created(self):
        text = _revision_path().read_text()
        down = text[text.index("def downgrade") :]
        table = down.index('drop_table("acs_policy_attachments")')
        assert down.index('drop_index("ix_acs_policy_attachments_group"') < table
        assert down.index('drop_index("ix_acs_policy_attachments_bindings"') < table

    def test_the_model_columns_and_keys(self):
        table = AcsPolicyAttachment.__table__
        assert {c.name for c in table.columns} == {
            "id", "tenant_id", "group_id", "name", "position", "mode", "scope", "enabled", "spec_version",
            "engine_version", "manifest", "rego_bundles", "cedar_documents", "manifest_sha256", "bound_points",
            "annotator_bindings", "gateway_acknowledgement", "version", "created_by", "updated_by", "created_at", "updated_at",
        }
        fks = {fk.parent.name: (fk.target_fullname, fk.ondelete) for fk in table.foreign_keys}
        assert fks == {
            "tenant_id": ("tenants.id", "CASCADE"),
            "group_id": ("resource_groups.id", "CASCADE"),
        }
        uniques = {
            (c.name, tuple(col.name for col in c.columns), bool(c.deferrable))
            for c in table.constraints
            if c.__class__.__name__ == "UniqueConstraint"
        }
        assert uniques == {
            ("uq_acs_policy_attachments_name", ("tenant_id", "group_id", "name"), False),
            # Postgres defers it; SQLite has no deferrable unique constraint.
            ("uq_acs_policy_attachments_position", ("tenant_id", "group_id", "position"), True),
            ("uq_acs_policy_attachments_position", ("tenant_id", "group_id", "position"), False),
        }
        indexes = {i.name: [c.name for c in i.columns] for i in table.indexes}
        assert indexes == {
            "ix_acs_policy_attachments_bindings": ["annotator_bindings"],
            "ix_acs_policy_attachments_group": ["tenant_id", "group_id", "enabled", "position"],
        }
        nullable = {c.name for c in table.columns if c.nullable}
        assert nullable == {"rego_bundles", "cedar_documents", "gateway_acknowledgement", "created_by", "updated_by"}

    def test_a_null_document_is_sql_null(self):
        """None is stored as NULL, not as the JSON value null (the CHECKs
        accept NULL or an object)."""
        table = AcsPolicyAttachment.__table__
        for name in ("rego_bundles", "cedar_documents", "gateway_acknowledgement"):
            assert table.c[name].type.none_as_null is True, name

    def test_the_defaults(self):
        table = AcsPolicyAttachment.__table__
        assert table.c.mode.server_default.arg == "enforce"
        assert table.c.scope.server_default.arg == "all"
        assert str(table.c.annotator_bindings.server_default.arg) == "'{}'"
        assert str(table.c.version.server_default.arg) == "1"
        assert str(table.c.enabled.server_default.arg) == "true"

    def test_every_column_has_its_comment(self):
        text = _revision_path().read_text()
        for column in AcsPolicyAttachment.__table__.columns:
            if column.name in ("created_at", "updated_at", "created_by", "updated_by"):
                continue
            assert column.comment, column.name
            assert column.comment in text, column.name

    @pytest.mark.parametrize(
        "field,value",
        [
            ("name", ""),
            ("name", "x" * 129),
            ("name", "é" * 65),  # 130 bytes
            ("name", "line\nbreak"),
            ("name", "tab\there"),
            ("name", "bell\x07"),
            ("name", "c1\x85"),
            ("mode", "observe"),
            ("scope", "everywhere"),
            ("scope", None),
            ("spec_version", "0.3.0"),
            ("manifest_sha256", "A" * 64),
            ("manifest_sha256", "a" * 63),
            ("position", -1),
            ("position", True),
            ("manifest", []),
            ("rego_bundles", []),
            ("cedar_documents", "x"),
            ("bound_points", ["pre_tool_call", "pre_tool_call"]),
            ("bound_points", ["on_tool"]),
            ("bound_points", {}),
            ("annotator_bindings", []),
            ("gateway_acknowledgement", ["mcp:crm/export"]),
            ("annotator_bindings", {"pii": {}}),
            ("annotator_bindings", {"pii": {"guardrail_config_id": "g", "input": "everything"}}),
            ("annotator_bindings", {"pii": {"guardrail_config_id": "g", "detectors": "pii"}}),
            ("annotator_bindings", {"pii": {"guardrail_config_id": "g", "endpoint": "https://x"}}),
        ],
    )
    def test_the_model_refuses(self, field, value):
        with pytest.raises(ValueError):
            AcsPolicyAttachment(**{field: value})

    def test_the_model_accepts_a_row(self):
        row = AcsPolicyAttachment(
            name="lending-compliance", position=0, mode="evaluate_only", scope="hooks",
            spec_version="0.5.0-alpha.1", manifest_sha256=HASH, manifest={"policies": {}},
            bound_points=["pre_tool_call", "output"],
            annotator_bindings={"pii": {"guardrail_config_id": "g1", "detectors": ["pii"], "input": "snapshot_text"}},
        )
        d = row.to_dict()
        assert d["scope"] == "hooks" and d["annotator_bindings"]["pii"]["input"] == "snapshot_text"
        assert "cedar_documents" in d and "created_by" in d

    def test_it_is_an_enterprise_only_table_of_runtime_hooks(self):
        from app.composition.edition import ENTERPRISE_ONLY_TABLES, RUNTIME_HOOKS

        assert ENTERPRISE_ONLY_TABLES[RUNTIME_HOOKS][-1] == "acs_policy_attachments"
        gateway = Path(__file__).resolve().parents[2] / "core-gateway" / "src" / "services" / "edition_guard.rs"
        if gateway.exists():
            text = gateway.read_text()
            assert '("acs_policy_attachments", "runtime_hooks")' in text
            assert text.index('("hook_run_coverage"') < text.index('("acs_policy_attachments"')

    def test_it_is_registered(self):
        import app.database.models as models

        assert models.AcsPolicyAttachment is AcsPolicyAttachment
        assert "AcsPolicyAttachment" in models.__all__


@pytest.fixture(scope="module")
def engine():
    from alembic.migration import MigrationContext
    from alembic.operations import Operations
    from sqlalchemy import create_engine, inspect, text

    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("pde_p14ctl_acs"):
        engine = create_engine(url, future=True)
        module = _revision()

        def run(step):
            with engine.begin() as c:
                ctx = MigrationContext.configure(c)
                with Operations.context(ctx):
                    step()

        with engine.begin() as c:
            c.execute(text("CREATE TABLE tenants (id VARCHAR(255) PRIMARY KEY)"))
            c.execute(text("CREATE TABLE resource_groups (id VARCHAR(255) PRIMARY KEY)"))
            c.execute(text("INSERT INTO tenants (id) VALUES ('t1'), ('t2')"))
            c.execute(text("INSERT INTO resource_groups (id) VALUES ('sys-1'), ('sys-2')"))
        run(module.upgrade)
        run(module.downgrade)
        engine.after_downgrade = set(inspect(engine).get_table_names())
        run(module.upgrade)
        yield engine
        engine.dispose()


_COLUMNS = (
    "id, tenant_id, group_id, name, position, spec_version, engine_version, manifest, rego_bundles, "
    "cedar_documents, manifest_sha256, bound_points"
)


def _params(**over):
    params = {
        "id": "att-1", "tenant": "t1", "group": "sys-1", "name": "lending", "position": 0,
        "spec": "0.5.0-alpha.1", "engine": "0.4.0-beta.2", "manifest": '{"policies": {}}',
        "rego": None, "cedar": None, "sha": HASH, "points": '["pre_tool_call"]',
    }
    params.update(over)
    return params


_INSERT = (
    f"INSERT INTO acs_policy_attachments ({_COLUMNS}) VALUES (:id, :tenant, :group, :name, :position, :spec, "
    ":engine, CAST(:manifest AS jsonb), CAST(:rego AS jsonb), CAST(:cedar AS jsonb), :sha, CAST(:points AS jsonb))"
)


@pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)",
)
class TestOnPostgres:
    def _refused(self, engine, extra_sql: str = "", **over) -> bool:
        from sqlalchemy import text
        from sqlalchemy.exc import IntegrityError

        with engine.connect() as c:
            tx = c.begin()
            try:
                c.execute(text(_INSERT), _params(**over))
                if extra_sql:
                    c.execute(text(extra_sql))
                c.execute(text("SET CONSTRAINTS ALL IMMEDIATE"))
            except IntegrityError:
                tx.rollback()
                return True
            tx.rollback()
            return False

    def test_the_downgrade_removed_the_table(self, engine):
        assert "acs_policy_attachments" not in engine.after_downgrade

    @pytest.mark.parametrize(
        "over,refused",
        [
            ({}, False),
            ({"spec": "0.4.0-alpha.1"}, False),
            ({"rego": '{"letters": {"modules": {"letters.rego": "package x"}}}'}, False),
            ({"cedar": '{"letters": {"entities": [], "schema": {}}}'}, False),
            ({"points": "[]"}, False),
            ({"spec": "0.3.0"}, True),
            ({"sha": "A" * 64}, True),
            ({"sha": "a" * 63}, True),
            ({"manifest": "[]"}, True),
            ({"rego": "[]"}, True),
            ({"cedar": '"x"'}, True),
            ({"points": "{}"}, True),
            ({"position": -1}, True),
            ({"tenant": "nobody"}, True),
            ({"group": "nobody"}, True),
            ({"name": None}, True),
        ],
    )
    def test_the_rules(self, engine, over, refused):
        assert self._refused(engine, **over) is refused

    @pytest.mark.parametrize(
        "sql,refused",
        [
            ("UPDATE acs_policy_attachments SET mode = 'evaluate_only'", False),
            ("UPDATE acs_policy_attachments SET mode = 'observe'", True),
            ("UPDATE acs_policy_attachments SET scope = 'hooks'", False),
            ("UPDATE acs_policy_attachments SET scope = 'gateway'", False),
            ("UPDATE acs_policy_attachments SET scope = 'model'", True),
            ("UPDATE acs_policy_attachments SET version = 0", True),
            ("UPDATE acs_policy_attachments SET annotator_bindings = '[]'::jsonb", True),
            ("UPDATE acs_policy_attachments SET annotator_bindings = NULL", True),
            ("UPDATE acs_policy_attachments SET gateway_acknowledgement = '{\"refused_tools\": []}'::jsonb", False),
            ("UPDATE acs_policy_attachments SET gateway_acknowledgement = '[]'::jsonb", True),
        ],
    )
    def test_the_column_rules(self, engine, sql, refused):
        assert self._refused(engine, extra_sql=sql) is refused

    def test_the_defaults(self, engine):
        from sqlalchemy import text

        with engine.connect() as c:
            tx = c.begin()
            c.execute(text(_INSERT), _params())
            row = c.execute(text(
                "SELECT mode, scope, enabled, version, annotator_bindings FROM acs_policy_attachments"
            )).one()
            tx.rollback()
        assert tuple(row) == ("enforce", "all", True, 1, {})

    def test_a_name_and_a_position_are_unique_per_ai_system(self, engine):
        from sqlalchemy import text
        from sqlalchemy.exc import IntegrityError

        with engine.connect() as c:
            tx = c.begin()
            c.execute(text(_INSERT), _params())
            # Another AI System, another tenant: names and positions of their own.
            c.execute(text(_INSERT), _params(id="b", group="sys-2"))
            c.execute(text(_INSERT), _params(id="c", tenant="t2"))
            with pytest.raises(IntegrityError):
                with c.begin_nested():
                    c.execute(text(_INSERT), _params(id="d", position=1))
            with pytest.raises(IntegrityError):
                with c.begin_nested():
                    c.execute(text(_INSERT), _params(id="e", name="other"))
                    c.execute(text("SET CONSTRAINTS ALL IMMEDIATE"))
            tx.rollback()

    def test_a_reorder_swaps_positions_in_one_transaction(self, engine):
        from sqlalchemy import text

        with engine.connect() as c:
            tx = c.begin()
            c.execute(text(_INSERT), _params())
            c.execute(text(_INSERT), _params(id="b", name="second", position=1))
            c.execute(text("UPDATE acs_policy_attachments SET position = 1 WHERE id = 'att-1'"))
            c.execute(text("UPDATE acs_policy_attachments SET position = 0 WHERE id = 'b'"))
            c.execute(text("SET CONSTRAINTS ALL IMMEDIATE"))
            got = c.execute(text("SELECT id FROM acs_policy_attachments ORDER BY position")).scalars().all()
            tx.rollback()
        assert got == ["b", "att-1"]

    def test_an_ai_system_and_a_tenant_take_their_rows_with_them(self, engine):
        from sqlalchemy import text

        with engine.connect() as c:
            tx = c.begin()
            c.execute(text(_INSERT), _params(id="x", tenant="t2"))
            c.execute(text(_INSERT), _params(id="y", group="sys-2"))
            c.execute(text("DELETE FROM tenants WHERE id = 't2'"))
            c.execute(text("DELETE FROM resource_groups WHERE id = 'sys-2'"))
            assert c.execute(text("SELECT count(*) FROM acs_policy_attachments")).scalar() == 0
            tx.rollback()

    def test_the_bindings_index_finds_a_guardrail_configs_attachments(self, engine):
        from sqlalchemy import inspect, text

        indexes = {i["name"]: i for i in inspect(engine).get_indexes("acs_policy_attachments")}
        assert indexes["ix_acs_policy_attachments_group"]["column_names"] == [
            "tenant_id", "group_id", "enabled", "position",
        ]
        with engine.connect() as c:
            tx = c.begin()
            definition = c.execute(text(
                "SELECT indexdef FROM pg_indexes WHERE indexname = 'ix_acs_policy_attachments_bindings'"
            )).scalar()
            assert "USING gin (annotator_bindings jsonb_path_ops)" in definition
            c.execute(text(_INSERT), _params())
            c.execute(text(
                "UPDATE acs_policy_attachments SET annotator_bindings = CAST(:b AS jsonb)"
            ), {"b": json.dumps({"pii": {"guardrail_config_id": "g1", "input": "target"}})})
            c.execute(text("SET LOCAL enable_seqscan = off"))
            probe = "SELECT id FROM acs_policy_attachments WHERE annotator_bindings @> CAST(:q AS jsonb)"
            q = json.dumps({"pii": {"guardrail_config_id": "g1"}})
            plan = "\n".join(c.execute(text("EXPLAIN " + probe), {"q": q}).scalars().all())
            found = c.execute(text(probe), {"q": q}).scalars().all()
            tx.rollback()
        assert "ix_acs_policy_attachments_bindings" in plan
        assert found == ["att-1"]
