# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The revision `skl1_conformance`: the Agent Skills fields become the
specification's types, every row is checked again, and a row that does not
conform is never left publishable or served.

* `compatibility` and `allowed_tools` become text (a JSON list is joined:
  ", " and " "); `skill_md` and `gateway_config` are added; the format's
  CHECKs and the lock over the new columns are installed.
* A conforming row gets its canonical `skill_md`, by the format's renderer.
* A non-conforming row keeps its content and records why
  (`validation_errors`): a draft stays a draft without `skill_md`; a
  validated one returns to draft; a published or deprecated one is archived
  and disabled. A `metadata` key that was a product setting
  (`approval_required`, ...) makes a row non-conforming: the gateway no
  longer reads it there.

`tests/test_alembic_head_is_the_models_schema.py` proves the revision and
the models build the same schema.
"""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from app.database import skill_version_lock

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "skl1_conformance"


def _revision():
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    spec = importlib.util.spec_from_file_location(REVISION, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_it_follows_the_discovery_event_hash_revision():
    module = _revision()
    assert (module.revision, module.down_revision) == (REVISION, "a028_model_comment_sync")


def test_every_format_check_is_undone_by_the_uninstall():
    for name in (skill_version_lock.CHECK_SKILL_MD_WHEN_SERVABLE, skill_version_lock.CHECK_METADATA,
                 skill_version_lock.CHECK_GATEWAY_CONFIG, "brutor_skill_metadata_valid"):
        assert name in " ".join(skill_version_lock.INSTALL) and name in " ".join(skill_version_lock.UNINSTALL)


def test_the_lock_covers_the_new_content_columns():
    assert "NEW.skill_md IS DISTINCT FROM OLD.skill_md" in skill_version_lock.VERSION_LOCK_FUNCTION
    assert "NEW.gateway_config::jsonb IS DISTINCT FROM" in skill_version_lock.VERSION_LOCK_FUNCTION
    assert "NEW.compatibility IS DISTINCT FROM OLD.compatibility" in skill_version_lock.VERSION_LOCK_FUNCTION
    # The function a revision before this one installed is frozen in that
    # revision: it never names a column that did not exist yet.
    import importlib.util

    path = Path(__file__).resolve().parents[1] / "alembic" / "versions" / "20261125_0100_skl1_conformance.py"
    spec = importlib.util.spec_from_file_location("_skl1_frozen", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    frozen = " ".join(module._FUNCTIONS_BEFORE)
    assert "skill_md IS DISTINCT" not in frozen and "gateway_config" not in frozen
    assert "NEW.skill_md IS DISTINCT FROM OLD.skill_md" in " ".join(module._FUNCTIONS)


BODY = "# Body\n\nDo it.\n"
ROWS = {
    # id: (name, status, description, compatibility, allowed_tools, metadata)
    "ok-pub": ("ok-pub", "PUBLISHED", "fine", ["Claude Code", "git"], ["Bash(git:*)", "Read"],
               {"author": "me"}),
    "ok-draft": ("ok-draft", "DRAFT", "fine", None, None, None),
    "policy-pub": ("policy-pub", "PUBLISHED", "fine", None, None, {"approval_required": True}),
    "dash-val": ("a--b", "VALIDATED", "fine", None, None, None),
    "long-draft": ("long-draft", "DRAFT", "d" * 1024, "x" * 501, None, {"tags": ["a"]}),
    "dep": ("dep", "DEPRECATED", "fine", None, None, {"nested": {"no": "map"}}),
}


@pytest.fixture(scope="module")
def engine():
    from sqlalchemy import create_engine, text

    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("skills_fmt_mig"):
        env = {**os.environ, "DATABASE_URL": url}
        root = Path(__file__).resolve().parents[1]

        def alembic(verb, target):
            proc = subprocess.run([sys.executable, "-m", "alembic", verb, target],
                                  cwd=root, env=env, capture_output=True, text=True, timeout=600)
            assert proc.returncode == 0, proc.stderr[-4000:]
            return proc.stderr

        alembic("upgrade", "a028_model_comment_sync")
        engine = create_engine(url, future=True)
        with engine.begin() as c:
            c.execute(text(
                "INSERT INTO tenants (id, name, display_name, primary_contact_email, is_active, "
                "is_default, is_trial, suspended, features, settings) VALUES ('t1','t1','T1',"
                "'a@t1.example',true,false,false,false,'{}','{}')"))
            for sid, (name, status, desc, compat, tools, meta) in ROWS.items():
                c.execute(text(
                    "INSERT INTO agent_skills (id, tenant_id, name, description, skill_md_content, "
                    "skill_md_hash, version, status, enabled, allow_local_export, disclosure_mode, "
                    "execution_count, compatibility, allowed_tools, metadata) VALUES (:id, 't1', :name, "
                    ":desc, :body, 'h', '1.0.0', CAST(:st AS skillstatus), true, false, 'PROGRESSIVE', 0, "
                    "CAST(:compat AS json), CAST(:tools AS json), CAST(:meta AS json))"),
                    {"id": sid, "name": name, "desc": desc, "body": BODY, "st": status,
                     "compat": None if compat is None else json.dumps(compat),
                     "tools": None if tools is None else json.dumps(tools),
                     "meta": None if meta is None else json.dumps(meta)})
        log = alembic("upgrade", "head")
        yield engine, log
        alembic("downgrade", "a028_model_comment_sync")
        alembic("upgrade", "head")
        engine.dispose()


def _row(engine, sid):
    from sqlalchemy import text

    with engine.connect() as c:
        return c.execute(text(
            "SELECT status::text AS status, enabled, compatibility, allowed_tools, metadata, skill_md, "
            "gateway_config, validation_errors, content_hash FROM agent_skills WHERE id = :id"),
            {"id": sid}).mappings().one()


@pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)",
)
class TestOnPostgres:
    def test_lists_became_the_specifications_strings(self, engine):
        row = _row(engine[0], "ok-pub")
        assert row["compatibility"] == "Claude Code, git"
        assert row["allowed_tools"] == "Bash(git:*) Read"
        assert row["gateway_config"] == {}

    def test_a_conforming_row_got_its_canonical_skill_md(self, engine):
        from app.services.agent_skill_format.skill_md import SkillFields, render_skill_md

        row = _row(engine[0], "ok-pub")
        assert row["status"] == "PUBLISHED" and row["enabled"] is True and row["validation_errors"] is None
        assert row["skill_md"] == render_skill_md(SkillFields(
            name="ok-pub", description="fine", compatibility="Claude Code, git", metadata={"author": "me"},
            allowed_tools="Bash(git:*) Read"), BODY)
        assert _row(engine[0], "ok-draft")["skill_md"].startswith('---\nname: "ok-draft"\n')

    def test_a_published_row_with_a_former_product_key_is_archived_and_disabled(self, engine):
        row = _row(engine[0], "policy-pub")
        assert (row["status"], row["enabled"], row["skill_md"]) == ("ARCHIVED", False, None)
        assert any("approval_required" in e for e in row["validation_errors"])
        assert row["content_hash"] is not None  # its content is what it was
        assert "policy-pub" in engine[1]  # and the revision's log says so

    def test_a_validated_row_that_does_not_conform_returns_to_draft(self, engine):
        row = _row(engine[0], "dash-val")
        assert (row["status"], row["skill_md"], row["content_hash"]) == ("DRAFT", None, None)
        assert any("--" in e for e in row["validation_errors"])

    def test_a_draft_that_does_not_conform_stays_a_draft_with_its_content(self, engine):
        row = _row(engine[0], "long-draft")
        assert (row["status"], row["skill_md"]) == ("DRAFT", None)
        assert row["compatibility"] == "x" * 501  # never truncated
        assert row["metadata"] == {"tags": ["a"]}
        assert len(row["validation_errors"]) >= 2

    def test_a_deprecated_row_with_nested_metadata_is_archived(self, engine):
        assert _row(engine[0], "dep")["status"] == "ARCHIVED"

    def test_a_non_conforming_row_cannot_be_published(self, engine):
        from sqlalchemy import text
        from sqlalchemy.exc import IntegrityError

        # Without a canonical SKILL.md it has no sidecar either: either CHECK refuses it.
        servable = f"{skill_version_lock.CHECK_SKILL_MD_WHEN_SERVABLE}|{skill_version_lock.CHECK_SIDECAR_WHEN_SERVABLE}"
        with pytest.raises(IntegrityError, match=servable):
            with engine[0].begin() as c:
                c.execute(text("UPDATE agent_skills SET status = 'PUBLISHED' WHERE id = 'long-draft'"))

    def test_the_database_refuses_metadata_that_is_not_a_string_map(self, engine):
        from sqlalchemy import text
        from sqlalchemy.exc import IntegrityError

        with pytest.raises(IntegrityError, match=skill_version_lock.CHECK_METADATA):
            with engine[0].begin() as c:
                c.execute(text("UPDATE agent_skills SET metadata = '{\"n\": 1}' WHERE id = 'ok-draft'"))

    def test_a_fixed_rows_canonical_skill_md_and_gateway_settings_are_locked(self, engine):
        from sqlalchemy import text
        from sqlalchemy.exc import DBAPIError

        for statement in ("UPDATE agent_skills SET skill_md = 'x' WHERE id = 'ok-pub'",
                          "UPDATE agent_skills SET gateway_config = '{\"approval_required\": false}' "
                          "WHERE id = 'ok-pub'"):
            with pytest.raises(DBAPIError, match=skill_version_lock.LOCKED_MESSAGE):
                with engine[0].begin() as c:
                    c.execute(text(statement))
