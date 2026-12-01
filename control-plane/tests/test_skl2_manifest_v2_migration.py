# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The revision that replaces content manifest format 1 with format 2, in place.

* It follows `skl2b_evidence`, adds `skill_sidecar`, `bundle_digest` and the
  provenance columns, and installs the format 2 lock.
* Every row that is not a draft gets a format 2 manifest, its hash and its
  bundle digest (computed again in place; there is no installed base).
* A base64 asset in another spelling of the same bytes is rewritten
  canonically; one that is not base64 keeps its text as `utf-8` and its
  version stops being served.
* A synchronised version gets its source digest and redacted locator.
* Its downgrade brings format 1 back, and the upgrade runs again.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import os
from pathlib import Path

import pytest

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "skl2_manifest_v2"
COMMIT = "ab" * 20


def _revision():
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    spec = importlib.util.spec_from_file_location(REVISION, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_it_follows_the_evidence_revision():
    module = _revision()
    assert (module.revision, module.down_revision) == (REVISION, "skl2b_evidence")


def _md(name: str) -> str:
    return f'---\nname: "{name}"\ndescription: "d"\n---\n# md'


@pytest.fixture(scope="module")
def engine():
    import subprocess
    import sys

    from sqlalchemy import create_engine, text

    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("skills_idn_mig"):
        env = {**os.environ, "DATABASE_URL": url}
        root = Path(__file__).resolve().parents[1]

        def alembic(verb, target):
            proc = subprocess.run([sys.executable, "-m", "alembic", verb, target], cwd=root, env=env,
                                  capture_output=True, text=True, timeout=900)
            assert proc.returncode == 0, proc.stderr[-4000:]

        alembic("upgrade", "skl2b_evidence")
        engine = create_engine(url, future=True)
        with engine.begin() as c:
            c.execute(text(
                "INSERT INTO tenants (id, name, display_name, primary_contact_email, is_active, is_default, "
                "is_trial, suspended, features, settings) VALUES ('t1','t1','T1','a@t1.example',true,false,"
                "false,false,'{}','{}')"))
            c.execute(text(
                "INSERT INTO skill_sources (id, tenant_id, name, repo_url, git_ref, enabled, sync_interval_seconds, "
                "auto_publish, status, discovered_skill_count) VALUES ('sks-1', 't1', 'src', "
                "'https://x-access-token:ghp_planted@github.com/o/r.git?ref=main', 'main', true, 3600, false, "
                "'idle', 0)"))
            for sid, status, source in (("sk-pub", "PUBLISHED", None), ("sk-bad", "PUBLISHED", None),
                                        ("sk-git", "PUBLISHED", "sks-1"), ("sk-draft", "DRAFT", None)):
                c.execute(text(
                    "INSERT INTO agent_skills (id, tenant_id, name, description, skill_md_content, skill_md, "
                    "skill_md_hash, version, status, enabled, allow_local_export, disclosure_mode, "
                    "execution_count, source_repo_id, source_commit_sha, source_path) VALUES (:id, 't1', :id, "
                    "'d', '# md', :md, 'h', '1.0.0', CAST(:st AS skillstatus), true, false, 'PROGRESSIVE', 0, "
                    ":src, :sha, :path)"),
                    {"id": sid, "md": _md(sid), "st": "DRAFT", "src": source,
                     "sha": COMMIT if source else None, "path": "skills/sk-git/SKILL.md" if source else None})
                c.execute(text(
                    "INSERT INTO agent_skill_scripts (id, tenant_id, skill_id, filename, script_content, "
                    "script_hash, language, execution_mode) VALUES (:sc, 't1', :id, 'run.py', 'print(1)', 'h', "
                    "'PYTHON', 'SANDBOX')"), {"sc": f"scr-{sid}", "id": sid})
            # The same bytes in a spelling that is not canonical, and text that is not base64.
            c.execute(text(
                "INSERT INTO agent_skill_assets (id, tenant_id, skill_id, filename, content, content_hash, "
                "asset_type, encoding) VALUES ('asa-pub', 't1', 'sk-pub', 'logo.bin', :c, 'h', 'DATA', 'BASE64')"),
                {"c": "YWxw\naGE="})
            c.execute(text(
                "INSERT INTO agent_skill_assets (id, tenant_id, skill_id, filename, content, content_hash, "
                "asset_type, encoding) VALUES ('asa-bad', 't1', 'sk-bad', 'notes.txt', 'not base64!', 'h', "
                "'DATA', 'base64')"))
            c.execute(text("UPDATE agent_skills SET status = 'PUBLISHED' WHERE id <> 'sk-draft'"))
        alembic("upgrade", "head")
        with engine.connect() as c:
            at_head = {r.id: r for r in c.execute(text(
                "SELECT id, status::text AS status, enabled, content_manifest, content_hash, bundle_digest, "
                "skill_sidecar, source_digest, source_locator, verification_status FROM agent_skills"))}
            assets = dict(c.execute(text("SELECT id, content || '|' || encoding FROM agent_skill_assets")).all())
        alembic("downgrade", "skl2b_evidence")
        with engine.connect() as c:
            downgraded = dict(c.execute(text("SELECT id, content_manifest FROM agent_skills")).all())
        alembic("upgrade", "head")
        with engine.connect() as c:
            again = dict(c.execute(text("SELECT id, content_hash FROM agent_skills")).all())
        yield {"head": at_head, "assets": assets, "down": downgraded, "again": again}
        engine.dispose()


pg = pytest.mark.skipif(os.environ.get("BRUTOR_PG_TESTS") != "1",
                        reason="needs Postgres; set BRUTOR_PG_TESTS=1")


@pg
class TestOnPostgres:
    def test_every_version_past_draft_has_a_format_2_manifest(self, engine):
        from app.services import agent_skill_identity as identity

        pub = engine["head"]["sk-pub"]
        m = identity.parse_manifest(pub.content_manifest)
        assert pub.content_hash == hashlib.sha256(pub.content_manifest.encode()).hexdigest()
        assert pub.bundle_digest == m.bundle
        assert pub.skill_sidecar.startswith("format: brutor.skill/1\n")
        asset = next(f for f in m.files if f.kind == "asset")
        assert (asset.digest.sha256, asset.digest.length, asset.encoding) == (
            hashlib.sha256(b"alpha").hexdigest(), 5, "base64")
        assert engine["head"]["sk-draft"].content_manifest is None

    def test_base64_is_canonical_and_text_that_is_not_base64_is_kept_and_withdrawn(self, engine):
        assert engine["assets"]["asa-pub"] == base64.b64encode(b"alpha").decode() + "|base64"
        assert engine["assets"]["asa-bad"] == "not base64!|utf-8"
        bad = engine["head"]["sk-bad"]
        assert (bad.status, bad.enabled) == ("ARCHIVED", False)

    def test_a_synchronised_version_has_its_provenance_redacted(self, engine):
        git = engine["head"]["sk-git"]
        assert git.source_digest == f"git:{COMMIT}:skills/sk-git/SKILL.md"
        assert git.source_locator == "https://github.com/o/r.git"
        assert "ghp_planted" not in (git.source_locator or "")
        assert git.verification_status == "unknown"
        assert engine["head"]["sk-pub"].verification_status == "unsigned"

    def test_the_downgrade_brings_format_1_back_and_the_upgrade_is_repeatable(self, engine):
        assert engine["down"]["sk-pub"].startswith("brutor-skill-manifest 1\n")
        assert engine["again"]["sk-pub"] == engine["head"]["sk-pub"].content_hash
