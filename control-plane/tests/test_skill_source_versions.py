# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A skill-source sync and the seeded skills respect the version lock.

* A re-sync changes drafts and validated versions (a validated one returns
  to draft). A published, deprecated or archived version keeps its content
  and files, and its commit moves on only while the repository holds them
  (`tests/test_skill_upstream.py`).
* A draft's files follow the repository's.
* A source with `auto_publish` publishes through admission, after the files
  are in (so the content hash covers them): under the default policy never.
* A file whose path has no normal form (too long, a control character)
  refuses its skill, and only its skill: the others of the sync are written.
* The seeded skills are published with their files.

On Postgres, so the database's lock is in force.
"""

from __future__ import annotations

import hashlib
import os

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from app.api.v1.endpoints.admin.skill_sources import _ingest_discovered_skills
from app.api.v1.models.admin.skill_source import (
    DiscoveredSkill,
    DiscoveredSkillFile,
    SkillSourceIngestRequest,
)
from app.constants.agent_skill import SkillStatus
from app.constants.agent_skill_admission import SkillOrigin
from app.database import Base
from app.database.models.agent_skill import AgentSkill
from app.database.models.skill_source import DEFAULT_SYNC_INTERVAL_SECONDS, SYNC_STATUS_IDLE, SkillSource
from app.database.models.tenant import Tenant
from tests.admin_endpoint_harness import throwaway_pg_database

pytestmark = pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)",
)


class _NullLogger:
    def __getattr__(self, _name):
        return lambda *a, **kw: None


@pytest.fixture(scope="module")
def factory():
    for url in throwaway_pg_database("skill_source_versions"):
        engine = create_engine(url, future=True)
        Base.metadata.create_all(bind=engine)
        make = sessionmaker(bind=engine, autoflush=False, future=True)
        with make() as s:
            s.add(Tenant(id="t1", name="t1", display_name="T1", organization_name="T1",
                         primary_contact_email="ops@t1.example", is_active=True, is_default=False,
                         is_trial=False, suspended=False, billing_plan="self_hosted"))
            s.flush()
            s.add(SkillSource(id="sks-1", tenant_id="t1", name="example",
                              repo_url="https://github.com/example/skills", git_ref="main", enabled=True,
                              sync_interval_seconds=DEFAULT_SYNC_INTERVAL_SECONDS, auto_publish=False,
                              status=SYNC_STATUS_IDLE))
            s.commit()
        yield make
        engine.dispose()


_n = {"i": 0}


def _discovered(name: str, body: str = "# body", files=None) -> DiscoveredSkill:
    from app.services.agent_skill_format.skill_md import SkillFields, render_skill_md

    return DiscoveredSkill(skill_path=f"skills/{name}/SKILL.md",
                           skill_md=render_skill_md(SkillFields(name=name, description="d"), body),
                           files=files or [])


def _file(name: str, rel: str, content: str, kind: str = "script") -> DiscoveredSkillFile:
    return DiscoveredSkillFile(path=f"skills/{name}/{rel}", kind=kind, content=content)


def _ingest(s, *discovered, sha="0101010101010101010101010101010101010101", auto_publish=False):
    src = s.query(SkillSource).filter_by(id="sks-1").one()
    src.auto_publish = auto_publish
    s.flush()
    return _ingest_discovered_skills(db=s, source=src, logger=_NullLogger(),
                                     payload=SkillSourceIngestRequest(commit_sha=sha, discovered=list(discovered)))


def _name() -> str:
    _n["i"] += 1
    return f"synced-{_n['i']}"


def _row(s, name: str) -> AgentSkill:
    return s.query(AgentSkill).filter_by(tenant_id="t1", name=name).one()


@pytest.mark.parametrize("status", [SkillStatus.PUBLISHED, SkillStatus.DEPRECATED, SkillStatus.ARCHIVED])
def test_a_resync_leaves_a_fixed_version_as_it_was(factory, status):
    name = _name()
    with factory() as s:
        _ingest(s, _discovered(name, "# one", [_file(name, "scripts/run.py", "print(1)")]))
        row = _row(s, name)
        if status == SkillStatus.DEPRECATED:
            row.status = SkillStatus.PUBLISHED
            s.flush()
        row.status = status
        s.commit()
        fixed_hash = row.content_hash
        summary = _ingest(s, _discovered(name, "# two", [_file(name, "scripts/run.py", "print(2)")]), sha="0202020202020202020202020202020202020202")
        s.commit()
        assert summary.unchanged == 1 and not summary.errors, summary
        row = _row(s, name)
        # Its commit stays: at the new one the repository holds other files.
        assert (row.skill_md_content, row.content_hash, row.source_commit_sha) == ("# one", fixed_hash, "0101010101010101010101010101010101010101")
        assert [x.script_content for x in row.scripts] == ["print(1)"]


def test_a_resync_of_a_validated_version_updates_it_and_returns_it_to_draft(factory):
    name = _name()
    with factory() as s:
        _ingest(s, _discovered(name, "# one", [_file(name, "scripts/run.py", "print(1)")]))
        row = _row(s, name)
        row.status = SkillStatus.VALIDATED
        s.commit()
        assert _row(s, name).content_hash
        summary = _ingest(s, _discovered(name, "# two", [_file(name, "scripts/run.py", "print(2)")]), sha="0202020202020202020202020202020202020202")
        s.commit()
        assert summary.updated == 1 and not summary.errors, summary
        row = _row(s, name)
        assert (row.status, row.content_hash, row.skill_md_content) == (SkillStatus.DRAFT, None, "# two")
        assert [x.script_content for x in row.scripts] == ["print(2)"]


def test_a_drafts_files_follow_the_repository(factory):
    name = _name()
    with factory() as s:
        _ingest(s, _discovered(name, files=[_file(name, "scripts/run.py", "print(1)")]))
        s.commit()
        summary = _ingest(s, _discovered(name, files=[_file(name, "scripts/run.py", "print(2)"),
                                                      _file(name, "references/r.md", "r", "reference")]), sha="0202020202020202020202020202020202020202")
        s.commit()
        assert summary.updated == 1, summary
        row = _row(s, name)
        assert [x.script_content for x in row.scripts] == ["print(2)"]
        assert [x.filename for x in row.resources] == ["references/r.md"]
        again = _ingest(s, _discovered(name, files=[_file(name, "scripts/run.py", "print(2)"),
                                                    _file(name, "references/r.md", "r", "reference")]), sha="0303030303030303030303030303030303030303")
        assert again.unchanged == 1, again


def test_auto_publish_passes_admission_and_the_default_policy_never_publishes(factory):
    """The sync is the version's author: under the default policy (separation
    of duties for Git) it is never its publisher. The version is validated,
    its content hash covers its files, and the refusal is reported."""
    name = _name()
    with factory() as s:
        summary = _ingest(s, _discovered(name, files=[_file(name, "scripts/run.py", "print(1)")]), auto_publish=True)
        s.commit()
        assert summary.created == 1 and not summary.errors, summary
        assert summary.auto_published == 0
        assert any(name in line and "separation_of_duties:publisher_is_author" in line
                   for line in summary.auto_publish_refused), summary.auto_publish_refused
        row = _row(s, name)
        assert row.status == SkillStatus.VALIDATED and row.origin_type == "git"
        assert row.content_authors == ["skill_source_sync"]
        assert hashlib.sha256("print(1)".encode()).hexdigest() in row.content_manifest
        assert row.content_hash == hashlib.sha256(row.content_manifest.encode()).hexdigest()


def test_auto_publish_publishes_what_a_relaxed_policy_admits(factory):
    from app.services.agent_skill_admission import policy as admission_policy

    name = _name()
    with factory() as s:
        relaxed = admission_policy.DEFAULT_POLICY.model_copy(deep=True)
        relaxed.origins[SkillOrigin.GIT] = admission_policy.OriginRule(required_scanners=[],
                                                                       separation_of_duties=False)
        current = admission_policy.current(s, "t1").version
        admission_policy.save(s, "t1", relaxed, expected_version=current, actor="test", reason="relaxed")
        s.commit()
        try:
            summary = _ingest(s, _discovered(name, files=[_file(name, "scripts/run.py", "print(1)")]),
                              auto_publish=True)
            s.commit()
            assert summary.auto_published >= 1, summary
            row = _row(s, name)
            assert row.status == SkillStatus.PUBLISHED and row.published_by == "skill_source_sync"
        finally:
            admission_policy.save(s, "t1", admission_policy.DEFAULT_POLICY,
                                  expected_version=admission_policy.current(s, "t1").version, actor="test",
                                  reason="back")
            s.commit()


def test_auto_publish_queues_the_scans_and_a_later_sync_publishes_what_they_admit(factory):
    """The scan is the Core Gateway's, and asynchronous: a sync queues it and
    refuses the version while it is queued; once the core has settled it
    clean, the next sync publishes."""
    from app.services.agent_skill_admission import policy as admission_policy
    from tests.skill_scan_core_double import CoreDouble

    name = _name()
    with factory() as s:
        scanned = admission_policy.DEFAULT_POLICY.model_copy(deep=True)
        scanned.origins[SkillOrigin.GIT] = admission_policy.OriginRule(required_scanners=["cisco-skill-scanner"],
                                                                       separation_of_duties=False)
        admission_policy.save(s, "t1", scanned, expected_version=admission_policy.current(s, "t1").version,
                              actor="test", reason="scanned")
        s.commit()
        try:
            files = [_file(name, "scripts/run.py", "print(7)")]
            summary = _ingest(s, _discovered(name, files=files), auto_publish=True)
            s.commit()
            assert summary.auto_published == 0, summary
            assert any(name in line and "scanner:cisco-skill-scanner:queued" in line
                       for line in summary.auto_publish_refused), summary.auto_publish_refused
            row = _row(s, name)
            queued = s.execute(text("SELECT scanner_id, status, trigger, requested_by, content_hash FROM "
                                    "agent_skill_scan_requests WHERE skill_id = :s"), {"s": row.id}).all()
            assert [tuple(q) for q in queued] == [
                ("cisco-skill-scanner", "queued", "sync", "skill_source_sync", row.content_hash)]
            # The next sync, before the core has run it, queues nothing more.
            _ingest(s, _discovered(name, files=files), auto_publish=True)
            s.commit()
            assert s.execute(text("SELECT count(*) FROM agent_skill_scan_requests WHERE skill_id = :s"),
                             {"s": row.id}).scalar() == 1
            CoreDouble(s.get_bind()).run(row.id)
            again = _ingest(s, _discovered(name, files=files), auto_publish=True)
            s.commit()
            assert again.auto_published >= 1, again
            assert _row(s, name).status == SkillStatus.PUBLISHED
        finally:
            admission_policy.save(s, "t1", admission_policy.DEFAULT_POLICY,
                                  expected_version=admission_policy.current(s, "t1").version, actor="test",
                                  reason="back")
            s.commit()


def test_a_path_with_no_normal_form_refuses_its_skill_only(factory):
    bad, good = _name(), _name()
    deep = "scripts/" + "/".join(["a" * 30] * 9) + "/run.py"
    with factory() as s:
        summary = _ingest(s, _discovered(bad, files=[_file(bad, deep, "x")]),
                          _discovered(good, files=[_file(good, "scripts/run.py", "y")]))
        s.commit()
        assert summary.created == 1 and summary.skipped == 1, summary
        assert any(bad in e and "longer than" in e for e in summary.errors), summary.errors
        assert s.query(AgentSkill).filter_by(tenant_id="t1", name=bad).count() == 0
        assert [x.filename for x in _row(s, good).scripts] == ["scripts/run.py"]


def test_the_seeded_skills_are_published_with_their_files(factory):
    from app.core.logging_system import BrutorLogger
    from app.database.models.resource_group import GroupType, ResourceGroup
    from app.database.seed_agent_skills import seed_agent_skills

    with factory() as s:
        s.add(ResourceGroup(id="group-default-t1", tenant_id="t1", name="Default", description="d",
                            hierarchy_level=0, inherit_resources=True, is_active=True, is_system=True,
                            group_type=GroupType.CUSTOM))
        s.flush()
        seed_agent_skills(s, "t1", "group-default-t1", BrutorLogger("seed-test"))
        s.commit()
        rows = s.execute(text(
            "SELECT name, status::text, content_hash, (SELECT count(*) FROM agent_skill_scripts c "
            "WHERE c.skill_id = k.id) FROM agent_skills k WHERE k.id LIKE 'skill-system-%'")).all()
        assert {r[0] for r in rows} == {"hello-world", "skill-creator"}
        for name, status, content_hash, scripts in rows:
            assert status == "PUBLISHED" and content_hash and scripts > 0, (name, status, scripts)
        # Seeding again changes nothing and is not refused.
        seed_agent_skills(s, "t1", "group-default-t1", BrutorLogger("seed-test"))
        s.commit()


# ---------------------------------------------------------------------------
# Provenance (LIFE-02)
# ---------------------------------------------------------------------------


def test_a_synchronised_version_records_the_commit_the_path_and_the_repository(factory):
    name = _name()
    with factory() as s:
        _ingest(s, _discovered(name, "# one"), sha="cd" * 20)
        s.commit()
        row = _row(s, name)
        assert row.source_digest == f"git:{'cd' * 20}:skills/{name}/SKILL.md"
        assert row.source_locator == "https://github.com/example/skills"
        assert row.verification_status == "unknown" and row.parent_version_id is None
        # A draft follows the repository, and so does what it says it came from.
        _ingest(s, _discovered(name, "# two"), sha="ef" * 20)
        s.commit()
        assert _row(s, name).source_digest == f"git:{'ef' * 20}:skills/{name}/SKILL.md"


def test_a_version_written_here_is_never_adopted_by_a_sync(factory):
    name = _name()
    with factory() as s:
        s.add(AgentSkill(id=f"skill-{name}", tenant_id="t1", name=name, description="mine",
                         skill_md_content="# my own text", skill_md_hash="h", version="1.0.0"))
        s.commit()
        summary = _ingest(s, _discovered(name, "# the repository's text"))
        s.commit()
        assert summary.created == 0 and summary.errors, summary
        assert "authored in the console" in summary.errors[0]
        row = _row(s, name)
        assert (row.skill_md_content, row.source_repo_id, row.source_digest, row.verification_status) == (
            "# my own text", None, None, "unsigned")


def test_an_exported_bundle_in_a_repository_must_be_that_bundle(factory):
    from app.services.agent_skill_format.sidecar import SkillSettings, render_sidecar
    from app.services.agent_skill_format.skill_md import SkillFields, render_skill_md

    name = _name()
    md = render_skill_md(SkillFields(name=name, description="d"), "# one")
    settings = render_sidecar(SkillSettings(bundle_digest="sha256:" + "0" * 64))
    discovered = DiscoveredSkill(skill_path=f"skills/{name}/SKILL.md", skill_md=md, settings=settings,
                                 files=[_file(name, "scripts/run.py", "print(1)")])
    with factory() as s:
        summary = _ingest(s, discovered)
        s.commit()
        assert summary.created == 0 and any("bundle_digest_mismatch" in e or "is not the bundle" in e
                                            for e in summary.errors), summary
