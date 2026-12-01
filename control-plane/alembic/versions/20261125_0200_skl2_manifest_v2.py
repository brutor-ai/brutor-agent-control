# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Agent Skills: content identity v2 (manifest format 2, the bundle digest) and provenance.

The content manifest is format 2 (`app/services/agent_skill_identity.py`),
which replaces format 1 in place; the skill runner accepts format 2 only:

* every field column (name, version, description, license, compatibility,
  allowed-tools, metadata, the body, the gateway settings, the disclosure
  mode), the risk classes and the egress allow-list;
* the canonical SKILL.md and `brutor.skill.yaml` exactly as exported;
* every file's raw-byte SHA-256 and length (an asset's decoded bytes, not
  its base64 text), its attributes, its language and execution mode or
  encoding;
* the portable bundle digest, also stored in `bundle_digest` (new).

New columns: `skill_sidecar` (the stored `brutor.skill.yaml`, rendered for
every row that has a canonical SKILL.md), `bundle_digest`, and the
provenance `parent_version_id`, `source_digest`, `source_locator` and
`verification_status` (`app/services/agent_skill_provenance.py`). A version
synchronised from a skill source gets its source digest and redacted
locator from what the row records; every other row is `unsigned` with no
source.

An asset is `utf-8` or canonical `base64` from now on: a base64 asset in
another spelling of the same bytes is rewritten canonically (the bytes do
not change). One that is not base64 at all keeps its text as a `utf-8`
asset, and its version, if it is not a draft, stops being served (a
published or deprecated one is archived and disabled, a validated one
returns to draft), with the reason in `validation_errors` and the log.
A row whose settings do not render a `brutor.skill.yaml` is treated the
same way.

Then the manifest, the content hash and the bundle digest of every row that
is not a draft are computed again, in place (there is no installed base to
keep format 1 for). Execution records keep the hash they were recorded
with.

Revision ID: skl2_manifest_v2
Revises: skl2b_evidence
Create Date: 2026-11-25
"""
import base64
import binascii
import importlib.util
import logging
from pathlib import Path
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

from app.database import skill_version_lock, stored_json

revision: str = "skl2_manifest_v2"
down_revision: Union[str, None] = "skl2b_evidence"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

TABLE = "agent_skills"
_TRIGGERS = (
    ("agent_skills", "trg_agent_skills_version_lock"),
    ("agent_skill_scripts", "trg_agent_skill_scripts_file_lock"),
    ("agent_skill_resources", "trg_agent_skill_resources_file_lock"),
    ("agent_skill_assets", "trg_agent_skill_assets_file_lock"),
)
_NEW_CONSTRAINTS = (
    ("agent_skills", skill_version_lock.CHECK_BUNDLE_DIGEST),
    ("agent_skill_assets", skill_version_lock.CHECK_ASSET_ENCODING),
    ("agent_skills", skill_version_lock.CHECK_SIDECAR_WHEN_SERVABLE),
    ("agent_skills", skill_version_lock.CHECK_VERIFICATION_STATUS),
    ("agent_skills", skill_version_lock.CHECK_SOURCE_DIGEST),
    ("agent_skills", skill_version_lock.CHECK_SOURCE_LOCATOR),
    ("agent_skills", skill_version_lock.CHECK_PARENT_VERSION),
)

log = logging.getLogger("alembic.skl2_manifest_v2")


def _triggers(enable: bool) -> None:
    for table, trigger in _TRIGGERS:
        op.execute(f"ALTER TABLE {table} {'ENABLE' if enable else 'DISABLE'} TRIGGER {trigger}")


def _withdraw(conn, skill_id: str, status: str, problem: str) -> None:
    """A version that cannot be what format 2 identifies is not served."""
    errors = stored_json.dumps([problem])
    if status in ("PUBLISHED", "DEPRECATED"):
        conn.execute(sa.text("UPDATE agent_skills SET status = 'ARCHIVED', enabled = false, "
                             "validation_errors = CAST(:e AS json) WHERE id = :id"), {"e": errors, "id": skill_id})
    elif status == "VALIDATED":
        conn.execute(sa.text("UPDATE agent_skills SET status = 'DRAFT', content_manifest = NULL, "
                             "content_hash = NULL, last_validated_at = NULL, validation_errors = CAST(:e AS json) "
                             "WHERE id = :id"), {"e": errors, "id": skill_id})
    else:
        conn.execute(sa.text("UPDATE agent_skills SET validation_errors = CAST(:e AS json) WHERE id = :id"),
                     {"e": errors, "id": skill_id})


def _assets(conn) -> None:
    conn.execute(sa.text("UPDATE agent_skill_assets SET encoding = lower(encoding) "
                         "WHERE encoding <> lower(encoding)"))
    rows = conn.execute(sa.text(
        "SELECT a.id, a.skill_id, a.filename, a.content, a.encoding, s.status::text AS status "
        "FROM agent_skill_assets AS a JOIN agent_skills AS s ON s.id = a.skill_id "
        "WHERE a.encoding <> 'utf-8' ORDER BY a.id")).mappings().all()
    for row in rows:
        data = None
        if row["encoding"] == "base64":
            try:
                data = base64.b64decode("".join((row["content"] or "").split()), validate=True)
            except (binascii.Error, ValueError):
                data = None
        if data is not None:
            canonical = base64.b64encode(data).decode("ascii")
            if canonical != row["content"]:
                conn.execute(sa.text("UPDATE agent_skill_assets SET content = :c, size_bytes = :n WHERE id = :id"),
                             {"c": canonical, "n": len(data), "id": row["id"]})
            continue
        problem = (f"The asset {row['filename']!r} was stored as {row['encoding']!r} but is not base64; it is "
                   "kept as the text it is (utf-8). Check it, then validate the skill again.")
        log.warning("skl2_manifest_v2: skill %s: %s", row["skill_id"], problem)
        conn.execute(sa.text("UPDATE agent_skill_assets SET encoding = 'utf-8', size_bytes = :n WHERE id = :id"),
                     {"n": len((row["content"] or "").encode("utf-8")), "id": row["id"]})
        _withdraw(conn, row["skill_id"], row["status"], problem)


def _sidecars(conn) -> None:
    from app.constants.agent_skill import SkillDisclosureMode
    from app.services.agent_skill_format import sidecar

    rows = conn.execute(sa.text(
        "SELECT id, status::text AS status, version, disclosure_mode::text AS disclosure_mode, "
        "risk_classes, egress_allowlist, gateway_config FROM agent_skills "
        "WHERE skill_md IS NOT NULL ORDER BY id")).mappings().all()
    for row in rows:
        try:
            text = sidecar.render_sidecar(sidecar.SkillSettings(
                version=row["version"],
                disclosure_mode=SkillDisclosureMode[row["disclosure_mode"]],
                risk_classes=None if row["risk_classes"] is None else list(row["risk_classes"]),
                egress_allowlist=list(row["egress_allowlist"] or []),
                gateway=dict(row["gateway_config"] or {}),
            ))
        except Exception as e:  # noqa: BLE001 - a row the renderer refuses is reported, never fatal
            problem = f"The version's settings do not render a brutor.skill.yaml ({type(e).__name__}: {e})."
            log.warning("skl2_manifest_v2: skill %s: %s", row["id"], problem)
            _withdraw(conn, row["id"], row["status"], problem)
            continue
        conn.execute(sa.text("UPDATE agent_skills SET skill_sidecar = :t WHERE id = :id"),
                     {"t": text, "id": row["id"]})


def _git_provenance(conn) -> None:
    from app.services import agent_skill_provenance

    rows = conn.execute(sa.text(
        "SELECT s.id, s.source_commit_sha, s.source_path, r.repo_url FROM agent_skills AS s "
        "JOIN skill_sources AS r ON r.id = s.source_repo_id ORDER BY s.id")).mappings().all()
    for row in rows:
        try:
            p = agent_skill_provenance.git_source(row["repo_url"], row["source_commit_sha"], row["source_path"])
        except ValueError:
            p = agent_skill_provenance.Provenance(
                source_locator=agent_skill_provenance.redact_locator(row["repo_url"]),
                verification_status="unknown")
        conn.execute(sa.text("UPDATE agent_skills SET source_digest = :d, source_locator = :l, "
                             "verification_status = :v WHERE id = :id"),
                     {"d": p.source_digest, "l": p.source_locator, "v": p.verification_status, "id": row["id"]})


def upgrade() -> None:
    conn = op.get_bind()
    _triggers(False)
    op.add_column(TABLE, sa.Column("skill_sidecar", sa.Text(), nullable=True, comment=(
        "The version's brutor.skill.yaml (its product settings), rendered by "
        "app/services/agent_skill_format/sidecar.py on every write, without the bundle_digest line an "
        "export appends. In the content identity. NULL only beside a NULL skill_md "
        "(ck_agent_skills_sidecar_when_servable).")))
    op.add_column(TABLE, sa.Column("bundle_digest", sa.String(length=71), nullable=True, comment=(
        "sha256:<hex> of the version's bundle listing (SKILL.md and every file, raw bytes): the portable "
        "digest every export and distribution of the version carries, and the manifest's bundle line. "
        "Computed by the database with content_hash; NULL exactly while a draft.")))
    op.add_column(TABLE, sa.Column("parent_version_id", sa.String(length=255), nullable=True, comment=(
        "The version this one was made from (a new version); NULL for an original or when the parent was "
        "deleted. Fixed with the content.")))
    op.create_foreign_key("fk_agent_skills_parent_version_id", TABLE, TABLE, ["parent_version_id"], ["id"],
                          ondelete="SET NULL")
    op.add_column(TABLE, sa.Column("source_digest", sa.String(length=1200), nullable=True, comment=(
        "What the lineage was imported from: sha256:<hex> of the zip archive, or git:<commit>:<path of "
        "SKILL.md>. NULL for content written here. Integrity evidence, never publisher authentication. "
        "Fixed with the content.")))
    op.add_column(TABLE, sa.Column("source_locator", sa.String(length=2048), nullable=True, comment=(
        "Where it was imported from, redacted (no credentials, no query, no fragment): zip:<file name> or "
        "the repository URL. Fixed with the content.")))
    op.add_column(TABLE, sa.Column("verification_status", sa.String(length=16), nullable=False,
                                   server_default="unsigned", comment=(
        "Whether a publisher signature was verified: unsigned (written here) or unknown (imported, "
        "publisher not verified); verified and invalid are reserved.")))
    op.alter_column(TABLE, "content_manifest", existing_type=sa.Text(), existing_nullable=True, comment=(
        "The version's content manifest (brutor-skill-manifest 2, app/services/agent_skill_identity.py), "
        "computed by the database when the row leaves draft. NULL while a draft."))
    op.create_index("ix_agent_skills_parent_version_id", TABLE, ["parent_version_id"])
    _git_provenance(conn)
    _assets(conn)
    _sidecars(conn)
    # The functions, then every row's format 2 manifest, then the triggers
    # and the CHECKs that hold of it.
    for statement in skill_version_lock.FUNCTIONS:
        op.execute(statement)
    op.execute(skill_version_lock.BACKFILL)
    for statement in skill_version_lock.INSTALL[len(skill_version_lock.FUNCTIONS):]:
        op.execute(statement)
    _triggers(True)


def _sibling(filename: str):
    """An earlier revision's module, for the statements it installed."""
    spec = importlib.util.spec_from_file_location(f"_skl2_{Path(filename).stem}", Path(__file__).with_name(filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def downgrade() -> None:
    versions = _sibling("20261122_0000_fxb_skills_versions.py")
    risk = _sibling("20261123_0000_fxb_skills_risk_classes.py")
    skl1 = _sibling("20261125_0100_skl1_conformance.py")
    for statement in skill_version_lock.UNINSTALL:
        op.execute(statement)
    for statement in skl1._FUNCTIONS + versions._TRIGGERS_AND_CHECKS + risk._RISK_CLASSES_CHECK + skl1._FORMAT_CHECKS:
        op.execute(statement)
    _triggers(False)
    op.drop_index("ix_agent_skills_parent_version_id", table_name=TABLE)
    op.drop_constraint("fk_agent_skills_parent_version_id", TABLE, type_="foreignkey")
    for column in ("verification_status", "source_locator", "source_digest", "parent_version_id", "bundle_digest",
                   "skill_sidecar"):
        op.drop_column(TABLE, column)
    op.alter_column(TABLE, "content_manifest", existing_type=sa.Text(), existing_nullable=True, comment=(
        "The version's content manifest (brutor-skill-manifest 1), computed by the database when the row "
        "leaves draft. NULL while a draft."))
    op.execute(risk._BACKFILL[0])
    _triggers(True)
