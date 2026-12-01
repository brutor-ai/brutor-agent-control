# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A skill version's content is fixed once it leaves draft; a version names where its scripts may connect.

* `agent_skills.egress_allowlist` (JSON, default `[]`): the hosts and
  networks the version's scripts may connect to. Empty is no network at all.
* `agent_skills.content_manifest` and `agent_skills.content_hash`: the
  version's content manifest and its SHA-256, computed by the database when
  the row leaves draft (NULL exactly while a draft). The skill runner
  verifies the hash before it runs anything.
* `agent_skill_executions.skill_content_hash`: the content hash of the
  version an execution ran, recorded by the database on insert.
* The version lock (`app/database/skill_version_lock.py`): the functions and
  triggers that compute the manifest and refuse a change to the content of a
  version that is not a draft, and two CHECK constraints. Rows that are
  already past draft get their manifest and hash before the lock is
  installed.

Revision ID: fxb_skills_versions
Revises: fxb_evidence_audit_seals
Create Date: 2026-11-22
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "fxb_skills_versions"
down_revision: Union[str, None] = "fxb_evidence_audit_seals"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_EGRESS_COMMENT = (
    "Where this version's scripts may connect: a list of {host|cidr, ports}, "
    "canonical (app/services/agent_skill_egress.py). Empty: no network at all. "
    "Part of the content: fixed once the version is not a draft."
)
_MANIFEST_COMMENT = (
    "The version's content manifest (brutor-skill-manifest 1), computed by the "
    "database when the row leaves draft. NULL while a draft."
)
_HASH_COMMENT = (
    "SHA-256 (hex) of content_manifest: the version's identity, verified by the "
    "skill runner before it runs anything. NULL exactly while a draft."
)
_EXECUTION_HASH_COMMENT = (
    "Content hash of the skill version that ran, recorded by the database "
    "from agent_skills.content_hash on insert (a different stated value is "
    "refused). NULL only for a draft or a deleted skill."
)

# The version lock's statements as this revision installed them, verbatim
# (`app/database/skill_version_lock.py` holds only the current format, which
# `skl2_manifest_v2` installs): a revision builds the schema of its time.
_FUNCTIONS: tuple = (
    r"""CREATE OR REPLACE FUNCTION brutor_skill_manifest(
    p_skill_id varchar, p_skill_md text, p_description text, p_egress json
) RETURNS text
LANGUAGE sql VOLATILE AS $manifest$
SELECT 'brutor-skill-manifest 1' || E'\n'
    || 'skill_md ' || encode(sha256(convert_to(p_skill_md, 'UTF8')), 'hex') || E'\n'
    || 'description ' || encode(sha256(convert_to(p_description, 'UTF8')), 'hex') || E'\n'
    || coalesce((
        SELECT string_agg(line || E'\n', '' ORDER BY line COLLATE "C")
          FROM (
            SELECT 'egress '
                   || CASE WHEN r->>'host' IS NOT NULL THEN 'host ' || (r->>'host')
                           ELSE 'cidr ' || (r->>'cidr') END
                   || ' '
                   || (SELECT string_agg(p, ',' ORDER BY p::integer)
                         FROM json_array_elements_text(r->'ports') AS p) AS line
              FROM json_array_elements(coalesce(p_egress, '[]'::json)) AS r
          ) AS egress), '')
    || coalesce((
        SELECT string_agg(
                   'script ' || s.language::text || ' ' || s.execution_mode::text || ' '
                   || encode(sha256(convert_to(s.script_content, 'UTF8')), 'hex') || ' ' || s.filename || E'\n',
                   '' ORDER BY s.filename COLLATE "C")
          FROM agent_skill_scripts s WHERE s.skill_id = p_skill_id), '')
    || coalesce((
        SELECT string_agg(
                   'resource ' || encode(sha256(convert_to(r.content, 'UTF8')), 'hex') || ' ' || r.filename || E'\n',
                   '' ORDER BY r.filename COLLATE "C")
          FROM agent_skill_resources r WHERE r.skill_id = p_skill_id), '')
    || coalesce((
        SELECT string_agg(
                   'asset ' || encode(sha256(convert_to(a.content, 'UTF8')), 'hex') || ' ' || a.filename || E'\n',
                   '' ORDER BY a.filename COLLATE "C")
          FROM agent_skill_assets a WHERE a.skill_id = p_skill_id), '')
$manifest$""",
    r"""CREATE OR REPLACE FUNCTION brutor_agent_skill_version_lock() RETURNS trigger
LANGUAGE plpgsql AS $lock$
DECLARE
    v_manifest text;
BEGIN
    IF TG_OP = 'UPDATE' AND OLD.status::text IN ('PUBLISHED', 'DEPRECATED', 'ARCHIVED') THEN
        IF NEW.status::text NOT IN ('PUBLISHED', 'DEPRECATED', 'ARCHIVED') THEN
            RAISE EXCEPTION USING ERRCODE = '55000',
                MESSAGE = format('skill_version_locked: skill %s is %s and cannot return to %s; '
                                 'create a new version', OLD.id, lower(OLD.status::text),
                                 lower(NEW.status::text));
        END IF;
        IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.name IS DISTINCT FROM OLD.name OR NEW.version IS DISTINCT FROM OLD.version OR NEW.description IS DISTINCT FROM OLD.description OR NEW.license IS DISTINCT FROM OLD.license OR NEW.skill_md_content IS DISTINCT FROM OLD.skill_md_content OR NEW.skill_md_hash IS DISTINCT FROM OLD.skill_md_hash OR NEW.content_manifest IS DISTINCT FROM OLD.content_manifest OR NEW.content_hash IS DISTINCT FROM OLD.content_hash OR NEW.compatibility::jsonb IS DISTINCT FROM OLD.compatibility::jsonb OR NEW.allowed_tools::jsonb IS DISTINCT FROM OLD.allowed_tools::jsonb OR NEW.metadata::jsonb IS DISTINCT FROM OLD.metadata::jsonb OR NEW.egress_allowlist::jsonb IS DISTINCT FROM OLD.egress_allowlist::jsonb OR NEW.disclosure_mode::text IS DISTINCT FROM OLD.disclosure_mode::text THEN
            RAISE EXCEPTION USING ERRCODE = '55000',
                MESSAGE = format('skill_version_locked: skill %s is %s; its content cannot change',
                                 OLD.id, lower(OLD.status::text));
        END IF;
    ELSIF TG_OP = 'UPDATE' AND OLD.status::text = 'VALIDATED' THEN
        IF NEW.status::text IN ('PUBLISHED', 'DEPRECATED', 'ARCHIVED') THEN
            -- What is published (or archived) is exactly what was validated.
            v_manifest := brutor_skill_manifest(NEW.id, NEW.skill_md_content, NEW.description, NEW.egress_allowlist);
            IF (NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.name IS DISTINCT FROM OLD.name OR NEW.version IS DISTINCT FROM OLD.version OR NEW.description IS DISTINCT FROM OLD.description OR NEW.license IS DISTINCT FROM OLD.license OR NEW.skill_md_content IS DISTINCT FROM OLD.skill_md_content OR NEW.skill_md_hash IS DISTINCT FROM OLD.skill_md_hash OR NEW.content_manifest IS DISTINCT FROM OLD.content_manifest OR NEW.content_hash IS DISTINCT FROM OLD.content_hash OR NEW.compatibility::jsonb IS DISTINCT FROM OLD.compatibility::jsonb OR NEW.allowed_tools::jsonb IS DISTINCT FROM OLD.allowed_tools::jsonb OR NEW.metadata::jsonb IS DISTINCT FROM OLD.metadata::jsonb OR NEW.egress_allowlist::jsonb IS DISTINCT FROM OLD.egress_allowlist::jsonb OR NEW.disclosure_mode::text IS DISTINCT FROM OLD.disclosure_mode::text)
               OR encode(sha256(convert_to(v_manifest, 'UTF8')), 'hex') IS DISTINCT FROM OLD.content_hash THEN
                RAISE EXCEPTION USING ERRCODE = '55000',
                    MESSAGE = format('skill_version_locked: skill %s changed after it was validated; '
                                     'validate it again', OLD.id);
            END IF;
            RETURN NEW;
        END IF;
        IF NEW.status::text = 'VALIDATED' AND (NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.name IS DISTINCT FROM OLD.name OR NEW.version IS DISTINCT FROM OLD.version OR NEW.description IS DISTINCT FROM OLD.description OR NEW.license IS DISTINCT FROM OLD.license OR NEW.skill_md_content IS DISTINCT FROM OLD.skill_md_content OR NEW.skill_md_hash IS DISTINCT FROM OLD.skill_md_hash OR NEW.content_manifest IS DISTINCT FROM OLD.content_manifest OR NEW.content_hash IS DISTINCT FROM OLD.content_hash OR NEW.compatibility::jsonb IS DISTINCT FROM OLD.compatibility::jsonb OR NEW.allowed_tools::jsonb IS DISTINCT FROM OLD.allowed_tools::jsonb OR NEW.metadata::jsonb IS DISTINCT FROM OLD.metadata::jsonb OR NEW.egress_allowlist::jsonb IS DISTINCT FROM OLD.egress_allowlist::jsonb OR NEW.disclosure_mode::text IS DISTINCT FROM OLD.disclosure_mode::text) THEN
            -- An edit of a validated version returns it to draft: its
            -- validation was of the content it had.
            NEW.status := 'DRAFT';
        END IF;
        IF NEW.status::text = 'DRAFT' THEN
            NEW.last_validated_at := NULL;
            NEW.validation_errors := NULL;
        END IF;
    END IF;
    IF NEW.status::text = 'DRAFT' THEN
        NEW.content_manifest := NULL;
        NEW.content_hash := NULL;
    ELSIF TG_OP = 'INSERT' OR OLD.status::text = 'DRAFT' THEN
        NEW.content_manifest := brutor_skill_manifest(NEW.id, NEW.skill_md_content, NEW.description, NEW.egress_allowlist);
        NEW.content_hash := encode(sha256(convert_to(NEW.content_manifest, 'UTF8')), 'hex');
    END IF;
    RETURN NEW;
END
$lock$""",
    r"""CREATE OR REPLACE FUNCTION brutor_agent_skill_file_lock() RETURNS trigger
LANGUAGE plpgsql AS $lock$
DECLARE
    v_skill varchar;
    v_status text;
    v_tenant varchar;
BEGIN
    FOREACH v_skill IN ARRAY (CASE TG_OP
            WHEN 'INSERT' THEN ARRAY[NEW.skill_id]
            WHEN 'DELETE' THEN ARRAY[OLD.skill_id]
            ELSE ARRAY[OLD.skill_id, NEW.skill_id] END) LOOP
        SELECT status::text INTO v_status FROM agent_skills WHERE id = v_skill FOR UPDATE;
        IF FOUND AND v_status = 'VALIDATED' THEN
            -- A file edit of a validated version returns it to draft.
            UPDATE agent_skills SET status = 'DRAFT' WHERE id = v_skill;
        ELSIF FOUND AND v_status IN ('PUBLISHED', 'DEPRECATED', 'ARCHIVED') THEN
            v_tenant := CASE WHEN TG_OP = 'DELETE' THEN OLD.tenant_id ELSE NEW.tenant_id END;
            IF TG_OP = 'DELETE' AND NOT EXISTS (SELECT 1 FROM tenants WHERE id = v_tenant) THEN
                CONTINUE;  -- the tenant is being deleted, and its skills with it
            END IF;
            RAISE EXCEPTION USING ERRCODE = '55000',
                MESSAGE = format('skill_version_locked: skill %s is %s; its files cannot change',
                                 v_skill, lower(v_status));
        END IF;
    END LOOP;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END
$lock$""",
    r"""CREATE OR REPLACE FUNCTION brutor_agent_skill_execution_hash() RETURNS trigger
LANGUAGE plpgsql AS $hash$
DECLARE
    v_hash varchar;
BEGIN
    IF NEW.skill_id IS NULL THEN
        RETURN NEW;
    END IF;
    SELECT content_hash INTO v_hash FROM agent_skills WHERE id = NEW.skill_id;
    IF NEW.skill_content_hash IS NOT NULL AND NEW.skill_content_hash IS DISTINCT FROM v_hash THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = format('skill_version_locked: execution %s states content hash %s, '
                             'but skill %s holds %s', NEW.id, NEW.skill_content_hash,
                             NEW.skill_id, coalesce(v_hash, 'none (a draft)'));
    END IF;
    NEW.skill_content_hash := v_hash;
    RETURN NEW;
END
$hash$""",
)

_BACKFILL: tuple = (
    r"""UPDATE agent_skills AS s SET content_manifest = m.manifest, content_hash = encode(sha256(convert_to(m.manifest, 'UTF8')), 'hex') FROM (SELECT id, brutor_skill_manifest(id, skill_md_content, description, egress_allowlist) AS manifest FROM agent_skills WHERE status <> 'DRAFT') AS m WHERE s.id = m.id""",
)

_TRIGGERS_AND_CHECKS: tuple = (
    r"""DROP TRIGGER IF EXISTS trg_agent_skills_version_lock ON agent_skills""",
    r"""CREATE TRIGGER trg_agent_skills_version_lock BEFORE INSERT OR UPDATE ON agent_skills FOR EACH ROW EXECUTE FUNCTION brutor_agent_skill_version_lock()""",
    r"""DROP TRIGGER IF EXISTS trg_agent_skill_scripts_file_lock ON agent_skill_scripts""",
    r"""CREATE TRIGGER trg_agent_skill_scripts_file_lock BEFORE INSERT OR UPDATE OR DELETE ON agent_skill_scripts FOR EACH ROW EXECUTE FUNCTION brutor_agent_skill_file_lock()""",
    r"""DROP TRIGGER IF EXISTS trg_agent_skill_resources_file_lock ON agent_skill_resources""",
    r"""CREATE TRIGGER trg_agent_skill_resources_file_lock BEFORE INSERT OR UPDATE OR DELETE ON agent_skill_resources FOR EACH ROW EXECUTE FUNCTION brutor_agent_skill_file_lock()""",
    r"""DROP TRIGGER IF EXISTS trg_agent_skill_assets_file_lock ON agent_skill_assets""",
    r"""CREATE TRIGGER trg_agent_skill_assets_file_lock BEFORE INSERT OR UPDATE OR DELETE ON agent_skill_assets FOR EACH ROW EXECUTE FUNCTION brutor_agent_skill_file_lock()""",
    r"""DROP TRIGGER IF EXISTS trg_agent_skill_executions_content_hash ON agent_skill_executions""",
    r"""CREATE TRIGGER trg_agent_skill_executions_content_hash BEFORE INSERT ON agent_skill_executions FOR EACH ROW EXECUTE FUNCTION brutor_agent_skill_execution_hash()""",
    r"""ALTER TABLE agent_skills DROP CONSTRAINT IF EXISTS ck_agent_skills_content_hash_when_locked""",
    r"""ALTER TABLE agent_skills ADD CONSTRAINT ck_agent_skills_content_hash_when_locked CHECK ((status = 'DRAFT') = (content_hash IS NULL))""",
    r"""ALTER TABLE agent_skills DROP CONSTRAINT IF EXISTS ck_agent_skills_content_hash_of_manifest""",
    r"""ALTER TABLE agent_skills ADD CONSTRAINT ck_agent_skills_content_hash_of_manifest CHECK (content_hash IS NULL OR (content_manifest IS NOT NULL AND content_hash = encode(sha256(convert_to(content_manifest, 'UTF8')), 'hex')))""",
)

_UNINSTALL: tuple = (
    r"""ALTER TABLE agent_skills DROP CONSTRAINT IF EXISTS ck_agent_skills_gateway_config""",
    r"""ALTER TABLE agent_skills DROP CONSTRAINT IF EXISTS ck_agent_skills_metadata""",
    r"""ALTER TABLE agent_skills DROP CONSTRAINT IF EXISTS ck_agent_skills_skill_md_when_servable""",
    r"""ALTER TABLE agent_skills DROP CONSTRAINT IF EXISTS ck_agent_skills_risk_classes""",
    r"""ALTER TABLE agent_skills DROP CONSTRAINT IF EXISTS ck_agent_skills_content_hash_of_manifest""",
    r"""ALTER TABLE agent_skills DROP CONSTRAINT IF EXISTS ck_agent_skills_content_hash_when_locked""",
    r"""DROP TRIGGER IF EXISTS trg_agent_skill_executions_content_hash ON agent_skill_executions""",
    r"""DROP TRIGGER IF EXISTS trg_agent_skill_scripts_file_lock ON agent_skill_scripts""",
    r"""DROP TRIGGER IF EXISTS trg_agent_skill_resources_file_lock ON agent_skill_resources""",
    r"""DROP TRIGGER IF EXISTS trg_agent_skill_assets_file_lock ON agent_skill_assets""",
    r"""DROP TRIGGER IF EXISTS trg_agent_skills_version_lock ON agent_skills""",
    r"""DROP FUNCTION IF EXISTS brutor_agent_skill_execution_hash()""",
    r"""DROP FUNCTION IF EXISTS brutor_agent_skill_file_lock()""",
    r"""DROP FUNCTION IF EXISTS brutor_agent_skill_version_lock()""",
    r"""DROP FUNCTION IF EXISTS brutor_skill_manifest(varchar, text, text, json, jsonb)""",
    r"""DROP FUNCTION IF EXISTS brutor_skill_manifest(varchar, text, text, json)""",
    r"""DROP FUNCTION IF EXISTS brutor_skill_risk_classes_valid(jsonb)""",
    r"""DROP FUNCTION IF EXISTS brutor_skill_metadata_valid(json)""",
)


def upgrade() -> None:
    op.add_column(
        "agent_skills",
        sa.Column("egress_allowlist", sa.JSON(), nullable=False, server_default=sa.text("'[]'"),
                  comment=_EGRESS_COMMENT),
    )
    op.add_column("agent_skills", sa.Column("content_manifest", sa.Text(), nullable=True,
                                            comment=_MANIFEST_COMMENT))
    op.add_column("agent_skills", sa.Column("content_hash", sa.String(length=64), nullable=True,
                                            comment=_HASH_COMMENT))
    op.add_column("agent_skill_executions", sa.Column("skill_content_hash", sa.String(length=64),
                                                      nullable=True, comment=_EXECUTION_HASH_COMMENT))
    for statement in _FUNCTIONS:
        op.execute(statement)
    for statement in _BACKFILL:
        op.execute(statement)
    for statement in _TRIGGERS_AND_CHECKS:
        op.execute(statement)


def downgrade() -> None:
    for statement in _UNINSTALL:
        op.execute(statement)
    op.drop_column("agent_skill_executions", "skill_content_hash")
    op.drop_column("agent_skills", "content_hash")
    op.drop_column("agent_skills", "content_manifest")
    op.drop_column("agent_skills", "egress_allowlist")
