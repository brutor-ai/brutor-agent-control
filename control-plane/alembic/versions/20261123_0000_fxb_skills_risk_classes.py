# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A skill version declares its tool-risk classes, as part of its content.

* `agent_skills.risk_classes` (JSONB, nullable): NULL is "not declared" (the
  Core Gateway treats it as unknown: a group whose grants deny a risk class
  refuses the skill); otherwise a sorted list without duplicates drawn from
  `destructive`, `idempotent`, `open_world`, `read_only`, and `[]` is
  "declared: none". A CHECK holds that shape
  (`brutor_skill_risk_classes_valid`).
* The column is content: the content manifest gains the line
  `risk_classes undeclared | none | <class>[,<class>...]` after the
  description, and the version lock fixes it once the version leaves draft.
  The lock's functions are installed again, and every version past draft gets
  its manifest and hash recomputed (the lock's trigger is disabled for that
  statement only).

Revision ID: fxb_skills_risk_classes
Revises: fxb_skills_versions
Create Date: 2026-11-23
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision: str = "fxb_skills_risk_classes"
# The manifest function this revision replaces is the one fxb_skills_versions
# installs, so it runs after it.
down_revision: Union[str, None] = "fxb_skills_versions"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_COMMENT = (
    "The version's declared tool-risk classes: NULL is not declared (unknown); "
    "otherwise a sorted list without duplicates of destructive, idempotent, "
    "open_world, read_only ([] is declared: none). Part of the content."
)

_LOCK_TRIGGER = "trg_agent_skills_version_lock"

# The version lock's statements as this revision installed them, verbatim
# (`app/database/skill_version_lock.py` holds only the current format, which
# `skl2_manifest_v2` installs): a revision builds the schema of its time.
_FUNCTIONS: tuple = (
    r"""CREATE OR REPLACE FUNCTION brutor_skill_risk_classes_valid(p jsonb) RETURNS boolean
LANGUAGE sql IMMUTABLE AS $valid$
SELECT CASE
    WHEN p IS NULL THEN true
    WHEN jsonb_typeof(p) <> 'array' THEN false
    ELSE NOT EXISTS (
            SELECT 1 FROM jsonb_array_elements(p) AS e
             WHERE jsonb_typeof(e) <> 'string'
                OR e #>> '{}' NOT IN ('destructive', 'idempotent', 'open_world', 'read_only'))
        -- canonical: sorted bytewise, no duplicates
        AND p = coalesce((SELECT jsonb_agg(x ORDER BY x)
                            FROM (SELECT DISTINCT x COLLATE "C" AS x
                                    FROM jsonb_array_elements_text(p) AS x) AS d), '[]'::jsonb)
END
$valid$""",
    r"""CREATE OR REPLACE FUNCTION brutor_skill_manifest(
    p_skill_id varchar, p_skill_md text, p_description text, p_egress json, p_risk jsonb
) RETURNS text
LANGUAGE sql VOLATILE AS $manifest$
SELECT 'brutor-skill-manifest 1' || E'\n'
    || 'skill_md ' || encode(sha256(convert_to(p_skill_md, 'UTF8')), 'hex') || E'\n'
    || 'description ' || encode(sha256(convert_to(p_description, 'UTF8')), 'hex') || E'\n'
    || 'risk_classes ' || CASE
           WHEN p_risk IS NULL THEN 'undeclared'
           WHEN jsonb_array_length(p_risk) = 0 THEN 'none'
           ELSE (SELECT string_agg(x, ',' ORDER BY x COLLATE "C")
                   FROM jsonb_array_elements_text(p_risk) AS x) END || E'\n'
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
        IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.name IS DISTINCT FROM OLD.name OR NEW.version IS DISTINCT FROM OLD.version OR NEW.description IS DISTINCT FROM OLD.description OR NEW.license IS DISTINCT FROM OLD.license OR NEW.skill_md_content IS DISTINCT FROM OLD.skill_md_content OR NEW.skill_md_hash IS DISTINCT FROM OLD.skill_md_hash OR NEW.content_manifest IS DISTINCT FROM OLD.content_manifest OR NEW.content_hash IS DISTINCT FROM OLD.content_hash OR NEW.compatibility::jsonb IS DISTINCT FROM OLD.compatibility::jsonb OR NEW.allowed_tools::jsonb IS DISTINCT FROM OLD.allowed_tools::jsonb OR NEW.metadata::jsonb IS DISTINCT FROM OLD.metadata::jsonb OR NEW.egress_allowlist::jsonb IS DISTINCT FROM OLD.egress_allowlist::jsonb OR NEW.risk_classes::jsonb IS DISTINCT FROM OLD.risk_classes::jsonb OR NEW.disclosure_mode::text IS DISTINCT FROM OLD.disclosure_mode::text THEN
            RAISE EXCEPTION USING ERRCODE = '55000',
                MESSAGE = format('skill_version_locked: skill %s is %s; its content cannot change',
                                 OLD.id, lower(OLD.status::text));
        END IF;
    ELSIF TG_OP = 'UPDATE' AND OLD.status::text = 'VALIDATED' THEN
        IF NEW.status::text IN ('PUBLISHED', 'DEPRECATED', 'ARCHIVED') THEN
            -- What is published (or archived) is exactly what was validated.
            v_manifest := brutor_skill_manifest(NEW.id, NEW.skill_md_content, NEW.description, NEW.egress_allowlist, NEW.risk_classes);
            IF (NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.name IS DISTINCT FROM OLD.name OR NEW.version IS DISTINCT FROM OLD.version OR NEW.description IS DISTINCT FROM OLD.description OR NEW.license IS DISTINCT FROM OLD.license OR NEW.skill_md_content IS DISTINCT FROM OLD.skill_md_content OR NEW.skill_md_hash IS DISTINCT FROM OLD.skill_md_hash OR NEW.content_manifest IS DISTINCT FROM OLD.content_manifest OR NEW.content_hash IS DISTINCT FROM OLD.content_hash OR NEW.compatibility::jsonb IS DISTINCT FROM OLD.compatibility::jsonb OR NEW.allowed_tools::jsonb IS DISTINCT FROM OLD.allowed_tools::jsonb OR NEW.metadata::jsonb IS DISTINCT FROM OLD.metadata::jsonb OR NEW.egress_allowlist::jsonb IS DISTINCT FROM OLD.egress_allowlist::jsonb OR NEW.risk_classes::jsonb IS DISTINCT FROM OLD.risk_classes::jsonb OR NEW.disclosure_mode::text IS DISTINCT FROM OLD.disclosure_mode::text)
               OR encode(sha256(convert_to(v_manifest, 'UTF8')), 'hex') IS DISTINCT FROM OLD.content_hash THEN
                RAISE EXCEPTION USING ERRCODE = '55000',
                    MESSAGE = format('skill_version_locked: skill %s changed after it was validated; '
                                     'validate it again', OLD.id);
            END IF;
            RETURN NEW;
        END IF;
        IF NEW.status::text = 'VALIDATED' AND (NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.name IS DISTINCT FROM OLD.name OR NEW.version IS DISTINCT FROM OLD.version OR NEW.description IS DISTINCT FROM OLD.description OR NEW.license IS DISTINCT FROM OLD.license OR NEW.skill_md_content IS DISTINCT FROM OLD.skill_md_content OR NEW.skill_md_hash IS DISTINCT FROM OLD.skill_md_hash OR NEW.content_manifest IS DISTINCT FROM OLD.content_manifest OR NEW.content_hash IS DISTINCT FROM OLD.content_hash OR NEW.compatibility::jsonb IS DISTINCT FROM OLD.compatibility::jsonb OR NEW.allowed_tools::jsonb IS DISTINCT FROM OLD.allowed_tools::jsonb OR NEW.metadata::jsonb IS DISTINCT FROM OLD.metadata::jsonb OR NEW.egress_allowlist::jsonb IS DISTINCT FROM OLD.egress_allowlist::jsonb OR NEW.risk_classes::jsonb IS DISTINCT FROM OLD.risk_classes::jsonb OR NEW.disclosure_mode::text IS DISTINCT FROM OLD.disclosure_mode::text) THEN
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
        NEW.content_manifest := brutor_skill_manifest(NEW.id, NEW.skill_md_content, NEW.description, NEW.egress_allowlist, NEW.risk_classes);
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

_RISK_CLASSES_CHECK: tuple = (
    r"""ALTER TABLE agent_skills DROP CONSTRAINT IF EXISTS ck_agent_skills_risk_classes""",
    r"""ALTER TABLE agent_skills ADD CONSTRAINT ck_agent_skills_risk_classes CHECK (brutor_skill_risk_classes_valid(risk_classes))""",
)

_BACKFILL: tuple = (
    r"""UPDATE agent_skills AS s SET content_manifest = m.manifest, content_hash = encode(sha256(convert_to(m.manifest, 'UTF8')), 'hex') FROM (SELECT id, brutor_skill_manifest(id, skill_md_content, description, egress_allowlist, risk_classes) AS manifest FROM agent_skills WHERE status <> 'DRAFT') AS m WHERE s.id = m.id""",
)

_FUNCTIONS_BEFORE: tuple = (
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

_BACKFILL_BEFORE: tuple = (
    r"""UPDATE agent_skills AS s SET content_manifest = m.manifest, content_hash = encode(sha256(convert_to(m.manifest, 'UTF8')), 'hex') FROM (SELECT id, brutor_skill_manifest(id, skill_md_content, description, egress_allowlist) AS manifest FROM agent_skills WHERE status <> 'DRAFT') AS m WHERE s.id = m.id""",
)


def _recompute(backfill: str) -> None:
    op.execute(f"ALTER TABLE agent_skills DISABLE TRIGGER {_LOCK_TRIGGER}")
    op.execute(backfill)
    op.execute(f"ALTER TABLE agent_skills ENABLE TRIGGER {_LOCK_TRIGGER}")


def upgrade() -> None:
    op.add_column(
        "agent_skills",
        sa.Column("risk_classes", postgresql.JSONB(), nullable=True, comment=_COMMENT),
    )
    op.execute("DROP FUNCTION IF EXISTS brutor_skill_manifest(varchar, text, text, json)")
    for statement in _FUNCTIONS:
        op.execute(statement)
    for statement in _RISK_CLASSES_CHECK:
        op.execute(statement)
    _recompute(_BACKFILL[0])


def downgrade() -> None:
    op.execute(
        f"ALTER TABLE agent_skills DROP CONSTRAINT IF EXISTS ck_agent_skills_risk_classes"
    )
    op.execute("DROP FUNCTION IF EXISTS brutor_skill_manifest(varchar, text, text, json, jsonb)")
    op.execute("DROP FUNCTION IF EXISTS brutor_skill_risk_classes_valid(jsonb)")
    for statement in _FUNCTIONS_BEFORE:
        op.execute(statement)
    _recompute(_BACKFILL_BEFORE[0])
    op.drop_column("agent_skills", "risk_classes")
