# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Agent Skills: strict conformance to the specification, and the canonical SKILL.md.

The six Agent Skills fields follow the specification at
agentskills/agentskills 83021e2be457a9b6679148719c1f6074f0ad975e
(`app/services/agent_skill_format`):

* `compatibility` and `allowed_tools` become text (they were JSON lists): a
  list becomes its entries joined by ", " (compatibility) or " "
  (allowed-tools, the specification's separator), a string stays itself.
  That is the only rewrite of a value: the type change.
* `license` widens to 1024 characters.
* `skill_md` (new): the canonical SKILL.md the renderer makes of the fields
  and the body; what every export, the Portal and the content identity read.
* `gateway_config` (new, `{}`): the version's gateway settings, which were
  keys of `metadata`. Nothing is moved: `metadata` keeps what it held.
* The version lock covers `skill_md` and `gateway_config`; the format's
  CHECKs (`_FORMAT_CHECKS`) are added.

# Every existing row is checked again (strict: no legacy mode)

With the format's own rules (`agent_skill_format.report.row_diagnostics`),
plus one rule of this revision only: a `metadata` key that was a product
setting (`approval_required`, `required_mcp_servers`, `tags`, ...) is
reported, because the gateway no longer reads it there. A row that conforms
gets its `skill_md`. A row that does not keeps its content as it was, gets
no `skill_md`, and records why in `validation_errors` (and in the log of
the revision), and it is never left publishable or served:

* a draft stays a draft: it cannot be validated or published until it is
  corrected (the next save renders its SKILL.md);
* a validated row returns to draft (its validation was of another format);
* a published or deprecated row is archived and disabled: what was served
  under rules that no longer hold is not served under these. A correction
  is a new version.

The checks are the format's code as it is at this revision; a later change
to the renderer is a revision of its own that renders `skill_md` again.

Revision ID: skl1_conformance
Revises: a028_model_comment_sync
Create Date: 2026-11-25
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql


revision: str = "skl1_conformance"
down_revision: Union[str, None] = "a028_model_comment_sync"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

TABLE = "agent_skills"
_LOCK_TRIGGER = "trg_agent_skills_version_lock"

#: The keys the gateway once read from `metadata` (now `gateway_config`).
FORMER_PRODUCT_KEYS = frozenset({
    "approval_required", "required_mcp_servers", "required_llm_models", "oauth_scopes_required",
    "rate_limit_tier", "tags", "category", "icon_name", "input_schema", "parameters", "cost_estimate_usd",
    "skill_type",
})

_SKILL_MD_COMMENT = (
    "The canonical SKILL.md (frontmatter of the six spec fields, then the body), rendered by "
    "app/services/agent_skill_format/skill_md.py on every write: the bytes every export, the Portal "
    "and the content identity read. NULL only for a row of an earlier format that does not conform: "
    "a draft or archived, never served (ck_agent_skills_skill_md_when_servable)."
)
_GATEWAY_COMMENT = (
    "The version's gateway settings (approval_required, required_mcp_servers, required_llm_models, "
    "oauth_scopes_required, rate_limit_tier, tags, category, icon_name, input_schema, parameters), "
    "canonical (app/services/agent_skill_format/gateway.py). Part of the content."
)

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
    r"""CREATE OR REPLACE FUNCTION brutor_skill_metadata_valid(p json) RETURNS boolean
LANGUAGE sql IMMUTABLE AS $valid$
SELECT CASE
    WHEN p IS NULL OR json_typeof(p) = 'null' THEN true
    WHEN json_typeof(p) <> 'object' THEN false
    ELSE NOT EXISTS (SELECT 1 FROM json_each(p) AS e WHERE json_typeof(e.value) <> 'string')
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
        IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.name IS DISTINCT FROM OLD.name OR NEW.version IS DISTINCT FROM OLD.version OR NEW.description IS DISTINCT FROM OLD.description OR NEW.license IS DISTINCT FROM OLD.license OR NEW.skill_md_content IS DISTINCT FROM OLD.skill_md_content OR NEW.skill_md_hash IS DISTINCT FROM OLD.skill_md_hash OR NEW.content_manifest IS DISTINCT FROM OLD.content_manifest OR NEW.content_hash IS DISTINCT FROM OLD.content_hash OR NEW.compatibility IS DISTINCT FROM OLD.compatibility OR NEW.allowed_tools IS DISTINCT FROM OLD.allowed_tools OR NEW.skill_md IS DISTINCT FROM OLD.skill_md OR NEW.metadata::jsonb IS DISTINCT FROM OLD.metadata::jsonb OR NEW.egress_allowlist::jsonb IS DISTINCT FROM OLD.egress_allowlist::jsonb OR NEW.gateway_config::jsonb IS DISTINCT FROM OLD.gateway_config::jsonb OR NEW.risk_classes::jsonb IS DISTINCT FROM OLD.risk_classes::jsonb OR NEW.disclosure_mode::text IS DISTINCT FROM OLD.disclosure_mode::text THEN
            RAISE EXCEPTION USING ERRCODE = '55000',
                MESSAGE = format('skill_version_locked: skill %s is %s; its content cannot change',
                                 OLD.id, lower(OLD.status::text));
        END IF;
    ELSIF TG_OP = 'UPDATE' AND OLD.status::text = 'VALIDATED' THEN
        IF NEW.status::text IN ('PUBLISHED', 'DEPRECATED', 'ARCHIVED') THEN
            -- What is published (or archived) is exactly what was validated.
            v_manifest := brutor_skill_manifest(NEW.id, NEW.skill_md_content, NEW.description, NEW.egress_allowlist, NEW.risk_classes);
            IF (NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.name IS DISTINCT FROM OLD.name OR NEW.version IS DISTINCT FROM OLD.version OR NEW.description IS DISTINCT FROM OLD.description OR NEW.license IS DISTINCT FROM OLD.license OR NEW.skill_md_content IS DISTINCT FROM OLD.skill_md_content OR NEW.skill_md_hash IS DISTINCT FROM OLD.skill_md_hash OR NEW.content_manifest IS DISTINCT FROM OLD.content_manifest OR NEW.content_hash IS DISTINCT FROM OLD.content_hash OR NEW.compatibility IS DISTINCT FROM OLD.compatibility OR NEW.allowed_tools IS DISTINCT FROM OLD.allowed_tools OR NEW.skill_md IS DISTINCT FROM OLD.skill_md OR NEW.metadata::jsonb IS DISTINCT FROM OLD.metadata::jsonb OR NEW.egress_allowlist::jsonb IS DISTINCT FROM OLD.egress_allowlist::jsonb OR NEW.gateway_config::jsonb IS DISTINCT FROM OLD.gateway_config::jsonb OR NEW.risk_classes::jsonb IS DISTINCT FROM OLD.risk_classes::jsonb OR NEW.disclosure_mode::text IS DISTINCT FROM OLD.disclosure_mode::text)
               OR encode(sha256(convert_to(v_manifest, 'UTF8')), 'hex') IS DISTINCT FROM OLD.content_hash THEN
                RAISE EXCEPTION USING ERRCODE = '55000',
                    MESSAGE = format('skill_version_locked: skill %s changed after it was validated; '
                                     'validate it again', OLD.id);
            END IF;
            RETURN NEW;
        END IF;
        IF NEW.status::text = 'VALIDATED' AND (NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.name IS DISTINCT FROM OLD.name OR NEW.version IS DISTINCT FROM OLD.version OR NEW.description IS DISTINCT FROM OLD.description OR NEW.license IS DISTINCT FROM OLD.license OR NEW.skill_md_content IS DISTINCT FROM OLD.skill_md_content OR NEW.skill_md_hash IS DISTINCT FROM OLD.skill_md_hash OR NEW.content_manifest IS DISTINCT FROM OLD.content_manifest OR NEW.content_hash IS DISTINCT FROM OLD.content_hash OR NEW.compatibility IS DISTINCT FROM OLD.compatibility OR NEW.allowed_tools IS DISTINCT FROM OLD.allowed_tools OR NEW.skill_md IS DISTINCT FROM OLD.skill_md OR NEW.metadata::jsonb IS DISTINCT FROM OLD.metadata::jsonb OR NEW.egress_allowlist::jsonb IS DISTINCT FROM OLD.egress_allowlist::jsonb OR NEW.gateway_config::jsonb IS DISTINCT FROM OLD.gateway_config::jsonb OR NEW.risk_classes::jsonb IS DISTINCT FROM OLD.risk_classes::jsonb OR NEW.disclosure_mode::text IS DISTINCT FROM OLD.disclosure_mode::text) THEN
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

_FORMAT_CHECKS: tuple = (
    r"""ALTER TABLE agent_skills DROP CONSTRAINT IF EXISTS ck_agent_skills_skill_md_when_servable""",
    r"""ALTER TABLE agent_skills ADD CONSTRAINT ck_agent_skills_skill_md_when_servable CHECK (status IN ('DRAFT', 'ARCHIVED') OR skill_md IS NOT NULL)""",
    r"""ALTER TABLE agent_skills DROP CONSTRAINT IF EXISTS ck_agent_skills_metadata""",
    r"""ALTER TABLE agent_skills ADD CONSTRAINT ck_agent_skills_metadata CHECK (skill_md IS NULL OR brutor_skill_metadata_valid(metadata))""",
    r"""ALTER TABLE agent_skills DROP CONSTRAINT IF EXISTS ck_agent_skills_gateway_config""",
    r"""ALTER TABLE agent_skills ADD CONSTRAINT ck_agent_skills_gateway_config CHECK (jsonb_typeof(gateway_config) = 'object')""",
)

_FUNCTIONS_BEFORE: tuple = (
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


class _Row:
    """The columns the format's checks read, as the revision found them."""

    def __init__(self, mapping) -> None:
        self.__dict__.update(mapping)
        self.skill_metadata = mapping["metadata"]
        self.gateway_config = {}

    def spec_fields(self):
        from app.services.agent_skill_format.skill_md import SkillFields

        return SkillFields(
            name=self.name, description=self.description, license=self.license,
            compatibility=self.compatibility, metadata=self.skill_metadata or None,
            allowed_tools=self.allowed_tools,
        )

    def render_skill_md(self):
        from app.services.agent_skill_format.diagnostics import FormatRefused
        from app.services.agent_skill_format.skill_md import render_skill_md

        try:
            return render_skill_md(self.spec_fields(), self.skill_md_content)
        except (FormatRefused, TypeError, AttributeError):
            return None


def _diagnostics(conn, row: _Row) -> list:
    from app.services.agent_skill_format.report import row_diagnostics

    files = [tuple(r) for r in conn.execute(sa.text(
        "SELECT filename, script_content, 'utf-8', octet_length(script_content) FROM agent_skill_scripts "
        "WHERE skill_id = :id UNION ALL "
        "SELECT filename, content, 'utf-8', octet_length(content) FROM agent_skill_resources WHERE skill_id = :id "
        "UNION ALL SELECT filename, content, coalesce(encoding, 'utf-8'), coalesce(size_bytes, octet_length(content)) "
        "FROM agent_skill_assets WHERE skill_id = :id"), {"id": row.id})]
    row.skill_md = row.render_skill_md()
    messages = [d.message for d in row_diagnostics(row, files)]
    if isinstance(row.skill_metadata, dict):
        for key in sorted(set(row.skill_metadata) & FORMER_PRODUCT_KEYS):
            messages.append(
                f"The metadata key {key!r} was a product setting; the gateway reads it from gateway_config now "
                "(brutor.skill.yaml `gateway:` in an import).")
    return messages


def _revalidate(conn) -> None:
    import logging

    log = logging.getLogger("alembic.skl1_conformance")
    rows = conn.execute(sa.text(
        "SELECT id, tenant_id, name, version, status::text AS status, description, license, compatibility, "
        "allowed_tools, metadata, skill_md_content FROM agent_skills ORDER BY id")).mappings().all()
    for mapping in rows:
        row = _Row(dict(mapping))
        problems = _diagnostics(conn, row)
        if not problems:
            conn.execute(sa.text("UPDATE agent_skills SET skill_md = :md WHERE id = :id"),
                         {"md": row.skill_md, "id": row.id})
            continue
        log.warning("skl1_conformance: skill %s (%s %s, %s) does not conform: %s",
                    row.id, row.name, row.version, row.status, " | ".join(problems))
        if row.status in ("PUBLISHED", "DEPRECATED"):
            conn.execute(sa.text(
                "UPDATE agent_skills SET status = 'ARCHIVED', enabled = false, skill_md = NULL, "
                "validation_errors = CAST(:errors AS json) WHERE id = :id"),
                {"errors": _json(problems), "id": row.id})
        elif row.status == "VALIDATED":
            conn.execute(sa.text(
                "UPDATE agent_skills SET status = 'DRAFT', content_manifest = NULL, content_hash = NULL, "
                "last_validated_at = NULL, skill_md = NULL, validation_errors = CAST(:errors AS json) "
                "WHERE id = :id"), {"errors": _json(problems), "id": row.id})
        else:
            conn.execute(sa.text(
                "UPDATE agent_skills SET skill_md = NULL, validation_errors = CAST(:errors AS json) "
                "WHERE id = :id"), {"errors": _json(problems), "id": row.id})


def _json(value) -> str:
    from app.database import stored_json

    return stored_json.dumps(value)


#: A JSON list of strings joined by `sep`, a JSON string itself, else NULL.
_JOIN_FUNCTION = """
CREATE FUNCTION pg_temp.skl1_join(p json, sep text) RETURNS text
LANGUAGE sql IMMUTABLE AS $join$
SELECT CASE json_typeof(p)
    WHEN 'array' THEN nullif((SELECT string_agg(x, sep) FROM json_array_elements_text(p) AS x), '')
    WHEN 'string' THEN p #>> '{}'
END
$join$
"""


def upgrade() -> None:
    op.execute(f"ALTER TABLE {TABLE} DISABLE TRIGGER {_LOCK_TRIGGER}")
    op.add_column(TABLE, sa.Column("skill_md", sa.Text(), nullable=True, comment=_SKILL_MD_COMMENT))
    op.add_column(TABLE, sa.Column("gateway_config", postgresql.JSONB(), nullable=False,
                                   server_default=sa.text("'{}'"), comment=_GATEWAY_COMMENT))
    # A type change may not hold a subquery: the join is a function of this
    # session only.
    op.execute(_JOIN_FUNCTION)
    op.alter_column(
        TABLE, "compatibility", type_=sa.Text(), existing_nullable=True,
        postgresql_using="pg_temp.skl1_join(compatibility, ', ')",
        comment="Environment requirements (spec: optional string, 1-500 chars, checked on every write)",
    )
    op.alter_column(
        TABLE, "allowed_tools", type_=sa.Text(), existing_nullable=True,
        postgresql_using="pg_temp.skl1_join(allowed_tools, ' ')",
        comment="Pre-approved tools, space-separated, as the author wrote them (spec: optional, experimental)",
    )
    op.alter_column(
        TABLE, "license", type_=sa.String(length=1024), existing_type=sa.String(length=100), existing_nullable=True,
        comment="License name or the name of a bundled licence file (spec: optional; 1-1024 chars)",
    )
    op.alter_column(
        TABLE, "metadata", existing_type=sa.JSON(), existing_nullable=True,
        comment="The spec's metadata: a map of string keys to string values, the author's own. "
                "Never product policy (that is gateway_config). NULL: none.",
    )
    op.alter_column(
        TABLE, "skill_md_content", existing_type=sa.Text(), existing_nullable=False,
        comment="The SKILL.md body: what follows the frontmatter's closing line, unchanged "
                "(spec recommends <5000 tokens)",
    )
    _revalidate(op.get_bind())
    for statement in _FUNCTIONS:
        op.execute(statement)
    for statement in _FORMAT_CHECKS:
        op.execute(statement)
    op.execute(f"ALTER TABLE {TABLE} ENABLE TRIGGER {_LOCK_TRIGGER}")


def downgrade() -> None:
    op.execute(f"ALTER TABLE {TABLE} DISABLE TRIGGER {_LOCK_TRIGGER}")
    for name in ("ck_agent_skills_gateway_config", "ck_agent_skills_metadata",
                 "ck_agent_skills_skill_md_when_servable"):
        op.execute(f"ALTER TABLE {TABLE} DROP CONSTRAINT IF EXISTS {name}")
    op.execute("DROP FUNCTION IF EXISTS brutor_skill_metadata_valid(json)")
    for statement in _FUNCTIONS_BEFORE:
        op.execute(statement)
    op.alter_column(TABLE, "license", type_=sa.String(length=100), existing_type=sa.String(length=1024),
                    existing_nullable=True, postgresql_using="left(license, 100)",
                    comment="License identifier (spec: optional, e.g. 'Apache-2.0', 'MIT', 'proprietary')")
    op.alter_column(TABLE, "allowed_tools", type_=sa.JSON(), existing_nullable=True,
                    postgresql_using="CASE WHEN allowed_tools IS NULL THEN NULL ELSE "
                                     "to_json(regexp_split_to_array(allowed_tools, '\\s+')) END",
                    comment="Pre-approved tool names the skill may invoke (spec: space-delimited in YAML)")
    op.alter_column(TABLE, "compatibility", type_=sa.JSON(), existing_nullable=True,
                    postgresql_using="CASE WHEN compatibility IS NULL THEN NULL ELSE "
                                     "json_build_array(compatibility) END",
                    comment="List of compatible agent identifiers (spec: optional)")
    op.alter_column(TABLE, "skill_md_content", existing_type=sa.Text(), existing_nullable=False,
                    comment="Full SKILL.md body below the YAML frontmatter (spec recommends <5000 tokens)")
    op.drop_column(TABLE, "gateway_config")
    op.drop_column(TABLE, "skill_md")
    op.execute(f"ALTER TABLE {TABLE} ENABLE TRIGGER {_LOCK_TRIGGER}")
