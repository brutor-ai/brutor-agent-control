# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Revocation, version pins and the active version, held by the database.

The admin API refuses these writes first with a `409`; the database is the
guarantee behind it (a direct statement, or two admin calls racing):

* `brutor_agent_skill_lifecycle_lock` (BEFORE INSERT, UPDATE or DELETE on
  `agent_skills`):

  - a row becomes `REVOKED` only from a status it was served in
    (`PUBLISHED`, `DEPRECATED`, `ARCHIVED`), never by an INSERT;
  - a `REVOKED` row stays revoked: its status and its revocation (reason,
    who, when) never change again;
  - a `REVOKED` row is not deleted while its tenant exists (the revocation is
    audit history); deleting the whole tenant still removes it, also row by
    row (`DELETING_TENANT`);
  - a `PUBLISHED` row that a group pins, or that is the tenant's active
    version of its name, is not deprecated or archived
    (`skill_version_in_use`): the pin or the selection is moved first.
    Revocation is never refused for that reason: the pins and the selection
    stay, and the name is unavailable where they apply (fail closed).

* `brutor_agent_skill_pin` (BEFORE INSERT or UPDATE on
  `resource_group_agent_skills`): a version is pinned only while it is
  `PUBLISHED`, and the pin records the version's name
  (`pinned_skill_name`), so the partial unique index
  `uix_rgas_one_pin_per_name` lets one group pin at most one version of a
  name. The skill row is locked (`FOR SHARE`), so a pin and a deprecation of
  the same version cannot interleave.

* `brutor_agent_skill_active_version` (BEFORE INSERT or UPDATE on
  `agent_skill_active_versions`): the selected version is of the tenant and
  the name it is selected for, and is `PUBLISHED` (row locked `FOR SHARE`).

The refusals raise SQLSTATE `55000` with a message that starts with the
refusal's code (`skill_revoked_final`, `skill_revoked_retained`,
`skill_revoke_refused`, `skill_version_in_use`, `skill_pin_refused`,
`skill_active_version_refused`).

`INSTALL` is executed by revision `skl3_lifecycle` and after
`Base.metadata.create_all` on Postgres (`install_on_create`), so a schema built
from the models and one built from the revisions are the same. A change here
needs a revision that executes `INSTALL` again (every statement is
`CREATE OR REPLACE` or drops first).
"""

from __future__ import annotations

from sqlalchemy import MetaData, event, text

REFUSED_SQLSTATE = "55000"
#: The setting that names the tenant a transaction deletes: the deletion of a
#: tenant takes its rows away before the tenant itself.
DELETING_TENANT = "brutor.deleting_tenant"

#: The statuses a version is revoked from (the ones it was served in).
_REVOCABLE_SQL = "('PUBLISHED', 'DEPRECATED', 'ARCHIVED')"

LIFECYCLE_FUNCTION = f"""
CREATE OR REPLACE FUNCTION brutor_agent_skill_lifecycle_lock() RETURNS trigger
LANGUAGE plpgsql AS $lifecycle$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.status::text = 'REVOKED'
           AND EXISTS (SELECT 1 FROM tenants WHERE id = OLD.tenant_id)
           AND current_setting('{DELETING_TENANT}', true) IS DISTINCT FROM OLD.tenant_id THEN
            RAISE EXCEPTION 'skill_revoked_retained: skill % version % is revoked; its record is kept',
                OLD.name, OLD.version USING ERRCODE = '{REFUSED_SQLSTATE}';
        END IF;
        RETURN OLD;
    END IF;

    IF TG_OP = 'INSERT' THEN
        IF NEW.status::text = 'REVOKED' THEN
            RAISE EXCEPTION 'skill_revoke_refused: a version is revoked from a status it was served in, '
                'never created revoked' USING ERRCODE = '{REFUSED_SQLSTATE}';
        END IF;
        RETURN NEW;
    END IF;

    IF OLD.status::text = 'REVOKED' THEN
        IF NEW.status::text <> 'REVOKED'
           OR NEW.revoked_at IS DISTINCT FROM OLD.revoked_at
           OR NEW.revoked_by IS DISTINCT FROM OLD.revoked_by
           OR NEW.revocation_reason IS DISTINCT FROM OLD.revocation_reason THEN
            RAISE EXCEPTION 'skill_revoked_final: skill % version % is revoked; its status and revocation '
                'do not change', OLD.name, OLD.version USING ERRCODE = '{REFUSED_SQLSTATE}';
        END IF;
        RETURN NEW;
    END IF;

    IF NEW.status::text = 'REVOKED' AND OLD.status::text NOT IN {_REVOCABLE_SQL} THEN
        RAISE EXCEPTION 'skill_revoke_refused: skill % version % is %, never served; only a published, '
            'deprecated or archived version is revoked', OLD.name, OLD.version, lower(OLD.status::text)
            USING ERRCODE = '{REFUSED_SQLSTATE}';
    END IF;

    IF OLD.status::text = 'PUBLISHED' AND NEW.status::text IN ('DEPRECATED', 'ARCHIVED')
       AND (EXISTS (SELECT 1 FROM resource_group_agent_skills
                     WHERE agent_skill_id = OLD.id AND version_pinned)
            OR EXISTS (SELECT 1 FROM agent_skill_active_versions WHERE agent_skill_id = OLD.id)) THEN
        RAISE EXCEPTION 'skill_version_in_use: skill % version % is pinned by a group or is the active '
            'version; move the pin or the selection first', OLD.name, OLD.version
            USING ERRCODE = '{REFUSED_SQLSTATE}';
    END IF;
    RETURN NEW;
END
$lifecycle$
"""

PIN_FUNCTION = f"""
CREATE OR REPLACE FUNCTION brutor_agent_skill_pin() RETURNS trigger
LANGUAGE plpgsql AS $pin$
DECLARE
    v_name text;
    v_status text;
BEGIN
    IF NOT NEW.version_pinned THEN
        NEW.pinned_skill_name := NULL;
        RETURN NEW;
    END IF;
    SELECT name, status::text INTO v_name, v_status
      FROM agent_skills WHERE id = NEW.agent_skill_id FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'skill_pin_refused: skill % does not exist', NEW.agent_skill_id
            USING ERRCODE = '{REFUSED_SQLSTATE}';
    END IF;
    IF (TG_OP = 'INSERT' OR NOT OLD.version_pinned OR OLD.agent_skill_id <> NEW.agent_skill_id)
       AND v_status <> 'PUBLISHED' THEN
        RAISE EXCEPTION 'skill_pin_refused: skill % is %; only a published version is pinned',
            NEW.agent_skill_id, lower(v_status) USING ERRCODE = '{REFUSED_SQLSTATE}';
    END IF;
    NEW.pinned_skill_name := v_name;
    RETURN NEW;
END
$pin$
"""

ACTIVE_FUNCTION = f"""
CREATE OR REPLACE FUNCTION brutor_agent_skill_active_version() RETURNS trigger
LANGUAGE plpgsql AS $active$
DECLARE
    v_tenant text;
    v_name text;
    v_status text;
BEGIN
    SELECT tenant_id, name, status::text INTO v_tenant, v_name, v_status
      FROM agent_skills WHERE id = NEW.agent_skill_id FOR SHARE;
    IF NOT FOUND OR v_tenant <> NEW.tenant_id OR v_name <> NEW.skill_name THEN
        RAISE EXCEPTION 'skill_active_version_refused: skill % is not a version of % in this tenant',
            NEW.agent_skill_id, NEW.skill_name USING ERRCODE = '{REFUSED_SQLSTATE}';
    END IF;
    IF v_status <> 'PUBLISHED' THEN
        RAISE EXCEPTION 'skill_active_version_refused: skill % is %; only a published version is selected',
            NEW.agent_skill_id, lower(v_status) USING ERRCODE = '{REFUSED_SQLSTATE}';
    END IF;
    RETURN NEW;
END
$active$
"""

INSTALL: tuple[str, ...] = (
    LIFECYCLE_FUNCTION,
    PIN_FUNCTION,
    ACTIVE_FUNCTION,
    "DROP TRIGGER IF EXISTS trg_agent_skills_lifecycle_lock ON agent_skills",
    "CREATE TRIGGER trg_agent_skills_lifecycle_lock BEFORE INSERT OR UPDATE OR DELETE ON agent_skills "
    "FOR EACH ROW EXECUTE FUNCTION brutor_agent_skill_lifecycle_lock()",
    "DROP TRIGGER IF EXISTS trg_rgas_pin ON resource_group_agent_skills",
    "CREATE TRIGGER trg_rgas_pin BEFORE INSERT OR UPDATE ON resource_group_agent_skills "
    "FOR EACH ROW EXECUTE FUNCTION brutor_agent_skill_pin()",
    "DROP TRIGGER IF EXISTS trg_agent_skill_active_versions ON agent_skill_active_versions",
    "CREATE TRIGGER trg_agent_skill_active_versions BEFORE INSERT OR UPDATE ON agent_skill_active_versions "
    "FOR EACH ROW EXECUTE FUNCTION brutor_agent_skill_active_version()",
)

UNINSTALL: tuple[str, ...] = (
    "DROP TRIGGER IF EXISTS trg_agent_skill_active_versions ON agent_skill_active_versions",
    "DROP TRIGGER IF EXISTS trg_rgas_pin ON resource_group_agent_skills",
    "DROP TRIGGER IF EXISTS trg_agent_skills_lifecycle_lock ON agent_skills",
    "DROP FUNCTION IF EXISTS brutor_agent_skill_active_version()",
    "DROP FUNCTION IF EXISTS brutor_agent_skill_pin()",
    "DROP FUNCTION IF EXISTS brutor_agent_skill_lifecycle_lock()",
)

#: The refusal codes, in the order of the docstring.
REFUSAL_CODES = (
    "skill_revoked_final",
    "skill_revoked_retained",
    "skill_revoke_refused",
    "skill_version_in_use",
    "skill_pin_refused",
    "skill_active_version_refused",
)

_TABLES = frozenset({"agent_skills", "resource_group_agent_skills", "agent_skill_active_versions"})


def refusal_code(exc: BaseException):
    """The refusal code of the database's lifecycle refusal, or None for any
    other error."""
    orig = getattr(exc, "orig", None)
    if getattr(orig, "pgcode", None) != REFUSED_SQLSTATE:
        return None
    message = str(orig)
    for code in REFUSAL_CODES:
        if message.startswith(code) or f"\n{code}" in message or f" {code}:" in message:
            return code
    return None


def _install_after_create(target, connection, tables=None, **_kw) -> None:
    if connection.dialect.name != "postgresql":
        return
    if not _TABLES <= {t.name for t in (tables or ())}:
        return  # a partial create_all, or the tables were there already
    for statement in INSTALL:
        connection.execute(text(statement))


def install_on_create(metadata: MetaData) -> None:
    """Execute `INSTALL` after `metadata.create_all` on Postgres, when that call
    created the tables it guards."""
    event.listen(metadata, "after_create", _install_after_create)
