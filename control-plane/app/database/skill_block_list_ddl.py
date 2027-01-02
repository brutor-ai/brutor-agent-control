# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""What the database guarantees of the block list for skills (Postgres).

The admin API refuses first, with a `409` and the reason; the database is the
guarantee behind it, whoever writes.

* `brutor_agent_skill_block_list` on `agent_skills`: while a live entry of the
  tenant matches a version (its content hash, the same files, or the
  repository its lineage came from: that one, or an owner above it), the version is not published,
  not switched on, not switched to standard distribution, and no version is
  imported or synchronised from there. What is there already stays as it is:
  adding an entry revokes, this function only refuses.

  **No window.** The function takes the tenant's lock shared before it looks;
  adding an entry takes it alone (`lock` in
  `app/services/agent_skill_block_list.py`), then writes the entry, then reads
  the versions it matches. So a publication either commits before the entry
  is written, and the entry finds the version published, or it waits and sees
  the entry. (Each statement of a volatile function reads what is committed
  when it starts.) Its name comes last among the row's triggers: they fire in
  order of name, and the version lock fixes the content hash and the digest of
  the files.

* `brutor_agent_skill_repository_lock` on `agent_skills`: the repository of a
  version that is not a draft or validated does not change, like the rest of
  its provenance (`skill_version_lock`), and a synchronised version always
  names it (`ck_agent_skills_source_repository`): the list compares nothing
  else.

* `brutor_agent_skill_blocks_guard` on `agent_skill_blocks`: an entry changes
  once, when it is lifted, and only that. It is not deleted while its tenant
  exists, but by the deletion of the tenant
  (`skill_lifecycle_ddl.DELETING_TENANT`).

The refusals raise SQLSTATE `55000`; a refused version's message starts with
`skill_blocked`.

Installed by the revision `sbl1_skill_block_list` and, for
`metadata.create_all` on Postgres (the test databases), by
`install_on_create`.
"""

from __future__ import annotations

from sqlalchemy import MetaData, event, text

from app.constants.agent_skill_block_list import BLOCKED_CODE
from app.constants.agent_skill_provenance import GIT_DIGEST_PREFIX

REFUSED_SQLSTATE = "55000"
#: The name of the tenant's lock, before the tenant's id.
LOCK_PREFIX = "skill_block_list:"
CHECK_REPOSITORY = "ck_agent_skills_source_repository"

INSTALL = [
    f"""
CREATE OR REPLACE FUNCTION brutor_agent_skill_block_list() RETURNS trigger
LANGUAGE plpgsql VOLATILE AS $block$
DECLARE
    v_what text;
    v_id text;
    v_reason text;
    v_match text;
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.status::text IN ('PUBLISHED', 'DEPRECATED') THEN
            v_what := 'published';
        ELSIF NEW.origin_type IN ('git', 'zip') THEN
            v_what := 'imported';
        END IF;
    ELSIF NEW.status::text = 'PUBLISHED' AND OLD.status::text <> 'PUBLISHED' THEN
        v_what := 'published';
    ELSIF NEW.enabled AND NOT OLD.enabled THEN
        v_what := 'switched on';
    ELSIF NEW.distribution_enabled AND NOT OLD.distribution_enabled THEN
        v_what := 'distributed';
    END IF;
    IF v_what IS NULL THEN
        RETURN NEW;
    END IF;
    PERFORM pg_advisory_xact_lock_shared(hashtextextended('{LOCK_PREFIX}' || NEW.tenant_id, 0));
    SELECT b.id, b.reason, CASE WHEN b.kind = 'repository' THEN 'its repository is'
                                WHEN b.value = NEW.content_hash THEN 'this exact content is'
                                ELSE 'a version with the same files is' END
      INTO v_id, v_reason, v_match
      FROM agent_skill_blocks b
     WHERE b.tenant_id = NEW.tenant_id AND b.lifted_at IS NULL
       AND ((b.kind = 'content_hash' AND (b.value = NEW.content_hash OR b.bundle_digest = NEW.bundle_digest))
            OR (b.kind = 'repository' AND (b.value = NEW.source_repository
                                           OR starts_with(NEW.source_repository, b.value || '/'))))
     ORDER BY b.kind, (b.value = NEW.content_hash) IS TRUE DESC, length(b.value) DESC, b.created_at LIMIT 1;
    IF FOUND THEN
        RAISE EXCEPTION '{BLOCKED_CODE}: skill % version % is not %: % on the block list (%): %',
            NEW.name, NEW.version, v_what, v_match, v_id, v_reason USING ERRCODE = '{REFUSED_SQLSTATE}';
    END IF;
    RETURN NEW;
END
$block$
""",
    f"""
CREATE OR REPLACE FUNCTION brutor_agent_skill_repository_lock() RETURNS trigger
LANGUAGE plpgsql AS $repository$
BEGIN
    IF NEW.source_repository IS DISTINCT FROM OLD.source_repository
       AND OLD.status::text NOT IN ('DRAFT', 'VALIDATED') THEN
        RAISE EXCEPTION 'skill_version_locked: skill % is %; its provenance cannot change',
            OLD.id, lower(OLD.status::text) USING ERRCODE = '{REFUSED_SQLSTATE}';
    END IF;
    RETURN NEW;
END
$repository$
""",
    """
CREATE OR REPLACE FUNCTION brutor_agent_skill_blocks_guard() RETURNS trigger
LANGUAGE plpgsql AS $guard$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF EXISTS (SELECT 1 FROM tenants WHERE id = OLD.tenant_id)
           AND current_setting('brutor.deleting_tenant', true) IS DISTINCT FROM OLD.tenant_id THEN
            RAISE EXCEPTION 'brutor: an entry of the block list is lifted, not deleted' USING ERRCODE = '55000';
        END IF;
        RETURN OLD;
    END IF;
    IF OLD.lifted_at IS NOT NULL OR NEW.lifted_at IS NULL
       OR (NEW.id, NEW.tenant_id, NEW.kind, NEW.value, NEW.bundle_digest, NEW.reason, NEW.created_by, NEW.created_at)
          IS DISTINCT FROM (OLD.id, OLD.tenant_id, OLD.kind, OLD.value, OLD.bundle_digest, OLD.reason,
                               OLD.created_by, OLD.created_at) THEN
        RAISE EXCEPTION 'brutor: an entry of the block list changes once, when it is lifted' USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END
$guard$
""",
    f"ALTER TABLE agent_skills DROP CONSTRAINT IF EXISTS {CHECK_REPOSITORY}",
    f"""ALTER TABLE agent_skills ADD CONSTRAINT {CHECK_REPOSITORY} CHECK (
          (coalesce(source_digest, '') LIKE '{GIT_DIGEST_PREFIX}%') = (source_repository IS NOT NULL)
          AND source_repository IS NOT DISTINCT FROM lower(source_repository))""",
    "DROP TRIGGER IF EXISTS trg_agent_skills_repository_lock ON agent_skills",
    """CREATE TRIGGER trg_agent_skills_repository_lock BEFORE UPDATE OF source_repository ON agent_skills
       FOR EACH ROW EXECUTE FUNCTION brutor_agent_skill_repository_lock()""",
    "DROP TRIGGER IF EXISTS trg_agent_skills_zz_block_list ON agent_skills",
    """CREATE TRIGGER trg_agent_skills_zz_block_list
       BEFORE INSERT OR UPDATE OF status, enabled, distribution_enabled ON agent_skills
       FOR EACH ROW EXECUTE FUNCTION brutor_agent_skill_block_list()""",
    "DROP TRIGGER IF EXISTS trg_agent_skill_blocks_guard ON agent_skill_blocks",
    """CREATE TRIGGER trg_agent_skill_blocks_guard BEFORE UPDATE OR DELETE ON agent_skill_blocks
       FOR EACH ROW EXECUTE FUNCTION brutor_agent_skill_blocks_guard()""",
]

UNINSTALL = [
    f"ALTER TABLE agent_skills DROP CONSTRAINT IF EXISTS {CHECK_REPOSITORY}",
    "DROP FUNCTION IF EXISTS brutor_agent_skill_repository_lock() CASCADE",
    "DROP FUNCTION IF EXISTS brutor_agent_skill_block_list() CASCADE",
    "DROP FUNCTION IF EXISTS brutor_agent_skill_blocks_guard() CASCADE",
]

_TABLES = frozenset({"agent_skill_blocks", "agent_skills"})


def is_blocked_error(exc: BaseException) -> bool:
    """The database's refusal of a blocked version."""
    orig = getattr(exc, "orig", None)
    return getattr(orig, "pgcode", None) == REFUSED_SQLSTATE and str(orig).startswith(f"{BLOCKED_CODE}:")


def _install_after_create(target, connection, tables=None, **_kw) -> None:
    if connection.dialect.name != "postgresql":
        return
    if not _TABLES <= {t.name for t in (tables or ())}:
        return  # a partial create_all, or the tables were there already
    for statement in INSTALL:
        connection.execute(text(statement))


def install_on_create(metadata: MetaData) -> None:
    """Execute `INSTALL` after `metadata.create_all` on Postgres, when that call
    created the tables."""
    event.listen(metadata, "after_create", _install_after_create)
