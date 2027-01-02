# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""What the database guarantees of a skill version's original (Postgres).

* `brutor_agent_skill_original_lock` on `agent_skills`: the original of a fixed
  version (`app/services/agent_skill_original.py`) changes once, when none was
  known that belongs to its files, and only to one that does.
* `brutor_agent_skill_block_list` and `brutor_agent_skill_blocks_guard`
  (`skill_block_list_ddl`) once more: an entry for a content hash holds for the
  files its version was imported from too, in both directions, and an entry
  learns that original once.

Installed by the revision `sod1_skill_original_digest`, and by
`metadata.create_all` on Postgres, after `skill_block_list_ddl`.
"""

from __future__ import annotations

from sqlalchemy import MetaData, event, text

from app.database import skill_block_list_ddl as blocks

_FILES = "b.bundle_digest = NEW.bundle_digest"
#: The same files, in our form or as they came. (A draft has no digest yet: its
#: import is refused by the service, which reads its files.)
_FILES_OR_ORIGINAL = """NEW.bundle_digest IN (b.bundle_digest, b.original_digest)
                                                 OR (NEW.original_bundle_digest = NEW.bundle_digest
                                                     AND NEW.original_digest IN (b.bundle_digest, b.original_digest))"""

_BLOCK_LIST = next(s for s in blocks.INSTALL if "FUNCTION brutor_agent_skill_block_list()" in s)
_GUARD = next(s for s in blocks.INSTALL if "FUNCTION brutor_agent_skill_blocks_guard()" in s)
assert _BLOCK_LIST.count(_FILES) == 1 and _GUARD.count("IF OLD.lifted_at IS NOT NULL") == 1

#: The two functions as `sbl1_skill_block_list` installed them (the downgrade).
BEFORE = [_BLOCK_LIST, _GUARD]

INSTALL = [
    _BLOCK_LIST.replace(_FILES, _FILES_OR_ORIGINAL),
    _GUARD.replace("    IF OLD.lifted_at IS NOT NULL", """    IF OLD.original_digest IS NULL AND NEW.original_digest IS NOT NULL THEN
        OLD.original_digest := NEW.original_digest;
        IF NEW IS NOT DISTINCT FROM OLD THEN
            RETURN NEW;  -- its version's original became known
        END IF;
    END IF;
    IF NEW.original_digest IS DISTINCT FROM OLD.original_digest THEN
        RAISE EXCEPTION 'brutor: the original an entry of the block list holds for does not change' USING ERRCODE = '55000';
    END IF;
    IF OLD.lifted_at IS NOT NULL"""),
    f"""
CREATE OR REPLACE FUNCTION brutor_agent_skill_original_lock() RETURNS trigger
LANGUAGE plpgsql AS $original$
BEGIN
    IF OLD.status::text IN ('DRAFT', 'VALIDATED')
       OR (NEW.original_digest, NEW.original_bundle_digest)
          IS NOT DISTINCT FROM (OLD.original_digest, OLD.original_bundle_digest) THEN
        RETURN NEW;
    END IF;
    IF OLD.original_bundle_digest IS NOT DISTINCT FROM OLD.bundle_digest
       OR NEW.original_bundle_digest IS DISTINCT FROM NEW.bundle_digest THEN
        RAISE EXCEPTION 'skill_version_locked: skill % is %; what it was imported from cannot change',
            OLD.id, lower(OLD.status::text) USING ERRCODE = '{blocks.REFUSED_SQLSTATE}';
    END IF;
    RETURN NEW;
END
$original$
""",
    "DROP TRIGGER IF EXISTS trg_agent_skills_original_lock ON agent_skills",
    """CREATE TRIGGER trg_agent_skills_original_lock
       BEFORE UPDATE OF original_digest, original_bundle_digest ON agent_skills
       FOR EACH ROW EXECUTE FUNCTION brutor_agent_skill_original_lock()""",
]

UNINSTALL = ["DROP FUNCTION IF EXISTS brutor_agent_skill_original_lock() CASCADE", *BEFORE]

_TABLES = frozenset({"agent_skill_blocks", "agent_skills"})


def _install_after_create(target, connection, tables=None, **_kw) -> None:
    if connection.dialect.name != "postgresql" or not _TABLES <= {t.name for t in (tables or ())}:
        return
    for statement in INSTALL:
        connection.execute(text(statement))


def install_on_create(metadata: MetaData) -> None:
    """Execute `INSTALL` after `metadata.create_all` on Postgres, when that call
    created the tables. Registered after `skill_block_list_ddl`'s."""
    event.listen(metadata, "after_create", _install_after_create)
