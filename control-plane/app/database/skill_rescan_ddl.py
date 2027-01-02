# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""What the database guarantees of the rescan results (Postgres).

* A result is fixed once written: an UPDATE is refused (a DELETE only comes
  with its evidence, skill or tenant, by cascade).
* It is about its evidence: the same version, content hash and scanner.

Installed by the revision `sks1_skill_security` and, for
`metadata.create_all` on Postgres (the test databases), by
`install_on_create`.
"""

from __future__ import annotations

from sqlalchemy import MetaData, event, text

INSTALL = [
    """
CREATE OR REPLACE FUNCTION brutor_rescan_result_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        RAISE EXCEPTION 'brutor: a rescan result is fixed once written' USING ERRCODE = '55000';
    END IF;
    PERFORM 1 FROM agent_skill_scan_evidence e
     WHERE e.id = NEW.evidence_id AND e.tenant_id = NEW.tenant_id AND e.skill_id = NEW.skill_id
       AND e.content_hash = NEW.content_hash AND e.scanner_id = NEW.scanner_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'brutor: a rescan result names its evidence''s version, content and scanner'
            USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END
$$
""",
    "DROP TRIGGER IF EXISTS trg_skill_rescan_result_guard ON agent_skill_rescan_results",
    """CREATE TRIGGER trg_skill_rescan_result_guard BEFORE INSERT OR UPDATE ON agent_skill_rescan_results
       FOR EACH ROW EXECUTE FUNCTION brutor_rescan_result_guard()""",
]

UNINSTALL = [
    "DROP FUNCTION IF EXISTS brutor_rescan_result_guard() CASCADE",
]

_TABLES = frozenset({"agent_skill_rescan_results", "agent_skill_scan_evidence"})


def _install_after_create(target, connection, tables=None, **_kw) -> None:
    if connection.dialect.name != "postgresql":
        return
    if not _TABLES <= {t.name for t in (tables or ())}:
        return  # a partial create_all, or the tables were there already
    for statement in INSTALL:
        connection.execute(text(statement))


def install_on_create(metadata: MetaData) -> None:
    """Execute `INSTALL` after `metadata.create_all` on Postgres, when that call
    created the table."""
    event.listen(metadata, "after_create", _install_after_create)
