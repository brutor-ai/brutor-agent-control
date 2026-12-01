# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""What the database guarantees of the dependency inventory (Postgres).

* An inventory and its dependencies are fixed once written: an UPDATE is
  refused (a DELETE only comes with its skill or tenant, by cascade).
* An inventory's content hash is 64 lower-case hex characters.
* Scan evidence names reasons (`incomplete_reasons`) only for an incomplete
  analysis.

Installed by the revision `skl4b_inventory` and, for `metadata.create_all` on
Postgres (the test databases), by `install_on_create`.
"""

from __future__ import annotations

from sqlalchemy import MetaData, event, text

INSTALL = [
    """
CREATE OR REPLACE FUNCTION brutor_inventory_fixed() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'brutor: % rows are fixed once written', TG_TABLE_NAME USING ERRCODE = '55000';
END
$$
""",
    "DROP TRIGGER IF EXISTS trg_skill_dependency_inventory_fixed ON agent_skill_dependency_inventories",
    """CREATE TRIGGER trg_skill_dependency_inventory_fixed BEFORE UPDATE ON agent_skill_dependency_inventories
       FOR EACH ROW EXECUTE FUNCTION brutor_inventory_fixed()""",
    "DROP TRIGGER IF EXISTS trg_skill_inventory_dependency_fixed ON agent_skill_inventory_dependencies",
    """CREATE TRIGGER trg_skill_inventory_dependency_fixed BEFORE UPDATE ON agent_skill_inventory_dependencies
       FOR EACH ROW EXECUTE FUNCTION brutor_inventory_fixed()""",
    """ALTER TABLE agent_skill_dependency_inventories ADD CONSTRAINT ck_skill_dependency_inventory_digest
         CHECK (content_hash ~ '^[0-9a-f]{64}$')""",
    # Only an incomplete analysis says why it is partial.
    """ALTER TABLE agent_skill_scan_evidence ADD CONSTRAINT ck_skill_scan_evidence_incomplete_reasons
         CHECK (json_typeof(incomplete_reasons) = 'array'
                AND (status = 'incomplete' OR json_array_length(incomplete_reasons) = 0))""",
]

UNINSTALL = [
    "DROP FUNCTION IF EXISTS brutor_inventory_fixed() CASCADE",
]

_TABLES = frozenset({"agent_skill_dependency_inventories", "agent_skill_inventory_dependencies",
                     "agent_skill_scan_evidence"})


def _install_after_create(target, connection, tables=None, **_kw) -> None:
    if connection.dialect.name != "postgresql":
        return
    if not _TABLES <= {t.name for t in (tables or ())}:
        return  # a partial create_all, or the tables were there already
    for statement in INSTALL:
        connection.execute(text(statement))


def install_on_create(metadata: MetaData) -> None:
    """Execute `INSTALL` after `metadata.create_all` on Postgres, when that call
    created the inventory tables."""
    event.listen(metadata, "after_create", _install_after_create)
