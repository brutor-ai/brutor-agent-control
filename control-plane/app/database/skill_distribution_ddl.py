# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""What the database guarantees of a version's distribution clearance (Postgres).

A clearance (`agent_skill_distribution_clearances`) is admission's
distribution decision for one version (`agent_skill_admission.service.
distribution_decision`), stored so the Core Gateway can read it: the gateway
serves a version's files to hosts (the MCP Skills extension, the Portal's
local install) only while an admitted clearance for exactly its content hash
is in force. The decision is made by the Control Plane, which holds the rule;
the database makes sure a stored decision never outlives what it was made
from:

* new scan evidence of the version (whoever records it: the Control Plane or
  the gateway's scan queue) deletes the version's clearance;
* an exception granted or revoked for the version deletes it;
* a new admission policy version deletes every clearance of the tenant;
* `content_hash` is 64 lower-case hex characters.

The two per-version triggers lock the version's row (`FOR NO KEY UPDATE`)
before they delete. Every decision is made under the same lock
(`agent_skill_distribution.lock_version`), so a decision and the change that
forgets it never interleave: a decision in flight is waited for and then
forgotten, and one that starts later sees the change. `NO KEY UPDATE` does
not conflict with the `KEY SHARE` locks the foreign keys take, so two
scanners settling one version queue instead of deadlocking. A new policy
version needs no lock: a decision made under the previous one names it
(`policy_version`), and the gateway and the sweep treat it as not in force.

A deleted clearance is "not cleared" (the gateway distributes nothing) until
the Control Plane decides again (`app/services/agent_skill_distribution.py`).
What changes with time alone (evidence ageing, an exception expiring) is the
clearance's `valid_until`; the scanner versions the decision was made with are
`scanner_versions`, and a Control Plane started with other pins drops the
clearances of the old ones (the seed step `skill_distribution_pins`).

Installed by the revision `skl6_mcp_distribution` and, for
`metadata.create_all` on Postgres (the test databases), by
`install_on_create`.
"""

from __future__ import annotations

from sqlalchemy import MetaData, event, text

FUNCTIONS = [
    """
CREATE OR REPLACE FUNCTION brutor_skill_clearance_forget_skill() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    -- The lock every distribution decision is made under: a decision in
    -- flight is waited for and then forgotten; one that starts later sees
    -- this change.
    PERFORM 1 FROM agent_skills WHERE id = NEW.skill_id FOR NO KEY UPDATE;
    DELETE FROM agent_skill_distribution_clearances WHERE skill_id = NEW.skill_id;
    RETURN NULL;
END
$$
""",
    """
CREATE OR REPLACE FUNCTION brutor_skill_clearance_forget_tenant() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM agent_skill_distribution_clearances WHERE tenant_id = NEW.tenant_id;
    RETURN NULL;
END
$$
""",
]

TRIGGERS_AND_CHECKS = [
    "DROP TRIGGER IF EXISTS trg_skill_clearance_new_evidence ON agent_skill_scan_evidence",
    """CREATE TRIGGER trg_skill_clearance_new_evidence AFTER INSERT ON agent_skill_scan_evidence
       FOR EACH ROW EXECUTE FUNCTION brutor_skill_clearance_forget_skill()""",
    "DROP TRIGGER IF EXISTS trg_skill_clearance_exception ON agent_skill_admission_exceptions",
    """CREATE TRIGGER trg_skill_clearance_exception AFTER INSERT OR UPDATE ON agent_skill_admission_exceptions
       FOR EACH ROW EXECUTE FUNCTION brutor_skill_clearance_forget_skill()""",
    "DROP TRIGGER IF EXISTS trg_skill_clearance_policy ON agent_skill_admission_policies",
    """CREATE TRIGGER trg_skill_clearance_policy AFTER INSERT ON agent_skill_admission_policies
       FOR EACH ROW EXECUTE FUNCTION brutor_skill_clearance_forget_tenant()""",
    """ALTER TABLE agent_skill_distribution_clearances ADD CONSTRAINT ck_skill_clearance_digest
         CHECK (content_hash ~ '^[0-9a-f]{64}$')""",
]

INSTALL = FUNCTIONS + TRIGGERS_AND_CHECKS

UNINSTALL = [
    "DROP TRIGGER IF EXISTS trg_skill_clearance_policy ON agent_skill_admission_policies",
    "DROP TRIGGER IF EXISTS trg_skill_clearance_exception ON agent_skill_admission_exceptions",
    "DROP TRIGGER IF EXISTS trg_skill_clearance_new_evidence ON agent_skill_scan_evidence",
    "DROP FUNCTION IF EXISTS brutor_skill_clearance_forget_tenant()",
    "DROP FUNCTION IF EXISTS brutor_skill_clearance_forget_skill()",
]

_TABLES = frozenset({
    "agent_skill_distribution_clearances", "agent_skill_scan_evidence", "agent_skill_admission_policies",
    "agent_skill_admission_exceptions",
})


def _install_after_create(target, connection, tables=None, **_kw) -> None:
    if connection.dialect.name != "postgresql":
        return
    if not _TABLES <= {t.name for t in (tables or ())}:
        return  # a partial create_all, or the tables were there already
    for statement in INSTALL:
        connection.execute(text(statement))


def install_on_create(metadata: MetaData) -> None:
    """Execute `INSTALL` after `metadata.create_all` on Postgres, when that call
    created the clearance table and the tables whose changes forget it."""
    event.listen(metadata, "after_create", _install_after_create)
