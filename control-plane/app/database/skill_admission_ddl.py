# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""What the database guarantees of admission (Postgres).

* Scan evidence and policy versions are append-only: an UPDATE is refused
  (a DELETE only comes with its skill or tenant, by cascade).
* An admission exception is fixed once granted, except that it may be
  revoked, once (`revoked_at`, `revoked_by`, `revoke_reason`, all set).
* A version's origin never becomes `manual` again once it is imported (zip,
  git): nothing makes imported content read as hand-written.
* Every digest is 64 lower-case hex characters.

Installed by the revision `skl4_admission` and, for `metadata.create_all` on
Postgres (the test databases), by `install_on_create`.
"""

from __future__ import annotations

from sqlalchemy import MetaData, event, text

REFUSED_SQLSTATE = "55000"

FUNCTIONS = [
    """
CREATE OR REPLACE FUNCTION brutor_admission_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'brutor: % rows are append-only', TG_TABLE_NAME USING ERRCODE = '55000';
END
$$
""",
    """
CREATE OR REPLACE FUNCTION brutor_admission_exception_revoke_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.revoked_at IS NULL
       AND NEW.revoked_at IS NOT NULL AND NEW.revoked_by IS NOT NULL
       AND NEW.revoke_reason IS NOT NULL AND length(btrim(NEW.revoke_reason)) > 0
       AND (NEW.id, NEW.tenant_id, NEW.skill_id, NEW.content_hash, NEW.scanner_id, NEW.kind,
            NEW.reason, NEW.expires_at, NEW.created_by, NEW.created_at)
           IS NOT DISTINCT FROM
           (OLD.id, OLD.tenant_id, OLD.skill_id, OLD.content_hash, OLD.scanner_id, OLD.kind,
            OLD.reason, OLD.expires_at, OLD.created_by, OLD.created_at)
    THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'brutor: an admission exception is only ever revoked, once' USING ERRCODE = '55000';
END
$$
""",
    """
CREATE OR REPLACE FUNCTION brutor_skill_origin_kept() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.origin_type IS DISTINCT FROM OLD.origin_type AND OLD.origin_type <> 'manual' THEN
        RAISE EXCEPTION 'brutor: an imported skill version keeps its origin (%)', OLD.origin_type
            USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END
$$
""",
]

TRIGGERS_AND_CHECKS = [
    "DROP TRIGGER IF EXISTS trg_skill_scan_evidence_append_only ON agent_skill_scan_evidence",
    """CREATE TRIGGER trg_skill_scan_evidence_append_only BEFORE UPDATE ON agent_skill_scan_evidence
       FOR EACH ROW EXECUTE FUNCTION brutor_admission_append_only()""",
    "DROP TRIGGER IF EXISTS trg_skill_admission_policy_append_only ON agent_skill_admission_policies",
    """CREATE TRIGGER trg_skill_admission_policy_append_only BEFORE UPDATE ON agent_skill_admission_policies
       FOR EACH ROW EXECUTE FUNCTION brutor_admission_append_only()""",
    "DROP TRIGGER IF EXISTS trg_skill_admission_exception_revoke_only ON agent_skill_admission_exceptions",
    """CREATE TRIGGER trg_skill_admission_exception_revoke_only BEFORE UPDATE ON agent_skill_admission_exceptions
       FOR EACH ROW EXECUTE FUNCTION brutor_admission_exception_revoke_only()""",
    "DROP TRIGGER IF EXISTS trg_agent_skill_origin_kept ON agent_skills",
    """CREATE TRIGGER trg_agent_skill_origin_kept BEFORE UPDATE OF origin_type ON agent_skills
       FOR EACH ROW EXECUTE FUNCTION brutor_skill_origin_kept()""",
    """ALTER TABLE agent_skill_scan_evidence ADD CONSTRAINT ck_skill_scan_evidence_digests CHECK (
         content_hash ~ '^[0-9a-f]{64}$'
         AND (rules_digest IS NULL OR rules_digest ~ '^[0-9a-f]{64}$')
         AND (policy_fingerprint IS NULL OR policy_fingerprint ~ '^[0-9a-f]{64}$'))""",
    """ALTER TABLE agent_skill_admission_exceptions ADD CONSTRAINT ck_skill_admission_exception_digest
         CHECK (content_hash ~ '^[0-9a-f]{64}$')""",
]

INSTALL = FUNCTIONS + TRIGGERS_AND_CHECKS

UNINSTALL = [
    "DROP TRIGGER IF EXISTS trg_agent_skill_origin_kept ON agent_skills",
    "DROP FUNCTION IF EXISTS brutor_skill_origin_kept()",
    "DROP FUNCTION IF EXISTS brutor_admission_exception_revoke_only() CASCADE",
    "DROP FUNCTION IF EXISTS brutor_admission_append_only() CASCADE",
]

_TABLES = frozenset({
    "agent_skills", "agent_skill_scan_evidence", "agent_skill_admission_policies",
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
    created the admission tables."""
    event.listen(metadata, "after_create", _install_after_create)


def is_refused(exc: BaseException) -> bool:
    orig = getattr(exc, "orig", None)
    code = getattr(orig, "pgcode", None) or getattr(getattr(orig, "diag", None), "sqlstate", None)
    return code == REFUSED_SQLSTATE and "brutor:" in str(orig)
