# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""What the database guarantees of the scan queue (Postgres).

The Control Plane inserts a scan request; the Core Gateway's scan worker
moves it on and settles it with one evidence row. The database holds both
writers to that:

* A request is queued for a version of its own tenant, for exactly the
  version's current content hash (a scan is never asked for content the
  version does not have), with no attempt and no lease.
* What a request asks (its tenant, version, content hash, scanner and
  pinned version, trigger, requester, creation and deadline) never changes.
* Its status moves only forward: queued -> running (a claim), running ->
  queued (a retry), running -> running (a claim of a lapsed lease), and
  queued or running -> done, failed or timeout. A queued request stays
  queued only with the same attempts (its next attempt may move). A settled request is fixed;
  attempts never go down.
* The content hash is 64 lower-case hex characters.

The evidence's composite key (`fk_skill_scan_evidence_request`) and its
unique `scan_request_id` hold each evidence row to exactly one request and
to what it asked.

Installed by the revision `skl4c_scan_queue` and, for `metadata.create_all`
on Postgres (the test databases), by `install_on_create`.
"""

from __future__ import annotations

from sqlalchemy import MetaData, event, text

INSTALL = [
    """
CREATE OR REPLACE FUNCTION brutor_scan_request_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'queued' OR NEW.attempts <> 0 OR NEW.lease_owner IS NOT NULL
           OR NEW.started_at IS NOT NULL OR NEW.completed_at IS NOT NULL THEN
            RAISE EXCEPTION 'brutor: a scan request is queued with no attempt' USING ERRCODE = '55000';
        END IF;
        PERFORM 1 FROM agent_skills s
         WHERE s.id = NEW.skill_id AND s.tenant_id = NEW.tenant_id AND s.content_hash = NEW.content_hash;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'brutor: a scan request names a version of its tenant and its current content hash'
                USING ERRCODE = '55000';
        END IF;
        RETURN NEW;
    END IF;
    IF (NEW.id, NEW.tenant_id, NEW.skill_id, NEW.content_hash, NEW.scanner_id, NEW.scanner_version,
        NEW.trigger, NEW.requested_by, NEW.created_at, NEW.deadline_at)
       IS DISTINCT FROM
       (OLD.id, OLD.tenant_id, OLD.skill_id, OLD.content_hash, OLD.scanner_id, OLD.scanner_version,
        OLD.trigger, OLD.requested_by, OLD.created_at, OLD.deadline_at) THEN
        RAISE EXCEPTION 'brutor: what a scan request asks never changes' USING ERRCODE = '55000';
    END IF;
    IF OLD.status IN ('done', 'failed', 'timeout') THEN
        RAISE EXCEPTION 'brutor: a settled scan request is fixed' USING ERRCODE = '55000';
    END IF;
    IF NEW.attempts < OLD.attempts THEN
        RAISE EXCEPTION 'brutor: a scan request''s attempts never go down' USING ERRCODE = '55000';
    END IF;
    IF OLD.status = 'queued' AND NEW.status = 'queued' AND NEW.attempts = OLD.attempts THEN
        RETURN NEW;  -- still waiting (its next attempt may move)
    END IF;
    IF NOT (
        (OLD.status = 'queued' AND NEW.status = 'running' AND NEW.attempts = OLD.attempts + 1)
        OR (OLD.status = 'running' AND NEW.status = 'running' AND NEW.attempts = OLD.attempts + 1)
        OR (OLD.status = 'running' AND NEW.status = 'queued' AND NEW.attempts = OLD.attempts)
        OR (NEW.status IN ('done', 'failed', 'timeout') AND NEW.attempts = OLD.attempts)
    ) THEN
        RAISE EXCEPTION 'brutor: a scan request cannot go from % to %', OLD.status, NEW.status
            USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END
$$
""",
    "DROP TRIGGER IF EXISTS trg_skill_scan_request_guard ON agent_skill_scan_requests",
    """CREATE TRIGGER trg_skill_scan_request_guard BEFORE INSERT OR UPDATE ON agent_skill_scan_requests
       FOR EACH ROW EXECUTE FUNCTION brutor_scan_request_guard()""",
    """ALTER TABLE agent_skill_scan_requests ADD CONSTRAINT ck_skill_scan_request_digest
         CHECK (content_hash ~ '^[0-9a-f]{64}$')""",
]

UNINSTALL = [
    "DROP FUNCTION IF EXISTS brutor_scan_request_guard() CASCADE",
]

_TABLES = frozenset({"agent_skill_scan_requests", "agent_skill_scan_evidence", "agent_skills"})


def _install_after_create(target, connection, tables=None, **_kw) -> None:
    if connection.dialect.name != "postgresql":
        return
    if not _TABLES <= {t.name for t in (tables or ())}:
        return  # a partial create_all, or the tables were there already
    for statement in INSTALL:
        connection.execute(text(statement))


def install_on_create(metadata: MetaData) -> None:
    """Execute `INSTALL` after `metadata.create_all` on Postgres, when that call
    created the scan queue."""
    event.listen(metadata, "after_create", _install_after_create)
