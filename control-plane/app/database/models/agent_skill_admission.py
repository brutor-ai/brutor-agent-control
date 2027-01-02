# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Agent Skill admission: scan evidence, the tenant's admission policy (each
version of it), and admission exceptions.

* `agent_skill_scan_requests`: the scan queue. The Control Plane queues a
  request (one version's exact content hash, one scanner, the version the
  image pins); the Core Gateway's scan worker claims it under a lease
  (`SELECT ... FOR UPDATE SKIP LOCKED`), has the skill runner scan the
  content and settles it with exactly one evidence row. The Control Plane
  never calls the runner. A runtime record, like an execution: the Control
  Plane inserts it, the core moves it on (`app/database/skill_scan_queue_ddl.py`
  holds the transitions, Postgres).
* `agent_skill_scan_evidence`: one row per settled scan request: one scan
  of one version (a skill row) by one scanner, bound to the exact content hash scanned and to the
  scanner's id, version and rules digest. Normalised, redacted findings only
  (rule id, category, severity, analyser, file path, line) and, for an
  incomplete analysis, its reason codes: nothing of the content, and no raw
  scanner output. Append-only: the database refuses an
  update, and holds every digest to 64 lower-case hex characters
  (`app/database/skill_admission_ddl.py`, Postgres).
* `agent_skill_rescan_results`: what each evidence row of a published
  version meant for it, once per row (`agent_skill_admission/rescan.py`):
  whether the version would still be admitted, and what was done (nothing,
  an alert, the version switched off). Fixed once written
  (`app/database/skill_rescan_ddl.py`, Postgres).
* `agent_skill_admission_policies`: each version of a tenant's policy, the
  newest in force (none stored: the default, version 0). Append-only.
* `agent_skill_admission_exceptions`: an administrator's waiver of one
  scanner requirement, or one of the content check's, for one content hash of one version, with a reason
  and an expiry; revocable, otherwise fixed.

Both editions (Community).
"""

from __future__ import annotations

from typing import Any, Dict

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.sql import func

from app.database import Base


def _iso(dt) -> Any:
    return dt.isoformat() if dt else None


class AgentSkillScanRequest(Base):
    __tablename__ = "agent_skill_scan_requests"
    __table_args__ = (
        CheckConstraint("status IN ('queued','running','done','failed','timeout')",
                        name="ck_skill_scan_request_status"),
        CheckConstraint("attempts >= 0", name="ck_skill_scan_request_attempts"),
        CheckConstraint("(status = 'running') = (lease_owner IS NOT NULL AND lease_expires_at IS NOT NULL)",
                        name="ck_skill_scan_request_lease"),
        CheckConstraint("(status IN ('done','failed','timeout')) = (completed_at IS NOT NULL)",
                        name="ck_skill_scan_request_completed"),
        CheckConstraint("deadline_at > created_at", name="ck_skill_scan_request_deadline"),
        # The target of the evidence's composite key: a settled scan's evidence
        # names exactly the request's tenant, version, content and scanner.
        UniqueConstraint("id", "tenant_id", "skill_id", "content_hash", "scanner_id",
                         name="uq_skill_scan_request_binding"),
        # At most one pending scan of one content hash by one scanner.
        Index("uq_skill_scan_request_pending", "tenant_id", "skill_id", "content_hash", "scanner_id",
              unique=True, postgresql_where=text("status IN ('queued','running')"),
              sqlite_where=text("status IN ('queued','running')")),
        Index("ix_skill_scan_request_claim", "status", "next_attempt_at"),
        Index("ix_skill_scan_request_lookup", "tenant_id", "skill_id", "content_hash", "scanner_id", "created_at"),
    )

    id = Column(String(255), primary_key=True, comment="sq-<ULID>")
    tenant_id = Column(String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    skill_id = Column(String(255), ForeignKey("agent_skills.id", ondelete="CASCADE"), nullable=False,
                      comment="The version (skill row) to scan; the database holds it to the tenant")
    content_hash = Column(String(64), nullable=False,
                          comment="The version's content hash when queued (the database holds it to the "
                                  "version's): the scan and its evidence bind to it")
    scanner_id = Column(String(64), nullable=False)
    scanner_version = Column(String(64), nullable=False,
                             comment="The scanner version the images pin: an answer of another is an error")
    status = Column(String(16), nullable=False, default="queued")
    trigger = Column(String(16), nullable=False)
    requested_by = Column(String(255), nullable=True)
    attempts = Column(Integer, nullable=False, default=0, comment="Claims so far (the Core Gateway's worker)")
    lease_owner = Column(String(64), nullable=True, comment="The worker that holds a running request")
    lease_expires_at = Column(DateTime(timezone=True), nullable=True,
                              comment="Past it, a running request is claimed again (a worker that stopped)")
    next_attempt_at = Column(DateTime(timezone=True), nullable=False,
                             comment="A queued request is not claimed before it (a retry's backoff)")
    deadline_at = Column(DateTime(timezone=True), nullable=False,
                         comment="Past it, the request is timeout, never clean")
    error_code = Column(String(64), nullable=True,
                        comment="The last attempt's failure, or why the request failed: a code, never text")
    created_at = Column(DateTime(timezone=True), nullable=False)
    started_at = Column(DateTime(timezone=True), nullable=True, comment="Its first claim")
    completed_at = Column(DateTime(timezone=True), nullable=True)

    @property
    def pending(self) -> bool:
        return self.status in ("queued", "running")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "skill_id": self.skill_id,
            "content_hash": self.content_hash,
            "scanner_id": self.scanner_id,
            "scanner_version": self.scanner_version,
            "status": self.status,
            "trigger": self.trigger,
            "requested_by": self.requested_by,
            "attempts": self.attempts,
            "error_code": self.error_code,
            "created_at": _iso(self.created_at),
            "started_at": _iso(self.started_at),
            "completed_at": _iso(self.completed_at),
            "deadline_at": _iso(self.deadline_at),
        }


class AgentSkillScanEvidence(Base):
    __tablename__ = "agent_skill_scan_evidence"
    __table_args__ = (
        # The evidence of exactly one request, and of exactly what it asked.
        ForeignKeyConstraint(
            ["scan_request_id", "tenant_id", "skill_id", "content_hash", "scanner_id"],
            ["agent_skill_scan_requests.id", "agent_skill_scan_requests.tenant_id",
             "agent_skill_scan_requests.skill_id", "agent_skill_scan_requests.content_hash",
             "agent_skill_scan_requests.scanner_id"],
            ondelete="CASCADE", name="fk_skill_scan_evidence_request",
        ),
        UniqueConstraint("scan_request_id", name="uq_skill_scan_evidence_request"),
        CheckConstraint(
            "status IN ('clean','findings','error','timeout','not_run','incomplete')",
            name="ck_skill_scan_evidence_status",
        ),
        CheckConstraint(
            "max_severity IS NULL OR max_severity IN ('info','low','medium','high','critical')",
            name="ck_skill_scan_evidence_severity",
        ),
        CheckConstraint("findings_count >= 0", name="ck_skill_scan_evidence_findings_count"),
        CheckConstraint(
            "status NOT IN ('clean','findings','incomplete') OR (scanner_version IS NOT NULL AND rules_digest IS NOT NULL)",
            name="ck_skill_scan_evidence_analysis_identified",
        ),
        CheckConstraint("status <> 'clean' OR findings_count = 0", name="ck_skill_scan_evidence_clean_has_none"),
        CheckConstraint("status <> 'findings' OR findings_count > 0", name="ck_skill_scan_evidence_findings_has_some"),
        Index("ix_skill_scan_evidence_lookup", "tenant_id", "skill_id", "content_hash", "scanner_id", "completed_at"),
    )

    id = Column(String(255), primary_key=True, comment="scan-<ULID>: also the scan token's nonce")
    scan_request_id = Column(String(255), nullable=False,
                             comment="The scan request this settles (agent_skill_scan_requests): one each")
    tenant_id = Column(String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    skill_id = Column(String(255), ForeignKey("agent_skills.id", ondelete="CASCADE"), nullable=False,
                      comment="The version (skill row) scanned")
    content_hash = Column(String(64), nullable=False,
                          comment="The content hash of the exact bytes scanned (agent_skills.content_hash "
                                  "when the scan ran, verified by the skill runner)")
    scanner_id = Column(String(64), nullable=False)
    scanner_version = Column(String(64), nullable=True,
                             comment="As the runner reported it; NULL when no analysis ran")
    rules_digest = Column(String(64), nullable=True,
                          comment="SHA-256 of the scanner's installed code and rules and its arguments")
    policy_fingerprint = Column(String(64), nullable=True,
                                comment="The scanner's own scan-policy digest, when it reports one")
    status = Column(String(16), nullable=False)
    error_code = Column(String(64), nullable=True, comment="Why there is no analysis: a code, never text")
    max_severity = Column(String(16), nullable=True)
    findings_count = Column(Integer, nullable=False, default=0)
    findings = Column(JSON, nullable=False, default=list,
                      comment="Normalised findings: rule_id, category, severity, analyzer, file_path, line")
    findings_truncated = Column(Boolean, nullable=False, default=False)
    analyzers = Column(JSON, nullable=False, default=list)
    incomplete_reasons = Column(JSON, nullable=False, default=list, server_default=text("'[]'"),
                                comment="Why an incomplete analysis is partial: the scanner's reason codes")
    trigger = Column(String(16), nullable=False)
    requested_by = Column(String(255), nullable=True)
    started_at = Column(DateTime(timezone=True), nullable=False)
    completed_at = Column(DateTime(timezone=True), nullable=False)
    duration_ms = Column(Integer, nullable=True)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "scan_request_id": self.scan_request_id,
            "skill_id": self.skill_id,
            "content_hash": self.content_hash,
            "scanner_id": self.scanner_id,
            "scanner_version": self.scanner_version,
            "rules_digest": self.rules_digest,
            "policy_fingerprint": self.policy_fingerprint,
            "status": self.status,
            "error_code": self.error_code,
            "max_severity": self.max_severity,
            "findings_count": self.findings_count,
            "findings": list(self.findings or []),
            "findings_truncated": bool(self.findings_truncated),
            "analyzers": list(self.analyzers or []),
            "incomplete_reasons": list(self.incomplete_reasons or []),
            "trigger": self.trigger,
            "requested_by": self.requested_by,
            "started_at": _iso(self.started_at),
            "completed_at": _iso(self.completed_at),
            "duration_ms": self.duration_ms,
        }


class AgentSkillRescanResult(Base):
    __tablename__ = "agent_skill_rescan_results"
    __table_args__ = (
        UniqueConstraint("evidence_id", name="uq_skill_rescan_result_evidence"),
        CheckConstraint("outcome IN ('passed','findings','failed','not_required','superseded')",
                        name="ck_skill_rescan_result_outcome"),
        CheckConstraint("action IN ('none','alerted','switched_off')", name="ck_skill_rescan_result_action"),
        # Only findings switch a version off.
        CheckConstraint("action <> 'switched_off' OR outcome = 'findings'", name="ck_skill_rescan_result_switched_off"),
        Index("ix_skill_rescan_result_lookup", "tenant_id", "skill_id", "content_hash", "scanner_id"),
    )

    id = Column(String(255), primary_key=True, comment="skrr-<ULID>")
    tenant_id = Column(String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    skill_id = Column(String(255), ForeignKey("agent_skills.id", ondelete="CASCADE"), nullable=False,
                      comment="The version (skill row) judged")
    evidence_id = Column(String(255), ForeignKey("agent_skill_scan_evidence.id", ondelete="CASCADE"), nullable=False,
                         comment="The evidence judged: once")
    content_hash = Column(String(64), nullable=False, comment="The evidence's content hash")
    scanner_id = Column(String(64), nullable=False)
    outcome = Column(String(16), nullable=False)
    action = Column(String(16), nullable=False)
    policy_version = Column(Integer, nullable=False, comment="The admission policy it was judged under")
    created_at = Column(DateTime(timezone=True), nullable=False)


class AgentSkillAdmissionPolicy(Base):
    __tablename__ = "agent_skill_admission_policies"
    __table_args__ = (
        UniqueConstraint("tenant_id", "version", name="uq_skill_admission_policy_version"),
        CheckConstraint("version >= 1", name="ck_skill_admission_policy_version"),
    )

    id = Column(String(255), primary_key=True)
    tenant_id = Column(String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    version = Column(Integer, nullable=False)
    policy = Column(JSON, nullable=False, comment="The policy (AdmissionPolicy), validated")
    reason = Column(Text, nullable=True)
    created_by = Column(String(255), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())


class AgentSkillAdmissionException(Base):
    __tablename__ = "agent_skill_admission_exceptions"
    __table_args__ = (
        CheckConstraint("kind IN ('findings','scanner_failure','commands_on_load','preapproved_shells')",
                        name="ck_skill_admission_exception_kind"),
        # The content check's kinds are its own, and it has no other.
        CheckConstraint("(scanner_id = 'brutor-content-check') = (kind IN ('commands_on_load','preapproved_shells'))",
                        name="ck_skill_admission_exception_subject"),
        CheckConstraint("expires_at > created_at", name="ck_skill_admission_exception_expiry"),
        CheckConstraint("length(trim(reason)) > 0", name="ck_skill_admission_exception_reason"),
        Index("ix_skill_admission_exception_lookup", "tenant_id", "skill_id", "content_hash", "scanner_id"),
    )

    id = Column(String(255), primary_key=True)
    tenant_id = Column(String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    skill_id = Column(String(255), ForeignKey("agent_skills.id", ondelete="CASCADE"), nullable=False)
    content_hash = Column(String(64), nullable=False, comment="Waives only for exactly this content")
    scanner_id = Column(String(64), nullable=False,
                        comment="The scanner, or brutor-content-check for the content check")
    kind = Column(String(32), nullable=False)
    reason = Column(Text, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    created_by = Column(String(255), nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False)
    revoked_at = Column(DateTime(timezone=True), nullable=True)
    revoked_by = Column(String(255), nullable=True)
    revoke_reason = Column(Text, nullable=True)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "skill_id": self.skill_id,
            "content_hash": self.content_hash,
            "scanner_id": self.scanner_id,
            "kind": self.kind,
            "reason": self.reason,
            "expires_at": _iso(self.expires_at),
            "created_by": self.created_by,
            "created_at": _iso(self.created_at),
            "revoked_at": _iso(self.revoked_at),
            "revoked_by": self.revoked_by,
            "revoke_reason": self.revoke_reason,
        }


from app.database import skill_rescan_ddl, skill_scan_queue_ddl  # noqa: E402

skill_scan_queue_ddl.install_on_create(Base.metadata)
skill_rescan_ddl.install_on_create(Base.metadata)


def _install_authorship() -> None:
    from app.services.agent_skill_admission import authorship

    authorship.install()


_install_authorship()
