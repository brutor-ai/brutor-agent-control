# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Agent Skill admission: scans, scan evidence, the admission decision, the
tenant's admission policy and its exceptions (Community, both editions).

    POST /v1/admin/agent-skills/{id}/scans                       queue a scan (or rescan) of the version (202)
    GET  /v1/admin/agent-skills/{id}/scans                       its scan evidence, newest first
    GET  /v1/admin/agent-skills/{id}/scan-requests               its queued, running and settled scans
    GET  /v1/admin/agent-skills/{id}/admission                   the decision, for the caller as publisher
    GET  /v1/admin/agent-skills/{id}/dependency-inventory        its dependency inventory (bound to its content hash)
    GET  /v1/admin/agent-skills/{id}/admission/exceptions        its exceptions
    POST /v1/admin/agent-skills/{id}/admission/exceptions        grant one (agent_skill:admission:manage)
    POST /v1/admin/agent-skills/{id}/admission/exceptions/{eid}/revoke
    GET  /v1/admin/skill-admission/policy                        the policy in force (version 0: the default)
    PUT  /v1/admin/skill-admission/policy                        a new version (agent_skill:admission:manage)
    GET  /v1/admin/skill-admission/policy/versions               every version, newest first
    GET  /v1/admin/skill-admission/dependencies?name=            the versions whose current content uses a package

Publication itself is `POST /v1/admin/agent-skills/{id}/publish`
(`agent_skill:publish`), which passes the same decision.

The Control Plane never calls the skill runner: a scan is queued here and
run by the Core Gateway's scan worker (`scan_queue`). Until it is settled
the scanner's state is `queued` or `running`: not yet scanned, never clean.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import ConfigDict, Field
from app.core.model_base import BrutorModel
from sqlalchemy.orm import Session

from app.api.v1.pagination import OffsetPage, offset_pagination
from app.constants.agent_skill_admission import ExceptionKind, ScanStatus, ScanTrigger, Severity
from app.constants.tenant import TenantResourceTypes
from app.core.admin_user.admin_principal import AdminPrincipal
from app.core.admin_user.dependencies import (
    require_permission,
    require_permissions,
    require_tenant_resource_access,
)
from app.core.admin_user.permissions import Permission
from app.core.logging_system import BrutorLogger
from app.core.refusal import Refusal
from app.database import get_db
from app.database.models.agent_skill import AgentSkill
from app.database.models.agent_skill_admission import AgentSkillAdmissionException
from app.database.models.resource_mixins import actor_name
from app.services import admin_audit
from app.services.agent_skill_admission import dependencies as skill_dependencies
from app.services.agent_skill_admission import policy as admission_policy
from app.services.agent_skill_admission import scan_queue
from app.services.agent_skill_admission import service as admission

# ----------------------------------------------------------------------------- models


class ScanRequest(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    scanners: Optional[List[str]] = Field(None, max_length=8, description="Scanner ids; default every scanner")


class ScanFinding(BrutorModel):
    """One normalised finding: what and where, never the content."""

    rule_id: str = Field(..., description="The scanner's rule")
    category: str
    severity: Severity
    analyzer: str
    file_path: Optional[str] = Field(None, description="The bundle path it is in, when it is about a file")
    line: Optional[int] = Field(None, ge=1, description="The line, when it is about one")


class ScanEvidence(BrutorModel):
    """The settled result of one scan request (`agent_skill_scan_evidence`)."""

    id: str = Field(..., description="scan-<ULID>")
    scan_request_id: str
    skill_id: str
    content_hash: str = Field(..., description="The content hash of the exact bytes scanned")
    scanner_id: str
    scanner_version: Optional[str] = Field(None, description="Null when no analysis ran")
    rules_digest: Optional[str] = None
    policy_fingerprint: Optional[str] = None
    status: ScanStatus
    error_code: Optional[str] = Field(None, description="Why there is no analysis: a code, never text")
    max_severity: Optional[Severity] = None
    findings_count: int = Field(..., ge=0)
    findings: List[ScanFinding]
    findings_truncated: bool
    analyzers: List[str]
    incomplete_reasons: List[str]
    trigger: ScanTrigger
    requested_by: Optional[str] = None
    started_at: Optional[str] = None
    completed_at: Optional[str] = None
    duration_ms: Optional[int] = None


class EvidenceList(OffsetPage):
    skill_id: str
    content_hash: Optional[str]
    evidence: List[ScanEvidence]


class ScanResponse(BrutorModel):
    requests: List[Dict[str, Any]]
    admission: Dict[str, Any]


class ScanRequestList(BrutorModel):
    """One page of a version's scan requests, newest first."""
    skill_id: str
    content_hash: Optional[str]
    requests: List[Dict[str, Any]]
    total: int = Field(description="Every scan request matching, not only this page's.")
    limit: int
    offset: int


class AdmissionResponse(BrutorModel):
    admission: Dict[str, Any]


class ExceptionRequest(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    scanner_id: str = Field(max_length=64, description="A scanner's id, or brutor-content-check for the content "
                                                       "check")
    kind: ExceptionKind = Field(description="findings or scanner_failure for a scanner; commands_on_load or "
                                            "preapproved_shells for the content check")
    reason: str = Field(min_length=1, max_length=2000)
    expires_at: datetime


class AdmissionExceptionRevokeRequest(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=1, max_length=2000)


class ExceptionResponse(BrutorModel):
    exception: Dict[str, Any]


class ExceptionList(BrutorModel):
    exceptions: List[Dict[str, Any]]


class SkillAdmissionPolicyResponse(BrutorModel):
    version: int
    is_default: bool
    policy: admission_policy.AdmissionPolicy
    reason: Optional[str] = None
    created_by: Optional[str] = None
    created_at: Optional[str] = None


class SkillAdmissionPolicyUpdate(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    expected_version: int = Field(ge=0, description="The version in force this change replaces")
    policy: admission_policy.AdmissionPolicy
    reason: Optional[str] = Field(None, max_length=2000)


class SkillAdmissionPolicyVersions(BrutorModel):
    versions: List[SkillAdmissionPolicyResponse]


class InventoryResponse(BrutorModel):
    skill_id: str
    inventory: Dict[str, Any]


class PackageUses(BrutorModel):
    """One page of the versions that use a package."""
    name: str
    ecosystem: Optional[str]
    uses: List[Dict[str, Any]]
    total: int = Field(description="Every use matching, not only this page's.")
    limit: int
    offset: int


def _policy_response(p: admission_policy.PolicyInForce) -> SkillAdmissionPolicyResponse:
    return SkillAdmissionPolicyResponse(version=p.version, is_default=p.is_default, policy=p.policy, reason=p.reason,
                          created_by=p.created_by, created_at=p.created_at)


# ----------------------------------------------------------------------------- router


def create_agent_skills_admission_router(logger: BrutorLogger) -> APIRouter:
    router = APIRouter(prefix="/admin", tags=["Agent Skills Admission"])
    access = require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)

    def _skill(db: Session, tenant_id: str, skill_id: str, lock: bool = False) -> AgentSkill:
        q = db.query(AgentSkill).filter(AgentSkill.id == skill_id, AgentSkill.tenant_id == tenant_id)
        skill = (q.with_for_update() if lock else q).first()
        if skill is None:
            raise HTTPException(status_code=404, detail=f"Agent Skill {skill_id} not found")
        return skill

    def _audit(request, db, admin, admin_type, tenant_id, action, resource_id, before, after, details):
        admin_audit.record(request, db, admin, admin_type, action=action,
                           resource_type=TenantResourceTypes.AGENT_SKILLS.value, resource_id=resource_id,
                           tenant_id=tenant_id, before=before, after=after, details=details)

    # -- scans ---------------------------------------------------------------

    @router.post(
        "/agent-skills/{skill_id}/scans",
        response_model=ScanResponse,
        status_code=202,
        summary="Queue a scan of an Agent Skill version",
        description="Queue a scan of the version's exact content (its content hash) by each scanner (default "
                    "every one). The Core Gateway's scan worker runs it in the skill runner's sandbox (local "
                    "static analysis, no network, no credentials) and records its evidence; the Control Plane "
                    "never calls the runner. Answers at once (202) with each request, `queued` (or the one "
                    "already pending for that content and scanner), and the decision, in which a pending "
                    "scan is `queued` or `running`: not yet scanned, never clean. Poll the admission status "
                    "or the scan requests until each is settled (done, failed, timeout). A rescan of unchanged "
                    "content is another request and evidence row; the newest counts. A draft is refused (409): "
                    "validate it first. Needs agent_skill:update or agent_skill:publish.",
    )
    def scan_skill(
        skill_id: str,
        request: Request,
        body: Optional[ScanRequest] = None,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(access),
        _perm: AdminPrincipal = Depends(require_permissions(
            [Permission.AGENT_SKILL_UPDATE.value, Permission.AGENT_SKILL_PUBLISH.value])),
    ):
        admin, tenant_id, admin_type = admin_and_tenant
        skill = _skill(db, tenant_id, skill_id)
        try:
            rows = admission.scan(db, skill, scanner_ids=(body.scanners if body else None),
                                  requested_by=actor_name(admin), trigger=ScanTrigger.MANUAL)
        except admission.ScanRefused as refused:
            raise Refusal(409 if refused.code == "skill_draft" else 400, refused.code, str(refused))
        for row in rows:
            _audit(request, db, admin, admin_type, tenant_id, "agent_skill_scan", skill_id, None, row, {
                "scan_request_id": row.id, "content_hash": row.content_hash, "scanner_id": row.scanner_id,
                "scanner_version": row.scanner_version, "status": row.status,
            })
        d = admission.decide(db, skill, publisher=admission.principal_ids(admin), publisher_label=actor_name(admin))
        return ScanResponse(requests=[r.to_dict() for r in rows], admission=d.as_dict())

    @router.get(
        "/agent-skills/{skill_id}/scan-requests",
        response_model=ScanRequestList,
        summary="Scan requests of an Agent Skill version",
        description="Every queued, running and settled scan of the version, newest first (`current=true`: "
                    "only of its current content hash): scanner, the content hash it binds to, status "
                    "(queued, running, done, failed, timeout), attempts, error code and times. A settled "
                    "request's result is its evidence (`GET .../scans`, `scan_request_id`).",
    )
    def list_scan_requests(
        skill_id: str,
        current: bool = Query(False),
        limit: int = Query(50, ge=1, le=200),
        offset: int = Query(0, ge=0),
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(access),
        _perm: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_READ)),
    ):
        _admin, tenant_id, _t = admin_and_tenant
        skill = _skill(db, tenant_id, skill_id)
        rows, total = scan_queue.requests_for(db, skill, content_hash=skill.content_hash if current else None,
                                              limit=limit, offset=offset)
        return ScanRequestList(skill_id=skill.id, content_hash=skill.content_hash,
                               requests=[r.to_dict() for r in rows], total=total, limit=limit, offset=offset)

    @router.get(
        "/agent-skills/{skill_id}/scans",
        response_model=EvidenceList,
        openapi_extra=offset_pagination(items="evidence", limit_max=200),
        summary="Scan evidence of an Agent Skill version",
        description="Every scan of the version, newest first (`current=true`: only of its current content "
                    "hash), a page at a time (`limit`, `offset`; `total` counts them all). Findings carry "
                    "rule, category, severity, analyser, file path and line: never the content.",
    )
    def list_scans(
        skill_id: str,
        current: bool = Query(False),
        limit: int = Query(50, ge=1, le=200),
        offset: int = Query(0, ge=0),
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(access),
        _perm: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_READ)),
    ):
        _admin, tenant_id, _t = admin_and_tenant
        skill = _skill(db, tenant_id, skill_id)
        of = skill.content_hash if current else None
        rows = admission.evidence(db, skill, content_hash=of, limit=limit, offset=offset)
        return {"skill_id": skill.id, "content_hash": skill.content_hash, "evidence": [r.to_dict() for r in rows],
                "total": admission.evidence_count(db, skill, content_hash=of), "limit": limit, "offset": offset}

    @router.get(
        "/agent-skills/{skill_id}/admission",
        response_model=AdmissionResponse,
        summary="Admission status of an Agent Skill version",
        description="The admission decision for the version under the policy in force, with the caller as "
                    "the would-be publisher: each requirement (content identity, trusted origin, each "
                    "required scanner, dependency pinning, commands on load and pre-approved shells when the "
                    "policy asks it, separation of duties), "
                    "each scanner's state (not_scanned, stale, clean, findings, error, timeout, not_run, "
                    "incomplete), the dependency inventory's summary and what the content check found "
                    "(content_check: commands that run when a host loads the skill and shells that "
                    "allowed-tools pre-approves without limits, by file and line, never their text). Not "
                    "scanned is never clean.",
    )
    def admission_status(
        skill_id: str,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(access),
        _perm: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_READ)),
    ):
        admin, tenant_id, _t = admin_and_tenant
        skill = _skill(db, tenant_id, skill_id)
        d = admission.decide(db, skill, publisher=admission.principal_ids(admin), publisher_label=actor_name(admin))
        return AdmissionResponse(admission=d.as_dict())

    # -- dependency inventory -------------------------------------------------

    @router.get(
        "/agent-skills/{skill_id}/dependency-inventory",
        response_model=InventoryResponse,
        summary="Dependency inventory of an Agent Skill version",
        description="What the version's files declare and lock: each manifest found (requirements*.txt, "
                    "pyproject.toml, setup.cfg, Pipfile, Pipfile.lock, poetry.lock, uv.lock, package.json, "
                    "package-lock.json, npm-shrinkwrap.json; others listed as unsupported) and each dependency "
                    "(ecosystem, name, version spec, source kind, pinned, hashed, the lockfile that resolves "
                    "it, scope, file, line), with the unpinned and unhashed counts and the publisher trust "
                    "status (unsigned or unknown; signatures are not verified yet). Bound to the version's "
                    "content hash and stored on first read (`stored`); a draft's is computed and not stored. "
                    "The files are parsed, never executed, and nothing of a URL is kept.",
    )
    def dependency_inventory(
        skill_id: str,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(access),
        _perm: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_READ)),
    ):
        _admin, tenant_id, _t = admin_and_tenant
        skill = _skill(db, tenant_id, skill_id)
        return InventoryResponse(skill_id=skill.id,
                                 inventory=skill_dependencies.inventory_for(db, skill).as_dict())

    @router.get(
        "/skill-admission/dependencies",
        response_model=PackageUses,
        summary="Agent Skill versions that use a package",
        description="The versions whose current content's stored inventory has the package `name` (normalised: "
                    "PEP 503 for pypi, lower case for npm), optionally of one `ecosystem`. A version is in it "
                    "once its inventory has been stored (on its first read, scan or admission decision).",
    )
    def package_uses(
        name: str = Query(..., min_length=1, max_length=214),
        ecosystem: Optional[str] = Query(None, pattern="^(pypi|npm)$"),
        limit: int = Query(200, ge=1, le=1000),
        offset: int = Query(0, ge=0),
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(access),
        _perm: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_READ)),
    ):
        _admin, tenant_id, _t = admin_and_tenant
        uses, total = skill_dependencies.packages(db, tenant_id, name=name, ecosystem=ecosystem,
                                                  limit=limit, offset=offset)
        return PackageUses(name=name, ecosystem=ecosystem, uses=uses, total=total, limit=limit, offset=offset)

    # -- exceptions ----------------------------------------------------------

    @router.get("/agent-skills/{skill_id}/admission/exceptions", response_model=ExceptionList,
                summary="Admission exceptions of an Agent Skill version")
    def list_exceptions(
        skill_id: str,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(access),
        _perm: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_READ)),
    ):
        _admin, tenant_id, _t = admin_and_tenant
        skill = _skill(db, tenant_id, skill_id)
        return ExceptionList(exceptions=[e.to_dict() for e in admission.exceptions(db, skill)])

    @router.post(
        "/agent-skills/{skill_id}/admission/exceptions",
        response_model=ExceptionResponse,
        status_code=201,
        summary="Grant an admission exception",
        description="Waive one scanner requirement (kind findings: accept findings at or above the threshold; "
                    "scanner_failure: accept an error, timeout, partial analysis or a scan that did not run), or "
                    "one of the content check's (scanner_id brutor-content-check, kind commands_on_load or "
                    "preapproved_shells: accept what it found), for "
                    "the version's current content hash only, with a reason, until an expiry within the policy's "
                    "max_exception_days. The granter is none of the version's authors. It never waives "
                    "separation of duties, the trusted origins or any runtime rule. Audited.",
    )
    def grant_exception(
        skill_id: str,
        body: ExceptionRequest,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(access),
        _perm: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_ADMISSION_MANAGE)),
    ):
        admin, tenant_id, admin_type = admin_and_tenant
        skill = _skill(db, tenant_id, skill_id, lock=True)
        try:
            row = admission.grant_exception(db, skill, scanner_id=body.scanner_id, kind=body.kind,
                                            reason=body.reason, expires_at=body.expires_at,
                                            granted_by=[actor_name(admin)] + admission.principal_ids(admin))
        except admission.ExceptionRefused as refused:
            raise Refusal(409 if refused.code == "skill_draft" else 400, refused.code, str(refused))
        _audit(request, db, admin, admin_type, tenant_id, "agent_skill_admission_exception_grant", skill_id,
               None, row, {
                   "exception_id": row.id, "content_hash": row.content_hash, "scanner_id": row.scanner_id,
                   "kind": row.kind, "reason": row.reason, "expires_at": row.expires_at.isoformat(),
               })
        return ExceptionResponse(exception=row.to_dict())

    @router.post("/agent-skills/{skill_id}/admission/exceptions/{exception_id}/revoke",
                 response_model=ExceptionResponse, summary="Revoke an admission exception")
    def revoke_exception(
        skill_id: str,
        exception_id: str,
        body: AdmissionExceptionRevokeRequest,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(access),
        _perm: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_ADMISSION_MANAGE)),
    ):
        admin, tenant_id, admin_type = admin_and_tenant
        _skill(db, tenant_id, skill_id)
        row = (db.query(AgentSkillAdmissionException)
               .filter(AgentSkillAdmissionException.id == exception_id,
                       AgentSkillAdmissionException.tenant_id == tenant_id,
                       AgentSkillAdmissionException.skill_id == skill_id)
               .with_for_update().first())
        if row is None:
            raise HTTPException(status_code=404, detail=f"Admission exception {exception_id} not found")
        before = admin_audit.snapshot(row)
        try:
            admission.revoke_exception(db, row, revoked_by=actor_name(admin), reason=body.reason)
        except admission.ExceptionRefused as refused:
            raise Refusal(409, refused.code, str(refused))
        _audit(request, db, admin, admin_type, tenant_id, "agent_skill_admission_exception_revoke", skill_id,
               before, row, {"exception_id": row.id, "content_hash": row.content_hash, "reason": row.revoke_reason})
        return ExceptionResponse(exception=row.to_dict())

    # -- policy --------------------------------------------------------------

    @router.get("/skill-admission/policy", response_model=SkillAdmissionPolicyResponse,
                summary="The Agent Skill admission policy in force",
                description="Version 0 is the default (nothing stored).")
    def get_policy(
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(access),
        _perm: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_READ)),
    ):
        _admin, tenant_id, _t = admin_and_tenant
        return _policy_response(admission_policy.current(db, tenant_id))

    @router.get("/skill-admission/policy/versions", response_model=SkillAdmissionPolicyVersions,
                summary="Every version of the Agent Skill admission policy, newest first")
    def policy_versions(
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(access),
        _perm: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_READ)),
    ):
        _admin, tenant_id, _t = admin_and_tenant
        return SkillAdmissionPolicyVersions(versions=[_policy_response(p) for p in admission_policy.versions(db, tenant_id)])

    @router.put(
        "/skill-admission/policy",
        response_model=SkillAdmissionPolicyResponse,
        summary="Change the Agent Skill admission policy",
        description="Stores the policy as the next version. `expected_version` must be the version in force "
                    "(409 policy_changed otherwise). The whole policy is given: every origin's rule "
                    "(required_scanners, separation_of_duties, dependency_pinning, commands_on_load, "
                    "preapproved_shells), trusted_origins, "
                    "block_severity, "
                    "max_evidence_age_days, max_exception_days, rescan_days, on_bad_rescan. Audited with the policy before and after.",
    )
    def put_policy(
        body: SkillAdmissionPolicyUpdate,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(access),
        _perm: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_ADMISSION_MANAGE)),
    ):
        admin, tenant_id, admin_type = admin_and_tenant
        try:
            before, after = admission_policy.save(db, tenant_id, body.policy, expected_version=body.expected_version,
                                                  actor=actor_name(admin), reason=body.reason)
        except admission_policy.PolicyConflict as c:
            raise Refusal(409, "policy_changed", str(c), version_in_force=c.in_force)
        _audit(request, db, admin, admin_type, tenant_id, "agent_skill_admission_policy_update",
               f"skill-admission-policy:{after.version}",
               _policy_response(before).model_dump(mode="json"), _policy_response(after).model_dump(mode="json"),
               {"version_before": before.version, "version": after.version, "reason": body.reason})
        logger.info("Agent Skill admission policy changed",
                    context={"tenant_id": tenant_id, "version": after.version})
        return _policy_response(after)

    return router
