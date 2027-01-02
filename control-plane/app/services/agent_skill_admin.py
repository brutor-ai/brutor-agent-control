# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The Agent Skill operations of the admin API, audited as their endpoints
audit them: one path for the REST routes
(`app/api/v1/endpoints/admin/agent_skills*.py`) and configuration as code
(the `Skill` kind, `app/services/config_as_code/kinds/skill.py`).

* **Import** (`POST /agent-skills/import`): a zip's skills, each checked by
  the format package (`agent_skill_format.archive`) before anything is
  written, each written as a disabled draft assigned to no group
  (`import_zip`, `import_inspected`). `version_row` builds the row an import
  writes without writing it, so a plan knows the content an import would
  store (`content_identity`) before it stores it.
* **Publish** (`POST /agent-skills/{id}/publish`): through admission
  (`agent_skill_admission.service.publish`), audited either way.
* **Update** (`PATCH /agent-skills/{id}`): content of a draft, and on any
  version its governance (`enabled`, limits, price, trust, groups).
* **Delete** (`DELETE /agent-skills/{id}`): a version that is not published
  and not revoked.
* **Standard distribution** (`PUT /agent-skills/{id}/distribution`).
* **The active version and pins** (`PUT|DELETE /skill-versions/{name}/active`,
  `PUT|DELETE /skill-versions/{name}/pins/{group}`).

None of them commits: the caller owns the transaction. Each publishes the
cache invalidation its endpoint publishes.
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

from fastapi import HTTPException
from sqlalchemy.orm import Session
from ulid import ULID

from app.constants import agent_skill as skill_constants
from app.constants.agent_skill import ScriptExecutionMode, ScriptLanguage, SkillDisclosureMode, SkillResourceType, SkillStatus
from app.constants.agent_skill_admission import SkillOrigin
from app.constants.agent_skill_block_list import BLOCKED_CODE, REQUIREMENT as BLOCK_LIST
from app.constants.tenant import TenantResourceTypes
from app.core.refusal import Refusal
from app.core.sync_bridge import block_on
from app.database.models.agent_skill import AgentSkill, resource_group_agent_skills
from app.database.models.agent_skill_asset import AgentSkillAsset
from app.database.models.agent_skill_resource import AgentSkillResource
from app.database.models.agent_skill_script import AgentSkillScript
from app.database.models.resource_mixins import actor_name
from app.services import admin_audit, agent_skill_block_list, agent_skill_identity, agent_skill_original, agent_skill_provenance
from app.services.agent_skill_format import archive as skill_archive
from app.services.agent_skill_format.diagnostics import FormatRefused
from app.services.cache_invalidation import invalidate_proxy_cache

#: The invalidation resource type of a change to which version a name
#: reaches (a pin, the selection): every version of the name is affected.
SKILL_VERSION_RESOURCE = "skill_version"


def _capability_sync(logger: Any):
    from app.services.mcp.server.system_server_capability_sync import SystemServerCapabilitySync

    return SystemServerCapabilitySync(logger=logger)


def _request_context(request: Any) -> Dict[str, Any]:
    from app.middleware.trusted_proxies import client_ip

    return {
        "ip_address": client_ip(request),
        "user_agent": request.headers.get("user-agent"),
        "request_method": request.method,
        "request_path": str(request.url.path),
    }


def _status(skill: AgentSkill) -> str:
    return skill.status.value if hasattr(skill.status, "value") else str(skill.status)


# =============================================================================
# Import
# =============================================================================


def detect_script_language(filename: str) -> str:
    """The script language of a file, by its extension."""
    ext = filename.rsplit('.', 1)[-1].lower() if '.' in filename else ''
    return {
        'py': 'python',
        'js': 'javascript',
        'ts': 'typescript',
        'sh': 'bash',
        'ps1': 'bash',  # PowerShell treated as bash for storage
    }.get(ext, 'bash')


def detect_mime_type(filename: str) -> str:
    """The MIME type of a file, by its extension."""
    ext = filename.rsplit('.', 1)[-1].lower() if '.' in filename else ''
    return {
        'md': 'text/markdown',
        'json': 'application/json',
        'yaml': 'text/yaml',
        'yml': 'text/yaml',
        'txt': 'text/plain',
        'py': 'text/x-python',
        'js': 'text/javascript',
        'ts': 'text/typescript',
        'sh': 'text/x-shellscript',
        'ps1': 'text/x-powershell',
        'csv': 'text/csv',
        'xml': 'application/xml',
        'html': 'text/html',
    }.get(ext, 'text/plain')


def is_script_file(filename: str) -> bool:
    """Whether a file is stored as a script."""
    ext = filename.rsplit('.', 1)[-1].lower() if '.' in filename else ''
    return ext in ('py', 'js', 'ts', 'sh', 'ps1')


def classify_resource_type(rel_path: str, filename: str) -> str:
    """The resource type of a file, by its path and name."""
    lower_path = rel_path.lower()
    lower_name = filename.lower()

    if 'example' in lower_name or lower_name == 'examples.md':
        return 'example'
    if 'test_prompts' in lower_name:
        return 'example'
    if 'template' in lower_name or lower_path.startswith('templates/'):
        return 'template'
    if lower_name.endswith('.json') and 'schema' in lower_name:
        return 'schema'
    if 'form' in lower_name:
        return 'form'
    if lower_path.startswith('agents/'):
        return 'reference'
    return 'reference'


def skill_limits() -> dict:
    """The skill size limits, from `app/constants/agent_skill.py`."""
    return {
        "skill_max_bytes": skill_constants.SKILL_MAX_BYTES,
        "archive_max_bytes": skill_constants.ARCHIVE_MAX_BYTES,
        "archive_max_skills": skill_constants.ARCHIVE_MAX_SKILLS,
        "skill_max_files": skill_constants.SKILL_MAX_FILES,
        "file_max_bytes": skill_constants.FILE_MAX_BYTES,
        "archive_max_entries": skill_constants.ARCHIVE_MAX_ENTRIES,
    }


def skill_result(
    zip_filename: str,
    folder: Optional[str],
    status: str,
    *,
    skill_name: Optional[str] = None,
    skill_id: Optional[str] = None,
    error: Optional[str] = None,
    reason: Optional[str] = None,
    resources_count: int = 0,
    scripts_count: int = 0,
    skipped_files: Optional[List[str]] = None,
    diagnostics: Optional[List[dict]] = None,
) -> dict:
    """One skill of an import: `imported`, `refused` (with `reason` and
    every `diagnostics` entry of the format's rules) or `skipped`.
    `folder` is the skill's top-level folder in the zip ("" for a root
    SKILL.md; None when the whole archive is refused). `skipped_files`
    is always empty: a file that cannot be stored refuses its skill."""
    return {
        "zip_filename": zip_filename,
        "folder": folder,
        "status": status,
        "success": status == "imported",
        "skill_name": skill_name or folder or zip_filename,
        "skill_id": skill_id,
        "error": error,
        "reason": reason,
        "resources_count": resources_count,
        "scripts_count": scripts_count,
        "skipped_files": skipped_files or [],
        "diagnostics": diagnostics or [],
    }


def version_row(inspected: "skill_archive.InspectedSkill", tenant_id: str, actor: str,
                provenance: "agent_skill_provenance.Provenance", now: Optional[datetime] = None) -> AgentSkill:
    """The row an import writes for one conforming skill of a zip (not added
    to any session): its six fields, the body only, the settings of its
    `brutor.skill.yaml`, its provenance (the archive's digest and name). A
    disabled draft: imported content reaches no caller until an operator
    decides."""
    fields = inspected.skill_md.fields
    settings = inspected.settings
    body = inspected.skill_md.body
    original = agent_skill_original.original_of(inspected.skill_md_bytes, fields, body,
                                                [(f.path, f.data) for f in inspected.files])
    now = now or datetime.now(timezone.utc)
    return AgentSkill(
        id=str(ULID()),
        tenant_id=tenant_id,
        name=fields.name,
        description=fields.description,
        license=fields.license,
        compatibility=fields.compatibility,
        allowed_tools=fields.allowed_tools,
        skill_metadata=dict(fields.metadata) if fields.metadata else None,
        skill_md_content=body,
        skill_md_hash=hashlib.sha256(body.encode("utf-8")).hexdigest(),
        version=settings.version,
        disclosure_mode=settings.disclosure_mode,
        risk_classes=settings.risk_classes,
        egress_allowlist=list(settings.egress_allowlist),
        gateway_config=dict(settings.gateway),
        status=SkillStatus.DRAFT,
        # Imported content reaches no caller until an operator decides:
        # it is not enabled and assigned to no group (the operator
        # assigns and enables it, before or after publishing it).
        enabled=False,
        # Imported content: the admission policy's rule for zip.
        origin_type=SkillOrigin.ZIP.value,
        created_by=actor,
        updated_by=actor,
        created_at=now,
        updated_at=now,
        original_digest=original.digest,
        original_bundle_digest=original.bundle_digest,
        **provenance.columns(),
    )


@dataclass(frozen=True)
class ContentIdentity:
    """What a version's content is, computed the same way from a zip an
    import would store and from a stored version: the portable bundle digest
    (SKILL.md as the product renders it, and every file's bytes) and the
    digest of `brutor.skill.yaml` as the product renders it (the version and
    its gateway settings)."""

    bundle_digest: str
    settings_digest: str


def _settings_digest(sidecar: Optional[str]) -> str:
    return agent_skill_identity.DIGEST_PREFIX + agent_skill_identity.sha256_hex((sidecar or "").encode("utf-8"))


def content_identity_of_inspected(row: AgentSkill, inspected: "skill_archive.InspectedSkill") -> ContentIdentity:
    """The identity of what an import of `inspected` stores (`row` is its
    `version_row`)."""
    skill_md = row.render_skill_md() or ""
    files = [(agent_skill_identity.SKILL_MD_PATH, skill_md.encode("utf-8"))]
    files += [(f.path, f.data) for f in inspected.files]
    return ContentIdentity(agent_skill_identity.bundle_digest_of_bytes(files), _settings_digest(row.render_sidecar()))


def content_identity_of_row(db: Session, skill: AgentSkill) -> ContentIdentity:
    """The identity of a stored version (a draft's too: computed from its
    files, as the export computes it)."""
    from app.services import agent_skill_paths

    files = [(agent_skill_identity.SKILL_MD_PATH, (skill.skill_md or skill.render_skill_md() or "").encode("utf-8"))]
    for path, content, encoding, *_ in agent_skill_paths.skill_files(db, skill.id):
        files.append((path, agent_skill_identity.file_bytes(content, (encoding or "utf-8").lower())))
    return ContentIdentity(agent_skill_identity.bundle_digest_of_bytes(files),
                           _settings_digest(skill.skill_sidecar or skill.render_sidecar()))


def import_inspected(
    zip_filename: str,
    inspected: "skill_archive.InspectedSkill",
    db: Session,
    tenant_id: str,
    admin_id: str,
    actor: str,
    logger: Any,
    provenance: "agent_skill_provenance.Provenance",
) -> dict:
    """Write one conforming skill of a zip: its row (`version_row`), its
    files at their paths. Returns its `skill_result`; a version that exists
    is `skipped` (`already_exists`: a version is never replaced)."""
    from app.services.tenant.tenant_service import TenantService

    root_dir = inspected.folder
    if not inspected.conforms or inspected.skill_md is None or inspected.settings is None:
        refusal = FormatRefused(inspected.diagnostics)
        return skill_result(zip_filename, root_dir, "refused", skill_name=inspected.name,
                            error=refusal.summary(), reason=refusal.reason,
                            diagnostics=[d.to_dict() for d in inspected.diagnostics])
    skill_name = inspected.skill_md.fields.name
    version = inspected.settings.version

    existing = db.query(AgentSkill).filter(
        AgentSkill.tenant_id == tenant_id,
        AgentSkill.name == skill_name,
        AgentSkill.version == version
    ).first()
    if existing:
        return skill_result(zip_filename, root_dir, "skipped", skill_name=skill_name,
                            error=f"Skill '{skill_name}' version '{version}' already exists",
                            reason="already_exists")

    agent_skill_block_list.lock(db, tenant_id)
    # One more skill of the tenant's quota, asked as the create route
    # asks it and before anything of this skill is written. A
    # refusal is this file's result; the other files go on.
    try:
        TenantService.check_quota(db, tenant_id, TenantResourceTypes.AGENT_SKILLS)
    except HTTPException as refusal:
        return skill_result(zip_filename, root_dir, "refused", skill_name=skill_name,
                            error=TenantService.quota_refusal_reason(refusal), reason="quota_exceeded")

    skill = version_row(inspected, tenant_id, actor, provenance)
    db.add(skill)
    db.flush()

    resources_count = 0
    scripts_count = 0
    for file in inspected.files:
        rel_path, file_bytes = file.path, file.data
        try:
            # NUL is valid UTF-8 but Postgres text refuses it. It marks a
            # binary file, so it is stored as one.
            if b"\x00" in file_bytes:
                raise UnicodeDecodeError("utf-8", file_bytes, 0, 1, "NUL byte")
            file_content = file_bytes.decode('utf-8')
        except UnicodeDecodeError:
            db.add(AgentSkillAsset(
                id=f"asa-{ULID()}",
                tenant_id=tenant_id,
                skill_id=skill.id,
                filename=rel_path,
                asset_type="data",
                content=base64.b64encode(file_bytes).decode('ascii'),
                content_hash=hashlib.sha256(file_bytes).hexdigest(),
                mime_type=detect_mime_type(rel_path),
                encoding="base64",
                size_bytes=len(file_bytes),
                description=f"Imported from {zip_filename}"
            ))
            resources_count += 1
            continue

        filename_only = rel_path.rsplit('/', 1)[-1]
        content_hash = hashlib.sha256(file_bytes).hexdigest()
        if is_script_file(filename_only) and 'scripts/' in rel_path.lower():
            try:
                language_enum = ScriptLanguage(detect_script_language(filename_only))
            except ValueError:
                language_enum = ScriptLanguage.BASH
            db.add(AgentSkillScript(
                id=f"ass-{ULID()}",
                tenant_id=tenant_id,
                skill_id=skill.id,
                filename=rel_path,
                description=f"Imported from {zip_filename}",
                script_content=file_content,
                script_hash=content_hash,
                language=language_enum,
                execution_mode=ScriptExecutionMode.SANDBOX
            ))
            scripts_count += 1
        else:
            try:
                resource_type_enum = SkillResourceType(classify_resource_type(rel_path, filename_only))
            except ValueError:
                resource_type_enum = SkillResourceType.REFERENCE
            db.add(AgentSkillResource(
                id=f"asr-{ULID()}",
                tenant_id=tenant_id,
                skill_id=skill.id,
                filename=rel_path,
                resource_type=resource_type_enum,
                content=file_content,
                content_hash=content_hash,
                mime_type=detect_mime_type(filename_only),
                size_bytes=len(file_bytes)
            ))
            resources_count += 1

    db.flush()

    entry = agent_skill_block_list.block_of_incoming(db, skill)
    if entry is not None:
        db.delete(skill)  # and its files
        db.flush()
        return skill_result(zip_filename, root_dir, "refused", skill_name=skill_name,
                            error=entry.sentence, reason=BLOCKED_CODE)

    logger.info("Skill imported from zip", context={
        "skill_id": skill.id,
        "skill_name": skill_name,
        "version": version,
        "resources_count": resources_count,
        "scripts_count": scripts_count,
        "zip_filename": zip_filename,
        "tenant_id": tenant_id
    })

    return skill_result(
        zip_filename, root_dir, "imported", skill_name=skill_name, skill_id=skill.id,
        resources_count=resources_count, scripts_count=scripts_count,
    )


def import_zip(
    zip_bytes: bytes,
    zip_filename: str,
    db: Session,
    tenant_id: str,
    admin_id: str,
    actor: str,
    logger: Any,
) -> Tuple[List[dict], dict]:
    """
    Import the skills of one zip, as `agent_skill_format.archive` finds
    them: the archive is checked whole from its directory, then each skill
    alone, before anything is written. A skill that does not conform is
    refused with every diagnostic; the others go on.

    Returns (results, archive): one result per skill (`skill_result`), and
    {zip_filename, error, diagnostics, unassigned_files, ignored_files}: the
    files that belong to no skill folder (reported, never attached to a
    skill) and the archiver's own (`__MACOSX/`, `.DS_Store`).
    """
    inspection = skill_archive.inspect_archive(zip_bytes, zip_filename)
    archive = {
        "zip_filename": zip_filename,
        "error": None,
        "diagnostics": [d.to_dict() for d in inspection.diagnostics],
        "unassigned_files": list(inspection.unassigned_files),
        "ignored_files": list(inspection.ignored_files),
    }
    if inspection.diagnostics:
        refusal = FormatRefused(inspection.diagnostics)
        archive["error"] = refusal.summary()
        return [skill_result(zip_filename, None, "refused", error=refusal.summary(), reason=refusal.reason,
                             diagnostics=archive["diagnostics"])], archive
    provenance = agent_skill_provenance.zip_archive(zip_bytes, zip_filename)
    results = [
        import_inspected(zip_filename, skill, db, tenant_id, admin_id, actor, logger, provenance)
        for skill in inspection.skills
    ]
    return results, archive


def audit_import(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, audit: Any,
                 files_uploaded: int, results: List[dict], archives: List[dict]) -> None:
    """The import's audit record (`agent_skill_import`)."""
    success_count = sum(1 for r in results if r["status"] == "imported")
    audit.log(
        action="agent_skill_import",
        admin=admin,
        admin_type=admin_type,
        tenant_id=tenant_id,
        success=success_count > 0,
        resource_type=TenantResourceTypes.AGENT_SKILLS.value,
        resource_id=None,
        details={
            "files_uploaded": files_uploaded,
            "success_count": success_count,
            "refused_count": sum(1 for r in results if r["status"] == "refused"),
            "skipped_count": sum(1 for r in results if r["status"] == "skipped"),
            "imported_skills": [r["skill_name"] for r in results if r["status"] == "imported"],
            "failed_skills": [
                {"name": r["skill_name"], "zip_filename": r["zip_filename"], "status": r["status"],
                 "reason": r["reason"], "error": r["error"]}
                for r in results if r["status"] != "imported"
            ],
            "unassigned_files": {a["zip_filename"]: a["unassigned_files"] for a in archives if a["unassigned_files"]},
        },
        db=db,
        **_request_context(request),
    )


def sync_capabilities_after_import(db: Session, tenant_id: str, logger: Any) -> None:
    """The system server's capabilities after an import (after its commit)."""
    try:
        _capability_sync(logger).sync_agent_skill_capabilities(db, tenant_id)
    except Exception as sync_err:
        logger.warning("Capability sync after import failed", context={
            "error": str(sync_err), "tenant_id": tenant_id
        })


# =============================================================================
# Validate and publish
# =============================================================================


def validate(db: Session, skill: AgentSkill) -> List[str]:
    """Validate a version (DRAFT -> VALIDATED when it is valid): the errors,
    none when it is. The database fixes the content hash of a version that
    leaves draft (read back here)."""
    errors = skill.validate_for_publishing()
    now = datetime.now(timezone.utc)
    skill.validation_errors = errors if errors else None
    skill.last_validated_at = now
    skill.updated_at = now
    if not errors and skill.status == SkillStatus.DRAFT:
        skill.status = SkillStatus.VALIDATED
    db.flush()
    if skill.status != SkillStatus.DRAFT:
        db.refresh(skill, ["content_hash", "content_manifest", "bundle_digest"])
    return errors


def audit_validate(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, audit: Any,
                   skill: AgentSkill, errors: List[str]) -> None:
    """The validation's audit record (`agent_skill_validate`)."""
    audit.log(
        action="agent_skill_validate",
        admin=admin,
        admin_type=admin_type,
        tenant_id=tenant_id,
        success=True,
        resource_type=TenantResourceTypes.AGENT_SKILLS.value,
        resource_id=skill.id,
        details={
            "skill_name": skill.name,
            "valid": len(errors) == 0,
            "error_count": len(errors),
            "status": _status(skill),
            "content_hash": skill.content_hash,
        },
        db=db,
        **_request_context(request),
    )


def publish(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, skill: AgentSkill,
            audit: Any, logger: Any) -> Any:
    """Publish `skill` (locked by the caller) through admission
    (`POST /agent-skills/{id}/publish`): a draft is validated in the same
    step. Admission's refusal is audited and raised as 409
    `admission_refused` with the decision; the lifecycle's as 409. Returns
    admission's decision."""
    from app.services.agent_skill_admission import service as admission_service

    try:
        decision = admission_service.publish(
            db, skill, publisher=admission_service.principal_ids(admin), published_by=admin.id
        )
    except ValueError as ve:
        raise HTTPException(status_code=409, detail=str(ve))
    except admission_service.AdmissionRefused as refused:
        refusal = refused.decision.as_dict()
        audit.log(
            action="agent_skill_publish",
            admin=admin,
            admin_type=admin_type,
            tenant_id=tenant_id,
            success=False,
            resource_type=TenantResourceTypes.AGENT_SKILLS.value,
            resource_id=skill.id,
            details={"skill_name": skill.name, "version": skill.version,
                     "content_hash": refusal["content_hash"], "origin": refusal["origin"],
                     "policy_version": refusal["policy_version"],
                     "refused": [r["requirement"] + ":" + r["state"]
                                 for r in refusal["requirements"] if not r["satisfied"]]},
            db=db,
            **_request_context(request),
        )
        if refused.decision.block is not None:
            raise Refusal(409, BLOCKED_CODE,
                          f"Skill '{skill.name}' v{skill.version} is not published. "
                          + next(r["detail"] for r in refusal["requirements"] if r["requirement"] == BLOCK_LIST)
                          + " Only lifting the entry changes that.",
                          block=refused.decision.block, admission=refusal)
        raise Refusal(
            409, "admission_refused",
            f"The admission policy does not admit this version: {refused}",
            admission=refusal,
        )

    skill.updated_at = datetime.now(timezone.utc)
    db.flush()

    logger.info("Agent Skill published", context={
        "skill_id": skill.id,
        "skill_name": skill.name,
        "version": skill.version,
        "tenant_id": tenant_id,
        "admin_id": admin.id,
    })

    audit.log(
        action="agent_skill_publish",
        admin=admin,
        admin_type=admin_type,
        tenant_id=tenant_id,
        success=True,
        resource_type=TenantResourceTypes.AGENT_SKILLS.value,
        resource_id=skill.id,
        details={"skill_name": skill.name, "version": skill.version,
                 "content_hash": skill.content_hash, "origin": decision.origin,
                 "policy_version": decision.policy_version,
                 "admitted_by": [r.requirement + ":" + r.state for r in decision.requirements],
                 "evidence_ids": [r.evidence_id for r in decision.requirements if r.evidence_id],
                 "exception_ids": [r.exception_id for r in decision.requirements if r.exception_id]},
        db=db,
        **_request_context(request),
    )

    # Sync system server capabilities
    _capability_sync(logger).sync_single_skill(db, tenant_id, skill)
    # The version a name reaches may change (a higher published version).
    block_on(invalidate_proxy_cache(request, "skill", tenant_id, skill.id, "publish"))
    return decision


# =============================================================================
# Update
# =============================================================================


def skill_trust(db: Session, tenant_id: str, name: str) -> bool:
    """The skill's trust as a fact source: one flag across its versions."""
    row = (
        db.query(AgentSkill.trusted_fact_source)
        .filter(AgentSkill.tenant_id == tenant_id, AgentSkill.name == name)
        .order_by(AgentSkill.trusted_fact_source.desc())
        .first()
    )
    return bool(row[0]) if row is not None else False


def set_skill_trust(db: Session, tenant_id: str, name: str, trusted: bool) -> None:
    """Set the trust of every version of the skill."""
    for row in db.query(AgentSkill).filter(AgentSkill.tenant_id == tenant_id, AgentSkill.name == name).all():
        row.trusted_fact_source = trusted
    db.flush()


def update(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, skill: AgentSkill,
           skill_data: Any, logger: Any) -> List[str]:
    """Update a version (`PATCH /agent-skills/{id}`, an `AgentSkillUpdate`):
    only the fields the request sets. A published, deprecated or archived
    version's content is fixed (409 `skill_version_locked`); an edit of a
    validated one returns it to draft. Group assignments, tenant-wide limits
    and policies, `enabled` and the declared price are governance, not
    content: always allowed. Trust is the operator's, per skill across its
    versions, and needs run_policy:manage too. Returns the groups that got
    the system Agent Skill server bound."""
    from app.services import agent_skill_size, agent_skill_versions, currency_rates, fact_source_trust
    from app.core.admin_user.permissions import Permission
    from app.services.agent_skill_groups import _assign_skill_to_groups

    admin_id = admin.id
    before_state = admin_audit.snapshot(skill)

    # Track changes for audit
    changes: Dict[str, Any] = {}
    update_data = skill_data.model_dump(exclude_unset=True, exclude={'group_ids'})

    trust_change = None
    if "trusted_fact_source" in update_data:
        wanted = update_data.pop("trusted_fact_source")
        if wanted is not None and bool(wanted) != bool(skill.trusted_fact_source):
            fact_source_trust.require_trust_permission(admin, Permission.AGENT_SKILL_UPDATE)
            trust_change = (bool(skill.trusted_fact_source), bool(wanted))
            changes["trusted_fact_source"] = {"old": trust_change[0], "new": trust_change[1]}

    content_changes = {
        k: v for k, v in update_data.items()
        if k not in ("tenant_limits", "tenant_governance", "enabled", "pricing")
    }
    if content_changes and agent_skill_versions.require_editable(skill, "its content"):
        changes["status"] = {"old": SkillStatus.VALIDATED.value, "new": SkillStatus.DRAFT.value}

    if update_data.get("enabled") and not skill.enabled:
        agent_skill_block_list.refuse_if_blocked(db, skill, "switched on")

    # Renaming or renumbering must not collide with another skill.
    # name+version is the pair operators and the runtime address a
    # skill by, so two rows sharing it makes dispatch ambiguous.
    # Only reachable for drafts.
    if "name" in update_data or "version" in update_data:
        new_name = update_data.get("name", skill.name)
        new_version = update_data.get("version", skill.version)
        clash = db.query(AgentSkill).filter(
            AgentSkill.tenant_id == tenant_id,
            AgentSkill.name == new_name,
            AgentSkill.version == new_version,
            AgentSkill.id != skill.id,
        ).first()
        if clash:
            raise HTTPException(
                status_code=400,
                detail=f"Agent Skill '{new_name}' version '{new_version}' already exists",
            )

    if update_data.get("skill_md_content") is not None:
        agent_skill_size.refuse_if_too_large(
            db, skill, agent_skill_size.content_bytes(update_data["skill_md_content"]),
            replacing=("skill_md", None),
        )

    # The declared price: converted to US dollars at the tenant's
    # rate in effect (or refused with 422) before it is compared.
    if "pricing" in update_data:
        update_data["pricing"] = currency_rates.normalise_table(
            db, tenant_id, currency_rates.KIND_SKILL, update_data["pricing"],
        )

    for field_name, value in update_data.items():
        db_field = field_name
        # Map 'metadata' to the ORM attribute 'skill_metadata'
        if field_name == 'metadata':
            db_field = 'skill_metadata'

        # Coerce the disclosure-mode string to its enum (SQLEnum column
        # rejects a bare string at flush; mirror the script handler).
        if field_name == 'disclosure_mode' and value is not None:
            value = SkillDisclosureMode(value)

        if hasattr(skill, db_field):
            old_value = getattr(skill, db_field)
            if old_value != value:
                changes[field_name] = {
                    "old": old_value.value if hasattr(old_value, "value") else old_value,
                    "new": value.value if hasattr(value, "value") else value,
                }
                setattr(skill, db_field, value)

    # Recompute hash if content changed
    if 'skill_md_content' in update_data:
        skill.skill_md_hash = hashlib.sha256(skill.skill_md_content.encode()).hexdigest()

    skill.updated_by = actor_name(admin)
    skill.updated_at = datetime.now(timezone.utc)

    # Group assignments if explicitly sent, with the auto-bound-server side
    # effect of `_assign_skill_to_groups`, audited as the create path does.
    auto_bound_server_groups: List[str] = []
    if 'group_ids' in skill_data.model_fields_set:
        try:
            assign_result = _assign_skill_to_groups(
                db=db,
                skill_id=skill.id,
                group_ids=skill_data.group_ids if skill_data.group_ids is not None else [],
                tenant_id=tenant_id,
                created_by=admin_id
            )
        except ValueError as e:
            # A group outside this tenant: the caller's error.
            raise HTTPException(status_code=404, detail=str(e)) from None
        auto_bound_server_groups = assign_result["auto_bound_server_group_ids"]
        changes['group_ids'] = {"new": skill_data.group_ids}
        if auto_bound_server_groups:
            changes['auto_bound_server_group_ids'] = auto_bound_server_groups

    db.flush()

    logger.info("Agent Skill updated", context={
        "skill_id": skill.id,
        "skill_name": skill.name,
        "tenant_id": tenant_id,
        "admin_id": admin_id,
        "changes": list(changes.keys()),
        "auto_bound_server_group_ids": auto_bound_server_groups,
    })

    admin_audit.record(
        request, db, admin, admin_type,
        action="agent_skill_update",
        resource_type=TenantResourceTypes.AGENT_SKILLS.value,
        resource_id=skill.id,
        tenant_id=tenant_id,
        before=before_state,
        after=skill,
        details={"skill_name": skill.name, "changes": changes},
    )

    block_on(invalidate_proxy_cache(request, "skill", tenant_id, skill.id, "update"))
    if trust_change is not None:
        set_skill_trust(db, tenant_id, skill.name, trust_change[1])
        fact_source_trust.record_change(
            request, db, admin, admin_type, source_kind=fact_source_trust.SOURCE_SKILL, source_id=skill.name,
            before=trust_change[0], after=trust_change[1], tenant_id=tenant_id,
        )
        block_on(fact_source_trust.publish(request, tenant_id))
    return auto_bound_server_groups


def switch_off(db: Session, skill: AgentSkill, *, actor: str, details: Dict[str, Any]) -> None:
    """`enabled=False` on a version (locked by the caller) for a background
    job, `actor`, audited in the tenant's trail as an administrator's update
    is. The caller commits, and then tells the gateways."""
    from app.core.admin_user.services.audit_logger import UnifiedAdminAuditLogger
    from app.constants.admin import AdminType

    before = admin_audit.snapshot(skill)
    skill.enabled = False
    skill.updated_by = actor
    skill.updated_at = datetime.now(timezone.utc)
    db.flush()
    UnifiedAdminAuditLogger().log(
        action="agent_skill_update", db=db, admin_id=None, admin_type=AdminType.TENANT_ADMIN_TYPE,
        resource_type=TenantResourceTypes.AGENT_SKILLS.value, resource_id=skill.id, tenant_id=skill.tenant_id,
        details=admin_audit.event(before=before, after=admin_audit.snapshot(skill), request_id=None,
                                  details={"actor": actor, "skill_name": skill.name, "version": skill.version, **details}),
    )


# =============================================================================
# Revoke
# =============================================================================


def revoke(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, skill: AgentSkill, reason: str,
           logger: Any, details: Optional[Dict[str, Any]] = None) -> Any:
    """Revoke a version (locked by the caller) for `reason`
    (`POST /agent-skills/{id}/revoke`, and an entry of the block list, which
    adds its `details` to the audit record). Returns the
    `agent_skill_lifecycle.Revocation`."""
    from app.services import agent_skill_lifecycle as lifecycle

    before = admin_audit.snapshot(skill)
    try:
        result = lifecycle.revoke(db, skill, reason, actor_name(admin))
    except ValueError as ve:
        raise Refusal(409, lifecycle.REVOKE_REFUSED_CODE, str(ve))
    except Exception as exc:
        refusal = _lifecycle_refusal(exc)
        if refusal is not None:
            raise refusal
        raise
    _audit_lifecycle(request, db, admin, admin_type, tenant_id, "agent_skill_revoke", skill.id, before, skill, {
        "skill_name": skill.name, "version": skill.version, "content_hash": skill.content_hash,
        "reason": skill.revocation_reason, **result.as_dict(), **(details or {}),
    })
    logger.info("Agent Skill revoked", context={
        "skill_id": skill.id, "skill_name": skill.name, "version": skill.version, "tenant_id": tenant_id,
        "cancelled": len(result.cancelled_execution_ids), "voided": len(result.voided_approval_ids),
    })
    _capability_sync(logger).sync_single_skill(db, tenant_id, skill)
    block_on(invalidate_proxy_cache(request, "skill", tenant_id, skill.id, "revoke"))
    return result


# =============================================================================
# Delete
# =============================================================================


def delete(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, skill: AgentSkill,
           audit: Any, logger: Any) -> None:
    """Delete a version and everything of it (`DELETE /agent-skills/{id}`).
    A published version is refused (409: deprecate, then archive, first); a
    revoked one too (`skill_revoked_retained`: its record is kept)."""
    from app.services import agent_skill_lifecycle

    skill_id = skill.id
    skill_name = skill.name
    skill_version = skill.version

    # Guard: Published skills must be deprecated/archived before deletion
    if skill.status == SkillStatus.PUBLISHED:
        raise HTTPException(
            status_code=409,
            detail=f"Cannot delete published skill '{skill_name}'. "
                   f"Deprecate it first, then archive, then delete."
        )
    # A revocation is audit history: the revoked version is kept.
    if skill.status == SkillStatus.REVOKED:
        raise Refusal(
            409, agent_skill_lifecycle.REVOKED_RETAINED_CODE,
            f"Skill '{skill_name}' v{skill_version} is revoked: its record (and the reason) is kept.",
            skill_id=skill_id,
        )

    # A rule naming this version by its id, or (its last version) the skill
    # by its name, would match nothing.
    from app.services import named_rules

    last = db.query(AgentSkill.id).filter(AgentSkill.tenant_id == tenant_id, AgentSkill.name == skill_name,
                                          AgentSkill.id != skill_id).first() is None
    named_rules.refuse_if_named(f"skill {skill_name!r} v{skill_version}", "delete",
                                named_rules.skill(db, tenant_id, skill_name, skill_id, last_version=last))

    # Remove group assignments before deletion
    db.query(resource_group_agent_skills).filter(
        resource_group_agent_skills.c.agent_skill_id == skill_id
    ).delete(synchronize_session=False)

    db.delete(skill)
    db.flush()

    logger.info("Agent Skill deleted", context={
        "skill_id": skill_id,
        "skill_name": skill_name,
        "version": skill_version,
        "tenant_id": tenant_id,
        "admin_id": admin.id,
    })

    audit.log(
        action="agent_skill_delete",
        admin=admin,
        admin_type=admin_type,
        tenant_id=tenant_id,
        success=True,
        resource_type=TenantResourceTypes.AGENT_SKILLS.value,
        resource_id=skill_id,
        details={"skill_name": skill_name, "version": skill_version},
        db=db,
        **_request_context(request),
    )

    block_on(invalidate_proxy_cache(request, "skill", tenant_id, skill_id, "delete"))

    # Sync system server capabilities
    _capability_sync(logger).sync_single_skill(db, tenant_id, skill)


# =============================================================================
# Standard distribution
# =============================================================================


def distribution_recorded(db: Session, skill: AgentSkill) -> Dict[str, Any]:
    """What a distribution change changes, as stored: the switch and the
    clearance (read, never decided again: `distribution.state` may decide)."""
    from app.database.models.agent_skill_distribution import AgentSkillDistributionClearance

    clearance = db.get(AgentSkillDistributionClearance, skill.id)
    return {"skill_id": skill.id, "distribution_enabled": bool(skill.distribution_enabled),
            "clearance": clearance.to_dict() if clearance is not None else None}


def audit_distribution(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, action: str,
                       skill: AgentSkill, before: Dict[str, Any], details: Dict[str, Any]) -> None:
    admin_audit.record(request, db, admin, admin_type, action=action,
                       resource_type=TenantResourceTypes.AGENT_SKILLS.value, resource_id=skill.id,
                       tenant_id=tenant_id, before=before, after=distribution_recorded(db, skill),
                       details={"skill_name": skill.name, "version": skill.version,
                                "content_hash": skill.content_hash, **details})


def set_distribution(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, skill: AgentSkill,
                     enabled: bool, logger: Any) -> Any:
    """Switch standard distribution of a version (locked by the caller) on
    or off (`PUT /agent-skills/{id}/distribution`); admission's clearance is
    decided again. Returns the clearance."""
    from app.services import agent_skill_distribution as distribution

    if enabled and not skill.distribution_enabled:
        agent_skill_block_list.refuse_if_blocked(db, skill, "distributed")
    before = distribution_recorded(db, skill)
    skill.distribution_enabled = enabled
    db.flush()
    clearance = distribution.refresh(db, skill, decided_by=actor_name(admin))
    if before["distribution_enabled"] != enabled:
        audit_distribution(request, db, admin, admin_type, tenant_id, "agent_skill_distribution_update", skill,
                           before, {"clearance_admitted": clearance.admitted if clearance is not None else None})
        logger.info("Agent Skill standard distribution switched", context={
            "skill_id": skill.id, "skill_name": skill.name, "version": skill.version,
            "tenant_id": tenant_id, "distribution_enabled": enabled,
        })
    block_on(invalidate_proxy_cache(request, "skill", tenant_id, skill.id, "distribution"))
    return clearance


# =============================================================================
# The active version and pins
# =============================================================================


def _lifecycle_refusal(exc: BaseException) -> Optional[Refusal]:
    from app.database import skill_lifecycle_ddl

    code = skill_lifecycle_ddl.refusal_code(exc)
    if code is None:
        return None
    return Refusal(409, code, str(getattr(exc, "orig", exc)))


def _audit_lifecycle(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, action: str,
                     resource_id: str, before: Any, after: Any, details: Dict[str, Any]) -> None:
    admin_audit.record(request, db, admin, admin_type, action=action,
                       resource_type=TenantResourceTypes.AGENT_SKILLS.value, resource_id=resource_id,
                       tenant_id=tenant_id, before=before, after=after, details=details)


def select_active(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, name: str,
                  skill_id: str, reason: Optional[str]) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Make the published version `skill_id` the tenant's active version of
    `name` (`PUT /skill-versions/{name}/active`). Returns the selection and
    the version it replaced."""
    from app.services import agent_skill_lifecycle as lifecycle

    before = lifecycle.versions(db, tenant_id, name)["active"]
    try:
        row = lifecycle.select_active(db, tenant_id, name, skill_id, actor_name(admin), reason)
    except Exception as exc:
        refusal = _lifecycle_refusal(exc)
        if refusal is not None:
            raise refusal
        raise
    previous = before["skill_id"] if before else None
    after = lifecycle.versions(db, tenant_id, name)["active"]
    _audit_lifecycle(request, db, admin, admin_type, tenant_id, "agent_skill_active_version_select", skill_id,
                     before, after, {"skill_name": name, "skill_id": skill_id, "previous_skill_id": previous,
                                     "reason": row.reason})
    block_on(invalidate_proxy_cache(request, SKILL_VERSION_RESOURCE, tenant_id, name, "select"))
    return after, previous


def clear_active(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str,
                 name: str) -> Optional[str]:
    """Remove the tenant's selection for `name`
    (`DELETE /skill-versions/{name}/active`); returns the version it named."""
    from app.services import agent_skill_lifecycle as lifecycle

    before = lifecycle.versions(db, tenant_id, name)["active"]  # 404 for a name the tenant has no version of
    previous = lifecycle.clear_active(db, tenant_id, name)
    if previous is not None:
        _audit_lifecycle(request, db, admin, admin_type, tenant_id, "agent_skill_active_version_clear", previous,
                         before, None, {"skill_name": name, "previous_skill_id": previous})
        block_on(invalidate_proxy_cache(request, SKILL_VERSION_RESOURCE, tenant_id, name, "clear"))
    return previous


def pin(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, name: str, group_id: str,
        skill_id: str) -> Optional[str]:
    """Pin the group's assignment of the published version `skill_id`
    (`PUT /skill-versions/{name}/pins/{group}`); returns the version the
    pin moved from."""
    from app.services import agent_skill_lifecycle as lifecycle

    before = lifecycle.pin_of(db, tenant_id, name, group_id)
    try:
        previous = lifecycle.pin(db, tenant_id, name, group_id, skill_id)
    except Exception as exc:
        refusal = _lifecycle_refusal(exc)
        if refusal is not None:
            raise refusal
        raise
    _audit_lifecycle(request, db, admin, admin_type, tenant_id, "agent_skill_version_pin", skill_id,
                     before, lifecycle.pin_of(db, tenant_id, name, group_id), {
                         "skill_name": name, "group_id": group_id, "skill_id": skill_id,
                         "previous_skill_id": previous,
                     })
    block_on(invalidate_proxy_cache(request, SKILL_VERSION_RESOURCE, tenant_id, name, "pin"))
    return previous


def unpin(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, name: str,
          group_id: str) -> Optional[str]:
    """Remove the group's pin on `name` (`DELETE /skill-versions/{name}/pins/{group}`);
    returns the version it pinned."""
    from app.services import agent_skill_lifecycle as lifecycle

    before = lifecycle.pin_of(db, tenant_id, name, group_id)
    previous = lifecycle.unpin(db, tenant_id, name, group_id)
    if previous is not None:
        _audit_lifecycle(request, db, admin, admin_type, tenant_id, "agent_skill_version_unpin", previous, before,
                         None, {"skill_name": name, "group_id": group_id, "previous_skill_id": previous})
        block_on(invalidate_proxy_cache(request, SKILL_VERSION_RESOURCE, tenant_id, name, "unpin"))
    return previous


def versions_of(db: Session, tenant_id: str, name: str, *, lock: bool = False) -> List[AgentSkill]:
    """Every version of `name` in the tenant, highest first."""
    from app.services.agent_skill_versions import semver_key

    q = db.query(AgentSkill).filter(AgentSkill.tenant_id == tenant_id, AgentSkill.name == name)
    if lock:
        q = q.with_for_update()
    return sorted(q.all(), key=lambda s: (semver_key(s.version), s.version), reverse=True)


def names(db: Session, tenant_id: str) -> List[str]:
    """Every skill name of the tenant."""
    return sorted({r[0] for r in db.query(AgentSkill.name).filter(AgentSkill.tenant_id == tenant_id).all()})


__all__: Iterable[str] = (
    "ContentIdentity", "audit_import", "audit_validate", "clear_active", "content_identity_of_inspected",
    "content_identity_of_row", "delete", "import_inspected", "import_zip", "names", "pin", "publish", "revoke",
    "select_active", "set_distribution", "skill_limits", "skill_result", "unpin", "update", "validate",
    "version_row", "versions_of",
)
