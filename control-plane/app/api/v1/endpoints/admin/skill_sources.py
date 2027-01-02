# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Skill Sources admin endpoints — git-sourced Agent Skill repos.

# Operator-facing endpoints (RBAC-gated under AGENT_SKILL_*):
    GET    /v1/admin/skill-sources
    GET    /v1/admin/skill-sources/{id}
    POST   /v1/admin/skill-sources
    PATCH  /v1/admin/skill-sources/{id}
    DELETE /v1/admin/skill-sources/{id}
    POST   /v1/admin/skill-sources/{id}/refresh     (manual sync trigger)
    POST   /v1/admin/skill-sources/{id}/credential/test (test the stored credential again)
    POST   /v1/admin/skill-sources/{id}/versions    (a new version from what the repository holds now)

# The credential

A source reads its repository with the tenant's own GitHub token, saved on
the source (`github_token`, write-only), or with none for a public
repository. A token is tested against the repository before it is saved,
stored encrypted by the installation's encryption service, and shown only by
its state, reference and scope. A repository that is not public is refused
without one. The platform token is never a tenant's: see
`app/services/skill_source_sync/credentials.py`.

# Scheduler-facing endpoints (called by gateway-core's skill_source_sync
# scheduler — same trust boundary as the rest of the proxy → control
# channel; RBAC-gated under AGENT_SKILL_UPDATE which only the system
# admin path holds):
    POST   /v1/admin/skill-sources/{id}/sync-ingest  (here are the discoveries)
    POST   /v1/admin/skill-sources/{id}/sync-error   (sync failed)

# Why we keep the same Permission tokens

Adding `SKILL_SOURCE_*` permissions would over-segment the admin RBAC
surface. A source IS an admin-tier configuration of how Agent Skills get
into the catalog — the same admin who can author skills can register
sources.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, List, Optional, Sequence, Union

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import and_, select
from sqlalchemy.orm import Session, object_session
from ulid import ULID

from app.constants.admin import AdminType
from app.constants.tenant import TenantResourceTypes
from app.services.tenant.tenant_service import TenantService
from app.services import admin_audit
from app.services import agent_skill_block_list as block_list
from app.services import agent_skill_identity, agent_skill_paths, agent_skill_provenance, agent_skill_size
from app.services import agent_skill_original, agent_skill_upstream, agent_skill_versions
from app.services.agent_skill_format import sidecar as skill_sidecar
from app.services.agent_skill_format import skill_md as skill_md_format
from app.services.agent_skill_format.diagnostics import BRUTOR, Diagnostic, FormatRefused
from app.services.agent_skill_format.sidecar import SkillSettings
from app.services.agent_skill_format.skill_md import SkillFields
from app.core.admin_user.dependencies import (
    get_audit_logger,
    require_permission,
    require_tenant_resource_access,
)
from app.core.admin_user.permissions import Permission
from app.core.admin_user.services.audit_logger import UnifiedAdminAuditLogger
from app.core.logging_system import BrutorLogger
from app.core.refusal import Refusal
from app.core.sync_bridge import block_on
from app.database import get_db
from app.database.models.admin import TenantAdmin
from app.core.admin_user.admin_principal import AdminPrincipal
from app.database.models.agent_skill import AgentSkill
from app.database.models.skill_source import SkillSource, SYNC_STATUS_IDLE
from app.api.v1.models.admin.skill_source import (
    DiscoveredSkill,
    SkillSourceCreate,
    SkillSourceIngestRequest,
    SkillSourceIngestSummary,
    SkillSourceListResponse,
    SkillSourceResponse,
    SkillSourceSyncErrorRequest,
    SkillSourceUpdate,
    SkillSourceVersionRequest,
    SkillSourceVersionResponse,
)
from app.constants.agent_skill import SkillStatus
from app.constants.agent_skill_admission import ScanTrigger, SkillOrigin
from app.constants.agent_skill_block_list import BLOCKED_CODE
from app.database.models.resource_mixins import acting_as, actor_name
from app.services.cache_invalidation import invalidate_proxy_cache
from app.services.agent_skill_admission import service as admission_service

#: The principal of a skill source's sync: the author of what it writes, and
#: the publisher of its automatic publication (admission decides).
SYNC_ACTOR = "skill_source_sync"
from app.database.models.skill_source import CREDENTIAL_INVALID, CREDENTIAL_VALID
from app.services.skill_source_sync import credentials
from app.services.skill_source_sync.github_walker import GithubError, GithubRateLimitedError, SkillTooLargeError


def _repository(repo_url: str) -> tuple:
    try:
        return credentials.parse_github_url(repo_url)
    except GithubError as e:
        raise HTTPException(status_code=422, detail=str(e)) from None


def _lookup(owner: str, repo: str, token: Optional[str]) -> "credentials.RepoAccess":
    """GitHub's answer for the repository, or the HTTP refusal of a lookup
    that did not get one."""
    try:
        return credentials.check_repo_access(owner, repo, token)
    except GithubRateLimitedError:
        raise HTTPException(
            status_code=503,
            detail="GitHub's rate limit refused the test of the repository. Nothing was saved; try again later.",
        ) from None
    except (credentials.CredentialRejected, credentials.RepositoryNotVisible):
        raise
    except GithubError as e:
        raise HTTPException(
            status_code=502,
            detail=f"GitHub could not be asked about the repository ({e}). Nothing was saved.",
        ) from None


def _test_credential(repo_url: str, token: str) -> "credentials.RepoAccess":
    """Test `token` against the repository: 422 when GitHub refuses it or
    shows it no such repository."""
    owner, repo = _repository(repo_url)
    try:
        return _lookup(owner, repo, token)
    except credentials.CredentialRejected as e:
        raise HTTPException(status_code=422, detail=f"{e}. Nothing was saved.") from None
    except credentials.RepositoryNotVisible:
        raise HTTPException(
            status_code=422,
            detail=(
                f"the credential cannot read {owner}/{repo}: GitHub shows it no such repository. "
                "Give it read access to the repository's contents. Nothing was saved."
            ),
        ) from None


def _require_public(repo_url: str) -> "credentials.RepoAccess":
    """GitHub's answer; 422 unless GitHub shows the repository to anyone: a source with no
    credential reads public repositories only."""
    owner, repo = _repository(repo_url)
    try:
        access = _lookup(owner, repo, None)
    except (credentials.CredentialRejected, credentials.RepositoryNotVisible):
        access = None
    if access is None or access.private:
        raise HTTPException(
            status_code=422,
            detail=(
                f"{owner}/{repo} is not visible without a credential: it does not exist, or it is "
                "private and needs a credential (github_token) saved on the source. Nothing was saved."
            ),
        )
    return access


def _require_encryption(encryption_service: Any) -> None:
    if encryption_service is None:
        raise HTTPException(status_code=503, detail=credentials.NO_ENCRYPTION)


def _store_credential(
    row: SkillSource, encryption_service: Any, token: str, access: "credentials.RepoAccess"
) -> str:
    """Seal `token` on the row under a new reference; returns the reference."""
    row.credential_ciphertext = credentials.seal(encryption_service, row, token)
    row.credential_ref = credentials.new_ref()
    row.credential_status = CREDENTIAL_VALID
    row.credential_scope = access.scope(credentials.repository_name(row.repo_url), token)
    row.credential_checked_at = datetime.now(timezone.utc)
    row.credential_error = None
    return row.credential_ref


def _skill_source_to_response(source: SkillSource, blocked: Optional[dict] = None) -> SkillSourceResponse:
    """`blocked`: the source's entry when the caller read a page of them;
    without it, its own is read."""
    if blocked is None:
        db = object_session(source)
        blocked = (block_list.source_marks(db, source.tenant_id, [source]).get(source.id) if db is not None else None)
    return SkillSourceResponse(**source.to_dict(), blocked=blocked or None)


def create_skill_sources_admin_router(
    logger: BrutorLogger, encryption_service: Any = None
) -> APIRouter:
    """Factory mirrors `create_agent_skills_admin_router` — see that
    file's docstring for the convention. `encryption_service` seals the
    credentials saved on sources; without one, none can be saved.
    """

    router = APIRouter(prefix="/admin/skill-sources", tags=["Skill Sources Admin"])

    # ------------------------------------------------------------------
    # List
    # ------------------------------------------------------------------

    @router.get(
        "",
        response_model=SkillSourceListResponse,
        summary="List registered Skill Sources",
    )
    def list_sources(
        request: Request,
        enabled: Optional[bool] = Query(None),
        status_filter: Optional[str] = Query(None, alias="status"),
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(
            require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)
        ),
        admin: AdminPrincipal = Depends(
            require_permission(Permission.AGENT_SKILL_READ)
        ),
    ) -> SkillSourceListResponse:
        _, tenant_id, _ = admin_and_tenant
        q = db.query(SkillSource).filter(SkillSource.tenant_id == tenant_id)
        if enabled is not None:
            q = q.filter(SkillSource.enabled == enabled)
        if status_filter:
            q = q.filter(SkillSource.status == status_filter)
        rows = q.order_by(SkillSource.created_at.desc()).all()
        blocked = block_list.source_marks(db, tenant_id, rows)
        return SkillSourceListResponse(
            sources=[_skill_source_to_response(r, blocked.get(r.id, {})) for r in rows],
            total=len(rows),
        )

    # ------------------------------------------------------------------
    # Get
    # ------------------------------------------------------------------

    @router.get(
        "/{source_id}",
        response_model=SkillSourceResponse,
        summary="Get a Skill Source",
    )
    def get_source(
        source_id: str,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(
            require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)
        ),
        admin: AdminPrincipal = Depends(
            require_permission(Permission.AGENT_SKILL_READ)
        ),
    ) -> SkillSourceResponse:
        _, tenant_id, _ = admin_and_tenant
        row = (
            db.query(SkillSource)
            .filter(
                and_(SkillSource.id == source_id, SkillSource.tenant_id == tenant_id)
            )
            .first()
        )
        if not row:
            raise HTTPException(status_code=404, detail="skill source not found")
        return _skill_source_to_response(row)

    # ------------------------------------------------------------------
    # Create
    # ------------------------------------------------------------------

    @router.post(
        "",
        response_model=SkillSourceResponse,
        status_code=201,
        summary="Register a Skill Source",
    )
    def create_source(
        payload: SkillSourceCreate,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(
            require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)
        ),
        admin: AdminPrincipal = Depends(
            require_permission(Permission.AGENT_SKILL_CREATE)
        ),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ) -> SkillSourceResponse:
        admin_row, tenant_id, _ = admin_and_tenant

        # Pre-check uniqueness — the DB also enforces this via unique
        # constraint but we want a 409 not a 500.
        existing = (
            db.query(SkillSource)
            .filter(
                and_(
                    SkillSource.tenant_id == tenant_id,
                    SkillSource.repo_url == payload.repo_url,
                    SkillSource.git_ref == payload.git_ref,
                )
            )
            .first()
        )
        if existing:
            raise HTTPException(
                status_code=409,
                detail=(
                    f"a skill source for {payload.repo_url}@{payload.git_ref} "
                    f"already exists (id={existing.id})"
                ),
            )

        token = payload.github_token.get_secret_value() if payload.github_token else None
        if token:
            _require_encryption(encryption_service)
            access = _test_credential(payload.repo_url, token)
        else:
            access = _require_public(payload.repo_url)
        block_list.refuse_blocked_source(db, tenant_id, "created", payload.repo_url, access.canonical_url)

        row = SkillSource(
            id=f"sks-{ULID()}",
            tenant_id=tenant_id,
            name=payload.name,
            repo_url=payload.repo_url,
            git_ref=payload.git_ref,
            subpath=payload.subpath,
            enabled=payload.enabled,
            sync_interval_seconds=payload.sync_interval_seconds,
            auto_publish=payload.auto_publish,
            created_by=admin_row.id,
        )
        if token:
            _store_credential(row, encryption_service, token, access)
        db.add(row)
        db.commit()
        db.refresh(row)

        audit.log(
            action="skill_source_create",
            db=db,
            admin=admin_row,
            tenant_id=tenant_id,
            resource_type="skill_source",
            resource_id=row.id,
            details={
                "name": row.name,
                "repo_url": row.repo_url,
                "git_ref": row.git_ref,
                "credential": (
                    {"action": "set", "ref": row.credential_ref, "previous_ref": None} if token else None
                ),
            },
        )
        logger.info(
            "skill_source created",
            context={"id": row.id, "tenant_id": tenant_id, "repo": row.repo_url},
        )
        return _skill_source_to_response(row)

    # ------------------------------------------------------------------
    # Update
    # ------------------------------------------------------------------

    @router.patch(
        "/{source_id}",
        response_model=SkillSourceResponse,
        summary="Update a Skill Source (mutable subset)",
    )
    def update_source(
        source_id: str,
        payload: SkillSourceUpdate,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(
            require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)
        ),
        admin: AdminPrincipal = Depends(
            require_permission(Permission.AGENT_SKILL_UPDATE)
        ),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ) -> SkillSourceResponse:
        admin_row, tenant_id, _ = admin_and_tenant
        row = (
            db.query(SkillSource)
            .filter(
                and_(SkillSource.id == source_id, SkillSource.tenant_id == tenant_id)
            )
            .first()
        )
        if not row:
            raise HTTPException(status_code=404, detail="skill source not found")

        if payload.enabled and not row.enabled:
            block_list.refuse_blocked_source(db, tenant_id, "switched on", row.repo_url)

        changed: dict = {}
        for field in (
            "name",
            "subpath",
            "enabled",
            "sync_interval_seconds",
            "auto_publish",
        ):
            new_val = getattr(payload, field, None)
            if new_val is not None and getattr(row, field) != new_val:
                changed[field] = {"old": getattr(row, field), "new": new_val}
                setattr(row, field, new_val)

        # The credential: a new token is tested, then replaces the stored
        # one under a new reference; a clear is refused where the repository
        # is not public. The audit records references, never a value.
        previous_ref = row.credential_ref
        if payload.github_token is not None:
            _require_encryption(encryption_service)
            token = payload.github_token.get_secret_value()
            access = _test_credential(row.repo_url, token)
            new_ref = _store_credential(row, encryption_service, token, access)
            changed["credential"] = {
                "action": "rotated" if previous_ref else "set",
                "ref": new_ref,
                "previous_ref": previous_ref,
            }
        elif payload.clear_github_token and row.credential_ciphertext:
            _require_public(row.repo_url)
            row.clear_credential()
            changed["credential"] = {"action": "cleared", "ref": None, "previous_ref": previous_ref}

        if changed:
            db.commit()
            db.refresh(row)
            audit.log(
                action="skill_source_update",
                db=db,
                admin=admin_row,
                tenant_id=tenant_id,
                resource_type="skill_source",
                resource_id=row.id,
                details=changed,
            )

        return _skill_source_to_response(row)

    # ------------------------------------------------------------------
    # Delete
    # ------------------------------------------------------------------

    @router.delete(
        "/{source_id}",
        status_code=204,
        summary="Delete a Skill Source (orphans its skills as Manual)",
    )
    def delete_source(
        source_id: str,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(
            require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)
        ),
        admin: AdminPrincipal = Depends(
            require_permission(Permission.AGENT_SKILL_DELETE)
        ),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ):
        admin_row, tenant_id, _ = admin_and_tenant
        row = (
            db.query(SkillSource)
            .filter(
                and_(SkillSource.id == source_id, SkillSource.tenant_id == tenant_id)
            )
            .first()
        )
        if not row:
            raise HTTPException(status_code=404, detail="skill source not found")

        # The ON DELETE SET NULL on agent_skills.source_repo_id takes care
        # of orphaning. We deliberately do NOT cascade-delete skills:
        # operators may want to keep the discovered skills around after
        # retiring a source.
        repo_snapshot = {
            "name": row.name,
            "repo_url": row.repo_url,
            "git_ref": row.git_ref,
            "discovered_skill_count": row.discovered_skill_count,
            # The credential is deleted with the source.
            "credential_ref": row.credential_ref,
        }
        db.delete(row)
        db.commit()
        audit.log(
            action="skill_source_delete",
            db=db,
            admin=admin_row,
            tenant_id=tenant_id,
            resource_type="skill_source",
            resource_id=source_id,
            details=repo_snapshot,
        )

    # ------------------------------------------------------------------
    # Manual refresh (operator → "sync now")
    # ------------------------------------------------------------------

    @router.post(
        "/{source_id}/refresh",
        response_model=SkillSourceResponse,
        summary="Trigger an immediate sync (clears last_attempted_at)",
    )
    def refresh_source(
        source_id: str,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(
            require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)
        ),
        admin: AdminPrincipal = Depends(
            require_permission(Permission.AGENT_SKILL_UPDATE)
        ),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ) -> SkillSourceResponse:
        admin_row, tenant_id, _ = admin_and_tenant
        row = (
            db.query(SkillSource)
            .filter(
                and_(SkillSource.id == source_id, SkillSource.tenant_id == tenant_id)
            )
            .first()
        )
        if not row:
            raise HTTPException(status_code=404, detail="skill source not found")
        block_list.refuse_blocked_source(db, tenant_id, "synchronised", row.repo_url)
        # Reset the row to `idle` and clear last_attempted_at as a
        # belt-and-braces measure (so even if the immediate-sync
        # below fails to schedule, the next periodic tick picks
        # this up too).
        row.last_attempted_at = None
        if row.status != SYNC_STATUS_IDLE:
            row.status = SYNC_STATUS_IDLE
        db.commit()
        db.refresh(row)
        audit.log(
            action="skill_source_refresh",
            db=db,
            admin=admin_row,
            tenant_id=tenant_id,
            resource_type="skill_source",
            resource_id=row.id,
            details={"action": "refresh_requested"},
        )
        # Fire-and-forget an immediate sync on the running event
        # loop so the operator sees the row flip to `syncing` within
        # a second of clicking, instead of waiting up to 60s for the
        # periodic scheduler tick. The scheduler is in-process now
        # (it used to be a separate Rust container) so we can call
        # it directly. The task respects the same CAS in
        # `_claim_source` that prevents double-processing if the
        # periodic tick fires at the same instant.
        try:
            from app.services.skill_source_sync.scheduler import (
                trigger_sync_now,
            )
            trigger_sync_now(row.id)
        except Exception as e:  # noqa: BLE001 — never fail the HTTP call
            logger.warning(
                "skill_source: failed to schedule immediate sync — "
                "row will still be picked up by the next periodic tick",
                context={"source_id": row.id, "error": str(e)[:200]},
            )
        return _skill_source_to_response(row)

    # ------------------------------------------------------------------
    # Test the stored credential again
    # ------------------------------------------------------------------

    @router.post(
        "/{source_id}/credential/test",
        response_model=SkillSourceResponse,
        summary="Test the source's stored credential against its repository",
    )
    def test_credential(
        request: Request,
        source_id: str,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(
            require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)
        ),
        admin: AdminPrincipal = Depends(
            require_permission(Permission.AGENT_SKILL_UPDATE)
        ),
    ) -> SkillSourceResponse:
        actor, tenant_id, actor_type = admin_and_tenant
        row = (
            db.query(SkillSource)
            .filter(
                and_(SkillSource.id == source_id, SkillSource.tenant_id == tenant_id)
            )
            .first()
        )
        if not row:
            raise HTTPException(status_code=404, detail="skill source not found")
        if not row.credential_ciphertext:
            raise HTTPException(status_code=409, detail="the source has no credential to test")

        before = admin_audit.snapshot(row)
        failure: Optional[str] = None
        access = None
        try:
            token = credentials.open_credential(encryption_service, row)
            owner, repo = _repository(row.repo_url)
            access = _lookup(owner, repo, token)
        except credentials.CredentialRefused as e:
            failure = str(e)
        except credentials.CredentialRejected as e:
            failure = str(e)
        except credentials.RepositoryNotVisible:
            failure = (
                f"the credential cannot read {credentials.repository_name(row.repo_url)}: "
                "GitHub shows it no such repository"
            )
        row.credential_checked_at = datetime.now(timezone.utc)
        if failure is None:
            row.credential_status = CREDENTIAL_VALID
            row.credential_scope = access.scope(credentials.repository_name(row.repo_url), token)
            row.credential_error = None
        else:
            row.credential_status = CREDENTIAL_INVALID
            row.credential_error = failure[:2000]
        admin_audit.record(
            request, db, actor, actor_type,
            action="skill_source_credential_test", resource_type="skill_source",
            before=before, after=row, details={"error": failure},
        )
        db.commit()
        db.refresh(row)
        return _skill_source_to_response(row)

    # ------------------------------------------------------------------
    # A new version from the repository
    # ------------------------------------------------------------------

    @router.post(
        "/{source_id}/versions",
        response_model=SkillSourceVersionResponse,
        status_code=201,
        summary="Make a new version of a skill from its repository",
        description="""
        Read the skill `skill_id` from the source's repository now and write
        what is there as a new draft. The version addressed stays as it is.
        The number is the one the repository's brutor.skill.yaml states when
        it is higher than every version of the skill, else the next patch.
        The draft takes the version's groups and switches, unless the source
        publishes automatically: then it is in no group and switched off, so
        that no later commit reaches callers without a person. Until it is
        published, the draft follows the repository. Whoever asks for it is
        one of its authors.
        """,
    )
    def new_version_from_source(
        source_id: str,
        body: SkillSourceVersionRequest,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(
            require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)
        ),
        admin: AdminPrincipal = Depends(
            require_permission(Permission.AGENT_SKILL_CREATE)
        ),
    ) -> SkillSourceVersionResponse:
        actor, tenant_id, actor_type = admin_and_tenant
        source, skill = _version_of_source(db, tenant_id, source_id, body.skill_id)
        TenantService.check_feature_access(db, tenant_id, "agent_skills")
        TenantService.check_quota(db, tenant_id, TenantResourceTypes.AGENT_SKILLS)
        block_list.refuse_blocked_source(db, tenant_id, "read", source.repo_url)
        try:
            credential = credentials.resolve_for_sync(source, encryption_service)
        except credentials.CredentialRefused as e:
            raise Refusal(409, "skill_source_unreadable", str(e)) from None
        where = (source.repo_url, source.git_ref or "main", skill.source_path)
        # No transaction is held while GitHub is read.
        db.rollback()
        commit_sha, discovered = _read_from_repository(tenant_id, *where, credential)

        source, skill = _version_of_source(db, tenant_id, source_id, body.skill_id)
        try:
            parsed = _parse_discovery(source, discovered)
        except FormatRefused as refusal:
            raise Refusal(422, "skill_not_conforming", (
                f"The skill in the repository is not one that can be imported: {refusal.summary()[:500]}")) from None
        if _is_the_repositorys(skill, discovered, parsed):
            # What a sync would have found; the source's commit is a sync's to move.
            skill.source_commit_sha = source.last_commit_sha
            db.commit()
            raise Refusal(409, "skill_unchanged", (
                f"The repository holds the files of version {skill.version}: there is nothing to import."))
        same_name = parsed.fields.name == skill.name
        carried = same_name and not source.auto_publish
        stated = parsed.settings.version if parsed.has_settings else None
        version = agent_skill_upstream.next_number(db, tenant_id, parsed.fields.name, stated)
        try:
            draft = _create_skill_from_discovery(
                db=db, source=source, commit_sha=commit_sha, discovered=discovered, parsed=parsed,
                initial_status=SkillStatus.DRAFT, version=version)
            draft.parent_version_id = skill.id
            # The commit it was read at is in its source digest; this one is
            # held against the source's last sync, which may be older.
            draft.source_commit_sha = source.last_commit_sha or commit_sha
            draft.content_authors = sorted({SYNC_ACTOR, actor_name(actor)})
            draft.created_by = actor_name(actor)
            if carried:
                draft.enabled = skill.enabled
                draft.distribution_enabled = skill.distribution_enabled
                draft.tenant_limits, draft.tenant_governance = skill.tenant_limits, skill.tenant_governance
                agent_skill_versions.copy_assignments(db, skill, draft, actor.id)
            db.flush()
        except SkillSourceConflict as conflict:
            db.rollback()
            raise Refusal(409, "skill_source_conflict", str(conflict)) from None
        except ValueError as e:
            db.rollback()
            raise Refusal(422, "skill_not_conforming", str(e)[:500]) from None
        block = block_list.block_of_incoming(db, draft)
        if block is not None:
            db.rollback()
            raise Refusal(409, BLOCKED_CODE, block.sentence)
        admin_audit.record(
            request, db, actor, actor_type,
            action="agent_skill_new_version", resource_type=TenantResourceTypes.AGENT_SKILLS.value, after=draft,
            details={"from_skill_id": skill.id, "from_version": skill.version, "source_id": source.id,
                     "commit_sha": commit_sha, "groups_carried": carried},
        )
        db.commit()
        block_on(invalidate_proxy_cache(request, "skill", tenant_id, draft.id, "create"))
        return SkillSourceVersionResponse(skill_id=draft.id, name=draft.name, version=draft.version,
                                          commit_sha=commit_sha, groups_carried=carried)

    # ------------------------------------------------------------------
    # Sync ingest (scheduler → control plane)
    # ------------------------------------------------------------------

    @router.post(
        "/{source_id}/sync-ingest",
        response_model=SkillSourceIngestSummary,
        summary="Scheduler payload — discovered skills for this source",
    )
    def sync_ingest(
        source_id: str,
        payload: SkillSourceIngestRequest,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(
            require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)
        ),
        admin: AdminPrincipal = Depends(
            require_permission(Permission.AGENT_SKILL_UPDATE)
        ),
    ) -> SkillSourceIngestSummary:
        _, tenant_id, _ = admin_and_tenant
        row = (
            db.query(SkillSource)
            .filter(
                and_(SkillSource.id == source_id, SkillSource.tenant_id == tenant_id)
            )
            .first()
        )
        if not row:
            raise HTTPException(status_code=404, detail="skill source not found")

        summary = _ingest_discovered_skills(
            db=db,
            source=row,
            payload=payload,
            logger=logger,
        )

        # Stamp the row with the success result.
        row.finish_sync(
            commit_sha=payload.commit_sha,
            discovered_count=summary.created + summary.updated + summary.unchanged,
        )
        db.commit()

        logger.info(
            "skill_source ingest complete",
            context={
                "source_id": row.id,
                "tenant_id": tenant_id,
                "commit": payload.commit_sha,
                "created": summary.created,
                "updated": summary.updated,
                "unchanged": summary.unchanged,
                "skipped": summary.skipped,
                "errors": len(summary.errors),
            },
        )
        return summary

    # ------------------------------------------------------------------
    # Sync error (scheduler → control plane, when sync failed early)
    # ------------------------------------------------------------------

    @router.post(
        "/{source_id}/sync-error",
        response_model=SkillSourceResponse,
        summary="Scheduler reports a sync failure",
    )
    def sync_error(
        request: Request,
        source_id: str,
        payload: SkillSourceSyncErrorRequest,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(
            require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)
        ),
        admin: AdminPrincipal = Depends(
            require_permission(Permission.AGENT_SKILL_UPDATE)
        ),
    ) -> SkillSourceResponse:
        actor, tenant_id, actor_type = admin_and_tenant
        row = (
            db.query(SkillSource)
            .filter(
                and_(SkillSource.id == source_id, SkillSource.tenant_id == tenant_id)
            )
            .first()
        )
        if not row:
            raise HTTPException(status_code=404, detail="skill source not found")
        before = admin_audit.snapshot(row)
        row.record_error(payload.message)
        admin_audit.record(request, db, actor, actor_type, action="skill_source_sync_error",
                           resource_type="skill_source", before=before, after=row)
        db.commit()
        db.refresh(row)
        logger.warning(
            "skill_source sync failed",
            context={
                "source_id": row.id,
                "tenant_id": tenant_id,
                "message": payload.message[:200],
            },
        )
        return _skill_source_to_response(row)

    return router


# ----------------------------------------------------------------------
# Ingest logic (extracted so tests can exercise the merge path without
# spinning up the FastAPI test client)
# ----------------------------------------------------------------------


def _version_of_source(db: Session, tenant_id: str, source_id: str, skill_id: str) -> tuple:
    """The source, and the fixed version of it that `skill_id` names: 404 for
    one that is not there, 409 when the skill's next version is open already."""
    source = db.query(SkillSource).filter(SkillSource.id == source_id, SkillSource.tenant_id == tenant_id).first()
    if source is None:
        raise HTTPException(status_code=404, detail="skill source not found")
    skill = db.query(AgentSkill).filter(
        AgentSkill.id == skill_id, AgentSkill.tenant_id == tenant_id, AgentSkill.source_repo_id == source_id,
        AgentSkill.source_path.isnot(None)).first()
    if skill is None:
        raise HTTPException(status_code=404, detail="the source has no such skill version")
    is_open = db.query(AgentSkill).filter(
        AgentSkill.tenant_id == tenant_id, AgentSkill.source_repo_id == source_id,
        AgentSkill.source_path == skill.source_path,
        AgentSkill.status.in_([SkillStatus.DRAFT, SkillStatus.VALIDATED])).first()
    if is_open is not None:
        raise Refusal(409, "skill_version_open", (
            f"Version {is_open.version} of this skill is a draft already, and follows the repository: publish it, or "
            "delete it first."), skill_id=is_open.id)
    return source, skill


def _read_from_repository(tenant_id: str, repo_url: str, git_ref: str, path: str, credential) -> tuple:
    """(commit, the skill at `path`) as the repository holds them now, or the
    refusal that says why they could not be read."""
    from app.services.skill_source_sync import scheduler

    owner, repo = _repository(repo_url)
    try:
        return block_on(scheduler.read_one_skill(tenant_id, owner, repo, git_ref, path, credential))
    except GithubRateLimitedError:
        raise Refusal(503, "skill_source_unreadable", (
            "GitHub's rate limit refused the reading of the repository. Nothing was written; try again later.")) from None
    except scheduler.NotInRepository:
        raise Refusal(409, "skill_not_in_repository", (
            f"{credentials.repository_name(repo_url)} has no skill at {path} any more. Nothing was written.")) from None
    except scheduler.RepositoryBlocked as e:
        raise Refusal(409, "skill_source_blocked", str(e)) from None
    except (credentials.CredentialRefused, scheduler.SkillRefused, SkillTooLargeError) as e:
        raise Refusal(409, "skill_source_unreadable", str(e)[:500]) from None
    except GithubError as e:
        raise Refusal(502, "skill_source_unreadable", f"The repository could not be read ({e}). Nothing was "
                                                      "written.") from None


class SkillContentBlocked(Exception):
    """A discovered skill whose content is on the block list. Reported as
    `<path>: refused: skill_blocked: ...`; nothing of it is written."""


class SkillSourceConflict(Exception):
    """A discovered skill whose name and version belong to a row this source
    did not write (a console skill, another source's). Reported as
    `<path>: conflict: ...`; the row is left as it is."""


def refused_line(skill_path: str, error: str, reason: str = agent_skill_size.REASON) -> str:
    """How a refused skill is reported on its source."""
    return f"{skill_path}: refused: {reason}: {error}"


@dataclass(frozen=True)
class ParsedDiscovery:
    """A discovered skill read by the format's one parser: its six fields,
    its body and its settings (`brutor.skill.yaml`, or the defaults)."""

    fields: SkillFields
    body: str
    settings: SkillSettings
    has_settings: bool


def _skill_directory(source: SkillSource, skill_path: str) -> str:
    """The name of the directory a discovered SKILL.md is in: its folder,
    or the repository's name for a SKILL.md at the repository's root."""
    if "/" in skill_path:
        return skill_path.rsplit("/", 1)[0].rsplit("/", 1)[-1]
    repo = (source.repo_url or "").rstrip("/").rsplit("/", 1)[-1]
    return repo[:-4] if repo.endswith(".git") else repo


def _parse_discovery(source: SkillSource, discovered: DiscoveredSkill) -> ParsedDiscovery:
    """The skill as the format reads it, or `FormatRefused` with every
    diagnostic: the same rules as a zip import (the name is the directory's,
    six fields and no other, strict YAML, at most `SKILL_MAX_FILES` files of
    at most `FILE_MAX_BYTES`, every path in its normal form)."""
    from app.constants import agent_skill as limits

    found = []
    parsed, md_found = skill_md_format.check_skill_md(
        discovered.skill_md, directory=_skill_directory(source, discovered.skill_path))
    found += md_found
    settings: Optional[SkillSettings] = SkillSettings()
    if discovered.settings is not None:
        settings, side_found = skill_sidecar.check_sidecar(discovered.settings)
        found += side_found
    stored = [f for f in discovered.files if f.kind in _STORED_KINDS]
    if len(stored) + 1 > limits.SKILL_MAX_FILES:
        found.append(Diagnostic("archive.too_many_files", (
            f"The skill has {len(stored) + 1} files, its SKILL.md among them; a skill may have at most "
            f"{limits.SKILL_MAX_FILES}."), BRUTOR))
    for f in stored:
        size = agent_skill_size.content_bytes(f.content, f.encoding)
        if size > limits.FILE_MAX_BYTES:
            found.append(Diagnostic("archive.file_too_large", (
                f"The file {f.path!r} holds {size} bytes, more than the per-file limit ({limits.FILE_MAX_TEXT})."),
                BRUTOR, None, f.path))
    if not found and settings is not None and settings.bundle_digest is not None:
        # An exported bundle committed to the repository: it is that bundle,
        # or it is refused (the sidecar's digest is the export's claim).
        skill_dir = discovered.skill_path.rsplit("/", 1)[0] if "/" in discovered.skill_path else ""
        try:
            actual = agent_skill_identity.bundle_digest_of_bytes(
                [("SKILL.md", discovered.skill_md.encode("utf-8"))]
                + [(agent_skill_paths.normalise(_relative_filename(f.path, skill_dir)),
                    agent_skill_identity.file_bytes(f.content, f.encoding)) for f in stored])
        except ValueError:
            actual = None
        if actual != settings.bundle_digest:
            found.append(Diagnostic(
                "sidecar.bundle_digest_mismatch",
                f"The skill is not the bundle its brutor.skill.yaml states ({settings.bundle_digest}): a file "
                "was changed, added or removed after it was exported.", BRUTOR, "bundle_digest"))
    if found or parsed is None or settings is None:
        raise FormatRefused(found)
    return ParsedDiscovery(fields=parsed.fields, body=parsed.body, settings=settings,
                           has_settings=discovered.settings is not None)


def _ingest_discovered_skills(
    *,
    db: Session,
    source: SkillSource,
    payload: SkillSourceIngestRequest,
    logger: BrutorLogger,
    refused: Sequence[str] = (),
    unread: Sequence[str] = (),
) -> SkillSourceIngestSummary:
    """Match discovered skills against existing rows by (source_repo_id,
    source_path); insert new, update changed, leave unchanged ones alone.

    # Why we match on source_path, not skill.name

    Two skills in two different folders can carry the same name; only
    `source_path` is structurally unique within a repo. The skill.name
    is still validated for uniqueness within the tenant via the table's
    UNIQUE(tenant_id, name, version) constraint — but for repo→DB
    reconciliation, path is the right key.

    A discovered skill past the per-skill limit (`SKILL_MAX_BYTES`) is
    refused (`<path>: refused: too_large: ...`), as are the skills the
    GitHub sync refused before downloading them (`refused`, the same
    lines). `unread`: the paths of skills a download failed for, about which
    this sync knows nothing.

    A source whose repository is on the block list writes nothing
    (`409 skill_source_blocked`), also when the entry came while the
    repository was being read.
    """
    block_list.refuse_blocked_source(db, source.tenant_id, "synchronised", source.repo_url)
    summary = SkillSourceIngestSummary(
        source_id=source.id,
        commit_sha=payload.commit_sha,
    )
    for line in refused:
        summary.errors.append(line)
        summary.skipped += 1

    # Bulk-load existing rows for this source: of each path the version the
    # sync writes or compares (several exist once a published version has a
    # successor).
    by_path: dict[str, list] = {}
    for row in (
        db.query(AgentSkill)
        .filter(
            and_(
                AgentSkill.tenant_id == source.tenant_id,
                AgentSkill.source_repo_id == source.id,
                AgentSkill.source_path.isnot(None),
            )
        )
        .all()
    ):
        by_path.setdefault(row.source_path, []).append(row)
    existing_rows: dict[str, AgentSkill] = {
        path: agent_skill_upstream.newest(rows) for path, rows in by_path.items()}
    for path in unread:
        agent_skill_upstream.carry_over(by_path.get(path, []), source.last_commit_sha, payload.commit_sha)

    # A source with auto_publish publishes through admission, as its own
    # principal (`SYNC_ACTOR`), after the content is written: see
    # `_auto_publish`.
    initial_status = SkillStatus.DRAFT

    # Collected for the audit trail — operators want a record of which
    # skills a source sync materialised, with names + ids.
    created_skills: list[dict] = []
    updated_skills: list[dict] = []

    with acting_as(SYNC_ACTOR):
        _ingest_each(db=db, source=source, payload=payload, logger=logger, summary=summary,
                     existing_rows=existing_rows, initial_status=initial_status,
                     created_skills=created_skills, updated_skills=updated_skills)

    db.commit()

    if source.auto_publish:
        with acting_as(SYNC_ACTOR):
            _auto_publish(db=db, source=source, summary=summary, logger=logger)
        db.commit()

    _audit_ingest(db=db, source=source, payload=payload, summary=summary,
                  created_skills=created_skills, updated_skills=updated_skills, logger=logger)
    return summary


def _ingest_each(*, db, source, payload, logger, summary, existing_rows, initial_status,
                 created_skills, updated_skills) -> None:
    for discovered in payload.discovered:
        size = agent_skill_size.discovered_bytes(discovered.skill_md, discovered.files)
        if agent_skill_size.too_large(size):
            summary.errors.append(
                refused_line(discovered.skill_path, agent_skill_size.message(discovered.skill_path, size))
            )
            summary.skipped += 1
            logger.warning(
                "skill_source ingest refused one skill",
                context={"source_id": source.id, "skill_path": discovered.skill_path, "reason": agent_skill_size.REASON},
            )
            continue
        try:
            parsed = _parse_discovery(source, discovered)
        except FormatRefused as refusal:
            summary.errors.append(refused_line(discovered.skill_path, refusal.summary()[:500], refusal.reason))
            summary.skipped += 1
            logger.warning(
                "skill_source ingest refused one skill",
                context={"source_id": source.id, "skill_path": discovered.skill_path, "reason": refusal.reason},
            )
            continue
        try:
            # One savepoint per skill: a skill that fails leaves the others
            # of this sync as they were written.
            with db.begin_nested():
                row = existing_rows.get(discovered.skill_path)
                if row is None:
                    row = _create_skill_from_discovery(
                        db=db,
                        source=source,
                        commit_sha=payload.commit_sha,
                        discovered=discovered,
                        parsed=parsed,
                        initial_status=initial_status,
                    )
                    outcome = "created"
                elif _update_skill_from_discovery(
                    db=db,
                    row=row,
                    commit_sha=payload.commit_sha,
                    discovered=discovered,
                    parsed=parsed,
                ):
                    outcome = "updated"
                else:
                    outcome = "unchanged"
                if outcome != "unchanged":
                    db.flush()
                    block = block_list.block_of_incoming(db, row)
                    if block is not None:
                        raise SkillContentBlocked(block.sentence)
            entry = {"id": row.id, "name": row.name, "path": discovered.skill_path}
            if outcome == "created":
                summary.created += 1
                created_skills.append(entry)
            elif outcome == "updated":
                summary.updated += 1
                updated_skills.append(entry)
            else:
                summary.unchanged += 1
        except SkillContentBlocked as blocked:
            summary.errors.append(refused_line(discovered.skill_path, str(blocked), BLOCKED_CODE))
            summary.skipped += 1
            logger.warning(
                "skill_source ingest refused one skill: on the block list",
                context={"source_id": source.id, "skill_path": discovered.skill_path},
            )
        except SkillSourceConflict as conflict:
            # Raised before anything of the skill is written; the savepoint
            # has nothing to undo. The row that holds the name is untouched.
            summary.errors.append(f"{discovered.skill_path}: conflict: {conflict}")
            summary.skipped += 1
            logger.warning(
                "skill_source ingest refused one skill: name conflict",
                context={"source_id": source.id, "skill_path": discovered.skill_path},
            )
        except HTTPException as refusal:
            # The quota check refused a new skill. It is asked
            # before anything of the skill is written, so there is nothing
            # to roll back: the skill is reported and the others go on.
            summary.errors.append(
                f"{discovered.skill_path}: refused: "
                f"{TenantService.quota_refusal_reason(refusal)[:300]}"
            )
            summary.skipped += 1
            logger.warning(
                "skill_source ingest refused one skill",
                context={
                    "source_id": source.id,
                    "skill_path": discovered.skill_path,
                    "status": refusal.status_code,
                },
            )
        except Exception as exc:  # noqa: BLE001 — we want to keep ingesting
            # The savepoint has rolled this skill back; the others stay.
            summary.errors.append(
                f"{discovered.skill_path}: {type(exc).__name__}: {str(exc)[:200]}"
            )
            summary.skipped += 1
            logger.warning(
                "skill_source ingest skipped one skill",
                context={
                    "source_id": source.id,
                    "skill_path": discovered.skill_path,
                    "error": str(exc)[:500],
                },
            )


#: The most versions one sync queues scans of for its automatic publication;
#: the rest are queued by a later sync (each sync tries every validated
#: version of the source again) or by a person.
AUTO_PUBLISH_SCANS_PER_SYNC = 10


def _auto_publish(*, db: Session, source: SkillSource, summary: SkillSourceIngestSummary, logger) -> None:
    """Publish what admission admits, exactly as a person's publication
    would be decided, with the sync's own principal as the publisher.

    Each draft or validated version of the source is validated (its content
    hash fixed), has its scans queued when the policy requires a scanner
    whose result is missing or stale and the version could otherwise pass,
    and is published only when admitted. A scan runs in the Core Gateway,
    later: while it is queued or running the version is refused
    (`scanner:<id>:queued`), and a later sync publishes it once the evidence
    admits it. Under the default policy an imported version needs a
    publisher who is not its author, and the sync is its author: it is
    never published automatically (`separation_of_duties:publisher_is_author`).
    """
    rows = (
        db.query(AgentSkill)
        .filter(AgentSkill.tenant_id == source.tenant_id, AgentSkill.source_repo_id == source.id,
                AgentSkill.status.in_([SkillStatus.DRAFT, SkillStatus.VALIDATED]))
        .order_by(AgentSkill.source_path)
        .all()
    )
    scans = 0
    for row in rows:
        label = row.source_path or row.name
        if row.status == SkillStatus.DRAFT:
            if row.validate_for_publishing():
                summary.auto_publish_refused.append(f"{label}: not published: content_identity:invalid")
                continue
            row.status = SkillStatus.VALIDATED
            row.validation_errors = None
            row.last_validated_at = datetime.now(timezone.utc)
            db.flush()
            db.refresh(row, ["content_hash", "content_manifest", "bundle_digest"])
        d = admission_service.decide(db, row, publisher=[SYNC_ACTOR], publisher_label=SYNC_ACTOR)
        rescannable = {"not_scanned", "stale"}
        missing = [r for r in d.refused() if r.requirement.startswith("scanner:") and r.state in rescannable]
        others = [r for r in d.refused() if r not in missing]
        if missing and not others and scans < AUTO_PUBLISH_SCANS_PER_SYNC:
            scans += 1
            admission_service.scan(db, row, scanner_ids=[r.requirement.split(":", 1)[1] for r in missing],
                                   requested_by=SYNC_ACTOR, trigger=ScanTrigger.SYNC)
        db.commit()
        try:
            with db.begin_nested():
                admission_service.publish(db, row, publisher=[SYNC_ACTOR], published_by=SYNC_ACTOR)
            summary.auto_published += 1
        except admission_service.AdmissionRefused as refused:
            summary.auto_publish_refused.append(
                f"{label}: not published: "
                + ", ".join(f"{r.requirement}:{r.state}" for r in refused.decision.refused()))
        except ValueError as ve:
            summary.auto_publish_refused.append(f"{label}: not published: {str(ve)[:200]}")
        logger.info("skill_source auto_publish decided", context={
            "source_id": source.id, "skill_id": row.id, "status": row.status.value
            if hasattr(row.status, "value") else str(row.status)})


def _audit_ingest(*, db, source, payload, summary, created_skills, updated_skills, logger) -> None:
    # Audit the ingest into the TENANT trail so it's visible in the
    # tenant's audit view alongside manual skill creates. Source sync
    # has no admin in the request path (the in-process scheduler is the
    # actor, or an operator-triggered refresh), so admin_id is NULL and
    # the synthetic actor + provenance live in `details`. Only emit when
    # something actually changed — a no-op poll shouldn't spam the trail.
    if created_skills or updated_skills or summary.errors or summary.auto_published or summary.auto_publish_refused:
        try:
            UnifiedAdminAuditLogger().log(
                action="agent_skill_source_ingest",
                db=db,
                admin_id=None,
                admin_type=AdminType.TENANT_ADMIN_TYPE,
                success=not summary.errors,
                resource_type=TenantResourceTypes.AGENT_SKILLS.value,
                resource_id=source.id,
                tenant_id=source.tenant_id,
                details={
                    "actor": f"skill-source-sync:{source.id}",
                    "source_id": source.id,
                    "source_name": source.name,
                    "repo_url": source.repo_url,
                    "commit_sha": payload.commit_sha,
                    "created_count": summary.created,
                    "updated_count": summary.updated,
                    "unchanged_count": summary.unchanged,
                    "skipped_count": summary.skipped,
                    "created_skills": created_skills,
                    "updated_skills": updated_skills,
                    "errors": summary.errors[:20],
                    "auto_published": summary.auto_published,
                    "auto_publish_refused": summary.auto_publish_refused[:20],
                },
            )
        except Exception as audit_exc:  # noqa: BLE001 — never fail ingest on audit
            logger.warning(
                "skill_source ingest audit-log failed",
                context={"source_id": source.id, "error": str(audit_exc)[:300]},
            )


def _create_skill_from_discovery(
    *,
    db: Session,
    source: SkillSource,
    commit_sha: str,
    discovered: DiscoveredSkill,
    parsed: ParsedDiscovery,
    initial_status: SkillStatus,
    version: Optional[str] = None,
) -> AgentSkill:
    """`version`: the number of a new version of a skill the source has
    already; without it, the repository's."""
    import hashlib

    body = parsed.body
    skill_md_hash = hashlib.sha256(body.encode("utf-8")).hexdigest()
    version = version or parsed.settings.version
    name = parsed.fields.name

    # Name collisions. The reconciler matches existing rows by
    # (source_repo_id, source_path), but agent_skills has a second UNIQUE
    # constraint on (tenant_id, name, version) that the path-keyed lookup
    # cannot see. A row with the same name and version is this source's
    # only when this source wrote it:
    #   1. source_repo_id == THIS source: the SKILL.md moved to another
    #      path in the repository. Re-stamp source_path and update in place.
    #   2. source_repo_id IS NULL: a skill an administrator authored in
    #      the console. A sync never takes it over: adopting it would
    #      replace reviewed content with the repository's under the
    #      author's row (and its group assignments). A conflict.
    #   3. source_repo_id == ANOTHER source: two sources claim the same
    #      name and version. A conflict.
    # A conflict is reported on the source and the skill is skipped; the
    # operator renames the SKILL.md, changes its version or removes the
    # other row.
    collision: Optional[AgentSkill] = (
        db.query(AgentSkill)
        .filter(
            and_(
                AgentSkill.tenant_id == source.tenant_id,
                AgentSkill.name == name,
                AgentSkill.version == version,
            )
        )
        .first()
    )
    if collision is not None:
        existing_src = collision.source_repo_id
        if existing_src is None:
            raise SkillSourceConflict(
                f"name '{name}' v{version} is a skill authored in the "
                f"console, not by a source; rename the SKILL.md, change its "
                f"version, or delete the console skill to resolve"
            )
        if existing_src != source.id:
            raise SkillSourceConflict(
                f"name '{name}' v{version} is already owned "
                f"by source {existing_src!r}; rename the SKILL.md or "
                f"retire the other source to resolve"
            )
        # Case 1: this source's own skill at a new path, with every version
        # it has; the newest is the one the sync writes or compares.
        moved = [collision] if collision.source_path is None else db.query(AgentSkill).filter(
            AgentSkill.tenant_id == source.tenant_id, AgentSkill.source_repo_id == source.id,
            AgentSkill.name == name, AgentSkill.source_path == collision.source_path).all()
        for row in moved:
            row.source_path = discovered.skill_path
        collision = agent_skill_upstream.newest(moved)
        # A fixed (published, deprecated, archived) version keeps its
        # content; only the source columns move, so subsequent re-syncs
        # find the row via the path lookup.
        # This source's own row (origin git: a sync made it, or an
        # administrator from the repository; a copy never carries
        # source_repo_id), so its origin stays.
        _update_skill_from_discovery(
            db=db,
            row=collision,
            commit_sha=commit_sha,
            discovered=discovered,
            parsed=parsed,
        )
        return collision

    # One more skill of the tenant's quota, asked as the create route asks
    # it and before the row is written. Raises the check's
    # HTTPException; `_ingest_discovered_skills` reports the skill.
    TenantService.check_quota(db, source.tenant_id, TenantResourceTypes.AGENT_SKILLS)

    fields = parsed.fields
    settings = parsed.settings
    skill = AgentSkill(
        id=f"skill-{ULID()}",
        tenant_id=source.tenant_id,
        name=name,
        description=fields.description,
        version=version,
        license=fields.license,
        compatibility=fields.compatibility,
        allowed_tools=fields.allowed_tools,
        skill_metadata=dict(fields.metadata) if fields.metadata else None,
        disclosure_mode=settings.disclosure_mode,
        risk_classes=settings.risk_classes,
        egress_allowlist=list(settings.egress_allowlist),
        gateway_config=dict(settings.gateway),
        skill_md_content=body,
        skill_md_hash=skill_md_hash,
        status=SkillStatus.DRAFT,
        # Imported content reaches no caller until an operator assigns it to
        # groups and enables it (an automatic publication included).
        enabled=False,
        source_repo_id=source.id,
        source_commit_sha=commit_sha,
        source_path=discovered.skill_path,
        **agent_skill_provenance.git_source(source.repo_url, commit_sha, discovered.skill_path).columns(),
        origin_type=SkillOrigin.GIT.value,
        content_authors=[SYNC_ACTOR],
        created_by=SYNC_ACTOR,
    )
    db.add(skill)
    db.flush()
    _replace_skill_files(db=db, skill=skill, files=discovered.files)
    _original_of(discovered, parsed).apply(skill)
    db.flush()
    return skill


def _update_skill_from_discovery(
    *,
    db: Session,
    row: AgentSkill,
    commit_sha: str,
    discovered: DiscoveredSkill,
    parsed: ParsedDiscovery,
) -> bool:
    """Return True if anything actually changed. A draft or validated
    version follows the repository (a validated one returns to draft when it
    changes); a fixed one (published, deprecated, archived) keeps its
    content, and its commit moves on only while the repository's files are
    the version's own: a commit behind the source's says that they are not
    (`agent_skill_upstream`), and an administrator makes a new version.
    """
    if row.is_fixed:
        if _is_the_repositorys(row, discovered, parsed):
            row.source_commit_sha = commit_sha
            _keep_original(db, row, discovered, parsed)
        return False

    import hashlib

    body = parsed.body
    new_hash = hashlib.sha256(body.encode("utf-8")).hexdigest()

    changed = False
    if row.skill_md_hash != new_hash:
        row.skill_md_content = body
        row.skill_md_hash = new_hash
        changed = True
    fields, settings = parsed.fields, parsed.settings
    for field, new_val in (
        ("description", fields.description),
        ("license", fields.license),
        ("compatibility", fields.compatibility),
        ("allowed_tools", fields.allowed_tools),
        ("skill_metadata", dict(fields.metadata) if fields.metadata else None),
        ("disclosure_mode", settings.disclosure_mode),
        ("risk_classes", settings.risk_classes),
        ("egress_allowlist", list(settings.egress_allowlist)),
        ("gateway_config", dict(settings.gateway)),
        ("version", _number_of_draft(db, row, parsed)),
    ):
        if getattr(row, field) != new_val:
            setattr(row, field, new_val)
            changed = True
    # Commit SHA always moves forward to track the most recent sync,
    # but a commit-SHA-only diff is NOT operator-meaningful — the upstream
    # repo was re-synced but the actual skill payload (body + metadata)
    # didn't change. Tag this as "unchanged" so the per-source summary
    # accurately tells the operator how many skills actually evolved.
    if row.source_commit_sha != commit_sha:
        row.source_commit_sha = commit_sha
    # A draft follows the repository: so does what it says it came from.
    repo_url = row.source_repo.repo_url if row.source_repo is not None else None
    provenance = agent_skill_provenance.git_source(repo_url, commit_sha, row.source_path or discovered.skill_path)
    if (row.source_digest, row.source_locator) != (provenance.source_digest, provenance.source_locator):
        row.source_digest, row.source_locator = provenance.source_digest, provenance.source_locator
        row.verification_status = provenance.verification_status

    # The draft's files follow the repository's.
    if _file_set(row) != _discovered_file_set(row, discovered.files):
        row.content_edited()
        db.flush()
        _replace_skill_files(db=db, skill=row, files=discovered.files)
        changed = True
    if changed:
        row.content_edited()
    _original_of(discovered, parsed).apply(row)

    return changed


def _number_of_draft(db: Session, row: AgentSkill, parsed: ParsedDiscovery) -> str:
    """The version number of the open version `row`: the one the repository
    states, unless it states none or one that is not higher than the source's
    other versions of the skill (a new version of a skill whose repository
    did not count on)."""
    if not parsed.has_settings or parsed.settings.version == row.version:
        return row.version
    stated = parsed.settings.version
    others = db.query(AgentSkill.version).filter(
        AgentSkill.tenant_id == row.tenant_id, AgentSkill.name == row.name, AgentSkill.id != row.id,
        AgentSkill.source_repo_id == row.source_repo_id).all()
    if any(agent_skill_versions.semver_key(v) >= agent_skill_versions.semver_key(stated) for (v,) in others):
        return row.version
    return stated


def _original_of(discovered: DiscoveredSkill, parsed: ParsedDiscovery) -> agent_skill_original.Original:
    """The digests of the skill's files as the repository holds them. Raises
    `ValueError` for a file with no path or content of a skill."""
    skill_dir = discovered.skill_path.rsplit("/", 1)[0] if "/" in discovered.skill_path else ""
    files = [(agent_skill_paths.normalise(_relative_filename(f.path, skill_dir)),
              agent_skill_identity.file_bytes(f.content, f.encoding))
             for f in discovered.files if f.kind in _STORED_KINDS]
    return agent_skill_original.original_of(discovered.skill_md.encode("utf-8"), parsed.fields, parsed.body, files)


def _keep_original(db: Session, row: AgentSkill, discovered: DiscoveredSkill, parsed: ParsedDiscovery) -> None:
    """The repository holds the files of the fixed version `row`, whose
    original is not known (imported before it was kept): it is known now."""
    original = _original_of(discovered, parsed)
    if agent_skill_original.of(row) is None:
        block_list.lock(db, row.tenant_id)
        original.apply(row)
        db.flush()
        block_list.learn_original(db, row)


def _is_the_repositorys(row: AgentSkill, discovered: DiscoveredSkill, parsed: ParsedDiscovery) -> bool:
    """Whether the fixed version `row` is what the repository holds."""
    try:
        original = _original_of(discovered, parsed)
    except ValueError:  # PathRefused is one
        return False
    return agent_skill_upstream.is_same(row, original, parsed.settings, parsed.has_settings)


#: The kinds of a discovered file that become a file of the skill (the
#: SKILL.md itself is the skill row's content).
_STORED_KINDS = frozenset({"script", "asset", "reference"})


def _file_set(skill: AgentSkill) -> set:
    """(path, sha256 of the stored text) of every file of a skill."""
    import hashlib

    rows = [(s.filename, s.script_content) for s in skill.scripts]
    rows += [(r.filename, r.content) for r in skill.resources]
    rows += [(a.filename, a.content) for a in skill.assets]
    return {(path, hashlib.sha256(text.encode("utf-8")).hexdigest()) for path, text in rows}


def _discovered_file_set(skill: AgentSkill, files: List) -> set:
    """The same for the files a sync discovered, as `_replace_skill_files` would store them."""
    import hashlib

    skill_dir = skill.source_path.rsplit("/", 1)[0] if skill.source_path and "/" in skill.source_path else ""
    out = set()
    for f in files:
        if f.kind not in _STORED_KINDS:
            continue
        try:
            path = agent_skill_paths.normalise(_relative_filename(f.path, skill_dir))
        except agent_skill_paths.PathRefused:
            return {None}  # never equal: `_replace_skill_files` reports the path
        content = f.content if isinstance(f.content, str) else f.content.decode("utf-8", "replace")
        out.add((path, hashlib.sha256(content.encode("utf-8")).hexdigest()))
    return out


def _replace_skill_files(
    *,
    db: Session,
    skill: AgentSkill,
    files: List,
) -> None:
    """Replace the skill's resource/script/asset rows with the
    discovered set. Cascade-delete-on-skill takes care of cleanup if
    the skill itself is later removed; here we just diff the live set
    against the discovered set.

    Note: kept as a single replace-all rather than a per-row diff
    because skills are small and the cost is negligible. Optimise if
    profiling shows otherwise.
    """
    # Lazy imports avoid circular dependencies at module load.
    from app.constants.agent_skill import (
        AssetType,
        ScriptExecutionMode,
        ScriptLanguage,
        SkillResourceType,
    )
    from app.database.models.agent_skill_asset import AgentSkillAsset
    from app.database.models.agent_skill_resource import AgentSkillResource
    from app.database.models.agent_skill_script import AgentSkillScript
    import hashlib

    # Wipe existing — small fan-out, simpler than per-row reconciliation.
    db.query(AgentSkillResource).filter(
        AgentSkillResource.skill_id == skill.id
    ).delete(synchronize_session=False)
    db.query(AgentSkillScript).filter(
        AgentSkillScript.skill_id == skill.id
    ).delete(synchronize_session=False)
    db.query(AgentSkillAsset).filter(
        AgentSkillAsset.skill_id == skill.id
    ).delete(synchronize_session=False)

    # Derive the skill's source-path directory so we can compute
    # filenames RELATIVE to the kind-subdir (scripts/, references/,
    # assets/). Without this, two siblings at different depths but
    # the same basename (e.g. `scripts/foo/__init__.py` and
    # `scripts/bar/__init__.py`) collide on the
    # UNIQUE(skill_id, filename) constraint — the Anthropic skills
    # repo trips this constantly because each Python sub-package has
    # its own __init__.py.
    skill_dir = ""
    if skill.source_path and "/" in skill.source_path:
        skill_dir = skill.source_path.rsplit("/", 1)[0]

    stored: list[str] = []
    for f in files:
        content = f.content
        h = hashlib.sha256(
            content.encode("utf-8") if isinstance(content, str) else content
        ).hexdigest()

        if f.kind not in _STORED_KINDS:
            continue
        # Filename preserves nesting relative to the on-disk subdir
        # (scripts/ / references/ / assets/ / templates/), detected from
        # the path — independent of the possibly-demoted f.kind — in its
        # normal form. A path with none refuses the skill (a skill missing
        # one of its files would not be what the repository holds).
        rel_filename = _relative_filename(f.path, skill_dir)
        try:
            rel_filename = agent_skill_paths.normalise(rel_filename)
            agent_skill_paths.refuse_collision(rel_filename, stored)
        except agent_skill_paths.PathRefused as refused:
            raise ValueError(str(refused)) from None
        stored.append(rel_filename)

        if f.kind == "script":
            lang = _infer_script_language(f.path) or ScriptLanguage.BASH
            db.add(
                AgentSkillScript(
                    id=f"ass-{ULID()}",
                    tenant_id=skill.tenant_id,
                    skill_id=skill.id,
                    filename=rel_filename,
                    description=None,
                    script_content=content,
                    script_hash=h,
                    language=lang,
                    execution_mode=ScriptExecutionMode.SANDBOX,
                )
            )
        elif f.kind == "asset":
            db.add(
                AgentSkillAsset(
                    id=f"asa-{ULID()}",
                    tenant_id=skill.tenant_id,
                    skill_id=skill.id,
                    filename=rel_filename,
                    description=None,
                    content=content,
                    content_hash=h,
                    mime_type=f.mime_type,
                    encoding=f.encoding,
                    asset_type=AssetType.DATA,
                )
            )
        elif f.kind == "reference":
            db.add(
                AgentSkillResource(
                    id=f"asr-{ULID()}",
                    tenant_id=skill.tenant_id,
                    skill_id=skill.id,
                    filename=rel_filename,
                    resource_type=SkillResourceType.REFERENCE,
                    content=content,
                    content_hash=h,
                    mime_type=f.mime_type,
                    size_bytes=len(content) if isinstance(content, str) else len(content),
                )
            )
        # kind == "skill_md" is the SKILL.md itself — body lives on the
        # parent row, no separate row to insert.


def _relative_filename(path: str, skill_dir: str) -> str:
    """Compute the bundled file's stored `filename` = its path relative
    to the SKILL ROOT, preserving the bucket directory and any nesting.

    Examples (skill_dir='skills/docx'):
        'skills/docx/scripts/foo.py'               → 'scripts/foo.py'
        'skills/docx/scripts/office/x/__init__.py' → 'scripts/office/x/__init__.py'
        'skills/docx/templates/comments.xml'       → 'templates/comments.xml'
        'skills/docx/agents/grader.md'             → 'agents/grader.md'

    Storing the full root-relative path (matching the ZIP importer's
    convention) means the export endpoint reconstructs the original
    directory layout faithfully — including non-canonical directories
    like `agents/` or `evals/` that the spec permits. The
    UNIQUE(skill_id, filename) constraint is satisfied because two
    files at different paths now keep distinct names (the old
    bucket-relative form collided `scripts/a/__init__.py` with
    `scripts/b/__init__.py`).

    Falls back to the bare basename for a flat-layout repo with no
    skill_dir. The caller puts the result in its normal form
    (`agent_skill_paths.normalise`), which refuses an over-long path
    rather than cutting it."""
    if skill_dir and path.startswith(f"{skill_dir}/"):
        return path[len(skill_dir) + 1:]
    return path.rsplit("/", 1)[-1]


def _infer_script_language(path: str):
    from app.constants.agent_skill import ScriptLanguage

    lower = path.lower()
    if lower.endswith(".py"):
        return ScriptLanguage.PYTHON
    if lower.endswith(".ts"):
        return ScriptLanguage.TYPESCRIPT
    if lower.endswith(".js") or lower.endswith(".mjs"):
        return ScriptLanguage.JAVASCRIPT
    if lower.endswith(".sh") or lower.endswith(".bash"):
        return ScriptLanguage.BASH
    return None
