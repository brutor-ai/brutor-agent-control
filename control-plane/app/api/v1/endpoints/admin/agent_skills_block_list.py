# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The block list for skills and who used a version (Community, both
editions; `app/services/agent_skill_block_list.py`, `agent_skill_use.py`).

    GET  /v1/admin/skill-admission/block-list                 the entries, live or lifted
    POST /v1/admin/skill-admission/block-list/preview         what an entry would hold for (nothing is written)
    POST /v1/admin/skill-admission/block-list                 add one (201), or find the live one (200)
    GET  /v1/admin/skill-admission/block-list/{id}            one entry and the versions it matches now
    POST /v1/admin/skill-admission/block-list/{id}/lift       lift one, with a reason
    GET  /v1/admin/skill-admission/use?content_hash=          who used a content, whatever became of its version
    GET  /v1/admin/skill-admission/use/entries                ... by AI System, caller or run, a page at a time
    GET  /v1/admin/agent-skills/{id}/use                      who used a version
    GET  /v1/admin/agent-skills/{id}/use/entries              ... by AI System, caller or run, a page at a time

Adding an entry changes what may be admitted and withdraws versions, so it
needs both permissions that do these on their own:
`agent_skill:admission:manage` and `agent_skill:update`. Lifting one needs
`agent_skill:admission:manage`.
"""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional, Sequence, Tuple

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import ConfigDict, Field, field_validator, model_validator
from sqlalchemy.orm import Session

from app.api.v1.pagination import OffsetPage, offset_pagination
from app.constants.agent_skill import REVOCATION_REASON_MAX_LENGTH
from app.constants.agent_skill_block_list import REASON_MAX_LENGTH, VALUE_MAX_LENGTH, VERSIONS_LISTED, BlockKind
from app.constants.tenant import TenantResourceTypes
from app.core.admin_user.admin_principal import AdminPrincipal
from app.core.admin_user.dependencies import require_permission, require_tenant_resource_access
from app.core.admin_user.permissions import Permission
from app.core.logging_system import BrutorLogger
from app.core.model_base import BrutorModel
from app.core.refusal import Refusal
from app.core.sync_bridge import block_on
from app.database import get_db
from app.database.models.agent_skill import AgentSkill, resource_group_agent_skills
from app.database.models.agent_skill_block import AgentSkillBlock
from app.database.models.resource_group import ResourceGroup
from app.database.models.resource_mixins import actor_name
from app.services import admin_audit, agent_skill_use, repository_identity
from app.services import agent_skill_admin as skill_admin
from app.services import agent_skill_block_list as block_list
from app.services.cache_invalidation import invalidate_proxy_cache

# ----------------------------------------------------------------------------- models


class BlockTarget(BrutorModel):
    """What an entry names."""

    model_config = ConfigDict(extra="forbid")

    kind: BlockKind
    content_hash: Optional[str] = Field(
        None, pattern=r"^(sha256:)?[0-9A-Fa-f]{64}$",
        description="kind content_hash: the version's content hash. It covers the name, the version number, every "
                    "file and every setting. When a version here has it, the entry also refuses versions "
                    "with the same files under another version number (`bundle_digest`), and the files it was "
                    "imported from (`original_digest`).")
    repository: Optional[str] = Field(
        None, min_length=1, max_length=VALUE_MAX_LENGTH,
        description="kind repository: its address in any form (https, ssh, git@host:owner/repository). It is kept as "
                    "one key, host/owner/repository in lower case, without scheme, user, port or .git.")
    whole_owner: bool = Field(
        False, description="kind repository: every repository of the owner (or of the group) the address names. An "
                           "address without a repository is refused (repository_is_owner) unless this is set.")

    @model_validator(mode="after")
    def _one(self) -> "BlockTarget":
        wanted, other = ((self.content_hash, self.repository) if self.kind == BlockKind.CONTENT_HASH
                         else (self.repository, self.content_hash))
        if wanted is None or other is not None or (self.whole_owner and self.kind == BlockKind.CONTENT_HASH):
            raise ValueError(f"an entry of the kind {self.kind.value} has {self.kind.value} and nothing of the other "
                             "kind")
        return self

    def target(self) -> block_list.Target:
        if self.kind == BlockKind.CONTENT_HASH:
            return block_list.Target(self.kind, str(self.content_hash).lower().removeprefix("sha256:"))
        try:
            return block_list.Target(self.kind, repository_identity.parse(self.repository or "",
                                                                          whole_owner=self.whole_owner))
        except repository_identity.RepositoryInvalid as invalid:
            raise Refusal(422, invalid.code, f"{invalid}.") from None


def _said(value: str) -> str:
    if not value.strip():
        raise ValueError("a reason is needed")
    return value.strip()


class BlockRequest(BlockTarget):
    reason: str = Field(min_length=1, max_length=REASON_MAX_LENGTH,
                        description="Why: shown with every refusal and on every version it revokes")
    revoke_versions: Optional[bool] = Field(
        None, description="Revoke the published and deprecated versions it matches. A content_hash always does (false "
                          "is refused). For a repository the default is false: they go on running and the answer names "
                          "them. Revoking is final: lifting the entry brings no version back.")

    _reason = field_validator("reason")(_said)

    @model_validator(mode="after")
    def _hash_revokes(self) -> "BlockRequest":
        if self.kind == BlockKind.CONTENT_HASH and self.revoke_versions is False:
            raise ValueError("an entry for a content hash always revokes the version that has it")
        return self


class LiftRequest(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=1, max_length=REASON_MAX_LENGTH)

    _reason = field_validator("reason")(_said)


class NamedVersion(BrutorModel):
    skill_id: str
    name: str
    version: str


class BlockEntry(BrutorModel):
    id: str
    tenant_id: str
    kind: BlockKind
    value: str = Field(..., description="The content hash, or the key of the repository or owner")
    whole_owner: bool = Field(..., description="The key names an owner: everything of it is blocked")
    bundle_digest: Optional[str] = Field(
        None, description="kind content_hash: the digest of the version's files, and versions with the same files are "
                          "refused too. Null: no version here had this content hash when the entry was added, so its "
                          "files are not known and only the hash itself is refused.")
    original_digest: Optional[str] = Field(
        None, description="kind content_hash: the digest of the files the version was imported from, as they came. The "
                          "entry holds for them too, also on a computer (`brutor skills check`). Null: the version was "
                          "not imported, or its import did not keep the digest.")
    versions: List[NamedVersion] = Field(
        ..., description="kind content_hash: the version here that has it, revoked or not; empty when there is none, and "
                         "for a repository")
    reason: str
    live: bool
    created_by: str
    created_at: str
    lifted_by: Optional[str] = None
    lifted_at: Optional[str] = None
    lift_reason: Optional[str] = None


class BlockList(OffsetPage):
    entries: List[BlockEntry]


class UseSystem(BrutorModel):
    id: str
    name: Optional[str] = Field(None, description="Null when it is gone")
    is_ai_system: bool = Field(..., description="False: a resource group outside any AI System")


class RecentUse(BrutorModel):
    days: int = Field(..., description="The window, up to now")
    loads: int
    script_runs: int
    distributions: int
    last_at: Optional[str] = None


class MatchedVersion(BrutorModel):
    skill_id: str
    name: str
    version: str
    status: str
    enabled: bool
    distribution_enabled: bool
    content_hash: Optional[str] = None
    source_repository: Optional[str] = None
    served: bool = Field(..., description="Published or deprecated")
    systems: List[UseSystem] = Field(..., description="The AI Systems and resource groups it is assigned to")
    recent_use: Optional[RecentUse] = Field(None, description="Null: no record in the window, or a draft")


class MatchedSource(BrutorModel):
    id: str
    name: str
    repo_url: str
    enabled: bool


class BlockMatches(BrutorModel):
    versions: List[MatchedVersion] = Field(..., description=f"The first {VERSIONS_LISTED}, those served first")
    versions_total: int
    served_total: int = Field(..., description="Of all of them, how many are published or deprecated")
    same_files: List[MatchedVersion] = Field(
        ..., description=f"kind content_hash: versions that are not the one named and have the same files, the first "
                         f"{VERSIONS_LISTED}, those served first. The entry refuses them and never revokes them: one "
                         "that is served goes on running and is no longer distributed.")
    same_files_total: int
    same_files_served_total: int
    files_known: bool = Field(..., description="kind content_hash: false when no version here has the hash, so versions "
                                               "with the same files cannot be told and are not refused")
    sources: List[MatchedSource] = Field(..., description="The skill sources that stop synchronising")


class BlockPreview(BlockMatches):
    kind: BlockKind
    value: str = Field(..., description="What the entry would hold")
    whole_owner: bool
    existing: Optional[BlockEntry] = Field(None, description="The live entry for exactly this, if there is one")


class BlockDetail(BlockMatches):
    entry: BlockEntry


class BlockAdded(BrutorModel):
    entry: BlockEntry
    created: bool = Field(..., description="False: there was a live entry for it, which stays as it was written")
    revoked: List[NamedVersion] = Field(..., description="Revoked now. Final.")
    left_running: List[NamedVersion] = Field(
        ..., description="Published or deprecated versions of the repository that go on running until each is revoked")
    same_files_running: List[NamedVersion] = Field(
        ..., description="Published or deprecated versions with the same files as the blocked one, which go on running "
                         "until each is revoked: an entry never revokes them")
    distribution_ended: List[NamedVersion] = Field(..., description="Of both, the ones no longer distributed")


class BlockLifted(BrutorModel):
    entry: BlockEntry
    distribution_decided: List[NamedVersion] = Field(
        ..., description="Versions with standard distribution on, whose clearance was decided again")


class UseCount(BrutorModel):
    count: int
    callers: int = Field(..., description="How many different callers are known")
    first_at: Optional[str] = None
    last_at: Optional[str] = None


class UseRecords(BrutorModel):
    log_days: Optional[int] = Field(
        None, description="Distributions, and loads by a caller without a principal, are read from the proxy log, which "
                          "keeps this many days (the tenant's data retention); null: until somebody deletes them. "
                          "Other loads and script runs are kept as long as the tenant.")


class SkillUse(BrutorModel):
    content_hash: Optional[str] = Field(None, description="Null for a draft, which nobody can use")
    loads: UseCount = Field(..., description="The content was handed to an agent through the gateway")
    script_runs: UseCount = Field(..., description="Executions in the skill runner, whatever became of them")
    distributions: UseCount = Field(
        ..., description="Answers that handed the files to a host that runs them itself. What it did is not seen.")
    exports: UseCount = Field(
        ..., description="Downloads of the version by an administrator (the audit trail's agent_skill_export). The "
                         "callers are administrators; the audit trail names them. None from before the trail recorded them, and a "
                         "draft's are not here.")
    records: UseRecords
    versions: List[NamedVersion] = Field(..., description="The versions with this content now; none when deleted")


class UseCaller(BrutorModel):
    kind: Literal["agent", "user", "api_key", "other"]
    id: str
    name: Optional[str] = Field(None, description="Null when it is gone or has none")


class UseEntry(BrutorModel):
    """One AI System, caller or run. What is null was not recorded."""

    run_id: Optional[str] = Field(None, description="by=run: GET /v1/admin/runs/{run_id}")
    system: Optional[UseSystem] = None
    caller: Optional[UseCaller] = None
    callers: Optional[int] = Field(None, description="by=system, by=run: how many different known callers")
    systems: Optional[int] = Field(None, description="by=caller: in how many AI Systems and groups")
    loads: int
    script_runs: int
    distributions: int
    first_at: str
    last_at: str


class UseEntries(OffsetPage):
    by: Literal["system", "caller", "run"]
    entries: List[UseEntry]


# ----------------------------------------------------------------------------- answers


def _entries_of(db: Session, tenant_id: str, rows: Sequence[AgentSkillBlock]) -> List[BlockEntry]:
    """Entries of one tenant with the versions they name, read with one query."""
    named: Dict[str, List[NamedVersion]] = {}
    hashes = {r.value for r in rows if r.kind == BlockKind.CONTENT_HASH.value}
    if hashes:
        for content_hash, skill_id, name, version in db.query(
            AgentSkill.content_hash, AgentSkill.id, AgentSkill.name, AgentSkill.version,
        ).filter(AgentSkill.tenant_id == tenant_id, AgentSkill.content_hash.in_(hashes)).order_by(AgentSkill.id):
            named.setdefault(content_hash, []).append(NamedVersion(skill_id=skill_id, name=name, version=version))
    return [BlockEntry(**r.to_dict(), whole_owner=block_list.Target(BlockKind(r.kind), r.value).whole_owner,
                       versions=named.get(r.value, [])) for r in rows]


def _entry(db: Session, row: AgentSkillBlock) -> BlockEntry:
    return _entries_of(db, row.tenant_id, [row])[0]


def _named(skills: List[AgentSkill]) -> List[NamedVersion]:
    return [NamedVersion(skill_id=s.id, name=s.name, version=s.version) for s in skills]


def _systems(db: Session, tenant_id: str, skill_ids: List[str]) -> Dict[str, List[UseSystem]]:
    t = resource_group_agent_skills
    rows = db.query(t.c.agent_skill_id, ResourceGroup.id, ResourceGroup.name, ResourceGroup.group_type).join(
        ResourceGroup, ResourceGroup.id == t.c.resource_group_id).filter(
        ResourceGroup.tenant_id == tenant_id, t.c.agent_skill_id.in_(skill_ids)).order_by(ResourceGroup.name)
    out: Dict[str, List[UseSystem]] = {}
    for skill_id, group_id, name, group_type in rows if skill_ids else ():
        out.setdefault(skill_id, []).append(UseSystem(
            id=group_id, name=name, is_ai_system=getattr(group_type, "name", "") == "AI_SYSTEM"))
    return out


def _matches(db: Session, tenant_id: str, target: block_list.Target, files: block_list.Files) -> Dict[str, Any]:
    versions, total, served = _versions(db, tenant_id, block_list.matching(db, tenant_id, target))
    alike = block_list.same_files(db, tenant_id, target, files)
    others, others_total, others_served = _versions(db, tenant_id, alike) if alike is not None else ([], 0, 0)
    return {
        "versions": versions, "versions_total": total, "served_total": served,
        "same_files": others, "same_files_total": others_total, "same_files_served_total": others_served,
        "files_known": bool(files.known),
        "sources": [MatchedSource(id=s.id, name=s.name, repo_url=s.repo_url, enabled=bool(s.enabled))
                    for s in block_list.matching_sources(db, tenant_id, target)],
    }


def _versions(db: Session, tenant_id: str, q: Any) -> Tuple[List[MatchedVersion], int, int]:
    """One page of matching versions, how many there are, and how many are served."""
    skills, total = block_list.listed(q)
    systems = _systems(db, tenant_id, [s.id for s in skills])
    recent = agent_skill_use.recent(db, tenant_id, [s.content_hash for s in skills])
    return [MatchedVersion(
            skill_id=s.id, name=s.name, version=s.version, status=s.status.value, enabled=bool(s.enabled),
            distribution_enabled=bool(s.distribution_enabled), content_hash=s.content_hash,
            source_repository=s.source_repository, served=s.status in block_list.SERVED,
            systems=systems.get(s.id, []), recent_use=recent.get(s.content_hash)) for s in skills], total, q.filter(
                AgentSkill.status.in_(block_list.SERVED)).count()


# ----------------------------------------------------------------------------- router


def create_agent_skills_block_list_router(logger: BrutorLogger) -> APIRouter:
    router = APIRouter(prefix="/admin", tags=["Agent Skills Block List"])
    access = require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)
    base = "/skill-admission/block-list"

    def _audit(request, db, admin, admin_type, tenant_id, action, entry, before, details):
        admin_audit.record(request, db, admin, admin_type, action=action,
                           resource_type=TenantResourceTypes.AGENT_SKILLS.value, resource_id=entry.id,
                           tenant_id=tenant_id, before=before, after=entry,
                           details={"kind": entry.kind, "value": entry.value, **details})

    def _row(db: Session, tenant_id: str, entry_id: str) -> AgentSkillBlock:
        row = db.query(AgentSkillBlock).filter(AgentSkillBlock.id == entry_id,
                                               AgentSkillBlock.tenant_id == tenant_id).first()
        if row is None:
            raise HTTPException(status_code=404, detail=f"Block list entry {entry_id} not found")
        return row

    # -- the list ------------------------------------------------------------

    @router.get(
        base,
        response_model=BlockList,
        openapi_extra=offset_pagination(items="entries", limit_max=200),
        summary="The block list for skills",
        description="The tenant's entries, the newest first: content hashes and repositories no skill may come from. A "
                    "lifted entry stays in the list with who lifted it, when and why. `state`: live, lifted or all.",
    )
    def list_entries(
        state: Literal["live", "lifted", "all"] = Query("live"),
        kind: Optional[BlockKind] = Query(None),
        limit: int = Query(50, ge=1, le=200),
        offset: int = Query(0, ge=0),
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(access),
        _perm: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_READ)),
    ):
        _admin, tenant_id, _t = admin_and_tenant
        rows, total = block_list.entries(db, tenant_id, live={"live": True, "lifted": False, "all": None}[state],
                                         kind=kind, limit=limit, offset=offset)
        return BlockList(entries=_entries_of(db, tenant_id, rows), total=total, limit=limit, offset=offset)

    @router.post(
        f"{base}/preview",
        response_model=BlockPreview,
        summary="What an entry of the block list would hold for",
        description="Writes nothing. The value the entry would have, a live entry there is already, the versions it "
                    "matches with their status, the AI Systems they are assigned to and their use in the last "
                    f"{agent_skill_use.RECENT_DAYS} days, and the skill sources that would stop synchronising. 422 "
                    "repository_invalid or repository_is_owner for an address that names no repository.",
    )
    def preview(
        body: BlockTarget,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(access),
        _perm: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_READ)),
    ):
        _admin, tenant_id, _t = admin_and_tenant
        target = body.target()
        live = block_list.existing(db, tenant_id, target)
        files = (block_list.Files(live.bundle_digest, live.original_digest) if live is not None
                 else block_list.files_of(db, tenant_id, target.value) if target.kind == BlockKind.CONTENT_HASH
                 else block_list.NO_FILES)
        return BlockPreview(kind=target.kind, value=target.value, whole_owner=target.whole_owner,
                            existing=_entry(db, live) if live is not None else None, **_matches(db, tenant_id, target, files))

    @router.post(
        base,
        response_model=BlockAdded,
        status_code=201,
        responses={200: {"model": BlockAdded, "description": "There was a live entry for it"}},
        summary="Block a skill's content or a repository",
        description="From then on a matching version is not published, switched on, distributed or exported, none is "
                    "imported or synchronised, and no source of the repository is created or synchronised (409 "
                    "skill_blocked, skill_source_blocked, with the reason). No admission exception waives it: only "
                    "lifting the entry does. In the same transaction, the published and deprecated versions with a "
                    "blocked content hash are revoked, and those of a repository when `revoke_versions` is true; "
                    "otherwise they go on running and `left_running` names them. An entry for a content hash also "
                    "holds for versions with the same files (`bundle_digest`): it refuses them, never revokes them, and "
                    "`same_files_running` names those that go on running. Revoking is final, and lifting the "
                    "entry brings no version back. Copies that were distributed or exported are not recalled. Safe to "
                    "repeat: a live entry for the same is found (200, created false), and versions are revoked as "
                    "asked. Needs agent_skill:admission:manage and agent_skill:update.",
    )
    def add_entry(
        body: BlockRequest,
        request: Request,
        response: Response,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(access),
        _manage: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_ADMISSION_MANAGE)),
        _update: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_UPDATE)),
    ):
        admin, tenant_id, admin_type = admin_and_tenant

        def revoke(skill: AgentSkill, entry: AgentSkillBlock) -> None:
            skill_admin.revoke(request, db, admin, admin_type, tenant_id, skill,
                               block_list.Match(entry, block_list.BlockMatch(entry.kind)).sentence[:REVOCATION_REASON_MAX_LENGTH], logger,
                               details={"block_id": entry.id})

        added = block_list.add(db, tenant_id, body.target(), reason=body.reason, actor=actor_name(admin),
                               revoke_versions=bool(body.revoke_versions), revoke=revoke)
        entry = added.entry
        if added.created:
            _audit(request, db, admin, admin_type, tenant_id, "agent_skill_block_add", entry, None, {
                "reason": entry.reason, "revoked": [s.id for s in added.revoked],
                "left_running": [s.id for s in added.left_running],
                "same_files_running": [s.id for s in added.same_files_running]})
        logger.info("Agent Skill block list: entry added", context={
            "block_id": entry.id, "kind": entry.kind, "tenant_id": tenant_id, "created": added.created,
            "revoked": len(added.revoked), "left_running": len(added.left_running)})
        for skill in added.distribution_ended:
            block_on(invalidate_proxy_cache(request, "skill", tenant_id, skill.id, "distribution"))
        if not added.created:
            response.status_code = 200
        return BlockAdded(entry=_entry(db, entry), created=added.created, revoked=_named(added.revoked),
                          left_running=_named(added.left_running),
                          same_files_running=_named(added.same_files_running), distribution_ended=_named(added.distribution_ended))

    @router.get(
        f"{base}/{{entry_id}}",
        response_model=BlockDetail,
        summary="An entry of the block list",
        description="The entry, live or lifted, with the versions and sources it matches now.",
    )
    def get_entry(
        entry_id: str,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(access),
        _perm: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_READ)),
    ):
        _admin, tenant_id, _t = admin_and_tenant
        row = _row(db, tenant_id, entry_id)
        return BlockDetail(entry=_entry(db, row),
                           **_matches(db, tenant_id, block_list.Target(BlockKind(row.kind), row.value),
                                      block_list.Files(row.bundle_digest, row.original_digest)))

    @router.post(
        f"{base}/{{entry_id}}/lift",
        response_model=BlockLifted,
        summary="Lift an entry of the block list",
        description="The entry no longer holds; it stays in the list with who lifted it, when and why. Sources of the "
                    "repository synchronise again, and matching versions may be published again if admission admits "
                    "them. A version that was revoked stays revoked. 409 skill_block_lifted when it was lifted "
                    "already. Needs agent_skill:admission:manage.",
    )
    def lift_entry(
        entry_id: str,
        body: LiftRequest,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(access),
        _perm: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_ADMISSION_MANAGE)),
    ):
        admin, tenant_id, admin_type = admin_and_tenant
        row = _row(db, tenant_id, entry_id)
        before = admin_audit.snapshot(row)
        decided = block_list.lift(db, row, reason=body.reason, actor=actor_name(admin))
        _audit(request, db, admin, admin_type, tenant_id, "agent_skill_block_lift", row, before,
               {"reason": row.lift_reason})
        logger.info("Agent Skill block list: entry lifted", context={"block_id": row.id, "tenant_id": tenant_id})
        for skill in decided:
            block_on(invalidate_proxy_cache(request, "skill", tenant_id, skill.id, "distribution"))
        return BlockLifted(entry=_entry(db, row), distribution_decided=_named(decided))

    # -- who used it ---------------------------------------------------------

    def _use(db: Session, tenant_id: str, content_hash: Optional[str]) -> SkillUse:
        versions = (db.query(AgentSkill).filter(AgentSkill.tenant_id == tenant_id,
                                                AgentSkill.content_hash == content_hash).all() if content_hash else [])
        return SkillUse(content_hash=content_hash, versions=_named(versions),
                        records=UseRecords(**agent_skill_use.records(db, tenant_id)),
                        **agent_skill_use.summary(db, tenant_id, content_hash))

    def _entries(db: Session, tenant_id: str, content_hash: Optional[str], by: str, limit: int,
                 offset: int) -> UseEntries:
        rows, total = agent_skill_use.page(db, tenant_id, content_hash, by, limit=limit, offset=offset)
        return UseEntries(by=by, entries=[UseEntry(**r) for r in rows], total=total, limit=limit, offset=offset)

    def _hash_of(db: Session, tenant_id: str, skill_id: str) -> Optional[str]:
        row = db.query(AgentSkill.content_hash).filter(AgentSkill.id == skill_id,
                                                       AgentSkill.tenant_id == tenant_id).first()
        if row is None:
            raise HTTPException(status_code=404, detail=f"Agent Skill {skill_id} not found")
        return row[0]

    use_text = ("Loads, script runs and distributions, counted on their own, with the first and last of each and how "
                "far back the records go (`records`). Only calls that were answered count. Never arguments or output.")
    entries_text = ("One page of the uses, the latest first, grouped by AI System (`by=system`; a group outside any AI "
                    "System stands for itself), by caller (`by=caller`: agent, user or key) or by run (`by=run`, to "
                    "open; a use that recorded no run is left out).")

    @router.get("/agent-skills/{skill_id}/use", response_model=SkillUse, summary="Who used an Agent Skill version",
                description=use_text)
    def version_use(
        skill_id: str,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(access),
        _perm: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_READ)),
    ):
        _admin, tenant_id, _t = admin_and_tenant
        return _use(db, tenant_id, _hash_of(db, tenant_id, skill_id))

    @router.get("/agent-skills/{skill_id}/use/entries", response_model=UseEntries,
                openapi_extra=offset_pagination(items="entries", limit_max=200),
                summary="Who used an Agent Skill version, by AI System, caller or run", description=entries_text)
    def version_use_entries(
        skill_id: str,
        by: Literal["system", "caller", "run"] = Query("system"),
        limit: int = Query(20, ge=1, le=200),
        offset: int = Query(0, ge=0),
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(access),
        _perm: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_READ)),
    ):
        _admin, tenant_id, _t = admin_and_tenant
        return _entries(db, tenant_id, _hash_of(db, tenant_id, skill_id), by, limit, offset)

    content = Query(..., pattern=r"^[0-9a-f]{64}$", description="The content hash")

    @router.get("/skill-admission/use", response_model=SkillUse, summary="Who used a skill's content",
                description=use_text + " By content hash: also for a version that was deleted.")
    def content_use(
        content_hash: str = content,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(access),
        _perm: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_READ)),
    ):
        _admin, tenant_id, _t = admin_and_tenant
        return _use(db, tenant_id, content_hash)

    @router.get("/skill-admission/use/entries", response_model=UseEntries,
                openapi_extra=offset_pagination(items="entries", limit_max=200),
                summary="Who used a skill's content, by AI System, caller or run", description=entries_text)
    def content_use_entries(
        content_hash: str = content,
        by: Literal["system", "caller", "run"] = Query("system"),
        limit: int = Query(20, ge=1, le=200),
        offset: int = Query(0, ge=0),
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(access),
        _perm: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_READ)),
    ):
        _admin, tenant_id, _t = admin_and_tenant
        return _entries(db, tenant_id, content_hash, by, limit, offset)

    return router
