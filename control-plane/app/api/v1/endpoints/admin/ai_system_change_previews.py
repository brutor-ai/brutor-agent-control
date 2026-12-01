# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Change previews: replay a drafted change before it is applied

    POST   /v1/admin/ai-systems/{id}/change-previews              — build one
    GET    /v1/admin/ai-systems/{id}/change-previews              — the system's previews
    GET    /v1/admin/ai-systems/{id}/change-previews/options      — what a change can name
    GET    /v1/admin/ai-systems/{id}/change-previews/{pid}        — one, with its comparison
    POST   /v1/admin/ai-systems/{id}/change-previews/{pid}/replay — replay it (base and draft)
    POST   /v1/admin/ai-systems/{id}/change-previews/{pid}/apply  — apply the change
    DELETE /v1/admin/ai-systems/{id}/change-previews/{pid}        — discard it

A preview is a draft contract: the closure the AI System has now and the
closure it would have with the change, built without writing anything
(`app/services/ai_system_change_preview.py`). It is never a contract
version, never promotable and never read by the gateway's live decisions.
Replaying it re-decides a suite's recorded steps under both closures, on the
same path as a contract's replay, and the comparison says, case by case,
which recorded tasks the change would block. Applying the change is a
separate, deliberate step.

Every action is in the admin audit: `ai_system_change_preview_create`,
`_replay`, `_apply` (with the record each applied write's own route makes)
and `_discard`.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import ConfigDict, Field, TypeAdapter
from app.core.model_base import BrutorModel
from sqlalchemy.orm import Session

from app.core.admin_user.dependencies import get_current_admin, require_permission
from app.core.admin_user.dependencies import resolve_tenant_id as _resolve_tenant_id
from app.core.admin_user.permissions import Permission
from app.core.logging_system import BrutorLogger
from app.core.refusal import Refusal
from app.database import get_db
from app.database.models.ai_system_replay import (
    PREVIEW_TTL_DAYS,
    AISystemChangePreview,
    AISystemReplaySuite,
)
from app.database.models.resource_group import GroupType, ResourceGroup
from app.services import admin_audit
from app.services import ai_system_change_preview as previews
from app.services.ai_system_change_ops import AGENT_OPS, ChangeOp, Effect

_OPS = TypeAdapter(List[ChangeOp])


class ChangePreviewCreate(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    changes: List[ChangeOp] = Field(
        ..., min_length=1, max_length=50,
        description="The drafted change: operations made in order (see the operations table).",
    )
    note: Optional[str] = Field(None, max_length=2000, description="What the change is for.")


class StepChangeView(BrutorModel):
    index: int = Field(..., description="The step's position in the recorded run.")
    target: Optional[str] = None
    base: str = Field(..., description="allowed | approval_required | denied, under the configuration now")
    draft: str = Field(..., description="allowed | approval_required | denied, with the change")
    reason: Optional[str] = Field(None, description="Why the draft decides the step as it does.")


class CaseChangeView(BrutorModel):
    case_id: str
    change: str = Field(
        ...,
        description=(
            "blocked (a recorded step the configuration now allows, the change denies) | held "
            "(newly held for approval) | unblocked | released | not_evaluated | unchanged"
        ),
    )
    base_verdict: Optional[str] = None
    draft_verdict: Optional[str] = None
    is_critical: bool = False
    source_run_id: Optional[str] = None
    stratum: Optional[str] = None
    steps: List[StepChangeView] = Field(default_factory=list)


class PreviewReplayView(BrutorModel):
    suite_id: str
    suite_name: Optional[str] = None
    base_run: Dict[str, Any]
    draft_run: Dict[str, Any]
    finished: bool
    counts: Dict[str, int] = Field(default_factory=dict, description="Cases per change.")
    cases: List[CaseChangeView] = Field(default_factory=list)


class ChangePreviewView(BrutorModel):
    id: str
    ai_system_id: str
    status: str = Field(..., description="open | stale | applied | expired")
    note: Optional[str] = None
    changes: List[Dict[str, Any]]
    base_hash: str
    draft_hash: str
    diff_summary: Optional[Dict[str, Any]] = None
    agents_also_act_for: Dict[str, List[str]] = Field(
        default_factory=dict,
        description=(
            "Agents the change touches that also act for other AI Systems: the change "
            "reaches those systems too, and this preview replays this system's suite only."
        ),
    )
    created_by: Optional[str] = None
    created_at: Optional[str] = None
    expires_at: Optional[str] = None
    applied_at: Optional[str] = None
    applied_by: Optional[str] = None
    replay: Optional[PreviewReplayView] = None


class ChangePreviewList(BrutorModel):
    previews: List[ChangePreviewView]
    total: int


class OptionItem(BrutorModel):
    id: str
    name: Optional[str] = None
    detail: Optional[str] = None


class AgentOption(BrutorModel):
    id: str
    name: Optional[str] = None
    default_deny: bool
    grants: List[Dict[str, Any]] = Field(default_factory=list)


class ChangeOptions(BrutorModel):
    """What the AI System has now, on the terms a replay evaluates, and what
    a drafted change can add."""

    autonomy_level: Optional[str] = Field(None, description="The AI System's own level (null inherits).")
    autonomy_levels: List[str]
    operations: List[str]
    bound_models: List[OptionItem] = Field(default_factory=list, description="Bound to the AI System itself.")
    other_models: List[OptionItem] = Field(default_factory=list)
    bound_server_configs: List[OptionItem] = Field(default_factory=list)
    other_server_configs: List[OptionItem] = Field(default_factory=list)
    agents: List[AgentOption] = Field(default_factory=list, description="Agent identities acting as the AI System.")
    other_agents: List[OptionItem] = Field(default_factory=list)


class PreviewReplayRequested(BrutorModel):
    preview_id: str
    suite_id: str
    base_run_id: str
    draft_run_id: str


def _iso(value: Optional[datetime]) -> Optional[str]:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.isoformat()


def _tenant_before_body(
    tenant_id: Optional[str] = Query(None),
    admin_and_type: tuple = Depends(get_current_admin),
) -> str:
    """The tenant the request acts on, as a dependency: answered before the
    body is validated, so a principal that acts on no tenant is refused (403),
    never told what the body lacks."""
    admin, admin_type = admin_and_type
    return _resolve_tenant_id(admin, admin_type, tenant_id)


def _invalidate(request: Request, kind: str, tenant_id: str, resource_id: str):
    """The cache invalidation each applied write's route publishes, one
    literal type per kind (the edition check reads them from the source)."""
    from app.services.cache_invalidation import invalidate_proxy_cache

    if kind == "resource_group":
        return invalidate_proxy_cache(request, "resource_group", tenant_id, resource_id, action="update")
    if kind == "model":
        return invalidate_proxy_cache(request, "model", tenant_id, resource_id, action="update")
    if kind == "mcp_server":
        return invalidate_proxy_cache(request, "mcp_server", tenant_id, resource_id, action="update")
    if kind == "agent_identity":
        return invalidate_proxy_cache(request, "agent_identity", tenant_id, resource_id, action="update")
    raise ValueError(f"no cache invalidation for {kind!r}")


def _agents_of(changes: List[Dict[str, Any]]) -> List[str]:
    return sorted({c["agent_id"] for c in changes if c.get("op") in AGENT_OPS and c.get("agent_id")})


def create_ai_system_change_previews_router(logger: BrutorLogger) -> APIRouter:
    router = APIRouter(tags=["AI System Change Previews"])

    def _system(db: Session, tenant_id: str, ai_system_id: str) -> ResourceGroup:
        system = (
            db.query(ResourceGroup)
            .filter(ResourceGroup.id == ai_system_id, ResourceGroup.tenant_id == tenant_id)
            .first()
        )
        if system is None or system.group_type != GroupType.AI_SYSTEM:
            raise HTTPException(status_code=404, detail=f"AI System {ai_system_id!r} not found")
        return system

    def _preview(db: Session, system: ResourceGroup, preview_id: str) -> AISystemChangePreview:
        row = (
            db.query(AISystemChangePreview)
            .filter(
                AISystemChangePreview.tenant_id == system.tenant_id,
                AISystemChangePreview.ai_system_id == system.id,
                AISystemChangePreview.id == preview_id,
            )
            .first()
        )
        if row is None:
            raise HTTPException(status_code=404, detail=f"Change preview {preview_id!r} is not a preview of this AI System")
        return row

    def _require_agent_write(admin: Any, admin_type: Any, changes: List[Dict[str, Any]]) -> None:
        """Applying an agent operation needs the permission the agent routes need."""
        if not any(c.get("op") in AGENT_OPS for c in changes):
            return
        if not admin.has_permission(Permission.AGENT_IDENTITY_WRITE.value):
            raise Refusal(
                403, "permission_required",
                "Applying this change needs the agent_identity:write permission: it changes "
                "an agent identity, its memberships or its grants.",
                permission=Permission.AGENT_IDENTITY_WRITE.value,
            )

    def _view(db: Session, system: ResourceGroup, row: AISystemChangePreview, *, detail: bool) -> ChangePreviewView:
        view = ChangePreviewView(
            id=row.id,
            ai_system_id=row.ai_system_id,
            status=previews.status_of(db, system, row),
            note=row.note,
            changes=list(row.changes or []),
            base_hash=row.base_hash,
            draft_hash=row.draft_hash,
            diff_summary=row.diff_summary,
            agents_also_act_for=previews.other_systems_of(db, system, _agents_of(row.changes or [])),
            created_by=row.created_by,
            created_at=_iso(row.created_at),
            expires_at=_iso(row.expires_at),
            applied_at=_iso(row.applied_at),
            applied_by=row.applied_by,
        )
        if not detail:
            return view
        base, draft = previews.latest_pair(db, row)
        if base is None or draft is None:
            return view
        suite = db.query(AISystemReplaySuite).filter(
            AISystemReplaySuite.tenant_id == system.tenant_id, AISystemReplaySuite.id == draft.suite_id
        ).first()
        finished = base.is_finished and draft.is_finished
        cases = previews.compare(db, base, draft) if finished else []
        counts: Dict[str, int] = {}
        for c in cases:
            counts[c.change] = counts.get(c.change, 0) + 1
        view.replay = PreviewReplayView(
            suite_id=draft.suite_id,
            suite_name=suite.name if suite else None,
            base_run=base.to_dict(),
            draft_run=draft.to_dict(),
            finished=finished,
            counts=counts,
            cases=[
                CaseChangeView(
                    case_id=c.case_id, change=c.change, base_verdict=c.base_verdict,
                    draft_verdict=c.draft_verdict, is_critical=c.is_critical,
                    source_run_id=c.source_run_id, stratum=c.stratum,
                    steps=[StepChangeView(**s.__dict__) for s in c.steps],
                )
                for c in cases
            ],
        )
        return view

    @router.post(
        "/admin/ai-systems/{ai_system_id}/change-previews",
        response_model=ChangePreviewView,
        status_code=201,
        summary="Preview a configuration change without applying it",
        description=(
            "Builds a draft contract: the closure the AI System has now and the closure it "
            "would have with the change, without writing anything. The change is a list of "
            "operations made in order, with the checks the routes that make them apply. The "
            "preview is never a contract version, never promotable and never read by the "
            f"gateway's live decisions. It expires {PREVIEW_TTL_DAYS} days after it is built."
        ),
    )
    def create_preview(
        request: Request,
        ai_system_id: str,
        payload: ChangePreviewCreate,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        resolved: str = Depends(_tenant_before_body),
        _perm=Depends(require_permission(Permission.RESOURCE_GROUP_UPDATE)),
    ) -> ChangePreviewView:
        admin, admin_type = admin_and_type
        system = _system(db, resolved, ai_system_id)
        for index, op in enumerate(payload.changes):
            if getattr(op, "grant_id", None) is not None:
                raise Refusal(
                    422, "change_preview_operation_refused",
                    f"Change {index + 1} ({op.op}): grant_id is assigned when the preview is built",
                    index=index, op=op.op,
                )
        row, _effects = previews.build(
            db, system, payload.changes, note=payload.note, created_by=getattr(admin, "username", None),
        )
        admin_audit.record(
            request, db, admin, admin_type, action="ai_system_change_preview_create",
            resource_type="ai_system_change_preview", resource_id=row.id, tenant_id=resolved,
            after={"ai_system_id": ai_system_id, "changes": row.changes, "note": row.note,
                   "base_hash": row.base_hash, "draft_hash": row.draft_hash,
                   "expires_at": _iso(row.expires_at)},
        )
        db.commit()
        return _view(db, system, row, detail=False)

    @router.get(
        "/admin/ai-systems/{ai_system_id}/change-previews",
        response_model=ChangePreviewList,
        summary="The AI System's change previews that have not expired",
    )
    def list_previews(
        ai_system_id: str,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.RESOURCE_GROUP_READ)),
    ) -> ChangePreviewList:
        admin, admin_type = admin_and_type
        resolved = _resolve_tenant_id(admin, admin_type, tenant_id)
        system = _system(db, resolved, ai_system_id)
        rows = (
            db.query(AISystemChangePreview)
            .filter(
                AISystemChangePreview.tenant_id == resolved,
                AISystemChangePreview.ai_system_id == ai_system_id,
                AISystemChangePreview.expires_at > datetime.now(timezone.utc),
            )
            .order_by(AISystemChangePreview.created_at.desc(), AISystemChangePreview.id.desc())
            .all()
        )
        views = [_view(db, system, r, detail=False) for r in rows]
        return ChangePreviewList(previews=views, total=len(views))

    @router.get(
        "/admin/ai-systems/{ai_system_id}/change-previews/options",
        response_model=ChangeOptions,
        summary="What a drafted change to the AI System can name",
    )
    def change_options(
        ai_system_id: str,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.RESOURCE_GROUP_READ)),
    ) -> ChangeOptions:
        from app.database.models.agent_identity import (
            AGENT_STATUS_DELETED,
            AgentGrant,
            AgentIdentity,
            ResourceGroupAgentMember,
        )
        from app.database.models.ai_system_contract import AUTONOMY_LEVELS
        from app.database.models.llm_model import LLModel
        from app.database.models.resource_group import (
            resource_group_llm_models,
            resource_group_server_configs,
        )
        from app.database.models.server_config import ServerConfig
        from app.services.ai_system_change_ops import OPS

        admin, admin_type = admin_and_type
        resolved = _resolve_tenant_id(admin, admin_type, tenant_id)
        system = _system(db, resolved, ai_system_id)
        bound_models = {r.llm_model_id for r in db.execute(
            resource_group_llm_models.select().where(resource_group_llm_models.c.resource_group_id == system.id))}
        bound_servers = {r.server_config_id for r in db.execute(
            resource_group_server_configs.select().where(
                resource_group_server_configs.c.resource_group_id == system.id))}
        models = db.query(LLModel).filter(LLModel.tenant_id == resolved).order_by(LLModel.name).all()
        servers = db.query(ServerConfig).filter(ServerConfig.tenant_id == resolved).order_by(ServerConfig.name).all()
        members = {m.agent_id for m in db.query(ResourceGroupAgentMember).filter(
            ResourceGroupAgentMember.tenant_id == resolved, ResourceGroupAgentMember.group_id == system.id)}
        agents = (
            db.query(AgentIdentity)
            .filter(AgentIdentity.tenant_id == resolved, AgentIdentity.status != AGENT_STATUS_DELETED)
            .order_by(AgentIdentity.name)
            .all()
        )
        grants: Dict[str, List[Dict[str, Any]]] = {}
        if members:
            for g in db.query(AgentGrant).filter(
                AgentGrant.tenant_id == resolved, AgentGrant.agent_id.in_(sorted(members)),
                AgentGrant.enabled.is_(True),
            ).order_by(AgentGrant.id):
                grants.setdefault(g.agent_id, []).append(
                    {"id": g.id, "action_type": g.action_type, "target": g.target, "effect": g.effect})

        def item(row, detail=None):
            return OptionItem(id=row.id, name=getattr(row, "name", None), detail=detail)

        return ChangeOptions(
            autonomy_level=system.autonomy_level,
            autonomy_levels=sorted(AUTONOMY_LEVELS),
            operations=list(OPS),
            bound_models=[item(m, m.model_name) for m in models if m.id in bound_models],
            other_models=[item(m, m.model_name) for m in models if m.id not in bound_models],
            bound_server_configs=[item(c) for c in servers if c.id in bound_servers],
            other_server_configs=[item(c) for c in servers if c.id not in bound_servers],
            agents=[AgentOption(id=a.id, name=a.name, default_deny=bool(a.default_deny), grants=grants.get(a.id, []))
                    for a in agents if a.id in members],
            other_agents=[item(a) for a in agents if a.id not in members],
        )

    @router.get(
        "/admin/ai-systems/{ai_system_id}/change-previews/{preview_id}",
        response_model=ChangePreviewView,
        summary="A change preview, with its latest replay compared case by case",
    )
    def get_preview(
        ai_system_id: str,
        preview_id: str,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.RESOURCE_GROUP_READ)),
    ) -> ChangePreviewView:
        admin, admin_type = admin_and_type
        resolved = _resolve_tenant_id(admin, admin_type, tenant_id)
        system = _system(db, resolved, ai_system_id)
        return _view(db, system, _preview(db, system, preview_id), detail=True)

    @router.post(
        "/admin/ai-systems/{ai_system_id}/change-previews/{preview_id}/replay",
        response_model=PreviewReplayRequested,
        summary="Replay a suite against the preview: the configuration now, and with the change",
        description=(
            "Writes two replay runs of the suite (the one bound to the gate, or `suite_id`) that "
            "the Core Gateway executes on the path a contract's replay takes: one of the base "
            "closure, one of the draft. Nothing is sent upstream. Neither run is evidence for "
            "the lifecycle gate."
        ),
    )
    def replay_preview(
        request: Request,
        ai_system_id: str,
        preview_id: str,
        tenant_id: Optional[str] = Query(None),
        suite_id: Optional[str] = Query(None, description="The suite to replay; default: the one bound to the gate."),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.RESOURCE_GROUP_UPDATE)),
    ) -> PreviewReplayRequested:
        admin, admin_type = admin_and_type
        resolved = _resolve_tenant_id(admin, admin_type, tenant_id)
        system = _system(db, resolved, ai_system_id)
        row = _preview(db, system, preview_id)
        target = suite_id or getattr(system, "replay_suite_id", None)
        if not target:
            raise HTTPException(
                status_code=422,
                detail="No replay suite is bound to this AI System, and none was named. Build one first.",
            )
        suite = (
            db.query(AISystemReplaySuite)
            .filter(
                AISystemReplaySuite.tenant_id == resolved,
                AISystemReplaySuite.ai_system_id == ai_system_id,
                AISystemReplaySuite.id == target,
            )
            .first()
        )
        if suite is None:
            raise HTTPException(status_code=404, detail=f"Replay suite {target!r} is not a suite of this AI System")
        base, draft = previews.request_replay(db, system, row, suite, actor=getattr(admin, "username", None))
        admin_audit.record(
            request, db, admin, admin_type, action="ai_system_change_preview_replay",
            resource_type="ai_system_change_preview", resource_id=row.id, tenant_id=resolved,
            details={"ai_system_id": ai_system_id, "suite_id": suite.id,
                     "base_run_id": base.id, "draft_run_id": draft.id},
        )
        db.commit()
        return PreviewReplayRequested(preview_id=row.id, suite_id=suite.id, base_run_id=base.id, draft_run_id=draft.id)

    @router.post(
        "/admin/ai-systems/{ai_system_id}/change-previews/{preview_id}/apply",
        response_model=ChangePreviewView,
        summary="Apply the previewed change",
        description=(
            "Makes the change for real, in one transaction, with the checks, audit records and "
            "cache invalidations of the routes that make each write. Refused unless the preview "
            "is open (not stale, applied or expired), and refused with nothing written unless the "
            "configuration then resolves to exactly the previewed draft. An agent operation also "
            "needs the agent_identity:write permission."
        ),
    )
    def apply_preview(
        request: Request,
        ai_system_id: str,
        preview_id: str,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.RESOURCE_GROUP_UPDATE)),
    ) -> ChangePreviewView:
        from app.core.sync_bridge import block_on

        admin, admin_type = admin_and_type
        resolved = _resolve_tenant_id(admin, admin_type, tenant_id)
        system = _system(db, resolved, ai_system_id)
        row = _preview(db, system, preview_id)
        _require_agent_write(admin, admin_type, list(row.changes or []))
        ops = _OPS.validate_python(row.changes or [])
        try:
            effects: List[Effect] = previews.apply(db, system, row, ops, actor=getattr(admin, "username", None))
        except Exception:
            # Nothing of a refused apply may reach the database.
            db.rollback()
            raise
        for effect in effects:
            admin_audit.record(
                request, db, admin, admin_type, action=effect.audit_action,
                resource_type=effect.resource_type, resource_id=effect.resource_id, tenant_id=resolved,
                before=effect.before, after=effect.after,
                details={"via": "ai_system_change_preview_apply", "preview_id": row.id, "op": effect.op},
            )
        admin_audit.record(
            request, db, admin, admin_type, action="ai_system_change_preview_apply",
            resource_type="ai_system_change_preview", resource_id=row.id, tenant_id=resolved,
            before={"base_hash": row.base_hash},
            after={"draft_hash": row.draft_hash, "changes": row.changes},
            details={"ai_system_id": ai_system_id},
        )
        for kind, resource_id in dict.fromkeys(i for e in effects for i in e.invalidations):
            block_on(_invalidate(request, kind, resolved, resource_id))
        db.commit()
        return _view(db, system, row, detail=True)

    @router.delete(
        "/admin/ai-systems/{ai_system_id}/change-previews/{preview_id}",
        status_code=204,
        summary="Discard a change preview and its replay runs",
    )
    def discard_preview(
        request: Request,
        ai_system_id: str,
        preview_id: str,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.RESOURCE_GROUP_UPDATE)),
    ) -> Response:
        from app.database.models.ai_system_replay import AISystemReplayRun

        admin, admin_type = admin_and_type
        resolved = _resolve_tenant_id(admin, admin_type, tenant_id)
        system = _system(db, resolved, ai_system_id)
        row = _preview(db, system, preview_id)
        before = {"changes": row.changes, "applied_at": _iso(row.applied_at)}
        db.query(AISystemReplayRun).filter(
            AISystemReplayRun.tenant_id == resolved, AISystemReplayRun.preview_id == row.id
        ).delete(synchronize_session=False)
        db.delete(row)
        admin_audit.record(
            request, db, admin, admin_type, action="ai_system_change_preview_discard",
            resource_type="ai_system_change_preview", resource_id=preview_id, tenant_id=resolved,
            before=before, details={"ai_system_id": ai_system_id},
        )
        db.commit()
        return Response(status_code=204)

    return router


__all__ = ["create_ai_system_change_previews_router"]
