# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Operator abort of a single in-flight run.

    POST /v1/admin/ai-systems/runs/{root_task_id}/abort  — stop one run
    POST /v1/admin/ai-systems/runs/{root_task_id}/restore-principal
                                                          — lift the hold an abort put on its principal
    GET  /v1/admin/ai-systems/runs/live                  — what is running now (the
                                                           console's Live runs view)
    GET  /v1/admin/ai-systems/runs/{root_task_id}/intervention

Two things about the shape are deliberate.

**There is no live-run table.** A run in flight exists only as rows
accumulating in `proxy_logs`; `ai_system_runs` is a rollup written when the
run finalizes. Adding a live table would put a write on the hot path for
every run, and almost no run is ever intervened on. The live list is derived
on read instead — `SWEEP_CANDIDATES_SQL` from the core's run ledger with its
`HAVING` inverted, over the same `ix_proxy_logs_sweep` index. Each live run
carries the run detail's field names, read from its steps with the ledger's
rules: its AI System is the nearest one at or above its first group, and its
credential level is the lowest over its steps (`app.services.run_credentials`).

**The intervention is the durable object.** Writing it is what an operator
does; every gateway replica finds out through three independent paths
(`pg_notify`, a Redis key, and the sweeper's reconcile) because an abort that
fails to arrive lets a runaway continue, and that is the wrong direction for
a safety control to fail.

Handlers are `def`, not `async def`, dispatched through
`app.core.sync_bridge.block_on` — the rule for anything holding a `Session`.
"""

from datetime import datetime, timezone
from typing import List, Literal, Optional

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request
from pydantic import ConfigDict, Field, computed_field
from app.core.model_base import BrutorModel
from sqlalchemy import bindparam, text
from sqlalchemy.orm import Session
from ulid import ULID

from app.core.admin_user.dependencies import (
    get_audit_logger,
    get_current_admin,
    require_permission,
    resolve_tenant_id as _resolve_tenant_id,
)
from app.core.admin_user.permissions import Permission
from app.core.admin_user.services.audit_logger import UnifiedAdminAuditLogger
from app.core.logging_system import BrutorLogger
from app.core.refusal import Refusal
from app.core.sync_bridge import block_on
from app.constants.tenant import TenantResourceTypes
from app.database import get_db
from app.core.admin_user.admin_principal import AdminPrincipal
from app.database.models.ai_system_run import AISystemRun
from app.database.models.resource_group import ResourceGroup
from app.database.models.run_intervention import (
    ACTION_ABORT,
    STATUS_CLOSED,
    STATUS_REQUESTED,
    RunIntervention,
)
from app.middleware.trusted_proxies import client_ip
from app.services import admin_audit, principal_hold
from app.services.governed_calls import is_call_sql
from app.services.run_credentials import credential_rollup

#: How far back a run's last step may be and still count as "live".
#: Wider than any configured idle window, because a run that has gone quiet
#: for a few minutes is exactly the one an operator wants to stop.
LIVE_WINDOW_SECONDS_DEFAULT = 1800

#: `pg_notify` channel every gateway replica listens on. Pinned in the core
#: as `run_intervention::ABORT_CHANNEL`.
ABORT_CHANNEL = "brutor_run_abort"


#: The proxy types a tool call is logged under (the core's `TOOL_PROXY_TYPES`).
_TOOL_PROXY_TYPES = ("mcp", "virtual-mcp")

# `SWEEP_CANDIDATES_SQL` with its HAVING inverted: still running rather than
# gone idle. Same index, same shape rules — the ledger join stays OUTSIDE the
# aggregate and every predicate is applied before the page, because this
# runs from an interactive screen against the busiest table in the schema.
# The counts are the core's step tally; `owner` maps every group to the
# nearest AI System at or above it (a nested AI System owns its own subtree).
_LIVE_RUNS_SQL = text(
    """
    WITH RECURSIVE owner AS (
        SELECT rg.id AS group_id, rg.id AS ai_system_id, 0 AS depth
          FROM resource_groups rg
         WHERE rg.tenant_id = :tenant_id
           AND UPPER(CAST(rg.group_type AS TEXT)) = 'AI_SYSTEM'
        UNION ALL
        SELECT rg.id, o.ai_system_id, o.depth + 1
          FROM resource_groups rg
          JOIN owner o ON rg.parent_group_id = o.group_id
         WHERE rg.tenant_id = :tenant_id
           AND UPPER(CAST(rg.group_type AS TEXT)) <> 'AI_SYSTEM'
           AND o.depth < 32
    ),
    live AS (
    SELECT
        g.root_task_id,
        g.first_step_at,
        g.last_step_at,
        g.step_count,
        g.llm_call_count,
        g.tool_call_count,
        g.error_count,
        g.total_tokens,
        g.total_cost_usd,
        g.group_id,
        g.agent_id,
        g.subject_id,
        g.subject_kind,
        g.client_label,
        g.agent_impl_name,
        g.agent_impl_version,
        g.credential_steps,
        o.ai_system_id,
        COALESCE(sys.display_name, sys.name) AS ai_system_name,
        i.id            AS intervention_id,
        i.status        AS intervention_status,
        i.reason        AS intervention_reason,
        i.requested_at  AS intervention_requested_at
    FROM (
        SELECT
            pl.root_task_id,
            MIN(pl.timestamp) AS first_step_at,
            MAX(pl.timestamp) AS last_step_at,
            -- The opening of a run is its start, not one of its steps.
            SUM(CASE WHEN __IS_CALL__ THEN 1 ELSE 0 END) AS step_count,
            COUNT(*) FILTER (WHERE pl.proxy_type = 'llm') AS llm_call_count,
            COUNT(*) FILTER (WHERE pl.proxy_type IN :tool_types
                               AND COALESCE(pl.proxy_subtype, '') <> 'skill_run') AS tool_call_count,
            COUNT(*) FILTER (WHERE NOT pl.success
                               AND pl.proxy_subtype IS DISTINCT FROM 'approval_required') AS error_count,
            COALESCE(SUM(pl.llm_total_tokens), 0)       AS total_tokens,
            COALESCE(SUM(pl.llm_estimated_cost_usd), 0) AS total_cost_usd,
            (ARRAY_AGG(pl.resource_group_id ORDER BY pl.timestamp, pl.id)
                FILTER (WHERE pl.resource_group_id IS NOT NULL))[1] AS group_id,
            (ARRAY_AGG(pl.actor_agent_id ORDER BY pl.timestamp, pl.id)
                FILTER (WHERE pl.actor_agent_id IS NOT NULL))[1] AS agent_id,
            (ARRAY_AGG(pl.subject_id ORDER BY pl.timestamp, pl.id)
                FILTER (WHERE pl.subject_id IS NOT NULL))[1] AS subject_id,
            (ARRAY_AGG(pl.subject_kind ORDER BY pl.timestamp, pl.id)
                FILTER (WHERE pl.subject_kind IS NOT NULL))[1] AS subject_kind,
            (ARRAY_AGG(pl.client_label ORDER BY pl.timestamp, pl.id)
                FILTER (WHERE pl.client_label IS NOT NULL))[1] AS client_label,
            (ARRAY_AGG(pl.agent_impl_name ORDER BY pl.timestamp, pl.id)
                FILTER (WHERE pl.agent_impl_name IS NOT NULL))[1] AS agent_impl_name,
            (ARRAY_AGG(pl.agent_impl_version ORDER BY pl.timestamp, pl.id)
                FILTER (WHERE pl.agent_impl_version IS NOT NULL))[1] AS agent_impl_version,
            JSONB_AGG(JSONB_BUILD_ARRAY(pl.credential_kind, pl.credential_assurance, pl.credential_ref)
                      ORDER BY pl.timestamp, pl.id) AS credential_steps
        FROM proxy_logs pl
        WHERE pl.tenant_id = :tenant_id
          AND pl.root_task_id IS NOT NULL
          AND pl.timestamp > NOW() - MAKE_INTERVAL(secs => :window_secs)
        GROUP BY pl.root_task_id
    ) g
    LEFT JOIN ai_system_runs r
           ON r.tenant_id = :tenant_id
          AND r.root_task_id = g.root_task_id
    LEFT JOIN owner o
           ON o.group_id = g.group_id
    LEFT JOIN resource_groups sys
           ON sys.tenant_id = :tenant_id
          AND sys.id = o.ai_system_id
    LEFT JOIN run_interventions i
           ON i.tenant_id = :tenant_id
          AND i.root_task_id = g.root_task_id
          AND i.status <> 'closed'
    -- Live = no finalized ledger row, or steps arrived after one was written.
    WHERE (r.ended_at IS NULL OR g.last_step_at > r.ended_at)
      AND (CAST(:ai_system_id AS TEXT) IS NULL OR o.ai_system_id = :ai_system_id)
    )
    -- One page and the count of every live run: the count row is there even
    -- when the page is past the end, so the total is never lost. The run id
    -- ends the order, so consecutive pages neither repeat nor skip a run.
    SELECT c.total_count, p.*
      FROM (SELECT COUNT(*) AS total_count FROM live) c
      LEFT JOIN LATERAL (
          SELECT * FROM live
           ORDER BY live.last_step_at DESC, live.root_task_id
           LIMIT :limit OFFSET :offset
      ) p ON TRUE
    """.replace("__IS_CALL__", is_call_sql("pl"))
).bindparams(bindparam("tool_types", expanding=True))


class LiveRunIntervention(BrutorModel):
    """An abort in force on the run: "I clicked stop" (`requested`) or "the
    run stopped" (`effective`)."""

    id: str
    status: str
    reason: str
    requested_at: Optional[str] = None


class LiveRun(BrutorModel):
    """A run in flight, with the run detail's field names. Counts and totals
    are so far: the run is still adding steps."""

    root_task_id: str
    ai_system_id: Optional[str] = Field(None, description="The nearest AI System at or above the run's first group")
    ai_system_name: Optional[str] = None
    resource_group_id: Optional[str] = Field(None, description="The group the run started in (its first grouped step)")
    agent_id: Optional[str] = None
    subject_id: Optional[str] = None
    subject_kind: Optional[str] = None
    client_label: Optional[str] = None
    agent_impl_name: Optional[str] = None
    agent_impl_version: Optional[str] = None
    started_at: Optional[str] = None
    last_step_at: Optional[str] = None
    step_count: int = 0
    llm_call_count: int = 0
    tool_call_count: int = 0
    error_count: int = 0
    total_tokens: int = 0
    total_cost_usd: float = 0.0
    # The lowest credential level over the run's steps so far (null: none on
    # the ladder, or an anonymous step), whether several credentials made
    # them, and their references (first seen first, at most 8).
    credential_assurance_min: Optional[str] = None
    credential_mixed: Optional[bool] = None
    credential_refs: Optional[List[str]] = None
    intervention: Optional[LiveRunIntervention] = None

    @computed_field  # type: ignore[prop-decorator]
    @property
    def credential_attribution(self) -> Optional[Literal["possession", "network", "workload"]]:
        """What the run's weakest credential attributes it to, as on the run
        detail: `possession`, `network`, `workload`; null outside the ladder."""
        from app.services.identity_policy import credential_attribution

        return credential_attribution(self.credential_assurance_min)  # type: ignore[return-value]


class LiveRunsResponse(BrutorModel):
    """One page of the runs in flight, the latest step first."""

    runs: List[LiveRun]
    total: int = Field(description="Every live run matching the filter, not only this page's.")
    limit: int
    offset: int
    window_seconds: int


def _iso(value) -> Optional[str]:
    return value.isoformat() if value else None


def _run_group_ids(db: Session, tenant_id: str, root_task_id: str) -> list[str]:
    """Distinct resource groups this run's steps were authorized against."""
    rows = db.execute(
        text(
            "SELECT DISTINCT resource_group_id FROM proxy_logs "
            "WHERE tenant_id = :t AND root_task_id = :r "
            "AND resource_group_id IS NOT NULL"
        ),
        {"t": tenant_id, "r": root_task_id},
    ).fetchall()
    return [r[0] for r in rows if r[0]]


def _is_self_or_ancestor(db: Session, tenant_id: str, ancestor: str, descendant: str) -> bool:
    """Whether `ancestor` is `descendant` or sits above it in the tree."""
    if ancestor == descendant:
        return True
    group = (
        db.query(ResourceGroup)
        .filter(ResourceGroup.id == descendant, ResourceGroup.tenant_id == tenant_id)
        .first()
    )
    if group is None:
        return False
    return any(a.id == ancestor for a in group.get_ancestors())


class AbortRunRequest(BrutorModel):
    """Why the run is stopped: required, and recorded with the intervention."""

    model_config = ConfigDict(extra="forbid")
    reason: Optional[str] = Field(None, description="Why the run is stopped (required)")
    hold_principal: bool = Field(
        False,
        description=(
            "Also hold the run's principal (the agent, API key or person's session of its first "
            "step): its side-effecting steps are refused in every run until a person restores it "
            "(`restore-principal`). Refused 422 `hold_principal_unavailable` when that caller has "
            "no principal (a platform service)."
        ),
    )


def _hold(db: Session, intervention: RunIntervention, principal: str) -> None:
    """Put the hold on `intervention`, and tell every replica on commit."""
    from app.services import principal_hold

    intervention.hold_principal = True
    intervention.held_principal_ref = principal
    db.flush()
    principal_hold.notify(db, intervention.tenant_id, principal)


def create_run_interventions_router(logger: BrutorLogger) -> APIRouter:
    router = APIRouter(tags=["Run Interventions"])

    @router.get(
        "/admin/ai-systems/runs/live",
        response_model=LiveRunsResponse,
        summary="Runs currently in flight",
    )
    def list_live_runs(
        tenant_id: Optional[str] = Query(None),
        ai_system_id: Optional[str] = Query(None, description="Only the runs of this AI System"),
        window_seconds: int = Query(
            LIVE_WINDOW_SECONDS_DEFAULT, ge=60, le=86400,
            description="How far back a run's last step may be and still count as live",
        ),
        limit: int = Query(100, ge=1, le=500),
        offset: int = Query(0, ge=0),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.RESOURCE_GROUP_READ)),
    ) -> LiveRunsResponse:
        admin, admin_type = admin_and_type
        resolved = _resolve_tenant_id(admin, admin_type, tenant_id)

        rows = db.execute(
            _LIVE_RUNS_SQL,
            {
                "tenant_id": resolved,
                "window_secs": window_seconds,
                "limit": limit,
                "offset": offset,
                "ai_system_id": ai_system_id,
                "tool_types": list(_TOOL_PROXY_TYPES),
            },
        ).fetchall()

        total = int(rows[0].total_count) if rows else 0
        runs = []
        for r in rows:
            if r.root_task_id is None:
                continue  # the count row of a page past the end
            creds = credential_rollup(r.credential_steps or [])
            runs.append(
                LiveRun(
                    root_task_id=r.root_task_id,
                    ai_system_id=r.ai_system_id,
                    ai_system_name=r.ai_system_name,
                    resource_group_id=r.group_id,
                    agent_id=r.agent_id,
                    subject_id=r.subject_id,
                    subject_kind=r.subject_kind,
                    client_label=r.client_label,
                    agent_impl_name=r.agent_impl_name,
                    agent_impl_version=r.agent_impl_version,
                    started_at=_iso(r.first_step_at),
                    last_step_at=_iso(r.last_step_at),
                    step_count=int(r.step_count or 0),
                    llm_call_count=int(r.llm_call_count or 0),
                    tool_call_count=int(r.tool_call_count or 0),
                    error_count=int(r.error_count or 0),
                    total_tokens=int(r.total_tokens or 0),
                    total_cost_usd=float(r.total_cost_usd or 0),
                    credential_assurance_min=creds.assurance_min,
                    credential_mixed=creds.mixed,
                    credential_refs=creds.refs,
                    # An operator needs to tell "I clicked stop" from "the run
                    # actually stopped"; a control that conflates them is one
                    # you cannot trust in an incident.
                    intervention=(
                        LiveRunIntervention(
                            id=r.intervention_id,
                            status=r.intervention_status,
                            reason=r.intervention_reason,
                            requested_at=_iso(r.intervention_requested_at),
                        )
                        if r.intervention_id
                        else None
                    ),
                )
            )
        return LiveRunsResponse(
            runs=runs, total=total, limit=limit, offset=offset, window_seconds=window_seconds
        )

    @router.post(
        "/admin/ai-systems/runs/{root_task_id}/abort",
        summary="Stop one in-flight run",
        status_code=201,
    )
    def abort_run(
        root_task_id: str,
        request: Request,
        payload: AbortRunRequest = Body(...),
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        admin: AdminPrincipal = Depends(
            require_permission(Permission.RUN_ABORT)
        ),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ) -> dict:
        admin, admin_type = admin_and_type
        resolved = _resolve_tenant_id(admin, admin_type, tenant_id)

        reason = payload.reason
        if not reason or not str(reason).strip():
            # Required, not merely encouraged: an intervention with no stated
            # reason is not evidence, and "why did this run stop?" is the
            # first question asked afterwards.
            raise HTTPException(status_code=422, detail="reason is required")
        reason = str(reason).strip()[:1024]

        # Containment, mirroring the core's `end_run`: you may only stop a run
        # you can see. Stopping someone else's run is not a read — it writes a
        # terminal state into assurance evidence.
        run_groups = _run_group_ids(db, resolved, root_task_id)
        if not run_groups:
            finalized = (
                db.query(AISystemRun)
                .filter(
                    AISystemRun.tenant_id == resolved,
                    AISystemRun.root_task_id == root_task_id,
                )
                .first()
            )
            if finalized is None:
                raise HTTPException(status_code=404, detail="Run not found")
            raise HTTPException(
                status_code=409,
                detail="Run has already finished; there is nothing to stop",
            )

        # The principal to hold is the run's first caller's: its opening
        # where it was opened with `POST /v1/runs`, else its first step.
        # Read before anything is written, so a refused hold stops nothing.
        principal = None
        if payload.hold_principal:
            from app.services.run_principal import first_principal

            principal = first_principal(db, resolved, root_task_id)
            if principal is None:
                raise Refusal(
                    422, "hold_principal_unavailable", "This run's caller has no principal that can be held"
                )

        existing = (
            db.query(RunIntervention)
            .filter(
                RunIntervention.tenant_id == resolved,
                RunIntervention.root_task_id == root_task_id,
                RunIntervention.status != STATUS_CLOSED,
            )
            .first()
        )
        if existing is not None:
            # A second abort on the same run is the same instruction, not a
            # new one. Return what is already in force rather than erroring:
            # the operator's intent is satisfied either way. A second abort
            # that also holds the principal adds the hold: that intent is new.
            if principal is not None and not existing.hold_principal:
                _hold(db, existing, principal)
                audit.log(
                    action="run_principal_held",
                    admin=admin, admin_type=admin_type, tenant_id=resolved, success=True,
                    resource_type=TenantResourceTypes.RESOURCE_GROUPS.value, resource_id=run_groups[0],
                    details={"root_task_id": root_task_id, "intervention_id": existing.id,
                             "principal_ref": principal},
                    ip_address=client_ip(request), user_agent=request.headers.get("user-agent"),
                    request_method=request.method, request_path=str(request.url.path), db=db,
                )
                db.commit()
                principal_hold.bump_epoch(request, resolved, existing.id, "hold", logger)
            return {"intervention": existing.to_dict(), "already_requested": True}

        intervention = RunIntervention(
            id=f"ri-{ULID()}".lower(),
            tenant_id=resolved,
            root_task_id=root_task_id,
            action=ACTION_ABORT,
            reason=reason,
            status=STATUS_REQUESTED,
            requested_at=datetime.now(timezone.utc),
        )
        db.add(intervention)
        db.flush()

        # Path 1 of three: tell every replica now. The Redis mirror and the
        # sweeper's reconcile cover a replica that misses this.
        try:
            db.execute(
                text("SELECT pg_notify(:chan, :payload)"),
                {
                    "chan": ABORT_CHANNEL,
                    "payload": f"{resolved}|{root_task_id}|{intervention.id}",
                },
            )
        except Exception as e:  # pragma: no cover - notify is best-effort
            logger.warning(
                "run-abort notify failed; the record stands and the sweeper "
                "will reconcile",
                context={"error": str(e), "root_task_id": root_task_id},
            )
        # The hold, after the abort's own notification: a replica learns the
        # run is stopped before it learns its caller is.
        if principal is not None:
            _hold(db, intervention, principal)

        audit.log(
            action="run_abort_requested",
            admin=admin,
            admin_type=admin_type,
            tenant_id=resolved,
            success=True,
            resource_type=TenantResourceTypes.RESOURCE_GROUPS.value,
            resource_id=run_groups[0] if run_groups else None,
            details={
                "root_task_id": root_task_id,
                "reason": reason,
                "intervention_id": intervention.id,
                "hold_principal": principal is not None,
                "principal_ref": principal,
            },
            ip_address=client_ip(request),
            user_agent=request.headers.get("user-agent"),
            request_method=request.method,
            request_path=str(request.url.path),
            db=db,
        )

        # The operator's act is a sealed `resolved` record
        # (reject / human / true, authority = the intervention id). Best-
        # effort: the abort stands whether or not the core can seal it.
        from app.services.compliance.sealing_hooks import nearest_ai_system, seal_run_abort

        seal = seal_run_abort(
            db, intervention, nearest_ai_system(db, resolved, run_groups[0] if run_groups else None)
        )
        if principal is not None:
            # The epoch moves after the hold is committed: a replica that
            # re-reads on it must find the hold.
            db.commit()
            principal_hold.bump_epoch(request, resolved, intervention.id, "hold", logger)

        return {
            "intervention": intervention.to_dict(),
            "already_requested": False,
            "record": seal.to_dict(),
            # Said plainly here, in the docs and in the confirm dialog: abort
            # stops the NEXT action. A provider call already in flight
            # completes. Overclaiming a hard kill is what external validation
            # catches.
            "note": (
                "The run will be refused at its next governed action. A call "
                "already in flight completes."
            ),
        }

    @router.post(
        "/admin/ai-systems/runs/{root_task_id}/restore-principal",
        summary="Restore the principal an abort held",
        description=(
            "Lifts the hold the abort of this run put on its principal: its side-effecting steps "
            "are allowed again, in every run (another unrestored hold of the same principal still "
            "applies). 409 `principal_not_held` when the abort held none, "
            "`principal_already_restored` when a person restored it already."
        ),
    )
    def restore_principal(
        root_task_id: str,
        request: Request,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm: AdminPrincipal = Depends(require_permission(Permission.RUN_ABORT)),
    ) -> dict:
        admin, admin_type = admin_and_type
        resolved = _resolve_tenant_id(admin, admin_type, tenant_id)
        row = (
            db.query(RunIntervention)
            .filter(RunIntervention.tenant_id == resolved, RunIntervention.root_task_id == root_task_id)
            .order_by(RunIntervention.requested_at.desc())
            .first()
        )
        if row is None:
            raise Refusal(404, "intervention_not_found", "No intervention on this run")
        if not row.hold_principal:
            raise Refusal(409, "principal_not_held", "The abort of this run did not hold its principal")
        if row.principal_restored_at is not None:
            raise Refusal(
                409, "principal_already_restored",
                f"{row.principal_restored_by} restored this principal at {row.principal_restored_at.isoformat()}",
            )
        before = admin_audit.snapshot(row)
        row.principal_restored_at = datetime.now(timezone.utc)
        row.principal_restored_by = getattr(admin, "username", None) or str(getattr(admin, "id", "admin"))
        db.flush()
        principal_hold.notify(db, resolved, row.held_principal_ref)
        admin_audit.record(
            request, db, admin, admin_type, action="run_principal_restored", resource_type="run_intervention",
            before=before, after=row, tenant_id=resolved,
            details={"root_task_id": root_task_id, "principal_ref": row.held_principal_ref},
        )
        db.commit()
        principal_hold.bump_epoch(request, resolved, row.id, "restore", logger)
        return {"intervention": row.to_dict()}

    @router.get(
        "/admin/ai-systems/runs/{root_task_id}/intervention",
        summary="The intervention on one run, if any",
    )
    def get_intervention(
        root_task_id: str,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.RESOURCE_GROUP_READ)),
    ) -> dict:
        admin, admin_type = admin_and_type
        resolved = _resolve_tenant_id(admin, admin_type, tenant_id)
        row = (
            db.query(RunIntervention)
            .filter(
                RunIntervention.tenant_id == resolved,
                RunIntervention.root_task_id == root_task_id,
            )
            .order_by(RunIntervention.requested_at.desc())
            .first()
        )
        return {"intervention": row.to_dict() if row else None}

    return router


__all__ = ["create_run_interventions_router", "ABORT_CHANNEL", "LIVE_WINDOW_SECONDS_DEFAULT"]
