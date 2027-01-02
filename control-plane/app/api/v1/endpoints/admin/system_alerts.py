# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
System Alerts API endpoints.

Reads the `system_alerts` table (populated by the Rust core proxy via the
`services::system_alerts::raise` helper) and exposes
list / acknowledge / resolve operations to the admin console.

Distinct from `usage_alerts` (quota-scoped): this table captures
downstream service failures (OpenAI 5xx, OAuth IdP unreachable, Redis
outage, Qdrant down), resource-health transitions (MCP server / LLM
model flipped to unhealthy), infrastructure-threshold crossings, and
internal code errors.

Dedup is enforced at the DB level via a partial unique index on
`dedup_key WHERE status IN ('active','acknowledged')`, so the re-raise
storm during an outage produces at most one row per failure signature.
Mission Control exposes the `occurrence_count` to show how intense the
storm is without flooding the UI.

Auto-resolver (Rust `services::system_alerts_resolver`) closes
`resource_health` alerts 5 min after the underlying resource has been
healthy and `downstream_*` alerts after 15 min of silence. Acknowledged
alerts are never auto-resolved — operator ownership is respected.
"""

from datetime import datetime, timezone
from typing import Optional, Union, List, Dict, Any

from fastapi import APIRouter, Depends, HTTPException, status, Request, Query
from pydantic import ConfigDict, Field
from app.core.model_base import BrutorModel
from sqlalchemy import case, false, func, or_
from sqlalchemy.orm import Session

from app.database import get_db
from app.database.models.system_alert import SystemAlert, SEVERITIES, CATEGORIES
from app.database.models.admin import TenantAdmin
from app.core.admin_user.admin_principal import AdminPrincipal
from app.core.admin_user.permissions import Permission
from app.core.admin_user.dependencies import get_current_admin, is_installation_operator, made_for_tenant, require_permission
from app.composition.principals import PRINCIPALS
from app.core.logging_system import BrutorLogger
from app.services import admin_audit


# ---------------------------------------------------------------------------
# Response models
# ---------------------------------------------------------------------------


class SystemAlertResponse(BrutorModel):
    """Single alert row as returned by the API."""
    id: str
    tenant_id: Optional[str] = None
    severity: str
    category: str
    source: str
    resource_type: Optional[str] = None
    resource_id: Optional[str] = None
    resource_name: Optional[str] = None
    error_code: Optional[str] = None
    title: str
    message: str
    context: Optional[Dict[str, Any]] = None
    status: str
    first_seen_at: Optional[str] = None
    last_seen_at: Optional[str] = None
    occurrence_count: int
    acknowledged_at: Optional[str] = None
    acknowledged_by: Optional[str] = None
    resolved_at: Optional[str] = None
    resolved_by: Optional[str] = None
    resolution_note: Optional[str] = None
    dedup_key: str


class SystemAlertsSummary(BrutorModel):
    """Counts used to render the dashboard badges without rescanning rows."""
    total: int = 0
    active: int = 0
    acknowledged: int = 0
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    by_category: Dict[str, int] = Field(default_factory=dict)


class SystemAlertsListResponse(BrutorModel):
    """One page of the alerts; the summary counts every alert matching."""

    alerts: List[SystemAlertResponse]
    total: int = Field(description="Every alert the filters match, not only this page's.")
    limit: int
    offset: int
    summary: SystemAlertsSummary
    timestamp: str
    tenant_scope: str  # "self" or "all"


class AcknowledgeResponse(BrutorModel):
    success: bool
    alert_id: str
    status: str
    acknowledged_at: str
    acknowledged_by: str


class SystemAlertResolveRequest(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    resolution_note: Optional[str] = Field(
        default=None,
        max_length=500,
        description="Optional note explaining how the alert was resolved. Shown in history view.",
    )


class ResolveResponse(BrutorModel):
    success: bool
    alert_id: str
    status: str
    resolved_at: str
    resolved_by: str
    resolution_note: Optional[str] = None


# ---------------------------------------------------------------------------
# Router factory
# ---------------------------------------------------------------------------


def create_system_alerts_router(logger: BrutorLogger) -> APIRouter:
    """Create the /admin/system-alerts router.

    Read endpoints require `PROXY_STATS_READ` (same permission model as
    `usage_alerts` and metrics). Mutating endpoints (acknowledge, resolve)
    require `RESOURCE_GROUP_UPDATE` — the closest existing "operator
    acts on alerts" permission; system admins inherit it.
    """
    router = APIRouter(prefix="/admin/system-alerts", tags=["System Alerts"])

    # =====================================================================
    # List
    # =====================================================================

    @router.get(
        "",
        response_model=SystemAlertsListResponse,
        summary="List system alerts for the current tenant",
        description=(
            "Returns active/acknowledged/resolved alerts for the caller's tenant "
            "(or all tenants when `tenant_scope=all` and the caller is a system admin). "
            "Filters stack: a request with no filters returns the same ordering that "
            "Mission Control displays (severity desc, then last_seen_at desc)."
        ),
    )
    def list_system_alerts(
        request: Request,
        alert_status: Optional[str] = Query(
            None,
            alias="status",
            pattern=r"^(active|acknowledged|resolved)$",
            description="Filter by lifecycle state",
        ),
        severity: Optional[str] = Query(
            None,
            pattern=r"^(critical|high|medium|low)$",
        ),
        category: Optional[str] = Query(
            None,
            description="Filter by category. Valid values: "
            + ", ".join(CATEGORIES),
        ),
        tenant_scope: str = Query(
            "self",
            pattern=r"^(self|all)$",
            description=(
                "'self' returns the alerts of the caller's tenant. The alerts of "
                "the installation (no tenant) are the system administrator's; a "
                "single-tenant installation's administrator gets them too. 'all' "
                "returns every row across tenants — system admins only."
            ),
        ),
        limit: int = Query(100, ge=1, le=500),
        offset: int = Query(0, ge=0),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm: AdminPrincipal = Depends(
            require_permission(Permission.PROXY_STATS_READ)
        ),
    ) -> SystemAlertsListResponse:
        admin_user, admin_type_val = admin_and_type

        # Validate category at runtime (Query regex would bloat the OpenAPI
        # spec and we want a clean error message instead of 422).
        if category is not None and category not in CATEGORIES:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    f"Invalid category '{category}'. Must be one of: "
                    f"{', '.join(CATEGORIES)}"
                ),
            )

        # Scope enforcement: only system admins may query all tenants.
        effective_scope = tenant_scope
        if tenant_scope == "all" and admin_type_val != "system":
            # Silently narrow rather than 403; tenant admins don't even
            # have the list of other tenants, so returning their own
            # data is the most useful thing.
            effective_scope = "self"
        if made_for_tenant(request) is not None:
            effective_scope = "self"

        query = db.query(SystemAlert)
        if effective_scope == "self":
            query = query.filter(_own_alerts(request, admin_user, admin_type_val))

        if alert_status:
            query = query.filter(SystemAlert.status == alert_status)
        if severity:
            query = query.filter(SystemAlert.severity == severity)
        if category:
            query = query.filter(SystemAlert.category == category)

        # The summary: one aggregate over every alert the filters match.
        summary = SystemAlertsSummary()
        for alert_status_, severity_, category_, n in (
            query.with_entities(
                SystemAlert.status, SystemAlert.severity, SystemAlert.category, func.count(SystemAlert.id)
            )
            .group_by(SystemAlert.status, SystemAlert.severity, SystemAlert.category)
            .all()
        ):
            n = int(n)
            summary.total += n
            if alert_status_ == "active":
                summary.active += n
            elif alert_status_ == "acknowledged":
                summary.acknowledged += n
            if severity_ in SEVERITIES:
                setattr(summary, severity_, getattr(summary, severity_) + n)
            summary.by_category[category_] = summary.by_category.get(category_, 0) + n

        # Mission Control's order, all of it in the database so every page
        # continues the one before: open before acknowledged before resolved,
        # the most severe first, the latest seen first, then the id.
        status_rank = case(
            (SystemAlert.status == "active", 0), (SystemAlert.status == "acknowledged", 1), else_=2
        )
        severity_rank = case(
            *[(SystemAlert.severity == sev, rank) for rank, sev in enumerate(("critical", "high", "medium", "low"))],
            else_=4,
        )
        rows = (
            query.order_by(status_rank, severity_rank, SystemAlert.last_seen_at.desc(), SystemAlert.id)
            .offset(offset)
            .limit(limit)
            .all()
        )

        return SystemAlertsListResponse(
            alerts=[SystemAlertResponse(**r.to_dict()) for r in rows],
            total=summary.total,
            limit=limit,
            offset=offset,
            summary=summary,
            timestamp=datetime.now(timezone.utc).isoformat(),
            tenant_scope=effective_scope,
        )

    # =====================================================================
    # Acknowledge
    # =====================================================================

    @router.post(
        "/{alert_id}/acknowledge",
        response_model=AcknowledgeResponse,
        summary="Acknowledge a system alert",
        description=(
            "Marks the alert as acknowledged. Acknowledged alerts are never "
            "auto-resolved — the operator owns them until explicit resolution."
        ),
    )
    def acknowledge_alert(
        alert_id: str,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm: AdminPrincipal = Depends(
            require_permission(Permission.RESOURCE_GROUP_UPDATE)
        ),
    ) -> AcknowledgeResponse:
        admin_user, _admin_type_val = admin_and_type

        alert = _find_alert_with_scope(request, db, alert_id, admin_user)
        if alert is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"System alert '{alert_id}' not found",
            )

        if alert.status == "resolved":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Alert is already resolved and cannot be acknowledged",
            )
        # If already acknowledged, the op is idempotent — just return the
        # existing state. Avoids a spurious 409 when two operators click
        # the button near-simultaneously.
        if alert.status == "acknowledged":
            return AcknowledgeResponse(
                success=True,
                alert_id=alert.id,
                status=alert.status,
                acknowledged_at=alert.acknowledged_at.isoformat()
                if alert.acknowledged_at
                else datetime.now(timezone.utc).isoformat(),
                acknowledged_by=alert.acknowledged_by or admin_user.username,
            )

        before = admin_audit.snapshot(alert)
        alert.status = "acknowledged"
        alert.acknowledged_at = datetime.now(timezone.utc)
        alert.acknowledged_by = admin_user.username
        admin_audit.record(request, db, admin_user, _admin_type_val, action="system_alert_acknowledge",
                           resource_type="system_alert", before=before, after=alert)

        logger.info(
            "System alert acknowledged",
            context={
                "alert_id": alert_id,
                "category": alert.category,
                "source": alert.source,
                "severity": alert.severity,
                "acknowledged_by": admin_user.username,
            },
        )

        return AcknowledgeResponse(
            success=True,
            alert_id=alert.id,
            status=alert.status,
            acknowledged_at=alert.acknowledged_at.isoformat(),
            acknowledged_by=alert.acknowledged_by,
        )

    # =====================================================================
    # Resolve
    # =====================================================================

    @router.post(
        "/{alert_id}/resolve",
        response_model=ResolveResponse,
        summary="Resolve a system alert",
        description=(
            "Marks the alert as resolved with an optional note. After this, "
            "the dedup index no longer matches the row, so a new occurrence "
            "of the same failure creates a fresh active alert."
        ),
    )
    def resolve_alert(
        alert_id: str,
        body: SystemAlertResolveRequest,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm: AdminPrincipal = Depends(
            require_permission(Permission.RESOURCE_GROUP_UPDATE)
        ),
    ) -> ResolveResponse:
        admin_user, _admin_type_val = admin_and_type

        alert = _find_alert_with_scope(request, db, alert_id, admin_user)
        if alert is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"System alert '{alert_id}' not found",
            )

        if alert.status == "resolved":
            # Idempotent — return existing state.
            return ResolveResponse(
                success=True,
                alert_id=alert.id,
                status=alert.status,
                resolved_at=alert.resolved_at.isoformat()
                if alert.resolved_at
                else datetime.now(timezone.utc).isoformat(),
                resolved_by=alert.resolved_by or admin_user.username,
                resolution_note=alert.resolution_note,
            )

        before = admin_audit.snapshot(alert)
        alert.status = "resolved"
        alert.resolved_at = datetime.now(timezone.utc)
        alert.resolved_by = admin_user.username
        alert.resolution_note = body.resolution_note
        admin_audit.record(request, db, admin_user, _admin_type_val, action="system_alert_resolve",
                           resource_type="system_alert", before=before, after=alert)

        logger.info(
            "System alert resolved",
            context={
                "alert_id": alert_id,
                "category": alert.category,
                "source": alert.source,
                "severity": alert.severity,
                "resolved_by": admin_user.username,
                "had_note": body.resolution_note is not None,
            },
        )

        return ResolveResponse(
            success=True,
            alert_id=alert.id,
            status=alert.status,
            resolved_at=alert.resolved_at.isoformat(),
            resolved_by=alert.resolved_by,
            resolution_note=alert.resolution_note,
        )

    return router


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _own_alerts(request: Request, admin_user: AdminPrincipal, admin_type):
    """The rows `tenant_scope=self` means: the caller's tenant's, and for who
    operates the installation also those of no tenant (a cache invalidation
    that fails, say). Those concern every tenant, so no single one of several
    reads, acknowledges or resolves them. A request made in a tenant's name
    (`made_for_tenant`) is about that tenant's and nothing else."""
    named = made_for_tenant(request)
    if named is not None:
        return SystemAlert.tenant_id == named
    tenant_id = getattr(admin_user, "tenant_id", None)
    own = SystemAlert.tenant_id == tenant_id if tenant_id else false()
    return or_(own, SystemAlert.tenant_id.is_(None)) if is_installation_operator(admin_type) else own


def _find_alert_with_scope(
    request: Request,
    db: Session,
    alert_id: str,
    admin_user: AdminPrincipal,
) -> Optional[SystemAlert]:
    """Fetch an alert, enforcing tenant isolation.

    A tenant administrator touches the alerts it lists (`_own_alerts`), and so
    does a system administrator who acts in a tenant's name; otherwise the
    system administrator every one; an administrator object no registered
    principal owns, none.
    """
    query = db.query(SystemAlert).filter(SystemAlert.id == alert_id)
    owner = PRINCIPALS.owner_of(admin_user)
    if owner is None or not owner.platform_wide or made_for_tenant(request) is not None:
        query = query.filter(_own_alerts(request, admin_user, owner.name if owner is not None else None))
    return query.first()
