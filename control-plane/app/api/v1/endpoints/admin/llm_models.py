# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Large Language Models (LLM) Admin Endpoints 
Multi-Tenant with RBAC and Audit Logging
"""

from ulid import ULID
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, HTTPException, Depends, Query, Request
from sqlalchemy.orm import Session, selectinload

from app.api.v1.pagination import offset_pagination
from app.core.sync_bridge import block_on
from app.constants.server import ServerStatusType
from app.constants.tenant import TenantResourceTypes
from app.constants.llm import default_health_check_timeout_secs
from app.services.tenant.tenant_service import TenantService
from app.database import get_db
from app.database.models.llm_model import LLModel
from app.core.admin_user.admin_principal import AdminPrincipal
from app.database.models.resource_group import resource_group_llm_models
from app.core.admin_user.permissions import Permission
from app.core.admin_user.dependencies import (
    acting_tenant_id,
    require_permission,
    get_audit_logger,
    require_tenant_resource_access,
    get_current_admin
)
from app.core.admin_user.services.audit_logger import UnifiedAdminAuditLogger
from app.api.v1.models.admin.llm_model import (
    LLModelCreate,
    LLModelUpdate,
    HealthCheckRequest,
    HealthCheckResponse,
    LLModelListResponse,
    LLModelDetailResponse,
    ModelGroupAssignment,
    ModelGroupUnassignment,
    UserAccessibleModelsRequest,
    UserAccessibleModelsResponse,
    LLMModelBulkHealthCheckResponse, BulkHealthCheckRequest, LLModelSearchRequest,
    LLModelSearchWithSummaryResponse, LLModelSearchResponse
)
from app.services.llm.model.llm_models_manager import (
    HEALTH_CHECK_BACKOFF_MULTIPLIER,
    PROBE_CATALOG,
    LLModelsManager,
    should_back_off_background_check,
)
from app.database.models.gateway_config import HealthCheckConfig
from app.services.llm.model.llm_access_service import LLMAccessService
from app.services.llm.model.llm_search_service import LLModelSearchService
from app.services.notifications import notify_group_members_about_resource_change
from app.core.logging_system import BrutorLogger
from app.services.keyring.context import Row
from app.services.oauth.encryption_service import EncryptionService
from app.services import llm_models
from app.services.cache_invalidation import invalidate_proxy_cache

from app.middleware.trusted_proxies import client_ip


#: The most models one page of the list holds; also the default page, so a
#: tenant's whole set (the Admin Console reads it whole) is one call.
LLM_LIST_LIMIT_MAX = 1000


def create_llm_models_router(
        model_manager: LLModelsManager,
        logger: BrutorLogger,
        encryption_service: EncryptionService = None,
) -> APIRouter:
    """
    Factory function to create LLMs admin router with full tenant isolation

    Args:
        model_manager: LLM manager service
        logger: Logger instance
        encryption_service: Encryption service for api_key encryption at rest

    Returns:
        Configured APIRouter with all LLM server admin endpoints
    """

    router = APIRouter(prefix="/admin/llms", tags=["LLM Admin"])

    # =========================================================================
    # Test Connection Endpoint
    # =========================================================================

    @router.post(
        "/test-connection",
        response_model=HealthCheckResponse,
        summary="Test connection to LLM",
        description="""
        Test connection to an LLM.
        """
    )
    def test_llm_connection(
            test_request: HealthCheckRequest,
            request: Request,
            db: Session = Depends(get_db),
            admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.LLM_MODELS)),
            admin: AdminPrincipal = Depends(require_permission(Permission.AI_MODEL_TEST))
    ):
        """Test connection to an LLM server"""
        admin, tenant_id, admin_type = admin_and_tenant

        # Eager load admin attributes for exception handlers
        admin_id = admin.id
        admin_type_value = admin_type.value if hasattr(admin_type, 'value') else str(admin_type)

        # Check for api_url
        if not test_request.api_url:
            raise HTTPException(status_code=400, detail="API URL is required")

        logger.debug("Testing LLM connection", context={
            "admin_id": admin_id,
            "admin_type": admin_type_value,
            "tenant_id": tenant_id,
            "api_url": test_request.api_url,
            "provider": test_request.provider
        })

        try:
            # Create the temporary model object. The provider FK is
            # resolved against `llm_providers` for the tenant — for
            # ad-hoc test connections where the provider hasn't been
            # provisioned yet, we lazy-create a non-system provider
            # row via `upsert_provider_for_key` so the test still
            # runs end-to-end. The temp model is never flushed to
            # the DB — `db.add` is not called below.
            provider_id = llm_models.resolve_provider_id(
                db,
                tenant_id,
                provider_id=getattr(test_request, "provider_id", None),
                provider=getattr(test_request, "provider", None),
            )
            temp_model = LLModel(
                id="test-connection",
                tenant_id=tenant_id,
                name="Test Connection",
                provider_id=provider_id,
                model_name=test_request.model_name or "test",
                api_url=test_request.api_url,
                auth_type=test_request.auth_type,
                api_key=test_request.api_key,
                timeout=test_request.timeout,
                enabled=True
            )

            # Test connection
            result = block_on(model_manager.test_connection(
                model=temp_model,
                timeout=test_request.timeout,
                db=db
            ))

            logger.debug("LLM connection test completed", context={
                "admin_id": admin_id,
                "tenant_id": tenant_id,
                "status": result["status"]
            })

            return result

        except Exception as e:
            logger.warning("LLM connection test failed", context={
                "admin_id": admin_id,
                "tenant_id": tenant_id,
                "error": str(e)
            })

            raise HTTPException(
                status_code=500,
                detail=f"Connection test failed: {str(e)}"
            )

    # =========================================================================
    # List Models Endpoint
    # =========================================================================

    @router.get(
        "",
        response_model=LLModelListResponse,
        openapi_extra=offset_pagination(items="models", limit_max=LLM_LIST_LIMIT_MAX),
        summary="List LLMs",
        description="""
        List LLMs with tenant isolation, newest first, a page at a time
        (`limit`, `offset`; `total` counts every match over all pages).
        
        Tenant isolation:
        - Tenant admins: Only see their tenant's models
        - System admins: See all models or filter by tenant_id
        
        Group filtering:
        - user_id: Filter models accessible to specific user
        - include_groups: Include group membership information
        """
    )
    def list_llms(
            request: Request,
            tenant_id: Optional[str] = Query(None, description="Filter by tenant (system admins only)"),
            user_id: Optional[str] = Query(None, description="Filter by user access"),
            include_groups: bool = Query(True, description="Include group information"),
            provider: Optional[str] = Query(None, description="Filter by provider"),
            mode: Optional[str] = Query(None, description="Filter by mode: chat, embedding, image, audio, etc."),
            enabled: Optional[bool] = Query(None, description="Filter by enabled status"),
            limit: int = Query(LLM_LIST_LIMIT_MAX, ge=1, le=LLM_LIST_LIMIT_MAX, description="Page size"),
            offset: int = Query(0, ge=0, description="Matching models to skip"),
            db: Session = Depends(get_db),
            admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.LLM_MODELS)),
            admin: AdminPrincipal = Depends(require_permission(Permission.AI_MODEL_READ))
    ):
        """List LLMs with tenant isolation"""
        admin, tenant_id, admin_type = admin_and_tenant

        # Eager load admin attributes for exception handlers
        admin_id = admin.id
        admin_type_value = admin_type.value if hasattr(admin_type, 'value') else str(admin_type)

        try:
            # User-based filtering
            if user_id and tenant_id:
                models = LLMAccessService.get_accessible_models(
                    db=db,
                    tenant_id=tenant_id,
                    user_id=user_id,
                    enabled_only=enabled if enabled is not None else False
                )

                # Apply provider filter if specified.
                # `m.provider` is an `LlmProvider`
                # relationship, not the legacy slug string. Filter
                # against `m.provider.key` instead.
                if provider:
                    target = provider.lower()
                    models = [
                        m for m in models
                        if m.provider and m.provider.key == target
                    ]
                if mode:
                    models = [m for m in models if m.mode == mode.lower()]

                # Computed in Python: ordered totally (the unique id last),
                # counted, then sliced.
                models.sort(key=lambda m: (m.created_at is not None, m.created_at, m.id), reverse=True)
                total = len(models)
                models = models[offset:offset + limit]

            else:
                # Original query logic.
                #
                # Eager-load resource_groups in a single follow-up query
                # via selectinload — without this, to_response() triggers
                # an N+1 storm (3 lazy-load fires per model: is_global
                # check, group_ids, optional groups detail). With ~300
                # seeded models the list call ballooned to ~3s on dev
                # machines; selectinload pulls every group in one
                # additional SELECT keyed by llm_model_id IN (…).
                query = (
                    db.query(LLModel)
                    .options(selectinload(LLModel.resource_groups))
                )
                query = query.filter(LLModel.tenant_id == tenant_id)

                # Apply additional filters.
                # The provider lives on `llm_providers.key`
                # via the FK; join in to filter by slug. Falls back
                # to a `provider_id ==` lookup if the caller passes
                # an id directly (some admin scripts do).
                if provider:
                    from app.database.models.llm_provider import LlmProvider
                    query = (
                        query.join(
                            LlmProvider,
                            LLModel.provider_id == LlmProvider.id,
                        )
                        .filter(LlmProvider.key == provider.lower())
                    )

                if mode:
                    query = query.filter(LLModel.mode == mode.lower())

                if enabled is not None:
                    query = query.filter(LLModel.enabled == enabled)

                total = query.order_by(None).count()
                # A total order (the unique id last): pages never overlap or skip.
                models = (
                    query.order_by(LLModel.created_at.desc(), LLModel.id.desc())
                    .offset(offset).limit(limit).all()
                )

            logger.debug("LLMs listed", context={
                "admin_id": admin_id,
                "admin_type": admin_type_value,
                "tenant_id": tenant_id,
                "model_count": len(models),
                "provider_filter": provider,
                "enabled_filter": enabled,
                "user_filter": user_id,
                "include_groups": include_groups
            })

            # Build response using manager (pass include_groups)
            # The handler's own dict: the response model filters it (an
            # answer built as the model would drop undeclared members
            # before anything could notice).
            return {
                "models": {
                    model.id: model_manager.to_response(model, include_groups=include_groups)
                    for model in models
                },
                "total": total,
                "limit": limit,
                "offset": offset,
            }

        except Exception as e:
            logger.error("Failed to list LLMs", context={
                "admin_id": admin_id,
                "error": str(e)
            }, exc_info=True)

            raise HTTPException(
                status_code=500,
                detail="Failed to list LLMs"
            )

    # =========================================================================
    # Get Model Endpoint
    # =========================================================================

    @router.get(
        "/{model_id}",
        response_model=LLModelDetailResponse,
        summary="Get LLM details",
        description="""
        Get detailed information about an LLM.
        
        Tenant isolation: Model must belong to user's tenant
        """
    )
    def get_llm(
            model_id: str,
            request: Request,
            include_groups: bool = Query(True, description="Include group information"),
            admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.LLM_MODELS)),
            db: Session = Depends(get_db),
            admin: AdminPrincipal = Depends(require_permission(Permission.AI_MODEL_READ))
    ):
        """Get LLM server details"""
        admin, tenant_id, admin_type = admin_and_tenant

        # Eager load admin attributes for exception handlers
        admin_id = admin.id

        try:
            model = db.query(LLModel).filter(
                LLModel.id == model_id,
                LLModel.tenant_id == tenant_id
            ).first()

            if not model:
                raise HTTPException(
                    status_code=404,
                    detail=f"LLM {model_id} not found"
                )

            logger.debug("LLM retrieved", context={
                "model_id": model_id,
                "tenant_id": tenant_id,
                "admin_id": admin_id
            })

            # Pass include_groups parameter
            return LLModelDetailResponse(
                model=model_manager.to_response(model, include_groups=include_groups)
            )

        except HTTPException:
            raise

        except Exception as e:
            logger.error("Failed to get LLM", context={
                "model_id": model_id,
                "tenant_id": tenant_id,
                "error": str(e)
            }, exc_info=True)

            raise HTTPException(
                status_code=500,
                detail="Failed to get LLM"
            )

    # =========================================================================
    # Create Model Endpoint
    # =========================================================================

    @router.post(
        "",
        response_model=LLModelDetailResponse,
        status_code=201,
        summary="Create LLM",
        description="""
        Create a new LLM configuration.
        
        Tenant isolation:
        - Tenant admins: Create for their tenant
        - System admins: Must specify tenant_id in request body
        
        Group access:
        - group_ids: List of group IDs that can access this model
        - Empty/null: Model is automatically assigned to the Default resource group (available to its members)
        """
    )
    def create_llm(
            model_data: LLModelCreate,
            request: Request,
            admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.LLM_MODELS)),
            db: Session = Depends(get_db),
            admin: AdminPrincipal = Depends(require_permission(Permission.AI_MODEL_CREATE)),
            audit: UnifiedAdminAuditLogger = Depends(get_audit_logger)
    ):
        """Create new LLM with tenant isolation"""
        admin, tenant_id, admin_type = admin_and_tenant

        # Eager load admin attributes for exception handlers
        admin_id = admin.id

        try:
            model = llm_models.create(request, db, admin, admin_type, tenant_id, model_data, audit, logger,
                                      encryption_service)
        except HTTPException:
            raise

        except Exception as e:
            logger.error("Failed to create LLM", context={
                "tenant_id": tenant_id,
                "admin_id": admin_id,
                "error": str(e)
            }, exc_info=True)

            raise HTTPException(
                status_code=500,
                detail="Failed to create LLM"
            )
        # Committed before the canonical proxy drops its entry (a failed
        # commit is the request's failure, never a success audit record).
        db.commit()
        db.refresh(model)
        llm_models.drop_proxy_model_cache(model.id, tenant_id, logger)
        return LLModelDetailResponse(model=model_manager.to_response(model, include_groups=True))

    # =========================================================================
    # Update Model Endpoint
    # =========================================================================

    @router.patch(
        "/{model_id}",
        response_model=LLModelDetailResponse,
        summary="Update LLM",
        description="""
        Update an LLM configuration.
        
        Tenant isolation: Model must belong to user's tenant
        
        Group access:
        - group_ids: Update group assignments (replaces existing)
        - Include 'default' to make it available to the Default group's members
        - Empty list: Remove from all groups (model becomes inaccessible)
        - Null/omitted: No change to groups
        """
    )
    def update_llm(
            model_id: str,
            model_data: LLModelUpdate,
            request: Request,
            admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.LLM_MODELS)),
            db: Session = Depends(get_db),
            admin: AdminPrincipal = Depends(require_permission(Permission.AI_MODEL_UPDATE)),
            audit: UnifiedAdminAuditLogger = Depends(get_audit_logger)
    ):
        """Update LLM server with tenant verification"""
        admin, tenant_id, admin_type = admin_and_tenant

        # Eager load admin attributes for exception handlers
        admin_id = admin.id

        try:
            model = llm_models.find(db, tenant_id, model_id)
            if not model:
                raise HTTPException(status_code=404, detail=f"LLM {model_id} not found")
            model = llm_models.update(request, db, admin, admin_type, tenant_id, model, model_data, audit, logger,
                                      encryption_service)
        except HTTPException:
            raise

        except Exception as e:
            logger.error("Failed to update LLM", context={
                "model_id": model_id,
                "tenant_id": tenant_id,
                "error": str(e)
            }, exc_info=True)

            raise HTTPException(
                status_code=500,
                detail="Failed to update LLM"
            )
        # Committed before the canonical proxy drops its entry, so its next
        # read (a "Test Connection" right after the save) sees the new row.
        db.commit()
        db.refresh(model)
        llm_models.drop_proxy_model_cache(model_id, tenant_id, logger)
        return LLModelDetailResponse(model=model_manager.to_response(model, include_groups=True))

    # =========================================================================
    # Delete Model Endpoint
    # =========================================================================

    @router.delete(
        "/{model_id}",
        status_code=204,
        summary="Delete LLM",
        description="""
        Delete an LLM configuration. This will also delete all associated data, including model weights.
        
        Tenant isolation: Server must belong to user's tenant
        """
    )
    def delete_llm(
            model_id: str,
            request: Request,
            admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.LLM_MODELS)),
            db: Session = Depends(get_db),
            admin: AdminPrincipal = Depends(require_permission(Permission.AI_MODEL_DELETE)),
            audit: UnifiedAdminAuditLogger = Depends(get_audit_logger)
    ):
        """Delete LLM server with tenant verification"""
        admin, tenant_id, admin_type = admin_and_tenant

        # Eager load admin attributes for exception handlers
        admin_id = admin.id

        try:
            model = llm_models.find(db, tenant_id, model_id)
            if not model:
                raise HTTPException(status_code=404, detail=f"LLM server {model_id} not found")
            llm_models.delete(request, db, admin, admin_type, tenant_id, model, audit, logger)

        except HTTPException:
            raise

        except Exception as e:
            logger.error("Failed to delete LLM", context={
                "model_id": model_id,
                "tenant_id": tenant_id,
                "error": str(e)
            }, exc_info=True)

            raise HTTPException(
                status_code=500,
                detail="Failed to delete LLM"
            )

    # =========================================================================
    # Health Check Endpoints
    # =========================================================================

    @router.post(
        "/{model_id}/copy",
        response_model=LLModelDetailResponse,
        status_code=201,
        summary="Copy an existing LLM model",
        description="""
        Duplicate an existing LLM model configuration. Every column on
        the source row is carried over — including `api_key` (still
        encrypted at rest), `parameters`, `supports_batch`,
        `max_concurrent_requests`, `additional_drop_params`, and the
        full set of adapter / routing / cost / resilience knobs.

        The copy is given:
          - a fresh `llm-<ULID>` id (matches the seeded / live format)
          - a unique name, prefixed with "[COPY] " so it sorts next to
            the original in the alphabetical list
          - `health_status`, performance counters, and runtime stats
            reset so the new row starts from a clean slate
          - the same resource-group bindings as the source

        Admin's choice of copy over client-side duplication lives here
        because the API never returns the raw `api_key` — doing the
        copy server-side lets us forward the encrypted secret without
        ever exposing it to the browser.
        """,
    )
    def copy_llm(
            model_id: str,
            request: Request,
            admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.LLM_MODELS)),
            db: Session = Depends(get_db),
            admin: AdminPrincipal = Depends(require_permission(Permission.AI_MODEL_CREATE)),
            audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ):
        """Server-side model duplication that preserves secrets."""
        admin, tenant_id, admin_type = admin_and_tenant
        admin_id = admin.id

        # Tenant quota applies to the new row, same as create_llm.
        TenantService.check_quota(db, tenant_id, TenantResourceTypes.LLM_MODELS)

        source = db.query(LLModel).filter(
            LLModel.id == model_id,
            LLModel.tenant_id == tenant_id,
        ).first()
        if not source:
            raise HTTPException(status_code=404, detail=f"LLM {model_id} not found")

        # Virtual routing-group models are synthetic — duplicating them
        # would create an orphaned row that can't be wired to any
        # routing group. Match the delete guard.
        if source.is_routing:
            raise HTTPException(
                status_code=409,
                detail="Cannot copy a virtual routing-group model.",
            )

        # Find a unique name. The admin's preferred shape is
        # "[COPY] <name>"; if that already exists (e.g. user hit
        # Copy twice) we append a counter so we never collide with
        # the tenant-scoped uniqueness constraint on `name`.
        base_name = f"[COPY] {source.name}"
        new_name = base_name
        counter = 2
        while db.query(LLModel).filter(
            LLModel.tenant_id == tenant_id,
            LLModel.name == new_name,
        ).first():
            new_name = f"{base_name} ({counter})"
            counter += 1

        # Reflect every column on the source into the copy — except
        # the fields that must be generated fresh (id, timestamps) or
        # must reset to zero (health + perf counters). Columns added
        # in the future are picked up automatically because we
        # enumerate via the SQLAlchemy mapper instead of hardcoding
        # the list.
        reset_fields = {
            "id", "name", "created_at", "updated_at",
            # Health/perf counters should start clean — a copy is
            # effectively a brand-new deployment target from the
            # runtime's perspective.
            "health_status", "last_health_check", "last_health_success",
            "consecutive_health_failures", "health_check_error",
            "total_requests", "failed_requests", "total_tokens_consumed",
            "avg_latency_ms",
        }
        copied_fields = {}
        for col in source.__table__.columns:
            if col.name in reset_fields:
                continue
            copied_fields[col.name] = getattr(source, col.name)

        # The copy's secrets are sealed for the copy: each opened for the
        # source's row and sealed again (a sealed value opens for its own
        # row only). One that does not open refuses the copy.
        new_model_id = f"llm-{ULID()}"
        for column in ("api_key", "provider_config"):
            stored = copied_fields.get(column)
            if not stored:
                continue
            if encryption_service is None:
                raise HTTPException(
                    status_code=503,
                    detail=(
                        f"{column} cannot be copied: this control plane has no encryption service "
                        "(ENCRYPTION_KEY). Nothing was saved."
                    ),
                )
            try:
                copied_fields[column] = encryption_service.reseal_row(
                    Row("llm_model", column, source.id, source.tenant_id),
                    Row("llm_model", column, new_model_id, copied_fields.get("tenant_id") or source.tenant_id),
                    stored,
                )
            except ValueError:
                raise HTTPException(
                    status_code=409,
                    detail=(
                        f"{column}: the source model's stored value cannot be decrypted with this control "
                        "plane's encryption key, so it cannot be copied. Save it again on the source first."
                    ),
                ) from None

        new_model = LLModel(
            id=new_model_id,
            name=new_name,
            **copied_fields,
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
        )
        db.add(new_model)
        db.flush()

        # Mirror the source's group bindings so the copy shows up in
        # the same audience without the admin having to rewire access.
        assigned_group_ids = [
            row[0]
            for row in db.query(resource_group_llm_models.c.resource_group_id)
            .filter(resource_group_llm_models.c.llm_model_id == source.id)
            .all()
        ]
        if assigned_group_ids:
            LLMAccessService.assign_model_to_groups(
                db=db,
                model_id=new_model.id,
                group_ids=assigned_group_ids,
                tenant_id=tenant_id,
            )

        db.flush()
        db.refresh(new_model)

        audit.log(
            action="llm_model_copied",
            admin=admin,
            admin_type=admin_type,
            tenant_id=tenant_id,
            success=True,
            resource_type="llm_model",
            resource_id=new_model.id,
            details={
                "source_model_id": source.id,
                "source_name": source.name,
                "new_name": new_name,
                "group_ids": assigned_group_ids,
            },
            ip_address=client_ip(request),
            user_agent=request.headers.get("user-agent"),
            request_method=request.method,
            request_path=str(request.url.path),
            db=db,
        )

        # Invalidate the proxy's in-memory model cache — pub/sub for
        # fan-out, synchronous HTTP for this pod so the UI's
        # immediate follow-up (test connection, health check) sees
        # the new row instead of a cache miss or stale entry.
        block_on(invalidate_proxy_cache(request, "model", tenant_id, new_model.id, "create"))
        llm_models.drop_proxy_model_cache(new_model.id, tenant_id, logger)

        logger.info("LLM model copied", context={
            "source_model_id": source.id,
            "new_model_id": new_model.id,
            "new_name": new_name,
            "tenant_id": tenant_id,
            "admin_id": admin_id,
        })

        return LLModelDetailResponse(
            model=model_manager.to_response(new_model, include_groups=True)
        )

    @router.post(
        "/{model_id}/health-check",
        response_model=HealthCheckResponse,
        summary="Perform health check on LLM",
        description="""
        Perform a health check on an existing LLM.
        
        Tenant isolation: Model must belong to user's tenant
        """
    )
    def health_check_llm_server(
            model_id: str,
            request: Request,
            admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.LLM_MODELS)),
            db: Session = Depends(get_db),
            admin: AdminPrincipal = Depends(require_permission(Permission.AI_MODEL_HEALTH))
    ):
        """Perform health check on LLM server"""
        admin, tenant_id, admin_type = admin_and_tenant

        # Eager load admin attributes for exception handlers
        admin_id = admin.id

        try:
            model = db.query(LLModel).filter(
                LLModel.id == model_id,
                LLModel.tenant_id == tenant_id
            ).first()

            if not model:
                raise HTTPException(
                    status_code=404,
                    detail=f"LLM {model_id} not found"
                )

            logger.debug("Performing health check on LLM", context={
                "model_id": model_id,
                "tenant_id": tenant_id,
                "admin_id": admin_id
            })

            # Perform health check. When the model has an explicit
            # ``timeout`` field use it verbatim; otherwise fall back
            # to a mode-aware default (image=300s, video=900s,
            # audio=120s, chat/embedding=60s). The previous flat 30s
            # fallback aborted image and video probes mid-flight.
            result = block_on(model_manager.test_connection(
                model=model,
                timeout=(
                    int(model.timeout)
                    if model.timeout
                    else default_health_check_timeout_secs(model.mode)
                ),
                db=db
            ))

            # ``test_connection`` already classifies the result and
            # writes the canonical health status to the DB (including
            # the ``requires_tier`` case for restricted-tier models).
            # Nothing extra to do here.
            db.flush()

            logger.debug("Health check completed", context={
                "model_id": model_id,
                "status": result["status"],
                "required_tier": result.get("required_tier"),
            })

            return result

        except HTTPException:
            raise

        except Exception as e:
            logger.warning("Health check failed", context={
                "model_id": model_id,
                "tenant_id": tenant_id,
                "error": str(e)
            })

            raise HTTPException(
                status_code=500,
                detail="Health check failed"
            )

    @router.post(
        "/health-check/bulk",
        response_model=LLMModelBulkHealthCheckResponse,
        summary="Bulk health check for LLM models",
        description="""
        Perform concurrent health checks on multiple LLM models.

        **Uses the same test_connection logic as the single model endpoint.**

        Request Options:
        - model_ids: Specific models to check (null = check all enabled models)
        - enabled_only: Only check enabled models (default: true)
        - timeout_seconds: Override default timeout per model

        Tenant isolation:
        - Tenant admins: Check models in their tenant
        - System admins: Must specify tenant_id in request

        Permissions Required:
        - ai:model:test
        """
    )
    def bulk_health_check_models(
            check_request: BulkHealthCheckRequest,
            request: Request,
            db: Session = Depends(get_db),
            admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.LLM_MODELS)),
            admin: AdminPrincipal = Depends(require_permission(Permission.AI_MODEL_TEST))
    ):
        """
        Perform concurrent health checks on multiple LLM models.

        This endpoint uses model_manager.test_connection() - the SAME method
        used by the single model test-connection endpoint.
        """
        admin, tenant_id, admin_type = admin_and_tenant

        # Eager load admin attributes for exception handlers
        admin_id = admin.id

        try:
            # Build query for models to check
            query = db.query(LLModel).filter(LLModel.tenant_id == tenant_id)

            # Filter by enabled status
            if check_request.enabled_only:
                query = query.filter(LLModel.enabled == True)

            # Filter by specific model IDs if provided
            if check_request.model_ids:
                query = query.filter(LLModel.id.in_(check_request.model_ids))

            models = query.all()

            if not models:
                raise HTTPException(
                    status_code=404,
                    detail="No models found matching the criteria"
                )

            logger.debug(f"Starting bulk health check for {len(models)} models in tenant {tenant_id}")

            # Background sweep back-off (probe="catalog" only — an
            # operator's check always probes). A model whose last
            # ``ai_failure_threshold`` checks failed with a non-transient
            # (config / model) error is re-checked every
            # ``ai_interval_seconds * HEALTH_CHECK_BACKOFF_MULTIPLIER``
            # instead of every interval. Read-only lookup: a tenant with
            # no saved config uses the defaults (never creates a row).
            backed_off_models: list[LLModel] = []
            if check_request.probe == PROBE_CATALOG:
                cfg = db.query(HealthCheckConfig).filter(
                    HealthCheckConfig.tenant_id == tenant_id
                ).first()
                defaults = HealthCheckConfig.get_default_config()
                failure_threshold = (
                    cfg.ai_failure_threshold if cfg else defaults['ai_failure_threshold']
                )
                interval_seconds = (
                    cfg.ai_interval_seconds if cfg else defaults['ai_interval_seconds']
                )
                backoff_seconds = interval_seconds * HEALTH_CHECK_BACKOFF_MULTIPLIER
                to_probe = []
                for m in models:
                    if should_back_off_background_check(
                        m,
                        failure_threshold=failure_threshold,
                        backoff_interval_seconds=backoff_seconds,
                    ):
                        backed_off_models.append(m)
                    else:
                        to_probe.append(m)
                models = to_probe
                if backed_off_models:
                    logger.info(
                        "Background LLM health sweep backed off persistently "
                        "failing models",
                        context={
                            "tenant_id": tenant_id,
                            "backed_off": len(backed_off_models),
                            "backoff_seconds": backoff_seconds,
                            "failure_threshold": failure_threshold,
                        },
                    )

            # Bounded concurrency via the shared
            # ``BulkRunner``. The cap is derived from
            # ``BRUTOR_GATEWAY_DB_POOL_SIZE`` so an operator who scales the
            # proxy's pool sees the cap rise automatically — no
            # per-endpoint hardcoded magic number to keep in sync.
            from app.services.concurrency import BulkRunner

            async def check_single_model(model: LLModel) -> HealthCheckResponse:
                """Check health of a single model using
                ``model_manager.test_connection()`` — same code path as
                the single-model endpoint. Per-item exceptions are
                captured by ``BulkRunner`` rather than handled here,
                but we still convert structured failures into a
                ``status='unhealthy'`` response so the bulk caller
                gets a uniform shape across all 70+ probes.
                """
                try:
                    # Precedence: explicit request override → model's
                    # own timeout field → mode-aware default. Without
                    # the per-mode fallback a null model.timeout would
                    # forward as None and trip httpx's flat default,
                    # which is far too short for image / video probes.
                    effective_timeout = (
                        check_request.timeout_seconds
                        or (int(model.timeout) if model.timeout else None)
                        or default_health_check_timeout_secs(model.mode)
                    )
                    result = await model_manager.test_connection(
                        model=model,
                        db=db,
                        timeout=effective_timeout,
                        probe=check_request.probe,
                    )
                    return HealthCheckResponse(**result)
                except Exception as e:
                    logger.warning(f"Health check failed for model {model.id}: {e}")
                    return HealthCheckResponse(
                        model_id=model.id,
                        model_name=model.name,
                        status="unhealthy",
                        response_time_ms=None,
                        error_message=f"Health check error: {str(e)}",
                        timestamp=datetime.now(timezone.utc).isoformat(),
                    )

            run = block_on(BulkRunner(
                coroutine_factory=check_single_model,
                inputs=models,
                op_kind="llm_health_check",
                logger=logger,
            ).run())
            # ``BulkRunner.results`` is aligned to ``inputs``. Convert
            # to the legacy ``results`` list expected downstream;
            # because ``check_single_model`` already converts
            # exceptions into ``unhealthy`` responses, ``errors[i]``
            # should always be None — but we defensively coerce any
            # leftover error into a synthetic unhealthy row so the
            # caller never sees ``None`` in the response list.
            results: list[HealthCheckResponse] = []
            for model, r, err in zip(run.inputs, run.results, run.errors):
                if r is not None:
                    results.append(r)
                else:
                    logger.error(
                        f"Health check raised past the per-item handler for "
                        f"{model.id}: {err}"
                    )
                    results.append(
                        HealthCheckResponse(
                            model_id=model.id,
                            model_name=model.name,
                            status="unhealthy",
                            response_time_ms=None,
                            error_message=f"Bulk runner error: {err}",
                            timestamp=datetime.now(timezone.utc).isoformat(),
                        )
                    )

            # Backed-off models report their last recorded verdict —
            # never a fresh "healthy" — so the counts stay honest.
            for m in backed_off_models:
                results.append(
                    HealthCheckResponse(
                        model_id=m.id,
                        model_name=m.model_name,
                        status=m.health_status or ServerStatusType.UNHEALTHY.value,
                        response_time_ms=None,
                        error_message=m.health_check_error,
                        timestamp=datetime.now(timezone.utc).isoformat(),
                        probe_type=None,
                        backed_off=True,
                    )
                )

            # Commit all database updates (test_connection updates model health status)
            db.flush()

            # Calculate statistics
            healthy_count = sum(1 for r in results if r.status == 'healthy')
            unhealthy_count = sum(1 for r in results if r.status == 'unhealthy')
            timeout_count = sum(1 for r in results if r.status == 'timeout')

            timestamp = datetime.now(timezone.utc).isoformat()

            logger.info(
                f"Bulk health check completed for tenant {tenant_id}: "
                f"{healthy_count} healthy, {unhealthy_count} unhealthy, {timeout_count} timeout "
                f"out of {len(results)} total"
            )

            return LLMModelBulkHealthCheckResponse(
                results=list(results),
                total_checked=len(results),
                healthy_count=healthy_count,
                unhealthy_count=unhealthy_count,
                timeout_count=timeout_count,
                timestamp=timestamp
            )

        except HTTPException:
            raise
        except Exception as e:
            logger.warning(f"Bulk health check failed: {e}")
            raise HTTPException(
                status_code=500,
                detail=f"Bulk health check failed: {str(e)}"
            )

    # =========================================================================
    # Group Management Endpoints
    # =========================================================================

    @router.post(
        "/{model_id}/groups/assign",
        response_model=LLModelDetailResponse,
        summary="Assign model to groups",
        description="""
        Assign model to specific groups (replaces existing assignments).
        
        Include 'default' in group_ids to make it available to the Default group's members.
        Tenant isolation: Model must belong to user's tenant
        """
    )
    def assign_model_to_groups(
            model_id: str,
            assignment: ModelGroupAssignment,
            request: Request,
            admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.LLM_MODELS)),
            db: Session = Depends(get_db),
            admin: AdminPrincipal = Depends(require_permission(Permission.AI_MODEL_UPDATE)),
            audit: UnifiedAdminAuditLogger = Depends(get_audit_logger)
    ):
        """Assign model to groups"""
        admin, tenant_id, admin_type = admin_and_tenant
        admin_id = admin.id

        try:
            # Verify model exists
            model = db.query(LLModel).filter(
                LLModel.id == model_id,
                LLModel.tenant_id == tenant_id
            ).first()

            if not model:
                raise HTTPException(status_code=404, detail=f"LLM {model_id} not found")

            # Capture current bindings BEFORE the replace-style assign
            # so we can compute added/removed sets for the per-member
            # inbox notification. The service's `assign_model_to_groups`
            # is idempotent — it deletes everything and re-adds — so a
            # before/after diff is the only way to know what actually
            # changed for the user.
            prev_group_ids = {
                row.resource_group_id
                for row in db.query(resource_group_llm_models)
                .filter(resource_group_llm_models.c.llm_model_id == model_id)
                .all()
            }

            # Assign groups
            LLMAccessService.assign_model_to_groups(
                db=db,
                model_id=model_id,
                group_ids=assignment.group_ids,
                tenant_id=tenant_id
            )

            new_group_ids = {
                row.resource_group_id
                for row in db.query(resource_group_llm_models)
                .filter(resource_group_llm_models.c.llm_model_id == model_id)
                .all()
            }
            added_group_ids = new_group_ids - prev_group_ids
            removed_group_ids = prev_group_ids - new_group_ids
            if added_group_ids:
                notify_group_members_about_resource_change(
                    db=db,
                    tenant_id=tenant_id,
                    group_ids=added_group_ids,
                    resource_kind="model",
                    resource_id=model.id,
                    resource_name=model.name,
                    action="added",
                    actor_username=admin.username,
                    logger=logger,
                )
            if removed_group_ids:
                notify_group_members_about_resource_change(
                    db=db,
                    tenant_id=tenant_id,
                    group_ids=removed_group_ids,
                    resource_kind="model",
                    resource_id=model.id,
                    resource_name=model.name,
                    action="removed",
                    actor_username=admin.username,
                    logger=logger,
                )

            logger.info("Model assigned to groups", context={
                "model_id": model_id,
                "tenant_id": tenant_id,
                "admin_id": admin_id,
                "group_ids": assignment.group_ids
            })

            # Audit
            audit.log(
                action="llm_group_assign",
                admin=admin,
                admin_type=admin_type,
                tenant_id=tenant_id,
                success=True,
                resource_type=TenantResourceTypes.LLM_MODELS.value,
                resource_id=model_id,
                details={"group_ids": assignment.group_ids},
                ip_address=client_ip(request),
                user_agent=request.headers.get('user-agent'),
                request_method=request.method,
                request_path=str(request.url.path),
                db=db
            )

            # Invalidate proxy cache
            block_on(invalidate_proxy_cache(request, "assign", tenant_id, model_id, "assign"))

            db.refresh(model)
            return LLModelDetailResponse(
                model=model_manager.to_response(model, include_groups=True)
            )

        except HTTPException:
            raise
        except Exception as e:
            logger.error("Failed to assign groups", context={
                "model_id": model_id,
                "error": str(e)
            }, exc_info=True)
            raise HTTPException(status_code=500, detail="Failed to assign groups")

    @router.post(
        "/{model_id}/groups/remove",
        response_model=LLModelDetailResponse,
        summary="Remove model from groups",
        description="""
        Remove model from specific groups (keeps other assignments).
        
        Tenant isolation: Model must belong to user's tenant
        """
    )
    def remove_model_from_groups(
            model_id: str,
            unassignment: ModelGroupUnassignment,
            request: Request,
            admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.LLM_MODELS)),
            db: Session = Depends(get_db),
            admin: AdminPrincipal = Depends(require_permission(Permission.AI_MODEL_UPDATE)),
            audit: UnifiedAdminAuditLogger = Depends(get_audit_logger)
    ):
        """Remove model from groups"""
        admin, tenant_id, admin_type = admin_and_tenant
        admin_id = admin.id

        try:
            # Verify model exists
            model = db.query(LLModel).filter(
                LLModel.id == model_id,
                LLModel.tenant_id == tenant_id
            ).first()

            if not model:
                raise HTTPException(status_code=404, detail=f"LLM {model_id} not found")

            # Capture which of the requested groups currently hold
            # the model — only those constitute a real "removal" from
            # a member's perspective. Asking to remove a binding that
            # didn't exist shouldn't notify anyone.
            existing_group_ids = {
                row.resource_group_id
                for row in db.query(resource_group_llm_models)
                .filter(
                    resource_group_llm_models.c.llm_model_id == model_id,
                    resource_group_llm_models.c.resource_group_id.in_(
                        unassignment.group_ids
                    ),
                )
                .all()
            }

            # Remove from groups
            LLMAccessService.remove_model_from_groups(
                db=db,
                model_id=model_id,
                group_ids=unassignment.group_ids,
                tenant_id=tenant_id
            )

            if existing_group_ids:
                notify_group_members_about_resource_change(
                    db=db,
                    tenant_id=tenant_id,
                    group_ids=existing_group_ids,
                    resource_kind="model",
                    resource_id=model.id,
                    resource_name=model.name,
                    action="removed",
                    actor_username=admin.username,
                    logger=logger,
                )

            logger.info("Model removed from groups", context={
                "model_id": model_id,
                "tenant_id": tenant_id,
                "admin_id": admin_id,
                "group_ids": unassignment.group_ids
            })

            # Audit
            audit.log(
                action="llm_group_remove",
                admin=admin,
                admin_type=admin_type,
                tenant_id=tenant_id,
                success=True,
                resource_type=TenantResourceTypes.LLM_MODELS.value,
                resource_id=model_id,
                details={"group_ids": unassignment.group_ids},
                ip_address=client_ip(request),
                user_agent=request.headers.get('user-agent'),
                request_method=request.method,
                request_path=str(request.url.path),
                db=db
            )

            # Invalidate proxy cache
            block_on(invalidate_proxy_cache(request, "assign", tenant_id, model_id, "assign"))

            db.refresh(model)
            return LLModelDetailResponse(
                model=model_manager.to_response(model, include_groups=True)
            )

        except HTTPException:
            raise
        except Exception as e:
            logger.error("Failed to remove from groups", context={
                "model_id": model_id,
                "error": str(e)
            }, exc_info=True)
            raise HTTPException(status_code=500, detail="Failed to remove from groups")

    @router.post(
        "/user-access",
        response_model=UserAccessibleModelsResponse,
        summary="Get user accessible models",
        description="""
        Get models accessible to a specific user based on group membership.
        
        Useful for:
        - Determining what models a user can use
        - Building user-specific model selection UIs
        - Audit logs
        """
    )
    def get_user_accessible_models(
            access_request: UserAccessibleModelsRequest,
            request: Request,
            db: Session = Depends(get_db),
            admin_and_type: tuple = Depends(get_current_admin),
            admin: AdminPrincipal = Depends(require_permission(Permission.AI_MODEL_READ))
    ):
        """Get models accessible to user"""
        admin, admin_type = admin_and_type
        admin_id = admin.id
        tenant_id = acting_tenant_id(request, admin)

        try:
            # The request model documents "if not provided, uses authenticated
            # user"; the response model's user_id is a required str.
            user_id = access_request.user_id or admin_id

            # Get user's groups
            user_group_ids = LLMAccessService.get_user_group_ids(
                db=db,
                user_id=user_id,
                tenant_id=tenant_id
            )

            # Get accessible models
            models = LLMAccessService.get_accessible_models(
                db=db,
                tenant_id=tenant_id,
                user_group_ids=user_group_ids,
                enabled_only=access_request.enabled_only
            )

            logger.debug("Retrieved user accessible models", context={
                "admin_id": admin_id,
                "user_id": user_id,
                "tenant_id": tenant_id,
                "model_count": len(models)
            })

            # Convert to response
            model_responses = [
                model_manager.to_response(model, include_groups=False)
                for model in models
            ]

            return UserAccessibleModelsResponse(
                user_id=user_id,
                user_groups=user_group_ids,
                models=model_responses,
                total=len(model_responses)
            )

        except Exception as e:
            logger.error("Failed to get user accessible models", context={
                "admin_id": admin_id,
                "error": str(e)
            }, exc_info=True)
            raise HTTPException(status_code=500, detail="Failed to get accessible models")

    @router.get(
        "/by-group",
        summary="Get models by group",
        description="""
        Get models organized by resource group.
        
        Returns dictionary with:
        - '<group_id>': Models assigned to that group
        - 'default': Models in the Default group (available to its members)
        """
    )
    def get_models_by_group(
            request: Request,
            enabled_only: bool = Query(True, description="Only enabled models"),
            db: Session = Depends(get_db),
            admin_and_type: tuple = Depends(get_current_admin),
            admin: AdminPrincipal = Depends(require_permission(Permission.AI_MODEL_READ))
    ):
        """Get models organized by group"""
        admin, admin_type = admin_and_type
        admin_id = admin.id
        tenant_id = acting_tenant_id(request, admin)

        try:
            models_by_group = LLMAccessService.get_models_by_group(
                db=db,
                tenant_id=tenant_id,
                enabled_only=enabled_only
            )

            logger.debug("Retrieved models by group", context={
                "admin_id": admin_id,
                "tenant_id": tenant_id,
                "group_count": len(models_by_group)
            })

            # Convert to response format
            result = {}
            for group_id, models in models_by_group.items():
                model_responses = [
                    model_manager.to_response(model, include_groups=False)
                    for model in models
                ]

                result[group_id] = {
                    "group_id": group_id,
                    "group_name": None,  # Populated by frontend from group metadata
                    "models": model_responses,
                    "total": len(model_responses)
                }

            return result

        except Exception as e:
            logger.error("Failed to get models by group", context={
                "admin_id": admin_id,
                "error": str(e)
            }, exc_info=True)
            raise HTTPException(status_code=500, detail="Failed to get models by group")

    @router.post(
        "/search",
        response_model=LLModelSearchResponse,
        summary="Search ALL LLM Models (Admin)",
        description="""
        **ADMIN ONLY** - Search ALL LLM models in tenant with advanced filtering.

        No access control filtering - returns all models matching criteria
        regardless of group assignments.

        **Search Capabilities:**
        - Text search: name, description, model_name (partial, case-insensitive)
        - Provider filtering: single or multiple providers
        - Capability filters: streaming, function calling, vision
        - Cost range filters: min/max for input/output tokens
        - Tag search: models carrying any of the tags (whole tag, any case)
        - Status filters: enabled, healthy
        - Sorting: by name, cost, latency, requests, date
        - Pagination: offset/limit

        **Examples:**

        Find cheap streaming models:
        ```json
        {
            "supports_streaming": true,
            "max_cost_per_input_token": 1.0,
            "sort_by": "cost_per_input_token"
        }
        ```

        Find vision models from OpenAI or Anthropic:
        ```json
        {
            "providers": ["openai", "anthropic"],
            "supports_vision": true,
            "enabled_only": true
        }
        ```

        Find models by name:
        ```json
        {
            "name": "gpt-5",
            "sort_by": "created_at",
            "sort_order": "desc"
        }
        ```

        **Response:**
        - List of ALL matching models (no access control filtering)
        - Total count (ignoring pagination)
        - Pagination metadata
        - Applied filters summary
        """
    )
    def search_llm_models_admin(
            request: Request,
            search_request: LLModelSearchRequest,
            db: Session = Depends(get_db),
            admin_and_type: tuple = Depends(get_current_admin),
            admin: AdminPrincipal = Depends(require_permission(Permission.AI_MODEL_READ))
    ):
        """
        Search ALL LLM models with advanced filtering - ADMIN ONLY

        Args:
            search_request: Search filters and pagination
            db: Database session
            tenant_id: Current tenant ID
            # admin_user: Admin user (from auth dependency)

        Returns:
            LLModelSearchResponse with ALL matching models

        Raises:
            HTTPException 400: Invalid search parameters
            HTTPException 403: Not authorized (not admin)
            HTTPException 500: Database error
        """
        admin, admin_type = admin_and_type
        admin_id = admin.id
        tenant_id = acting_tenant_id(request, admin)

        try:
            # Initialize service
            model_search_service = LLModelSearchService()

            # Perform search (NO user_id - searches all models)
            result = block_on(model_search_service.search_models(
                db=db,
                tenant_id=tenant_id,
                search_request=search_request
            ))

            return result

        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        except Exception as e:
            raise HTTPException(
                status_code=500,
                detail=f"Failed to search models: {str(e)}"
            )

    @router.post(
        "/search/with-summary",
        response_model=LLModelSearchWithSummaryResponse,
        summary="Search ALL Models with Summary Statistics (Admin)",
        description="""
        **ADMIN ONLY** - Extended search that includes summary statistics.

        Returns statistics for ALL models matching criteria:
        - Provider distribution (count per provider)
        - Capability counts (streaming, function calling, vision)
        - Cost statistics (min, max, avg)
        - Status counts (enabled, disabled, healthy, unhealthy)

        **Note:** This endpoint is slightly slower than /search because it 
        calculates additional statistics.
        """
    )
    def search_llm_models_with_summary_admin(
            request: Request,
            search_request: LLModelSearchRequest,
            db: Session = Depends(get_db),
            admin_and_type: tuple = Depends(get_current_admin),
            admin: AdminPrincipal = Depends(require_permission(Permission.AI_MODEL_READ))
    ):
        """
        Search ALL LLM models with summary statistics - ADMIN ONLY

        Returns both search results and aggregate statistics
        useful for admin dashboards.
        """
        admin, admin_type = admin_and_type
        admin_id = admin.id
        tenant_id = acting_tenant_id(request, admin)

        try:
            # Initialize service
            model_search_service = LLModelSearchService()

            # Get search results
            search_results = block_on(model_search_service.search_models(
                db=db,
                tenant_id=tenant_id,
                search_request=search_request
            ))

            # Get summary statistics
            summary = block_on(model_search_service.get_search_summary(
                db=db,
                tenant_id=tenant_id,
                search_request=search_request
            ))

            return LLModelSearchWithSummaryResponse(
                search_results=search_results,
                summary=summary
            )

        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        except Exception as e:
            raise HTTPException(
                status_code=500,
                detail=f"Failed to search models with summary: {str(e)}"
            )

    @router.get(
        "/search/quick",
        response_model=LLModelSearchResponse,
        summary="Quick Model Search - Query Params (Admin)",
        description="""
        **ADMIN ONLY** - Simplified search using query parameters instead of POST body.
        Good for simple searches and direct browser access.

        **Example:**
        ```
        GET /api/admin/llm/models/search/quick?name=gpt&provider=openai&streaming=true&limit=10
        ```
        """
    )
    def quick_search_llm_models_admin(
            request: Request,
            name: Optional[str] = Query(None, description="Search by name"),
            provider: Optional[str] = Query(None, description="Filter by provider"),
            streaming: Optional[bool] = Query(None, description="Streaming support"),
            vision: Optional[bool] = Query(None, description="Vision support"),
            functions: Optional[bool] = Query(None, description="Function calling support"),
            max_cost: Optional[float] = Query(None, description="Max cost per 1M input tokens", allow_inf_nan=False),
            enabled_only: bool = Query(True, description="Only enabled models"),
            offset: int = Query(0, ge=0, description="Pagination offset"),
            limit: int = Query(50, ge=1, le=500, description="Results per page"),
            sort_by: str = Query("name", description="Sort field"),
            sort_order: str = Query("asc", description="Sort order"),
            db: Session = Depends(get_db),
            admin_and_type: tuple = Depends(get_current_admin),
            admin: AdminPrincipal = Depends(require_permission(Permission.AI_MODEL_READ))
    ):
        """
        Quick search using query parameters - ADMIN ONLY

        Simpler alternative to POST /search for basic admin queries.
        """
        admin, admin_type = admin_and_type
        admin_id = admin.id
        tenant_id = acting_tenant_id(request, admin)

        try:
            # Initialize service
            model_search_service = LLModelSearchService()

            # Build search request from query params
            search_request = LLModelSearchRequest(
                name=name,
                provider=provider,
                supports_streaming=streaming,
                supports_vision=vision,
                supports_function_calling=functions,
                max_cost_per_input_token=max_cost,
                enabled_only=enabled_only,
                offset=offset,
                limit=limit,
                sort_by=sort_by,
                sort_order=sort_order
            )

            result = block_on(model_search_service.search_models(
                db=db,
                tenant_id=tenant_id,
                search_request=search_request
            ))

            return result

        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        except Exception as e:
            raise HTTPException(
                status_code=500,
                detail=f"Failed to search models: {str(e)}"
            )

    @router.get(
        "/search/suggestions",
        response_model=dict,
        summary="Get Search Suggestions (Admin)",
        description="""
        **ADMIN ONLY** - Get autocomplete suggestions for search fields.

        Useful for building admin UIs with autocomplete.

        **Example:**
        ```
        GET /api/admin/llm/models/search/suggestions?field=provider
        ```

        Returns unique values for the specified field from ALL models.
        """
    )
    def get_search_suggestions_admin(
            request: Request,
            field: str = Query(..., description="Field to get suggestions for"),
            prefix: Optional[str] = Query(None, description="Filter by prefix"),
            limit: int = Query(20, ge=1, le=100),
            db: Session = Depends(get_db),
            admin_and_type: tuple = Depends(get_current_admin),
            admin: AdminPrincipal = Depends(require_permission(Permission.AI_MODEL_READ))
    ):
        """
        Get autocomplete suggestions for search fields - ADMIN ONLY

        Supported fields:
        - provider: List of providers
        - model_name: List of model names
        - name: List of display names
        - tags: the distinct tags of the tenant's models (prefix: case-insensitive)
        """
        admin, admin_type = admin_and_type
        admin_id = admin.id
        tenant_id = acting_tenant_id(request, admin)

        try:
            # Initialize service
            model_search_service = LLModelSearchService()

            suggestions = block_on(model_search_service.get_search_suggestions(
                db=db,
                tenant_id=tenant_id,
                field=field,
                prefix=prefix,
                limit=limit
            ))

            return {
                "field": field,
                "suggestions": suggestions,
                "total": len(suggestions)
            }

        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        except Exception as e:
            raise HTTPException(
                status_code=500,
                detail=f"Failed to get suggestions: {str(e)}"
            )

    # Static paths must beat parameterized ones: /by-group, /user-access,
    # and /search are declared below /{model_id}, and FastAPI would match
    # them as model ids. Stable sort, as in agent_skills.
    router.routes.sort(key=lambda r: "{" in getattr(r, "path", ""))

    return router