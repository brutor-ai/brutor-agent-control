# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Guardrails Admin Endpoints
Multi-Tenant with RBAC and Audit Logging

Per-tenant guardrail configuration controlling content filtering across
all three proxy surfaces (LLM, MCP, Agent Skills).

A tenant has any number of configurations, each assignable to resource
groups. The writes of `/configs` are `app/services/guardrails/configs.py`,
shared with configuration as code (`/v1/admin/config`).
"""

from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, HTTPException, Depends, Request, Query
from sqlalchemy.orm import Session
from ulid import ULID

from app.core.refusal import Refusal
from app.core.sync_bridge import block_on
from app.constants.tenant import TenantResourceTypes
from app.database import get_db
from app.database.models.guardrail_config import (
    GuardrailConfig,
    AUDIT_RECOMMENDED_STRICT_INPUT_SURFACES,
    AUDIT_RECOMMENDED_TOXIC_CONTENT_SURFACES,
    AUDIT_RECOMMENDED_WIDE_SURFACES,
)
from app.database.models.guardrail_break_glass import (
    DEFAULT_BREAK_GLASS_MINUTES,
    MAX_BREAK_GLASS_HOURS,
    GuardrailBreakGlass,
)
from app.database.models.resource_group import ResourceGroup
from app.core.admin_user.admin_principal import AdminPrincipal
from app.core.admin_user.permissions import Permission
from app.core.admin_user.dependencies import (
    require_permission,
    get_audit_logger,
    require_tenant_resource_access,
)
from app.core.admin_user.services.audit_logger import UnifiedAdminAuditLogger
from app.api.v1.models.admin.guardrail import (
    BreakGlassActivateRequest,
    GuardrailConfigUpdate,
    GuardrailConfigCreateRequest,
    refuse_surfaces_not_kept,
    GuardrailGroupAssociationRequest,
    GuardrailTestRequest,
    GuardrailConfigDetailResponse,
    GuardrailConfigListResponse,
    GuardrailSurfaceToggles,
    GuardrailTestNote,
    GuardrailTestResponse,
    GuardrailTestViolation,
    GuardrailProviderListResponse,
    GuardrailProviderInfo,
    GuardrailProviderTestRequest,
    GuardrailProviderTestResponse,
)
from app.services.guardrails import core_test
from app.services.guardrails.provider_selectors import unknown_providers
from app.services.cache_invalidation import invalidate_proxy_cache
from app.services import policy_revisions
from app.core.refusal import Refusal
from app.services.keyring.context import Row, json_pointer
from app.services.oauth.encryption_service import EncryptionService
from app.services.guardrails import configs, provider_secrets
from app.core.logging_system import BrutorLogger
from app.database.models.mcp_server import MCPServer
from app.middleware.trusted_proxies import client_ip
from app.services.tenant_references import require_in_tenant


def _cannot_decrypt(value: str, key: str = "") -> str:
    raise ValueError("no encryption service")


_stored_secret_unreadable = configs.stored_secret_unreadable


def create_guardrails_router(
        logger: BrutorLogger,
        encryption_service: "EncryptionService" = None,
) -> APIRouter:
    """
    Factory function to create Guardrails admin router with full tenant isolation

    Args:
        logger: Logger instance
        encryption_service: Used to encrypt external-provider ``api_key`` at
            rest (same service that encrypts LLM model api_key). The Rust
            proxy decrypts on load via the matching EncryptionService.

    Returns:
        Configured APIRouter with all guardrails admin endpoints
    """

    router = APIRouter(prefix="/admin/guardrails", tags=["Guardrails Admin"])

    def _store_ready_providers(new_providers, old_providers, config):
        configs.store_ready_providers(new_providers, old_providers, config, encryption_service)

    _validate_provider_completeness = configs.validate_provider_completeness
    _providers_row = configs.providers_row

    # =========================================================================
    # Get Configuration
    # =========================================================================

    @router.get(
        "/config",
        response_model=GuardrailConfigDetailResponse,
        summary="Get guardrail configuration",
        description="""
        Get the guardrail configuration for the current tenant.
        
        Returns the full configuration including surface toggles, built-in
        check settings, external provider configurations, and performance
        settings.
        
        If no configuration has been saved yet, returns sensible defaults
        (guardrails disabled — opt-in model).
        
        Tenant isolation: Always scoped to the authenticated admin's tenant.
        """
    )
    def get_guardrail_config(
            request: Request,
            admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.GUARDRAILS)),
            db: Session = Depends(get_db),
            admin: AdminPrincipal = Depends(require_permission(Permission.GUARDRAIL_READ))
    ):
        """Get tenant guardrail configuration"""
        admin, tenant_id, admin_type = admin_and_tenant

        # Eager load admin attributes for exception handlers
        admin_id = admin.id

        try:
            config = db.query(GuardrailConfig).filter(
                GuardrailConfig.tenant_id == tenant_id
            ).first()

            if not config:
                config = GuardrailConfig.default_config(tenant_id)

            logger.debug("Guardrail config retrieved", context={
                "tenant_id": tenant_id,
                "admin_id": admin_id,
                "enabled": config.enabled,
            })

            return GuardrailConfigDetailResponse(
                config=_config_to_response(config)
            )

        except HTTPException:
            raise

        except Exception as e:
            logger.error("Failed to get guardrail config", context={
                "tenant_id": tenant_id,
                "admin_id": admin_id,
                "error": str(e)
            }, exc_info=True)

            raise HTTPException(
                status_code=500,
                detail="Failed to get guardrail configuration"
            )

    # =========================================================================
    # Update Configuration
    # =========================================================================

    @router.patch(
        "/config",
        response_model=GuardrailConfigDetailResponse,
        summary="Update guardrail configuration",
        description="""
        Create or update the guardrail configuration for the current tenant.
        
        This is an upsert operation: if no configuration exists yet, one is
        created; otherwise the existing configuration is updated.
        
        Changes take effect within 60 seconds (config cache TTL), or
        immediately if you call GET /config after updating.
        
        Use the POST /test endpoint to verify behaviour before enabling.
        
        Tenant isolation: Always scoped to the authenticated admin's tenant.
        
        Surface toggles (per-mode):
        - chat_input / chat_output: chat completions / responses / messages
        - embeddings_input: documents before embedding
        - image_gen_input / image_gen_output: image generation
        - audio_tts_input / audio_tts_output: voice synthesis
        - audio_stt_input / audio_stt_output: transcription
        - video_gen_input / video_gen_output: video generation
        - batch_input / batch_output: async batch jobs
        - moderation_input: moderation calls (jailbreak / injection / toxic auto-bypassed)
        - mcp_input / mcp_output: MCP tool calls and results
        - skill_input / skill_output: skill execution
        - a2a_inbound / a2a_outbound: A2A v1 message bodies
        """
    )
    def update_guardrail_config(
            update_data: GuardrailConfigUpdate,
            request: Request,
            admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.GUARDRAILS)),
            db: Session = Depends(get_db),
            admin: AdminPrincipal = Depends(require_permission(Permission.GUARDRAIL_UPDATE)),
            audit: UnifiedAdminAuditLogger = Depends(get_audit_logger)
    ):
        """Create or update tenant guardrail configuration"""
        admin, tenant_id, admin_type = admin_and_tenant

        # Eager load admin attributes for exception handlers
        admin_id = admin.id

        # Provider-completeness gate. External providers
        # must carry an api_key when their selector is chosen.
        _validate_provider_completeness(update_data.builtin, update_data.providers)

        try:
            config = db.query(GuardrailConfig).filter(
                GuardrailConfig.tenant_id == tenant_id
            ).first()

            is_new = config is None
            refuse_surfaces_not_kept(update_data.builtin, None if is_new else config)
            if not is_new:
                _expect_revision(config, update_data.revision)
            if is_new:
                # Creating the tenant's configuration: every surface is
                # named, as on `POST /configs`.
                if update_data.surfaces is None:
                    missing = list(GuardrailSurfaceToggles.model_fields)
                    raise Refusal(
                        422,
                        "guardrail_surfaces_incomplete",
                        "This creates the tenant's guardrail configuration: the surfaces map must name "
                        "every surface, each true or false.",
                        missing=missing,
                        unknown=[],
                    )
                config = GuardrailConfig(
                    id=str(ULID()),
                    tenant_id=tenant_id,
                )
                db.add(config)

            # Track changes for audit
            changes = {}
            old_enabled = config.enabled

            # ── Identity fields ────────────────────────────────────────
            if update_data.name is not None:
                _set_if_changed(config, "name", update_data.name, changes)
            if update_data.description is not None:
                _set_if_changed(config, "description", update_data.description, changes)
            if update_data.is_default is not None:
                # If setting as default, clear other defaults for this tenant
                if update_data.is_default and not config.is_default:
                    _clear_other_defaults(db, tenant_id, config.id)
                _set_if_changed(config, "is_default", update_data.is_default, changes)
            if update_data.priority is not None:
                _set_if_changed(config, "priority", update_data.priority, changes)

            # Per-call scope filters. PATCH semantics:
            # explicit `null` clears the scope; absent field is
            # left untouched. We use model_dump(exclude_unset=True)
            # to detect deliberate presence-of-key vs absence.
            update_payload_dict = update_data.model_dump(exclude_unset=True)
            if "scope_mcp_server_id" in update_payload_dict:
                require_in_tenant(db, MCPServer, [update_data.scope_mcp_server_id], tenant_id, "MCP server")
                _set_if_changed(
                    config, "scope_mcp_server_id",
                    update_data.scope_mcp_server_id, changes,
                )
            if "scope_tool_name" in update_payload_dict:
                new_tool = (
                    update_data.scope_tool_name.strip()
                    if update_data.scope_tool_name else None
                )
                _set_if_changed(
                    config, "scope_tool_name", new_tool, changes,
                )

            # ── Group associations ─────────────────────────────────────
            if update_data.group_ids is not None:
                old_ids = set(config.group_ids)
                new_ids = set(update_data.group_ids)
                if old_ids != new_ids:
                    groups = db.query(ResourceGroup).filter(
                        ResourceGroup.id.in_(update_data.group_ids),
                        ResourceGroup.tenant_id == tenant_id,
                    ).all()
                    config.groups = groups
                    changes["group_ids"] = {
                        "old": list(old_ids), "new": update_data.group_ids
                    }

            # ── Master toggle ──────────────────────────────────────────
            config.enabled = update_data.enabled
            if old_enabled != update_data.enabled:
                changes["enabled"] = {"old": old_enabled, "new": update_data.enabled}

            # ── Streaming output posture ───────────────────────────────
            # None = field omitted; leave the existing value (legacy
            # clients that don't send it don't clobber the operator's
            # choice).
            if update_data.streaming_output_mode:
                _set_if_changed(
                    config,
                    "streaming_output_mode",
                    update_data.streaming_output_mode,
                    changes,
                )

            # ── Surface toggles ────────────────────────────────────────
            # Per-mode LLM + MCP/skill/A2A. Every column tracks
            # one row in the admin UI's Surfaces table; missing any here
            # silently drops the operator's edit on save.
            if update_data.surfaces:
                s = update_data.surfaces
                _set_if_changed(config, "chat_input_enabled", s.chat_input, changes)
                _set_if_changed(config, "chat_output_enabled", s.chat_output, changes)
                _set_if_changed(config, "embeddings_input_enabled", s.embeddings_input, changes)
                _set_if_changed(config, "image_gen_input_enabled", s.image_gen_input, changes)
                _set_if_changed(config, "image_gen_output_enabled", s.image_gen_output, changes)
                _set_if_changed(config, "audio_tts_input_enabled", s.audio_tts_input, changes)
                _set_if_changed(config, "audio_tts_output_enabled", s.audio_tts_output, changes)
                _set_if_changed(config, "audio_stt_input_enabled", s.audio_stt_input, changes)
                _set_if_changed(config, "audio_stt_output_enabled", s.audio_stt_output, changes)
                _set_if_changed(config, "video_gen_input_enabled", s.video_gen_input, changes)
                _set_if_changed(config, "video_gen_output_enabled", s.video_gen_output, changes)
                _set_if_changed(config, "batch_input_enabled", s.batch_input, changes)
                _set_if_changed(config, "batch_output_enabled", s.batch_output, changes)
                _set_if_changed(config, "moderation_input_enabled", s.moderation_input, changes)
                _set_if_changed(config, "mcp_input_enabled", s.mcp_input, changes)
                _set_if_changed(config, "mcp_output_enabled", s.mcp_output, changes)
                _set_if_changed(config, "skill_input_enabled", s.skill_input, changes)
                _set_if_changed(config, "skill_output_enabled", s.skill_output, changes)
                _set_if_changed(config, "a2a_inbound_enabled", s.a2a_inbound, changes)
                _set_if_changed(config, "a2a_outbound_enabled", s.a2a_outbound, changes)

            # ── Built-in checks ────────────────────────────────────────
            if update_data.builtin:
                b = update_data.builtin
                _set_if_changed(config, "pii_detection_enabled", b.pii_enabled, changes)
                _set_if_changed(config, "pii_action", b.pii_action, changes)
                _set_if_changed(config, "pii_provider", b.pii_provider, changes)
                _set_if_changed(config, "pii_categories", b.pii_categories, changes)
                # Only write threshold when the caller explicitly
                # set it (model_fields_set), so legacy clients that omit
                # the field don't clobber an existing value.
                if "pii_threshold" in getattr(b, "model_fields_set", set()):
                    _set_if_changed(config, "pii_threshold", b.pii_threshold, changes)
                _set_if_changed(config, "prompt_injection_enabled", b.prompt_injection_enabled, changes)
                _set_if_changed(config, "prompt_injection_action", b.prompt_injection_action, changes)
                _set_if_changed(config, "prompt_injection_sensitivity", b.prompt_injection_sensitivity, changes)
                _set_if_changed(config, "prompt_injection_provider", b.prompt_injection_provider, changes)
                _set_if_changed(config, "jailbreak_detection_enabled", b.jailbreak_enabled, changes)
                _set_if_changed(config, "jailbreak_action", b.jailbreak_action, changes)
                _set_if_changed(config, "jailbreak_provider", b.jailbreak_provider, changes)
                _set_if_changed(config, "toxic_content_enabled", b.toxic_content_enabled, changes)
                _set_if_changed(config, "toxic_content_action", b.toxic_content_action, changes)
                _set_if_changed(config, "toxic_content_threshold", b.toxic_content_threshold, changes)
                _set_if_changed(config, "toxic_content_provider", b.toxic_content_provider, changes)
                _set_if_changed(config, "toxic_content_category_thresholds", b.toxic_content_category_thresholds, changes)
                _set_if_changed(config, "banned_words", b.banned_words, changes)
                _set_if_changed(config, "banned_patterns", b.banned_patterns, changes)
                _set_if_changed(config, "banned_words_match_mode", b.banned_words_match_mode, changes)
                # Per-check surfaces. Null means
                # "leave the row unchanged" so PATCH semantics still
                # work the same way the rest of this block uses
                # _set_if_changed (null skips, value writes).
                if b.pii_surfaces is not None:
                    _set_if_changed(config, "pii_surfaces", b.pii_surfaces, changes)
                if b.prompt_injection_surfaces is not None:
                    _set_if_changed(config, "prompt_injection_surfaces", b.prompt_injection_surfaces, changes)
                if b.jailbreak_surfaces is not None:
                    _set_if_changed(config, "jailbreak_surfaces", b.jailbreak_surfaces, changes)
                if b.toxic_content_surfaces is not None:
                    _set_if_changed(config, "toxic_content_surfaces", b.toxic_content_surfaces, changes)
                if b.banned_words_surfaces is not None:
                    _set_if_changed(config, "banned_words_surfaces", b.banned_words_surfaces, changes)
                if b.banned_patterns_surfaces is not None:
                    _set_if_changed(config, "banned_patterns_surfaces", b.banned_patterns_surfaces, changes)
                # Secrets detection.
                _set_if_changed(config, "secrets_detection_enabled", b.secrets_enabled, changes)
                _set_if_changed(config, "secrets_action", b.secrets_action, changes)
                if b.secrets_categories is not None:
                    _set_if_changed(config, "secrets_categories", b.secrets_categories, changes)
                if b.secrets_surfaces is not None:
                    _set_if_changed(config, "secrets_surfaces", b.secrets_surfaces, changes)
                _set_if_changed(config, "secrets_threshold", b.secrets_threshold, changes)
                # Per-surface overrides. Distinguish absent
                # (legacy client / partial PATCH) from explicit-null
                # (operator removed the last card) via
                # model_fields_set so we never clobber an existing
                # column when the caller didn't intend to touch it.
                _set_per_surface_if_present(b, config, changes)

            # ── External providers ─────────────────────────────────────
            if update_data.providers is not None:
                new_providers = [p.model_dump() for p in update_data.providers]
                old_providers = config.providers
                _store_ready_providers(new_providers, old_providers, config)
                config.providers = new_providers
                if old_providers != new_providers:
                    changes["providers"] = {
                        "old_count": len(old_providers or []),
                        "new_count": len(new_providers),
                    }

            # ── Performance settings ───────────────────────────────────
            _set_if_changed(config, "max_check_timeout_ms", update_data.max_check_timeout_ms, changes)
            _set_if_changed(config, "fail_open", update_data.fail_open, changes)
            _set_if_changed(config, "fail_open_overrides", update_data.fail_open_overrides, changes)
            _set_if_changed(config, "log_all_checks", update_data.log_all_checks, changes)

            # A save is one change, whatever it changed (the bindings alone too).
            if not is_new:
                policy_revisions.touch(config)
            _flush_revision(db, config)

            logger.info("Guardrail config updated", context={
                "tenant_id": tenant_id,
                "admin_id": admin_id,
                "is_new": is_new,
                "enabled": config.enabled,
                "changes": list(changes.keys()),
            })

            # Audit
            audit.log(
                action="guardrail_config_create" if is_new else "guardrail_config_update",
                admin=admin,
                admin_type=admin_type,
                tenant_id=tenant_id,
                success=True,
                resource_type=TenantResourceTypes.GUARDRAILS.value,
                resource_id=config.id,
                details={
                    "enabled": config.enabled,
                    "is_new": is_new,
                    "changes": changes,
                },
                ip_address=client_ip(request),
                user_agent=request.headers.get("user-agent"),
                request_method=request.method,
                request_path=str(request.url.path),
                db=db
            )

            block_on(invalidate_proxy_cache(request, "guardrail", tenant_id, config.id))

            return GuardrailConfigDetailResponse(
                config=_config_to_response(config)
            )

        except HTTPException:
            raise

        except Exception as e:
            logger.error("Failed to update guardrail config", context={
                "tenant_id": tenant_id,
                "admin_id": admin_id,
                "error": str(e)
            }, exc_info=True)

            raise HTTPException(
                status_code=500,
                detail="Failed to update guardrail configuration"
            )

    # =========================================================================
    # List All Configurations
    # =========================================================================

    @router.get(
        "/configs",
        response_model=GuardrailConfigListResponse,
        summary="List guardrail configurations",
        description="""
        List all guardrail configurations for the current tenant.
        Includes name, description, group associations, and full settings.
        """
    )
    def list_guardrail_configs(
            request: Request,
            admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.GUARDRAILS)),
            db: Session = Depends(get_db),
            admin: AdminPrincipal = Depends(require_permission(Permission.GUARDRAIL_READ))
    ):
        """List all guardrail configs for the tenant"""
        admin, tenant_id, admin_type = admin_and_tenant
        admin_id = admin.id

        try:
            configs = db.query(GuardrailConfig).filter(
                GuardrailConfig.tenant_id == tenant_id
            ).order_by(
                GuardrailConfig.is_default.desc(),
                GuardrailConfig.priority.desc(),
                GuardrailConfig.name,
            ).all()

            logger.debug("Guardrail configs listed", context={
                "tenant_id": tenant_id,
                "admin_id": admin_id,
                "count": len(configs),
            })

            return GuardrailConfigListResponse(
                configs=[_config_to_response(c) for c in configs],
                total=len(configs),
            )

        except Exception as e:
            logger.error("Failed to list guardrail configs", context={
                "tenant_id": tenant_id,
                "admin_id": admin_id,
                "error": str(e)
            }, exc_info=True)

            raise HTTPException(
                status_code=500,
                detail="Failed to list guardrail configurations"
            )

    # =========================================================================
    # Create Configuration
    # =========================================================================

    # ======================================================================
    # Break-glass
    # ======================================================================
    #
    # The escape hatch at the top of the guardrail degradation ladder. When a
    # detector provider is genuinely down and availability outranks the
    # control, an operator declares it here and checks degrade to
    # log-and-allow for the duration.
    #
    # This produces the same outcome a hardcoded fail-open would. The reason
    # it is a record instead of a code default: a name is attached, a reason
    # is required, and it expires on its own. That restores the cost of the
    # decision, which is the only thing that ever stops fail-open becoming
    # the permanent default.

    #: The break-glass windows the state previews, newest first.
    BREAK_GLASS_HISTORY_SHOWN = 10

    def _live_break_glass(db: Session, tenant_id: str):
        """The in-force window, if any.

        Expiry is evaluated here rather than by a sweeper: a background job
        that fails to run must never be the reason a tenant stays unguarded.
        """
        now = datetime.now(timezone.utc)
        # The window in force is found by the database (not ended by hand,
        # not past its expiry): never looked for among the newest few, which
        # newer lapsed windows could fill.
        row = (
            db.query(GuardrailBreakGlass)
            .filter(
                GuardrailBreakGlass.tenant_id == tenant_id,
                GuardrailBreakGlass.deactivated_at.is_(None),
                GuardrailBreakGlass.expires_at > now,
            )
            .order_by(GuardrailBreakGlass.activated_at.desc(), GuardrailBreakGlass.id)
            .first()
        )
        return row if row is not None and row.is_active(now) else None

    @router.get(
        "/break-glass",
        summary="Current guardrail break-glass state",
        description=(
            "Whether checks are currently degraded to log-and-allow for this "
            "tenant, who declared it, why, and when it expires."
        ),
    )
    def get_break_glass(
        admin_and_tenant: tuple = Depends(
            require_tenant_resource_access(TenantResourceTypes.GUARDRAILS)
        ),
        db: Session = Depends(get_db),
        _perm=Depends(require_permission(Permission.GUARDRAIL_READ)),
    ):
        _admin, tenant_id, _t = admin_and_tenant
        live = _live_break_glass(db, tenant_id)
        windows = db.query(GuardrailBreakGlass).filter(GuardrailBreakGlass.tenant_id == tenant_id)
        # A preview: the latest BREAK_GLASS_HISTORY_SHOWN windows, and the
        # count of every window, so a screen says "10 of 13".
        history = (
            windows.order_by(GuardrailBreakGlass.activated_at.desc(), GuardrailBreakGlass.id)
            .limit(BREAK_GLASS_HISTORY_SHOWN)
            .all()
        )
        return {
            "active": live is not None,
            "current": live.to_dict() if live else None,
            "history": [h.to_dict() for h in history],
            "history_total": windows.count(),
            "max_hours": MAX_BREAK_GLASS_HOURS,
            "default_minutes": DEFAULT_BREAK_GLASS_MINUTES,
        }

    @router.post(
        "/break-glass",
        status_code=201,
        summary="Declare a guardrail outage (break-glass)",
        description=(
            "Degrade guardrail checks to log-and-allow for a bounded window. "
            "Requires a reason and always expires — capped at "
            f"{MAX_BREAK_GLASS_HOURS} hours, because a break-glass that "
            "outlives its incident is a policy change nobody reviewed."
        ),
    )
    def activate_break_glass(
        payload: BreakGlassActivateRequest,
        request: Request,
        admin_and_tenant: tuple = Depends(
            require_tenant_resource_access(TenantResourceTypes.GUARDRAILS)
        ),
        db: Session = Depends(get_db),
        admin: AdminPrincipal = Depends(
            require_permission(Permission.GUARDRAIL_UPDATE)
        ),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ):
        _admin, tenant_id, _t = admin_and_tenant

        existing = _live_break_glass(db, tenant_id)
        if existing:
            # Renewing is an explicit deactivate-then-activate, so the log
            # shows two decisions rather than one that silently grew.
            raise HTTPException(
                status_code=409,
                detail=(
                    "Break-glass is already active until "
                    f"{existing.expires_at.isoformat()}. Deactivate it first "
                    "to change the window."
                ),
            )

        minutes = GuardrailBreakGlass.clamp_duration(payload.duration_minutes)
        row = GuardrailBreakGlass(
            id=f"gbg-{ULID()}",
            tenant_id=tenant_id,
            reason=payload.reason.strip(),
            activated_by=getattr(admin, "username", None) or "unknown",
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=minutes),
        )
        db.add(row)
        db.commit()
        db.refresh(row)

        logger.warning(
            f"Guardrail break-glass ACTIVATED for tenant {tenant_id} by "
            f"{row.activated_by} until {row.expires_at}: {row.reason}",
            {
                "tenant_id": tenant_id,
                "activated_by": row.activated_by,
                "expires_at": str(row.expires_at),
            },
        )
        audit.log(
            db=db,
            action="guardrail_break_glass_activate",
            admin=admin,
            tenant_id=tenant_id,
            success=True,
            resource_type="guardrail_break_glass",
            resource_id=row.id,
            details={
                "reason": row.reason,
                "expires_at": row.expires_at.isoformat(),
                "duration_minutes": minutes,
                "clamped": bool(
                    payload.duration_minutes and payload.duration_minutes > minutes
                ),
            },
            request_path=str(request.url.path),
        )
        return row.to_dict()

    @router.delete(
        "/break-glass",
        summary="End the break-glass window early",
        description="Restores normal guardrail enforcement immediately.",
    )
    def deactivate_break_glass(
        request: Request,
        admin_and_tenant: tuple = Depends(
            require_tenant_resource_access(TenantResourceTypes.GUARDRAILS)
        ),
        db: Session = Depends(get_db),
        admin: AdminPrincipal = Depends(
            require_permission(Permission.GUARDRAIL_UPDATE)
        ),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ):
        _admin, tenant_id, _t = admin_and_tenant
        live = _live_break_glass(db, tenant_id)
        if not live:
            # Idempotent: "enforcement is on" is the desired end state either
            # way, and erroring mid-incident helps nobody.
            return {"active": False, "current": None}

        live.deactivated_at = datetime.now(timezone.utc)
        live.deactivated_by = getattr(admin, "username", None) or "unknown"
        db.commit()
        db.refresh(live)

        logger.warning(
            f"Guardrail break-glass DEACTIVATED for tenant {tenant_id} by "
            f"{live.deactivated_by}",
            {"tenant_id": tenant_id, "deactivated_by": live.deactivated_by},
        )
        audit.log(
            db=db,
            action="guardrail_break_glass_deactivate",
            admin=admin,
            tenant_id=tenant_id,
            success=True,
            resource_type="guardrail_break_glass",
            resource_id=live.id,
            details={"reason": live.reason},
            request_path=str(request.url.path),
        )
        return {"active": False, "current": live.to_dict()}

    @router.post(
        "/configs",
        response_model=GuardrailConfigDetailResponse,
        status_code=201,
        summary="Create guardrail configuration",
        description="""
        Create a new guardrail configuration for the current tenant.
        Each config can be associated with resource groups.
        """
    )
    def create_guardrail_config(
            create_data: GuardrailConfigCreateRequest,
            request: Request,
            admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.GUARDRAILS)),
            db: Session = Depends(get_db),
            admin: AdminPrincipal = Depends(require_permission(Permission.GUARDRAIL_UPDATE)),
            audit: UnifiedAdminAuditLogger = Depends(get_audit_logger)
    ):
        """Create a new guardrail configuration"""
        admin, tenant_id, admin_type = admin_and_tenant
        admin_id = admin.id

        try:
            config = configs.create(
                request, db, admin, admin_type, tenant_id, create_data, audit, logger, encryption_service
            )

            return GuardrailConfigDetailResponse(
                config=_config_to_response(config)
            )

        except HTTPException:
            raise
        except Exception as e:
            logger.error("Failed to create guardrail config", context={
                "tenant_id": tenant_id,
                "admin_id": admin_id,
                "error": str(e)
            }, exc_info=True)
            raise HTTPException(
                status_code=500,
                detail="Failed to create guardrail configuration"
            )

    # =========================================================================
    # Get Specific Configuration
    # =========================================================================

    @router.get(
        "/configs/{config_id}",
        response_model=GuardrailConfigDetailResponse,
        summary="Get guardrail configuration by ID",
    )
    def get_guardrail_config_by_id(
            config_id: str,
            request: Request,
            admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.GUARDRAILS)),
            db: Session = Depends(get_db),
            admin: AdminPrincipal = Depends(require_permission(Permission.GUARDRAIL_READ))
    ):
        """Get a specific guardrail config by ID"""
        admin, tenant_id, admin_type = admin_and_tenant

        config = db.query(GuardrailConfig).filter(
            GuardrailConfig.id == config_id,
            GuardrailConfig.tenant_id == tenant_id,
        ).first()

        if not config:
            raise HTTPException(status_code=404, detail=f"Guardrail config {config_id} not found")

        return GuardrailConfigDetailResponse(
            config=_config_to_response(config)
        )

    # =========================================================================
    # Update Specific Configuration
    # =========================================================================

    @router.patch(
        "/configs/{config_id}",
        response_model=GuardrailConfigDetailResponse,
        summary="Update guardrail configuration by ID",
    )
    def update_guardrail_config_by_id(
            config_id: str,
            update_data: GuardrailConfigUpdate,
            request: Request,
            admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.GUARDRAILS)),
            db: Session = Depends(get_db),
            admin: AdminPrincipal = Depends(require_permission(Permission.GUARDRAIL_UPDATE)),
            audit: UnifiedAdminAuditLogger = Depends(get_audit_logger)
    ):
        """Update a specific guardrail config"""
        admin, tenant_id, admin_type = admin_and_tenant
        admin_id = admin.id

        try:
            config = configs.find(db, tenant_id, config_id)
            if not config:
                raise HTTPException(status_code=404, detail=f"Guardrail config {config_id} not found")
            configs.update(
                request, db, admin, admin_type, tenant_id, config, update_data, audit, logger, encryption_service
            )

            return GuardrailConfigDetailResponse(
                config=_config_to_response(config)
            )

        except HTTPException:
            raise
        except Exception as e:
            logger.error("Failed to update guardrail config", context={
                "tenant_id": tenant_id,
                "admin_id": admin_id,
                "config_id": config_id,
                "error": str(e)
            }, exc_info=True)
            raise HTTPException(
                status_code=500,
                detail="Failed to update guardrail configuration"
            )

    # =========================================================================
    # Delete Configuration
    # =========================================================================

    @router.delete(
        "/configs/{config_id}",
        status_code=200,
        summary="Delete guardrail configuration",
    )
    def delete_guardrail_config(
            config_id: str,
            request: Request,
            admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.GUARDRAILS)),
            db: Session = Depends(get_db),
            admin: AdminPrincipal = Depends(require_permission(Permission.GUARDRAIL_UPDATE)),
            audit: UnifiedAdminAuditLogger = Depends(get_audit_logger)
    ):
        """Delete a guardrail configuration"""
        admin, tenant_id, admin_type = admin_and_tenant
        admin_id = admin.id

        try:
            config = configs.find(db, tenant_id, config_id)
            if not config:
                raise HTTPException(status_code=404, detail=f"Guardrail config {config_id} not found")
            config_name = configs.delete(request, db, admin, admin_type, tenant_id, config, audit, logger)

            return {"message": f"Guardrail config '{config_name}' deleted", "id": config_id}

        except HTTPException:
            raise
        except Exception as e:
            logger.error("Failed to delete guardrail config", context={
                "tenant_id": tenant_id,
                "admin_id": admin_id,
                "config_id": config_id,
                "error": str(e)
            }, exc_info=True)
            raise HTTPException(
                status_code=500,
                detail="Failed to delete guardrail configuration"
            )

    # =========================================================================
    # Set Group Associations
    # =========================================================================

    @router.patch(
        "/configs/{config_id}/groups",
        response_model=GuardrailConfigDetailResponse,
        summary="Set resource group associations",
    )
    def set_guardrail_groups(
            config_id: str,
            group_data: GuardrailGroupAssociationRequest,
            request: Request,
            admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.GUARDRAILS)),
            db: Session = Depends(get_db),
            admin: AdminPrincipal = Depends(require_permission(Permission.GUARDRAIL_UPDATE)),
            audit: UnifiedAdminAuditLogger = Depends(get_audit_logger)
    ):
        """Set resource group associations for a guardrail config"""
        admin, tenant_id, admin_type = admin_and_tenant

        try:
            config = configs.find(db, tenant_id, config_id)
            if not config:
                raise HTTPException(status_code=404, detail=f"Guardrail config {config_id} not found")
            configs.set_groups(request, db, admin, admin_type, tenant_id, config, group_data, audit)

            return GuardrailConfigDetailResponse(
                config=_config_to_response(config)
            )

        except HTTPException:
            raise
        except Exception as e:
            logger.error("Failed to update guardrail groups", context={
                "tenant_id": tenant_id,
                "config_id": config_id,
                "error": str(e)
            }, exc_info=True)
            raise HTTPException(
                status_code=500,
                detail="Failed to update group associations"
            )

    # =========================================================================
    # Test Content Against Guardrails
    # =========================================================================

    @router.post(
        "/test",
        response_model=GuardrailTestResponse,
        summary="Test content against a guardrail configuration",
        description="""
        Run one saved guardrail configuration against content, on one check
        surface, in the Core Gateway's own guardrail orchestrator: the
        verdict is the one production traffic on that surface would get
        (every detector and provider, per-surface overrides, timeouts and
        `fail_open`). Nothing is changed and nothing is logged as traffic.
        A disabled configuration can be tested.

        Refusals: `guardrail_config_not_found` (404),
        `guardrail_provider_unknown` (422, the configuration names a
        provider the gateway does not have), `guardrail_test_unavailable`
        (503, the gateway could not run the test) and any coded refusal of
        the gateway.
        """
    )
    def test_guardrails(
            test_request: GuardrailTestRequest,
            admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.GUARDRAILS)),
            db: Session = Depends(get_db),
            admin: AdminPrincipal = Depends(require_permission(Permission.GUARDRAIL_TEST))
    ):
        """Run a saved guardrail configuration in the gateway."""
        admin, tenant_id, _ = admin_and_tenant

        config = db.query(GuardrailConfig).filter(
            GuardrailConfig.id == test_request.config_id,
            GuardrailConfig.tenant_id == tenant_id,
        ).first()
        if config is None:
            raise Refusal(
                404,
                "guardrail_config_not_found",
                f"Guardrail configuration {test_request.config_id} does not exist in this tenant.",
                config_id=test_request.config_id,
            )
        # A provider the gateway does not have is a check that cannot run:
        # refused here by name, never reported as a pass.
        unknown = unknown_providers(config, test_request.surface)
        if unknown:
            raise Refusal(
                422,
                "guardrail_provider_unknown",
                "This configuration names a provider the gateway does not have: "
                + ", ".join(f"{u['provider']!r} ({u['where']})" for u in unknown)
                + ". Choose a supported provider and save the configuration.",
                providers=unknown,
            )
        config_name = config.name

        try:
            verdict = core_test.run_test(tenant_id, config.id, test_request.surface, test_request.content)
        except core_test.CoreRefused as refused:
            raise Refusal(refused.status_code, refused.code, refused.message, **refused.context) from None
        except core_test.CoreUnavailable as unavailable:
            logger.warning("Guardrail test could not run", context={
                "tenant_id": tenant_id, "config_id": config.id, "reason": str(unavailable),
            })
            raise Refusal(
                503,
                "guardrail_test_unavailable",
                f"The gateway could not run the test: {unavailable}. No verdict was produced.",
            ) from None

        logger.debug("Guardrail test executed", context={
            "tenant_id": tenant_id,
            "admin_id": admin.id,
            "surface": test_request.surface,
            "config_id": config.id,
            "action": verdict["action"],
            "violations": len(verdict["violations"]),
            "content_length": len(test_request.content),
        })

        return GuardrailTestResponse(
            action=verdict["action"],
            blocked=verdict["action"] == "block",
            violations=[GuardrailTestViolation(**v) for v in verdict["violations"]],
            redacted_content=verdict["redacted_content"],
            notes=[GuardrailTestNote(**n) for n in verdict["notes"]],
            duration_ms=round(verdict["duration_ms"], 2),
            surface=test_request.surface,
            config_id=config.id,
            config_name=config_name,
        )

    # =========================================================================
    # Test Provider Connection (reachability + auth probe)
    # =========================================================================

    @router.post(
        "/providers/test",
        response_model=GuardrailProviderTestResponse,
        summary="Test an external guardrail provider connection",
        description="""
        Probe an external guardrail provider for **reachability + auth**,
        distinct from POST /test (which tests detection *behaviour*).

        Guardrail configs run `fail_open: false` by default, so a
        misconfigured provider endpoint (wrong host, bad key, unreachable
        analyzer) now surfaces as refused traffic rather than silently
        passing. That is the safe direction, but a noisy one to discover in
        production — and any config the operator has deliberately set to
        `fail_open: true` still fails silently. This endpoint distinguishes
        "reachable + authenticated" from "will not work when it matters",
        before either failure mode reaches live traffic.

        Send the provider config as entered in the form. Because `api_key`
        is excluded from the config GET response, testing an already-saved
        provider has no key to send — so when `api_key` is omitted and
        `config_id` is supplied, the saved key/endpoint for that
        (config, provider) is used.
        """
    )
    def test_provider_connection(
            test_request: GuardrailProviderTestRequest,
            request: Request,
            admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.GUARDRAILS)),
            db: Session = Depends(get_db),
            admin: AdminPrincipal = Depends(require_permission(Permission.GUARDRAIL_TEST))
    ):
        """Probe an external guardrail provider for reachability + auth."""
        from app.services.guardrails.provider_probe import probe_provider
        import time as _time

        admin_user, tenant_id, admin_type = admin_and_tenant

        provider = test_request.provider
        endpoint = test_request.endpoint
        api_key = test_request.api_key
        config = test_request.config
        configs.refuse_unread_settings([{"provider": provider, "config": config}])

        # Recover saved secrets/endpoint when the form omitted them
        # (api_key is never returned to the client, so an unchanged
        # provider arrives here without its key). Only the matching
        # tenant's own config is consulted — tenant isolation is enforced
        # by require_tenant_resource_access above + the tenant_id filter.
        saved_row: Optional[Row] = None
        saved_index: Optional[int] = None
        if test_request.config_id:
            saved = (
                db.query(GuardrailConfig)
                .filter(
                    GuardrailConfig.id == test_request.config_id,
                    GuardrailConfig.tenant_id == tenant_id,
                )
                .first()
            )
            if saved is not None:
                saved_row = _providers_row(saved)
            if saved and saved.providers:
                for index, entry in enumerate(saved.providers):
                    if (entry or {}).get("provider", "").lower() == provider:
                        saved_index = index
                        if not api_key:
                            # Stored sealed: opened for the probe, or the
                            # probe is refused. Never sent as it is stored.
                            saved_key = entry.get("api_key")
                            if saved_key:
                                try:
                                    if encryption_service is None:
                                        raise ValueError("no encryption service")
                                    saved_key = encryption_service.open_row(
                                        saved_row.at(json_pointer([index, "api_key"])), saved_key
                                    )
                                except Exception:  # noqa: BLE001 - every failure to open is the same refusal
                                    raise _stored_secret_unreadable("api_key") from None
                            api_key = saved_key
                        if not endpoint:
                            endpoint = entry.get("endpoint")
                        # The secrets of `config` are never returned
                        # either: the form's config comes without them.
                        config = provider_secrets.with_stored_secrets(config, entry)
                        break
        # A stored secret in clear for the probe, opened for the saved
        # configuration's row and the entry's place; one that does not open
        # refuses the probe (as does ciphertext with no saved entry to open
        # it for). A value typed into the form is used as typed.
        try:
            config = provider_secrets.decrypt_config_secrets(
                config,
                (lambda value, key: encryption_service.open_row(
                    saved_row.at(json_pointer([saved_index, "config", key])), value))
                if encryption_service is not None and saved_index is not None else _cannot_decrypt,
            )
        except provider_secrets.StoredSecretUnreadable as unreadable:
            raise _stored_secret_unreadable(f"config.{unreadable.field}") from None

        start = _time.perf_counter()
        result = block_on(probe_provider(provider, endpoint, api_key, config))
        elapsed_ms = (_time.perf_counter() - start) * 1000.0

        logger.info("Guardrail provider connection test", context={
            "tenant_id": tenant_id,
            "admin_id": admin_user.id,
            "provider": provider,
            "status": result.status,
            "response_time_ms": round(elapsed_ms, 1),
        })

        return GuardrailProviderTestResponse(
            provider=provider,
            status=result.status,
            ok=result.status == "healthy",
            response_time_ms=round(elapsed_ms, 1),
            detail=result.detail,
            error_message=result.error,
        )

    # =========================================================================
    # List Available Providers
    # =========================================================================

    @router.get(
        "/providers",
        response_model=GuardrailProviderListResponse,
        summary="List available guardrail providers",
        description="""
        List all available guardrail providers and their capabilities.
        
        Use this to build the provider configuration UI in the Admin console.
        Each provider includes its supported modes and whether an API key
        is required.
        """
    )
    async def list_providers(
            request: Request,
            admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.GUARDRAILS)),
            admin: AdminPrincipal = Depends(require_permission(Permission.GUARDRAIL_READ))
    ):
        """List available guardrail providers"""
        admin, tenant_id, admin_type = admin_and_tenant

        # Eager load admin attributes for exception handlers
        admin_id = admin.id

        try:
            return GuardrailProviderListResponse(providers=[
                GuardrailProviderInfo(
                    id="builtin",
                    name="Built-in Content Filter",
                    description=(
                        "Regex-based PII, prompt injection, jailbreak, and toxic content "
                        "detection. No external dependencies. Sub-millisecond latency."
                    ),
                    modes=["pre_call", "post_call"],
                    requires_api_key=False,
                ),
                GuardrailProviderInfo(
                    id="lakera",
                    name="Lakera Guard",
                    description=(
                        "ML-based prompt injection and jailbreak detection. "
                        "Recommended for production use."
                    ),
                    modes=["pre_call"],
                    requires_api_key=True,
                ),
                GuardrailProviderInfo(
                    id="openai_moderation",
                    name="OpenAI Moderation",
                    description=(
                        "Free content moderation API. Good for toxic/harmful content "
                        "detection across multiple categories."
                    ),
                    modes=["pre_call", "post_call"],
                    requires_api_key=True,
                ),
                GuardrailProviderInfo(
                    id="presidio",
                    name="Microsoft Presidio",
                    description=(
                        "PII detection and anonymisation. Can run locally as a "
                        "container or via hosted endpoint."
                    ),
                    modes=["pre_call", "post_call"],
                    requires_api_key=False,
                ),
                GuardrailProviderInfo(
                    id="bedrock",
                    name="AWS Bedrock Guardrails",
                    description=(
                        "AWS-managed guardrails. Requires AWS credentials "
                        "configured on the gateway host."
                    ),
                    modes=["pre_call", "post_call"],
                    requires_api_key=False,
                ),
                GuardrailProviderInfo(
                    id="custom",
                    name="Custom Webhook",
                    description=(
                        "Your own guardrails endpoint. Receives POST with content, "
                        "returns violations list."
                    ),
                    modes=["pre_call", "post_call"],
                    requires_api_key=False,
                ),
            ])

        except Exception as e:
            logger.error("Failed to list guardrail providers", context={
                "tenant_id": tenant_id,
                "admin_id": admin_id,
                "error": str(e)
            }, exc_info=True)

            raise HTTPException(
                status_code=500,
                detail="Failed to list guardrail providers"
            )

    # =========================================================================
    # Apply audit-recommended per-mode surface defaults
    # =========================================================================

    @router.post(
        "/{config_id}/apply-recommended-mode-defaults",
        summary="Apply audit-recommended per-mode surface defaults",
        description="""
        One-click action that narrows jailbreak / prompt-injection /
        toxic-content checks away from operator-controlled corpora
        (embeddings, batch) and the safety-classifier-bound surface
        (moderation_input), and widens PII / secrets to all input +
        output surfaces.

        Behaviour-preserving for new tenants (the seed already ships
        this posture). Existing tenants must opt in explicitly via
        this endpoint, which is why the recommended narrowing is gated
        on operator consent rather than applied silently.

        Returns the delta so the admin UI can render a confirmation
        modal listing every surface added or removed.
        """,
    )
    def apply_recommended_mode_defaults(
            config_id: str,
            request: Request,
            admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.GUARDRAILS)),
            db: Session = Depends(get_db),
            admin: AdminPrincipal = Depends(require_permission(Permission.GUARDRAIL_UPDATE)),
            audit_logger: UnifiedAdminAuditLogger = Depends(get_audit_logger),
            dry_run: bool = Query(False, description="If true, returns the delta without persisting changes."),
            revision: Optional[int] = Query(
                None, ge=1,
                description=(
                    "The revision of the configuration the change was made against; required unless "
                    "dry_run. A configuration changed since is not overwritten: 409 `stale_revision`."
                ),
            ),
    ):
        admin, tenant_id, admin_type = admin_and_tenant
        admin_id = admin.id

        config = db.query(GuardrailConfig).filter(
            GuardrailConfig.id == config_id,
            GuardrailConfig.tenant_id == tenant_id,
        ).first()
        if not config:
            raise HTTPException(status_code=404, detail="Guardrail configuration not found")

        target_posture = {
            "jailbreak_surfaces": list(AUDIT_RECOMMENDED_STRICT_INPUT_SURFACES),
            "prompt_injection_surfaces": list(AUDIT_RECOMMENDED_STRICT_INPUT_SURFACES),
            "toxic_content_surfaces": list(AUDIT_RECOMMENDED_TOXIC_CONTENT_SURFACES),
            "pii_surfaces": list(AUDIT_RECOMMENDED_WIDE_SURFACES),
            "secrets_surfaces": list(AUDIT_RECOMMENDED_WIDE_SURFACES),
        }

        # Build the delta so the UI can render a confirmation modal
        # listing exactly which surfaces are about to flip on/off per
        # check. Sorted sets so the diff is deterministic on retry.
        delta: dict = {}
        for column, recommended in target_posture.items():
            current = list(getattr(config, column) or [])
            current_set = set(current)
            recommended_set = set(recommended)
            removed = sorted(current_set - recommended_set)
            added = sorted(recommended_set - current_set)
            if removed or added:
                delta[column] = {
                    "before": sorted(current_set),
                    "after": sorted(recommended_set),
                    "removed": removed,
                    "added": added,
                }

        if not dry_run:
            _expect_revision(config, revision)

        if dry_run:
            return {
                "config_id": config_id,
                "changed": list(delta.keys()),
                "delta": delta,
                "applied": False,
            }

        if not delta:
            return {
                "config_id": config_id,
                "changed": [],
                "delta": {},
                "applied": False,
                "message": "Config already matches the audit-recommended posture.",
            }

        try:
            for column, recommended in target_posture.items():
                setattr(config, column, list(recommended))
            _flush_revision(db, config)
            db.commit()
            db.refresh(config)

            # Cache invalidation so the Rust proxy picks up the new
            # surface arrays on its next read. Mirrors what the PATCH
            # endpoint does after a successful update.
            block_on(invalidate_proxy_cache(request, "guardrail", tenant_id, config_id))

            # (Second phantom API on this endpoint: log_admin_action never
            # existed on UnifiedAdminAuditLogger. Same audit call as every
            # other handler in this file.)
            audit_logger.log(
                action="guardrails.apply_recommended_mode_defaults",
                admin=admin,
                admin_type=admin_type,
                tenant_id=tenant_id,
                success=True,
                resource_type="guardrail_config",
                resource_id=config_id,
                details={"delta": delta},
                ip_address=client_ip(request),
                user_agent=request.headers.get("user-agent"),
                request_method=request.method,
                request_path=str(request.url.path),
                db=db,
            )

            logger.info(
                "Applied audit-recommended per-mode surface defaults",
                context={
                    "tenant_id": tenant_id,
                    "admin_id": admin_id,
                    "config_id": config_id,
                    "changed_columns": list(delta.keys()),
                },
            )

            return {
                "config_id": config_id,
                "changed": list(delta.keys()),
                "delta": delta,
                "applied": True,
                "revision": config.revision,
            }
        except HTTPException:
            raise
        except Exception as e:
            db.rollback()
            logger.error(
                "Failed to apply recommended per-mode defaults",
                context={
                    "tenant_id": tenant_id,
                    "admin_id": admin_id,
                    "config_id": config_id,
                    "error": str(e),
                },
                exc_info=True,
            )
            raise HTTPException(
                status_code=500,
                detail="Failed to apply recommended per-mode defaults",
            )

    return router


# =============================================================================
# Module-level helpers (outside router factory to avoid closure overhead)
# =============================================================================

_expect_revision = configs.expect_revision
_flush_revision = configs.flush_revision
_clear_other_defaults = configs.clear_other_defaults
_set_if_changed = configs._set_if_changed
_set_per_surface_if_present = configs._set_per_surface_if_present



_config_to_response = configs.to_response
