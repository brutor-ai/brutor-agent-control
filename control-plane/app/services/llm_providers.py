# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The writes of an LLM provider: create, update, delete.

One write path for every way a change arrives: the admin API
(`/v1/admin/providers`) and configuration as code (`/v1/admin/config/apply`)
both call these, so the checks, the audit record and the proxy-cache
invalidation are the same. A function flushes and audits; the caller owns
the transaction (the invalidation and the audit record wait for its commit,
and are dropped on a rollback: `app/services/cache_invalidation.py`).

A provider created here is the tenant's own (`is_system` false). The
providers seeded from the catalogue (`is_system` true) can be edited and
switched off, never deleted.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import HTTPException
from sqlalchemy import func
from sqlalchemy.orm import Session
from ulid import ULID

from app.api.v1.models.admin.llm_provider import LLProviderCreate, LLProviderUpdate
from app.constants.tenant import TenantResourceTypes
from app.core.logging_system import BrutorLogger
from app.core.sync_bridge import block_on
from app.database.models.llm_model import LLModel
from app.database.models.llm_provider import LlmProvider
from app.middleware.trusted_proxies import client_ip
from app.services.cache_invalidation import invalidate_proxy_cache


def find(db: Session, tenant_id: str, provider_id: str) -> Optional[LlmProvider]:
    return db.query(LlmProvider).filter(LlmProvider.tenant_id == tenant_id, LlmProvider.id == provider_id).first()


def find_by_key(db: Session, tenant_id: str, key: str) -> Optional[LlmProvider]:
    return db.query(LlmProvider).filter(LlmProvider.tenant_id == tenant_id, LlmProvider.key == key.lower()).first()


def model_count(db: Session, tenant_id: str, provider_id: str) -> int:
    return (
        db.query(func.count(LLModel.id))
        .filter(LLModel.tenant_id == tenant_id, LLModel.provider_id == provider_id)
        .scalar()
        or 0
    )


def _audit(request: Any, db: Session, admin: Any, admin_type: Any, audit: Any, tenant_id: str, action: str,
           resource_id: str, details: Dict[str, Any]) -> None:
    audit.log(
        action=action,
        db=db,
        admin=admin,
        admin_type=admin_type,
        success=True,
        resource_type=TenantResourceTypes.LLM_MODELS.value,
        resource_id=str(resource_id),
        tenant_id=tenant_id,
        details=details,
        ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"),
        request_method=request.method,
        request_path=str(request.url.path),
    )


def create(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, body: LLProviderCreate,
           audit: Any, logger: BrutorLogger) -> LlmProvider:
    """Create a tenant provider; 409 for a key the tenant has."""
    from app.services.tenant.tenant_service import TenantService

    TenantService.check_feature_access(db, tenant_id, 'models')
    existing = find_by_key(db, tenant_id, body.key)
    if existing:
        raise HTTPException(
            status_code=409,
            detail=f"A provider with key {body.key!r} already exists for this tenant (id={existing.id}).",
        )
    row = LlmProvider(
        id=f"prov-{ULID()}",
        tenant_id=tenant_id,
        key=body.key.lower(),
        display_name=body.display_name,
        category=body.category,
        # Residency region: an unscoped provider is one the residency check
        # cannot refuse.
        region=body.region,
        developer_url=body.developer_url,
        api_key_url=body.api_key_url,
        pricing_url=body.pricing_url,
        model_catalog_url=body.model_catalog_url,
        models_api_url=body.models_api_url,
        icon_url=body.icon_url,
        default_api_url=body.default_api_url,
        default_auth_type=body.default_auth_type,
        additional_drop_params=body.additional_drop_params,
        notes=body.notes,
        metadata_=body.metadata,
        enabled=body.enabled,
        # Only `init_llm_providers` mints a system provider.
        is_system=False,
        # Passed only when supplied, so an omitted version falls through to
        # the column default ("1.0") rather than NULL.
        **({"version": body.version} if body.version else {}),
    )
    db.add(row)
    db.flush()
    # A create matters as much as an edit: the model cache stamps the
    # provider slug at load time.
    block_on(invalidate_proxy_cache(request, "llm_provider", tenant_id, row.id, "create"))
    logger.info("Created LLM provider", context={"tenant_id": tenant_id, "provider_id": row.id, "key": row.key})
    _audit(request, db, admin, admin_type, audit, tenant_id, "llm_provider_create", row.id, {
        "key": row.key, "display_name": row.display_name, "category": row.category, "enabled": row.enabled,
    })
    return row


def update(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, row: LlmProvider,
           body: LLProviderUpdate, audit: Any, logger: BrutorLogger) -> LlmProvider:
    """Set the fields `body` carries (an explicit null clears a nullable one)."""
    patch = body.model_dump(exclude_unset=True)
    # `metadata` is `metadata_` on the row (SQLAlchemy reserves the name).
    if "metadata" in patch:
        row.metadata_ = patch.pop("metadata")
    for k, v in patch.items():
        setattr(row, k, v)
    db.flush()
    # Without it the proxy keeps the old URL, auth type and region, and
    # `enabled: false` does not stop traffic, for the cache's TTL.
    block_on(invalidate_proxy_cache(request, "llm_provider", tenant_id, row.id, "update"))
    logger.info("Updated LLM provider", context={
        "tenant_id": tenant_id, "provider_id": row.id, "fields": sorted(patch.keys()),
    })
    _audit(request, db, admin, admin_type, audit, tenant_id, "llm_provider_update", row.id, {
        "key": row.key, "fields_changed": sorted(patch.keys()),
    })
    return row


def delete(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, row: LlmProvider,
           audit: Any, logger: BrutorLogger) -> None:
    """Delete a tenant provider; 409 for a system provider or one models use."""
    if row.is_system:
        raise HTTPException(
            status_code=409,
            detail="System providers cannot be deleted. Soft-disable instead by setting `enabled=false`.",
        )
    in_use = model_count(db, tenant_id, row.id)
    if in_use:
        raise HTTPException(
            status_code=409,
            detail=f"Cannot delete: {in_use} model(s) still reference this provider. Reassign or delete them first.",
        )
    provider_id, key = row.id, row.key
    db.delete(row)
    db.flush()
    block_on(invalidate_proxy_cache(request, "llm_provider", tenant_id, provider_id, "delete"))
    logger.info("Deleted LLM provider", context={"tenant_id": tenant_id, "provider_id": provider_id, "key": key})
    _audit(request, db, admin, admin_type, audit, tenant_id, "llm_provider_delete", provider_id, {"key": key})
