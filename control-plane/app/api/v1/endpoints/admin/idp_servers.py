# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Identity Provider (IdP) Admin Endpoints with multi-tenant support and audit logging
"""

from ulid import ULID
import time
from datetime import datetime, timezone
from typing import Optional, Dict, Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.api.v1.models.admin.in_use import IN_USE
from app.core.refusal import Refusal
from app.core.sync_bridge import block_on
from app.constants.tenant import TenantResourceTypes
from app.services.tenant import outgoing
from app.services.tenant.tenant_service import TenantService
from app.core.logging_system import BrutorLogger
from app.database import get_db
from app.services.outbound_http import OutboundRefused, outbound_async_client
from app.services.outbound_policy import as_tenant, as_tenant_of, assert_allowed_answer, assert_allowed_url, refusal_message
from app.core.admin_user.dependencies import (
    get_audit_logger,
    require_permission,
    require_tenant_resource_access
)
from app.core.admin_user.permissions import Permission
from app.core.admin_user.services.audit_logger import UnifiedAdminAuditLogger
from app.core.admin_user.utils import extract_user_context
from app.composition.identity import IDENTITY_PROTOCOLS
from app.database.models.idp_server import IdPServer
from app.api.v1.models.admin.idp_server import (
    IdPConfigRequest,
    IdPConfigUpdateRequest,
    IdPDiscoveryResponse,
    IdPTestResponse,
    IdPListResponse,
    IdPDetailResponse,
    IdPInUseRefusal,
    IdPVerifyCertificateRequest,
    IdPVerifyCertificateResponse,
    IdPVerifyTokenRequest,
    IdPVerifyTokenResponse,
    MAX_VERIFY_CERTIFICATE_BYTES,
    MAX_VERIFY_TOKEN_LENGTH,
    TrustBundleDistrustRequest,
    TrustBundleDistrustResponse,
    TrustBundleRetrustRequest,
    TrustBundleRetrustResponse,
    TrustBundleSourceCreateRequest,
    TrustBundleSourceListResponse,
    TrustBundleSourceResponse,
    TrustBundleSourceUpdateRequest,
    TrustBundleStatusResponse,
)
from pydantic import ValidationError
from sqlalchemy.exc import IntegrityError
from app.database.models.idp_server import CERTIFICATE_REVOCATION_MODES
from app.database.models.idp_trust_bundle_snapshot import IdPTrustBundleSnapshot
from app.database.models.idp_trust_bundle_source import (
    SOURCE_KIND_HTTPS_SPIFFE,
    SOURCE_KIND_HTTPS_WEB,
    SOURCE_KIND_PEM,
    IdPTrustBundleSource,
)
from app.services import admin_audit
from app.services import core_identity_client
from app.services import spiffe_id
from app.services import trust_bundle_pem
from app.middleware.trusted_proxies import client_ip
from app.services import workload_audience
from app.services import workload_presets
from app.services.cache_invalidation import invalidate_proxy_cache

#: The cache-invalidation type of an identity provider change, with the
#: provider's id. The core evicts the workload tokens that provider vouched
#: for and its key set, so a changed issuer stops vouching at once.
INVALIDATION_IDP_SERVER = "idp_server"

def _columns_of(idp: IdPServer) -> Dict[str, Any]:
    return {column.name: getattr(idp, column.name) for column in IdPServer.__table__.columns}


# ---------------------------------------------------------------------------
# Trust bundles of a SPIFFE issuer
# ---------------------------------------------------------------------------

#: The most trust bundle sources one trust domain has.
MAX_TRUST_BUNDLE_SOURCES = 8
#: A grace's range, in seconds.
TRUST_BUNDLE_GRACE_RANGE = (0, 86400)
#: Every gateway replica applies a distrust on the change notification, and
#: one that missed it within its safety poll of this many seconds.
DISTRUST_EFFECTIVE_WITHIN_S = 30
#: The Assurance Inbox item of a distrusted trust domain.
DISTRUSTED_FINGERPRINT_PREFIX = "identity:trust_bundle_distrusted:"
INBOX_CATEGORY_IDENTITY = "identity"
TRUST_BUNDLE_DOCS = "https://docs.brutor.ai/operations/trust-bundle-incidents/"

#: The trust settings' defaults (the columns' server defaults).
TRUST_SETTING_DEFAULTS: Dict[str, Any] = {
    "trust_bundle_grace_s": 14400,
    "trust_bundle_quorum": 1,
    "certificate_revocation_mode": "if_published",
}

#: The fields each kind of source takes.
SOURCE_FIELDS: Dict[str, tuple] = {
    SOURCE_KIND_HTTPS_WEB: ("url",),
    SOURCE_KIND_HTTPS_SPIFFE: ("url", "endpoint_spiffe_id", "bootstrap_pem"),
    SOURCE_KIND_PEM: ("pem",),
}
_MATERIAL_FIELDS = ("url", "endpoint_spiffe_id", "bootstrap_pem", "pem")
#: A change of these refetches the endpoint under a configuration its
#: snapshot was not fetched under: the snapshot is deleted with it.
_SNAPSHOT_FIELDS = ("url", "endpoint_spiffe_id", "bootstrap_pem")


def _bundle_refusal(field: Optional[str], problem: str, message: str) -> Refusal:
    return Refusal(422, "trust_bundle_invalid", message, field=field, problem=problem)


def _pem_refusal(field: str, refused: "trust_bundle_pem.PemInvalid", **context: Any) -> Refusal:
    return Refusal(
        422, "trust_bundle_invalid", f"{field} {refused}", field=field, problem=refused.problem, **context
    )


def _iso(value: Any) -> Optional[str]:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.isoformat()


def trust_bundle_source_view(source: IdPTrustBundleSource) -> Dict[str, Any]:
    """A trust bundle source as every answer shows it: its PEM documents as
    their summaries (subject, SHA-256, notAfter of each authority), never
    the PEM. The one serializer of the sources list and the issuer's
    `trust_bundle_sources`."""
    return {
        "id": source.id,
        "kind": source.kind,
        "label": source.label,
        "url": source.url,
        "endpoint_spiffe_id": source.endpoint_spiffe_id,
        "bootstrap_summary": trust_bundle_pem.summary(source.bootstrap_pem),
        "pem_summary": trust_bundle_pem.summary(source.pem),
        "created_at": _iso(source.created_at),
        "updated_at": _iso(source.updated_at),
    }


def trust_bundle_sources_of(db: Session, tenant_id: str, idp_ids: Any) -> Dict[str, list]:
    """The sources of each of `idp_ids`, oldest first (`created_at`, `id`),
    in one query."""
    ids = list(idp_ids)
    if not ids:
        return {}
    out: Dict[str, list] = {i: [] for i in ids}
    for source in (
        db.query(IdPTrustBundleSource)
        .filter(IdPTrustBundleSource.tenant_id == tenant_id, IdPTrustBundleSource.idp_server_id.in_(ids))
        .order_by(IdPTrustBundleSource.created_at, IdPTrustBundleSource.id)
    ):
        out[source.idp_server_id].append(source)
    return out


def trust_bundle_source_list(sources: list) -> list:
    return [trust_bundle_source_view(s) for s in sources]


def idp_view(idp: IdPServer, sources: list) -> Dict[str, Any]:
    """An identity provider as the admin API answers it: its row
    (`to_dict()`, its trust settings and distrust state included) and its
    trust bundle sources, which live in a table of their own."""
    return {**idp.to_dict(), "trust_bundle_sources": trust_bundle_source_list(sources)}


def _idp_view_of(db: Session, idp: IdPServer) -> Dict[str, Any]:
    return idp_view(idp, trust_bundle_sources_of(db, idp.tenant_id, [idp.id]).get(idp.id, []))


def _check_trust_settings(after: Dict[str, Any], sent: Dict[str, Any], sources: int) -> None:
    """422 `trust_bundle_invalid` for a trust setting a save would leave
    wrong: on an issuer that is not SPIFFE (`not_spiffe`, a value other than
    its default), a grace outside 0 … 86400 (`grace_out_of_range`), a quorum
    above the number of sources (`quorum_above_sources`; a new issuer has
    none: 1), a revocation mode that is not `if_published` or `require`
    (`revocation_mode_invalid`)."""
    for field in TRUST_SETTING_DEFAULTS:
        if sent.get(field) is None:
            continue
        value = sent[field]
        if after.get("workload_kind") != workload_presets.SPIFFE and value != TRUST_SETTING_DEFAULTS[field]:
            raise _bundle_refusal(field, "not_spiffe", f"{field} is a setting of a SPIFFE issuer's trust bundles")
        if field == "trust_bundle_grace_s":
            low, high = TRUST_BUNDLE_GRACE_RANGE
            if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
                raise _bundle_refusal(field, "grace_out_of_range", f"{field} must be {low} to {high} seconds")
        elif field == "trust_bundle_quorum":
            ceiling = max(1, sources)
            if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= ceiling:
                raise _bundle_refusal(
                    field,
                    "quorum_above_sources",
                    f"{field} must be 1 to the number of the issuer's trust bundle sources ({ceiling})",
                )
        elif value not in CERTIFICATE_REVOCATION_MODES:
            raise _bundle_refusal(
                field, "revocation_mode_invalid", f"{field} must be one of {list(CERTIFICATE_REVOCATION_MODES)}"
            )


def _source_count(db: Session, idp: IdPServer) -> int:
    return (
        db.query(IdPTrustBundleSource)
        .filter(IdPTrustBundleSource.tenant_id == idp.tenant_id, IdPTrustBundleSource.idp_server_id == idp.id)
        .count()
    )


def _refuse_bundle_changes(db: Session, idp: IdPServer, after: Dict[str, Any]) -> None:
    """An update of an issuer that has trust bundle sources keeps it the
    SPIFFE issuer of the same trust domain with no JWKS URI: its sources
    publish that trust domain's authorities, and an issuer has one key
    authority (its bundles' JWT authorities, or its JWKS URI, never both)."""
    if not _source_count(db, idp):
        return
    if after.get("workload_kind") != workload_presets.SPIFFE:
        raise _bundle_refusal(
            "workload_kind", "not_spiffe", "an issuer with trust bundle sources stays a SPIFFE issuer: remove its sources first"
        )
    if after.get("spiffe_trust_domain") != idp.spiffe_trust_domain:
        raise _bundle_refusal(
            "spiffe_trust_domain",
            "trust_domain_has_sources",
            "the trust bundle sources publish this trust domain's authorities: remove them before changing it",
        )
    if after.get("jwks_uri"):
        raise _jwks_with_bundle()


def _jwks_with_bundle() -> Refusal:
    """422 `idp_preset_invalid` (`jwks_uri_with_trust_bundle`): one key
    authority per issuer."""
    return Refusal(
        422,
        workload_presets.PresetInvalid.code,
        "The identity provider does not fit its workload issuer preset: jwks_uri: an issuer with trust bundle "
        "sources verifies its JWT-SVIDs against their JWT authorities and has no JWKS URI",
        field="jwks_uri",
        problem="jwks_uri_with_trust_bundle",
    )


def _preset_refusal(refused: "workload_presets.PresetInvalid") -> HTTPException:
    return refused.refusal()


def _with_aws_iam_issuer(row: Dict[str, Any], sent_issuer: Any) -> None:
    """An AWS IAM row's issuer is Brutor's, made of its server id: a request
    may leave it out or repeat it, and may not choose another."""
    if row.get("protocol") != workload_presets.AWS_IAM_PROTOCOL:
        return
    server_id = row.get("aws_server_id")
    issuer = workload_presets.aws_iam_issuer(server_id) if server_id else None
    if sent_issuer not in (None, issuer):
        raise _preset_refusal(
            workload_presets.PresetInvalid(
                "issuer", "is set by Brutor for an AWS IAM issuer (urn:brutor:aws-iam:<aws_server_id>)"
            )
        )
    row["issuer"] = issuer


def _own_audience(
    db: Session, tenant_id: str, before: Optional[Dict[str, Any]], after: Dict[str, Any]
) -> Dict[str, Any]:
    """What of the row was left empty and has one right value, where the
    tenant's outside identities are made for its own address."""
    own = workload_audience.own(db, tenant_id)
    return own.fill(after) if own is not None and workload_audience.judged(before, after) else {}


def _refuse_audience(db: Session, tenant_id: str, before: Optional[Dict[str, Any]], after: Dict[str, Any]) -> None:
    """422 `idp_preset_invalid`: the row would accept what is not made for
    the tenant (`app/services/workload_audience.py`)."""
    own = workload_audience.own(db, tenant_id)
    problem = own.problem(after) if own is not None and workload_audience.judged(before, after) else None
    if problem is not None:
        raise _preset_refusal(problem)


def _claim_audience(db: Session, tenant_id: str, row: Dict[str, Any]) -> None:
    """Write the change, and whose the applications are that it names. A
    refusal ends the request, and with it the change."""
    db.flush()
    own = workload_audience.own(db, tenant_id)
    why = own.claim(workload_audience.claim_of(row)) if own is not None else None
    if why is not None:
        raise _preset_refusal(workload_presets.PresetInvalid("workload_audiences", why))


def _refuse_preset_taken(db: Session, tenant_id: str, row: Dict[str, Any], own_id: Optional[str]) -> None:
    """One AWS IAM issuer per server id (409 `aws_server_id_exists`) and one
    SPIFFE issuer per trust domain (422 `idp_preset_invalid`) in a tenant."""
    def other(column, value):
        query = db.query(IdPServer).filter(IdPServer.tenant_id == tenant_id, column == value)
        if own_id is not None:
            query = query.filter(IdPServer.id != own_id)
        return query.first()

    if row.get("aws_server_id"):
        taken = other(IdPServer.aws_server_id, row["aws_server_id"])
        if taken is not None:
            raise Refusal(
                status.HTTP_409_CONFLICT,
                "aws_server_id_exists",
                f"The AWS IAM identity provider '{taken.name}' already uses this server id",
                idp_server_id=taken.id,
            )
    if row.get("spiffe_trust_domain"):
        taken = other(IdPServer.spiffe_trust_domain, row["spiffe_trust_domain"])
        if taken is not None:
            raise _preset_refusal(
                workload_presets.PresetInvalid(
                    "spiffe_trust_domain", f"is already the trust domain of identity provider '{taken.name}' ({taken.id})"
                )
            )


def _refuse_orphaning(db: Session, tenant_id: str, idp_id: str, after: Dict[str, Any]) -> None:
    """409 `idp_change_orphans_agents`: the change would leave agent
    identities of this provider that its preset never authenticates."""
    from app.database.models.agent_identity import AgentIdentity

    agents = [
        {"id": a.id, "idp_subject": a.idp_subject, "required_claims": a.required_claims}
        for a in db.query(AgentIdentity)
        # A deleted identity (a tombstone) authenticates nothing: it is not orphaned.
        .filter(AgentIdentity.tenant_id == tenant_id, AgentIdentity.idp_server_id == idp_id,
                AgentIdentity.deleted_at.is_(None))
        .order_by(AgentIdentity.id)
    ]
    orphans, total = workload_presets.orphaned_agents(agents, after)
    if orphans:
        raise Refusal(
            status.HTTP_409_CONFLICT,
            "idp_change_orphans_agents",
            (
                "The change would leave agent identities of this identity provider that its "
                "workload issuer preset never authenticates; change or re-point them first."
            ),
            agent_ids=orphans,
            agents_total=total,
        )


def _published(request: Request, tenant_id: str, idp_id: str, action: str) -> None:
    block_on(invalidate_proxy_cache(request, INVALIDATION_IDP_SERVER, tenant_id, idp_id, action))


def _assert_idp_urls_allowed(config: Any, tenant_id: Optional[str] = None) -> None:
    """The write-time SSRF guard (see outbound_policy), for a request model or a
    stored IdP. Test and discover fetch these URLs from the control plane, so a
    metadata-service address must not get as far as being saved or fetched.

    Every IdP field the control plane or the core fetches: the registered
    protocols say which of theirs hold one (`composition/identity.py`).
    `tenant_id`: whose it will be; of a stored one the row says it."""
    with as_tenant(tenant_id) if tenant_id else as_tenant_of(config):
        for field in IDENTITY_PROTOCOLS.url_fields():
            url = getattr(config, field, None)
            if url:
                assert_allowed_url(url, field)


def _refuse_unavailable_protocol(idp: IdPServer, action: str) -> None:
    """Refuse (409) to act on a stored IdP whose protocol is not registered.

    Such a row belongs to a protocol this composition does not have. It is
    shown, so that the operator can see it is there, and that is all: it is
    not changed, deleted, tested or discovered, and above all it is not
    handled as if it spoke OIDC. A row with no protocol at all is refused the
    same way."""
    if IDENTITY_PROTOCOLS.get(idp.protocol) is not None:
        return
    raise Refusal(
        status.HTTP_409_CONFLICT,
        "identity_protocol_unavailable",
        (
            f"Identity Provider '{idp.name}' uses the identity protocol "
            f"{idp.protocol!r}, which is not available in this edition. "
            f"It cannot be {action} here."
        ),
        protocol=idp.protocol,
    )


# What can use an identity provider, as the refusal names it.
_USES = {
    "oauth_app_clients": "OAuth app clients (and the access configurations built on them)",
    "mcp_servers": "MCP servers",
    "agent_identities": "agent identities",
}


def _what_uses(db: Session, tenant_id: str, idp_id: str) -> Dict[str, list]:
    """The tenant's rows that depend on the identity provider, by kind:
    `{kind: [{"id", "name"}]}`, with the kinds nothing uses left out.

    Deleting the provider would delete its OAuth app clients (and with
    them the access configurations and their group bindings), and leave
    the MCP servers and agent identities that name it without one.
    """
    from app.database.models.agent_identity import AgentIdentity
    from app.database.models.mcp_server import MCPServer
    from app.database.models.oauth_app_client import OAuthAppClient

    kinds = {
        "oauth_app_clients": (OAuthAppClient, OAuthAppClient.idp_id),
        "mcp_servers": (MCPServer, MCPServer.idp_id),
        "agent_identities": (AgentIdentity, AgentIdentity.idp_server_id),
    }
    used_by: Dict[str, list] = {}
    for kind, (model, column) in kinds.items():
        query = db.query(model.id, model.name).filter(model.tenant_id == tenant_id, column == idp_id)
        if model is AgentIdentity:
            # A deleted identity (a tombstone) uses nothing.
            query = query.filter(AgentIdentity.deleted_at.is_(None))
        rows = query.order_by(model.name).all()
        if rows:
            used_by[kind] = [{"id": row.id, "name": row.name} for row in rows]
    return used_by


def _refuse_oidc_issuer_taken(existing: IdPServer) -> None:
    """409: the tenant already has an OIDC IdP with this issuer."""
    raise Refusal(
        status.HTTP_409_CONFLICT,
        "idp_issuer_exists",
        f"An OIDC identity provider with issuer '{existing.issuer}' already exists ({existing.name})",
        idp_server_id=existing.id,
    )


def create_idp_admin_router(logger: Optional[BrutorLogger] = None) -> APIRouter:
    """
    Create router for IdP admin endpoints with comprehensive audit logging

    Args:
        logger: Optional logger instance

    Returns:
        APIRouter configured with IdP endpoints
    """
    if logger is None:
        logger = BrutorLogger("idp-admin")

    router = APIRouter(prefix="/admin/idps", tags=["Identity Providers"])

    @router.get(
        "",
        response_model=IdPListResponse,
        summary="List all Identity Providers",
        description="Get a list of all configured Identity Providers for the tenant"
    )
    def list_idps(
        request: Request,
        enabled_only: bool = False,
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.IDENTITY_PROVIDERS)),
        _: Any = Depends(require_permission(Permission.IDP_SERVER_READ)),
        db: Session = Depends(get_db)
    ) -> IdPListResponse:
        """
        List all Identity Providers

        Query Parameters:
        - enabled_only: If true, only return enabled IdPs

        Returns:
        - Dictionary of IdP configurations with metadata
        """
        admin, tenant_id, admin_type = admin_and_tenant

        try:
            # Build query with tenant filter
            query = db.query(IdPServer).filter(
                IdPServer.tenant_id == tenant_id
            )

            if enabled_only:
                query = query.filter(IdPServer.enabled == True)

            idps = query.all()
            sources = trust_bundle_sources_of(db, tenant_id, [idp.id for idp in idps])

            # Convert to response format
            idps_dict = {}
            enabled_count = 0

            for idp in idps:
                idp_data = idp_view(idp, sources.get(idp.id, []))
                idps_dict[idp.id] = idp_data

                if idp.enabled:
                    enabled_count += 1

            logger.debug(f"Listed {len(idps_dict)} IdPs for tenant", context={
                "tenant_id": tenant_id,
                "admin_type": getattr(admin_type, "value", admin_type),
                "enabled_only": enabled_only,
                "total": len(idps_dict),
                "enabled": enabled_count
            })

            return IdPListResponse(
                idps=idps_dict,
                total=len(idps_dict),
                enabled_count=enabled_count,
                accessed_by=extract_user_context(admin)
            )

        except Exception as e:
            logger.error("Failed to list IdPs", context={
                "tenant_id": tenant_id,
                "error": str(e)
            }, exc_info=True)

            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Failed to list Identity Providers: {str(e)}"
            )


    @router.get(
        "/{idp_id}",
        response_model=IdPDetailResponse,
        summary="Get Identity Provider details",
        description="Get detailed information about a specific Identity Provider"
    )
    def get_idp(
        request: Request,
        idp_id: str,
        check_reachability: bool = False,
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.IDENTITY_PROVIDERS)),
        _: Any = Depends(require_permission(Permission.IDP_SERVER_READ)),
        db: Session = Depends(get_db)
    ) -> IdPDetailResponse:
        """
        Get Identity Provider details

        Path Parameters:
        - idp_id: Identity Provider ID

        Query Parameters:
        - check_reachability: If true, test IdP connectivity

        Returns:
        - Detailed IdP configuration and status
        """
        admin, tenant_id, admin_type = admin_and_tenant

        try:
            # Get IdP with tenant filter
            idp = db.query(IdPServer).filter(
                IdPServer.id == idp_id,
                IdPServer.tenant_id == tenant_id
            ).first()

            if not idp:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail=f"Identity Provider '{idp_id}' not found"
                )

            idp_data = _idp_view_of(db, idp)

            # Optional reachability check
            is_reachable = None
            last_test_at = None

            # A row of a protocol that is not registered is shown, never probed.
            if check_reachability and idp.enabled and IDENTITY_PROTOCOLS.get(idp.protocol) is not None:
                try:
                    _assert_idp_urls_allowed(idp)
                    with outgoing.place() as refused:
                        if refused is None:
                            test_result = block_on(_test_idp_connectivity(idp, timeout=5))
                            is_reachable = test_result['connected']
                            last_test_at = datetime.now(timezone.utc).isoformat()
                except Exception as e:
                    logger.warning(f"IdP reachability check failed for {idp_id}", context={
                        "error": str(e)
                    })
                    is_reachable = False

            logger.debug(f"Retrieved IdP details: {idp_id}", context={
                "tenant_id": tenant_id,
                "admin_type": getattr(admin_type, "value", admin_type),
                "reachability_checked": check_reachability
            })

            return IdPDetailResponse(
                idp=idp_data,
                is_reachable=is_reachable,
                last_test_at=last_test_at,
                accessed_by=extract_user_context(admin)
            )

        except HTTPException:
            raise
        except Exception as e:
            logger.error(f"Failed to get IdP: {idp_id}", context={
                "tenant_id": tenant_id,
                "error": str(e)
            }, exc_info=True)

            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Failed to retrieve Identity Provider: {str(e)}"
            )


    @router.post(
        "",
        response_model=IdPDetailResponse,
        status_code=status.HTTP_201_CREATED,
        summary="Create Identity Provider",
        description="Create a new Identity Provider configuration"
    )
    def create_idp(
        request: Request,
        idp_config: IdPConfigRequest,
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.IDENTITY_PROVIDERS)),
        _: Any = Depends(require_permission(Permission.IDP_SERVER_CREATE)),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
        db: Session = Depends(get_db)
    ) -> IdPDetailResponse:
        """
        Create a new Identity Provider

        Request Body:
        - IdP configuration including issuer, endpoints, and OAuth settings

        Returns:
        - Created IdP configuration with metadata
        """
        admin, tenant_id, admin_type = admin_and_tenant
        _assert_idp_urls_allowed(idp_config, tenant_id)

        # The columns of the new row: the common part and OIDC's are written
        # here, what another registered protocol adds comes from the
        # registry, and the workload preset is checked on the result.
        now = datetime.now(timezone.utc)
        columns: Dict[str, Any] = {
            "tenant_id": tenant_id,
            "name": idp_config.name,
            "issuer": idp_config.issuer,
            "type": idp_config.type,
            "protocol": idp_config.protocol,
            "well_known_url": idp_config.well_known_url,
            "authorization_endpoint": idp_config.authorization_endpoint,
            "token_endpoint": idp_config.token_endpoint,
            "revocation_endpoint": idp_config.revocation_endpoint,
            "introspection_endpoint": idp_config.introspection_endpoint,
            "jwks_uri": idp_config.jwks_uri,
            "userinfo_endpoint": idp_config.userinfo_endpoint,
            "supports_pkce": idp_config.supports_pkce,
            "supports_refresh_tokens": idp_config.supports_refresh_tokens,
            "supports_client_credentials": idp_config.supports_client_credentials,
            "token_endpoint_auth_methods": idp_config.token_endpoint_auth_methods,
            "scopes_supported": idp_config.scopes_supported,
            "response_types_supported": idp_config.response_types_supported,
            "grant_types_supported": idp_config.grant_types_supported,
            "discovery_cache_ttl": idp_config.discovery_cache_ttl,
            "enabled": idp_config.enabled,
            "verified": idp_config.verified,
            "description": idp_config.description,
            "logo_url": idp_config.logo_url,
            # None/[] means this IdP authenticates no workloads.
            "workload_audiences": idp_config.workload_audiences or None,
            "workload_kind": idp_config.workload_kind,
            "spiffe_trust_domain": idp_config.spiffe_trust_domain,
            "max_token_lifetime_s": idp_config.max_token_lifetime_s,
            "aws_server_id": idp_config.aws_server_id,
            "created_at": now,
            "updated_at": now,
        }
        columns.update(IDENTITY_PROTOCOLS.create_columns(idp_config))
        columns.update(_own_audience(db, tenant_id, None, columns))
        _with_aws_iam_issuer(columns, idp_config.issuer)
        try:
            workload_presets.check_idp(columns)
        except workload_presets.PresetInvalid as refused:
            raise _preset_refusal(refused)
        _refuse_audience(db, tenant_id, None, columns)
        # The trust settings of a SPIFFE issuer; a new issuer has no trust
        # bundle sources yet (they are added after it), so its quorum is 1.
        trust_sent = {field: getattr(idp_config, field) for field in TRUST_SETTING_DEFAULTS}
        _check_trust_settings(columns, trust_sent, 0)
        columns.update(
            {field: (value if value is not None else TRUST_SETTING_DEFAULTS[field]) for field, value in trust_sent.items()}
        )
        _refuse_preset_taken(db, tenant_id, columns, own_id=None)

        try:
            # Check if IdP with same issuer already exists for this tenant
            existing = db.query(IdPServer).filter(
                IdPServer.tenant_id == tenant_id,
                IdPServer.issuer == columns["issuer"]
            ).first()

            if existing:
                # Audit duplicate creation attempt
                audit.log(
                    action="idp_create",
                    admin=admin,
                    admin_type=admin_type,
                    tenant_id=tenant_id,
                    success=False,
                    resource_type="idp_server",
                    details={
                        "error": "IdP with this issuer already exists",
                        "issuer": columns["issuer"],
                        "existing_id": existing.id,
                        "existing_name": existing.name
                    },
                    ip_address=client_ip(request),
                    user_agent=request.headers.get('user-agent'),
                    request_method=request.method,
                    request_path=str(request.url.path),
                    db=db
                )

                if existing.protocol == "oidc" and idp_config.protocol == "oidc":
                    _refuse_oidc_issuer_taken(existing)
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Identity Provider with issuer '{columns['issuer']}' already exists"
                )

            # Generate IdP ID, Result: 'idp-01ARZ3NDEKTSV4RRFFQ69G5FAV'
            idp_id = f"idp-{ULID()}"

            # The request model has enforced protocol/field consistency, and
            # the preset was checked above.
            idp = IdPServer(id=idp_id, **columns)

            db.add(idp)
            _claim_audience(db, tenant_id, columns)
            db.refresh(idp)

            logger.info(f"Created IdP: {idp.name}", context={
                "idp_id": idp.id,
                "tenant_id": tenant_id,
                "admin_type": getattr(admin_type, "value", admin_type),
                "issuer": idp.issuer
            })

            # Audit successful creation
            audit.log(
                action="idp_create",
                admin=admin,
                admin_type=admin_type,
                tenant_id=tenant_id,
                success=True,
                resource_type="idp_server",
                resource_id=idp.id,
                details={
                    "idp_name": idp.name,
                    "issuer": idp.issuer,
                    "enabled": idp.enabled,
                    "supports_pkce": idp.supports_pkce,
                    "workload_kind": idp.workload_kind,
                },
                ip_address=client_ip(request),
                user_agent=request.headers.get('user-agent'),
                request_method=request.method,
                request_path=str(request.url.path),
                db=db
            )
            # Published after the request's commit (`invalidate_proxy_cache`).
            _published(request, tenant_id, idp.id, "create")

            return IdPDetailResponse(
                idp=idp_view(idp, []),
                is_reachable=None,
                last_test_at=None,
                accessed_by=extract_user_context(admin)
            )

        except HTTPException:
            raise
        except Exception as e:
            logger.error("Failed to create IdP", context={
                "tenant_id": tenant_id,
                "error": str(e)
            }, exc_info=True)

            # Audit failed creation
            audit.log(
                action="idp_create",
                admin=admin,
                admin_type=admin_type,
                tenant_id=tenant_id,
                success=False,
                resource_type="idp_server",
                details={
                    "error": str(e),
                    "idp_name": idp_config.name
                },
                ip_address=client_ip(request),
                user_agent=request.headers.get('user-agent'),
                request_method=request.method,
                request_path=str(request.url.path),
                db=db
            )

            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Failed to create Identity Provider: {str(e)}"
            )


    @router.patch(
        "/{idp_id}",
        response_model=IdPDetailResponse,
        summary="Update Identity Provider",
        description="Update an existing Identity Provider configuration"
    )
    def update_idp(
        request: Request,
        idp_id: str,
        idp_update: IdPConfigUpdateRequest,
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.IDENTITY_PROVIDERS)),
        _: Any = Depends(require_permission(Permission.IDP_SERVER_UPDATE)),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
        db: Session = Depends(get_db)
    ) -> IdPDetailResponse:
        """
        Update Identity Provider configuration

        Path Parameters:
        - idp_id: Identity Provider ID

        Request Body:
        - Partial IdP configuration to update

        Returns:
        - Updated IdP configuration
        """
        admin, tenant_id, admin_type = admin_and_tenant
        _assert_idp_urls_allowed(idp_update, tenant_id)

        try:
            # Get IdP with tenant filter
            idp = db.query(IdPServer).filter(
                IdPServer.id == idp_id,
                IdPServer.tenant_id == tenant_id
            ).first()

            if not idp:
                # Audit failed access attempt
                audit.log(
                    action="idp_update",
                    admin=admin,
                    admin_type=admin_type,
                    tenant_id=tenant_id,
                    success=False,
                    resource_type="idp_server",
                    resource_id=idp_id,
                    details={"error": "IdP not found"},
                    ip_address=client_ip(request),
                    user_agent=request.headers.get('user-agent'),
                    request_method=request.method,
                    request_path=str(request.url.path),
                    db=db
                )

                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail=f"Identity Provider '{idp_id}' not found"
                )

            _refuse_unavailable_protocol(idp, "changed")

            # Track changes for audit
            changes = {}

            # Update fields if provided. Only the common fields and those of
            # a registered protocol are written: the request model has
            # refused any other that carried a value.
            owned = IDENTITY_PROTOCOLS.owned_fields()
            update_data = idp_update.dict(exclude_unset=True)
            # `"protocol": null` names no protocol: the row keeps its own.
            if update_data.get("protocol") is None:
                update_data.pop("protocol", None)
            # A trust setting sent as null keeps its value.
            for field in TRUST_SETTING_DEFAULTS:
                if field in update_data and update_data[field] is None:
                    update_data.pop(field)

            # What was sent must belong to
            # the protocol the row has, or is given by this request.
            try:
                IDENTITY_PROTOCOLS.validate_update(
                    {column.name: getattr(idp, column.name) for column in IdPServer.__table__.columns},
                    update_data,
                )
            except ValueError as refusal:
                audit.log(
                    action="idp_update",
                    admin=admin,
                    admin_type=admin_type,
                    tenant_id=tenant_id,
                    success=False,
                    resource_type="idp_server",
                    resource_id=idp_id,
                    details={"error": str(refusal)},
                    ip_address=client_ip(request),
                    user_agent=request.headers.get('user-agent'),
                    request_method=request.method,
                    request_path=str(request.url.path),
                    db=db
                )
                raise HTTPException(status_code=422, detail=str(refusal))

            # The workload preset, for the row as the update leaves it; an
            # AWS IAM row's issuer follows its server id.
            after = {**_columns_of(idp), **{k: v for k, v in update_data.items() if k in owned}}
            before = _columns_of(idp)
            filled = _own_audience(db, tenant_id, before, after)
            after.update(filled)
            update_data.update(filled)
            _with_aws_iam_issuer(after, update_data.get("issuer"))
            # An issuer with trust bundle sources: its own rules first (they
            # name what to do about the sources).
            _refuse_bundle_changes(db, idp, after)
            try:
                workload_presets.check_idp(after)
            except workload_presets.PresetInvalid as refused:
                raise _preset_refusal(refused)
            _refuse_audience(db, tenant_id, before, after)
            _refuse_preset_taken(db, tenant_id, after, own_id=idp.id)
            _check_trust_settings(after, update_data, _source_count(db, idp))
            if any(after.get(c) != getattr(idp, c) for c in ("workload_kind", "spiffe_trust_domain", "issuer")):
                _refuse_orphaning(db, tenant_id, idp.id, after)
            if after.get("issuer") != idp.issuer:
                update_data["issuer"] = after["issuer"]

            # One OIDC IdP per issuer and tenant: a workload token's issuer
            # names exactly one IdP.
            new_issuer = update_data.get("issuer", idp.issuer)
            new_protocol = update_data.get("protocol", idp.protocol)
            if new_protocol == "oidc" and (new_issuer, new_protocol) != (idp.issuer, idp.protocol):
                taken = db.query(IdPServer).filter(
                    IdPServer.tenant_id == tenant_id,
                    IdPServer.protocol == "oidc",
                    IdPServer.issuer == new_issuer,
                    IdPServer.id != idp.id,
                ).first()
                if taken is not None:
                    _refuse_oidc_issuer_taken(taken)

            for field, value in update_data.items():
                if field in owned and hasattr(idp, field):
                    old_value = getattr(idp, field)
                    if old_value != value:
                        changes[field] = {"old": old_value, "new": value}
                        setattr(idp, field, value)

            if changes:
                idp.updated_at = datetime.now(timezone.utc)
                _claim_audience(db, tenant_id, after)
                db.refresh(idp)

                logger.info(f"Updated IdP: {idp.name}", context={
                    "idp_id": idp_id,
                    "tenant_id": tenant_id,
                    "admin_type": getattr(admin_type, "value", admin_type),
                    "changes": list(changes.keys())
                })

                # Audit successful update
                audit.log(
                    action="idp_update",
                    admin=admin,
                    admin_type=admin_type,
                    tenant_id=tenant_id,
                    success=True,
                    resource_type="idp_server",
                    resource_id=idp_id,
                    details={
                        "idp_name": idp.name,
                        "changes": changes
                    },
                    ip_address=client_ip(request),
                    user_agent=request.headers.get('user-agent'),
                    request_method=request.method,
                    request_path=str(request.url.path),
                    db=db
                )
                _published(request, tenant_id, idp_id, "update")
            else:
                logger.debug(f"No changes for IdP: {idp_id}")

            return IdPDetailResponse(
                idp=_idp_view_of(db, idp),
                is_reachable=None,
                last_test_at=None,
                accessed_by=extract_user_context(admin)
            )

        except HTTPException:
            raise
        except Exception as e:
            logger.error(f"Failed to update IdP: {idp_id}", context={
                "tenant_id": tenant_id,
                "error": str(e)
            }, exc_info=True)

            # Audit failed update
            audit.log(
                action="idp_update",
                admin=admin,
                admin_type=admin_type,
                tenant_id=tenant_id,
                success=False,
                resource_type="idp_server",
                resource_id=idp_id,
                details={"error": str(e)},
                ip_address=client_ip(request),
                user_agent=request.headers.get('user-agent'),
                request_method=request.method,
                request_path=str(request.url.path),
                db=db
            )

            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Failed to update Identity Provider: {str(e)}"
            )


    @router.delete(
        "/{idp_id}",
        status_code=status.HTTP_204_NO_CONTENT,
        summary="Delete Identity Provider",
        description=(
            "Delete an Identity Provider configuration. Refused with 409 while "
            "it is in use: by an OAuth app client (and the access configurations "
            "built on it), an MCP server or an agent identity of the tenant. The "
            "response lists them under `detail.used_by`."
        ),
        responses={
            409: {
                "model": IdPInUseRefusal,
                "description": "The Identity Provider is in use; `detail.used_by` lists what uses it.",
            }
        },
    )
    def delete_idp(
        request: Request,
        idp_id: str,
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.IDENTITY_PROVIDERS)),
        _: Any = Depends(require_permission(Permission.IDP_SERVER_DELETE)),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
        db: Session = Depends(get_db)
    ):
        """
        Delete Identity Provider

        Path Parameters:
        - idp_id: Identity Provider ID

        Returns:
        - 204 No Content on success
        """
        admin, tenant_id, admin_type = admin_and_tenant

        try:
            # Get IdP with tenant filter
            idp = db.query(IdPServer).filter(
                IdPServer.id == idp_id,
                IdPServer.tenant_id == tenant_id
            ).first()

            if not idp:
                # Audit failed deletion attempt
                audit.log(
                    action="idp_delete",
                    admin=admin,
                    admin_type=admin_type,
                    tenant_id=tenant_id,
                    success=False,
                    resource_type="idp_server",
                    resource_id=idp_id,
                    details={"error": "IdP not found"},
                    ip_address=client_ip(request),
                    user_agent=request.headers.get('user-agent'),
                    request_method=request.method,
                    request_path=str(request.url.path),
                    db=db
                )

                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail=f"Identity Provider '{idp_id}' not found"
                )

            _refuse_unavailable_protocol(idp, "deleted")

            used_by = _what_uses(db, tenant_id, idp_id)
            if used_by:
                raise Refusal(
                    status.HTTP_409_CONFLICT,
                    IN_USE,
                    (
                        f"Identity Provider '{idp.name}' is in use and is not deleted: "
                        + "; ".join(
                            f"{_USES[kind]}: {', '.join(row['name'] for row in rows)}"
                            for kind, rows in used_by.items()
                        )
                        + ". Remove or re-point these first."
                    ),
                    used_by=used_by,
                )

            # Store info for audit before deletion
            idp_name = idp.name
            idp_issuer = idp.issuer

            # Delete IdP
            db.delete(idp)
            _claim_audience(db, tenant_id, {})

            logger.info(f"Deleted IdP: {idp_name}", context={
                "idp_id": idp_id,
                "tenant_id": tenant_id,
                "admin_type": admin_type
            })

            # Audit successful deletion
            audit.log(
                action="idp_delete",
                admin=admin,
                admin_type=admin_type,
                tenant_id=tenant_id,
                success=True,
                resource_type="idp_server",
                resource_id=idp_id,
                details={
                    "idp_name": idp_name,
                    "issuer": idp_issuer
                },
                ip_address=client_ip(request),
                user_agent=request.headers.get('user-agent'),
                request_method=request.method,
                request_path=str(request.url.path),
                db=db
            )
            _published(request, tenant_id, idp_id, "delete")

            return None

        except HTTPException:
            raise
        except Exception as e:
            logger.error(f"Failed to delete IdP: {idp_id}", context={
                "tenant_id": tenant_id,
                "error": str(e)
            }, exc_info=True)

            # Audit failed deletion
            audit.log(
                action="idp_delete",
                admin=admin,
                admin_type=admin_type,
                tenant_id=tenant_id,
                success=False,
                resource_type="idp_server",
                resource_id=idp_id,
                details={"error": str(e)},
                ip_address=client_ip(request),
                user_agent=request.headers.get('user-agent'),
                request_method=request.method,
                request_path=str(request.url.path),
                db=db
            )

            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Failed to delete Identity Provider: {str(e)}"
            )


    @router.post(
        "/{idp_id}/test",
        response_model=IdPTestResponse,
        summary="Test Identity Provider",
        description="Test connectivity and configuration of an Identity Provider"
    )
    def test_idp(
        request: Request,
        idp_id: str,
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.IDENTITY_PROVIDERS)),
        _: Any = Depends(require_permission(Permission.IDP_SERVER_TEST)),
        db: Session = Depends(get_db)
    ) -> IdPTestResponse:
        """
        Test Identity Provider connectivity and configuration

        Path Parameters:
        - idp_id: Identity Provider ID

        Returns:
        - Test results including connectivity and endpoint availability
        """
        admin, tenant_id, admin_type = admin_and_tenant

        try:
            # Get IdP with tenant filter
            idp = db.query(IdPServer).filter(
                IdPServer.id == idp_id,
                IdPServer.tenant_id == tenant_id
            ).first()

            if not idp:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail=f"Identity Provider '{idp_id}' not found"
                )

            _refuse_unavailable_protocol(idp, "tested")
            _assert_idp_urls_allowed(idp)

            # Perform connectivity test
            with as_tenant_of(idp):
                test_result = block_on(_test_idp_connectivity(idp, timeout=10))

                # Perform OIDC discovery if available
                discovery_result = None
                if idp.well_known_url:
                    discovery_result = block_on(_perform_oidc_discovery(idp, timeout=10))

            logger.debug(f"Tested IdP: {idp.name}", context={
                "idp_id": idp_id,
                "tenant_id": tenant_id,
                "admin_type": getattr(admin_type, "value", admin_type),
                "connected": test_result.get('connected', False)
            })

            return IdPTestResponse(
                idp_id=idp_id,
                idp_name=idp.name,
                connected=test_result.get('connected', False),
                response_time_ms=test_result.get('response_time_ms'),
                endpoints_available=test_result.get('endpoints_available', {}),
                discovery_works=test_result.get('discovery_works', False),
                error=test_result.get('error'),
                tested_at=datetime.now(timezone.utc).isoformat(),
                tested_by=extract_user_context(admin)
            )

        except HTTPException:
            raise
        except Exception as e:
            logger.warning(f"Failed to test IdP: {idp_id}", context={
                "tenant_id": tenant_id,
                "error": str(e)
            })

            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Failed to test Identity Provider: {str(e)}"
            )


    @router.post(
        "/{idp_id}/verify-token",
        response_model=IdPVerifyTokenResponse,
        summary="Verify a token",
        description=(
            "Verify a token as a credential of this identity provider, check by check, "
            "with the verifier the gateway authenticates with and without its side effects. "
            "The token is never stored and never logged: the audit entry records the "
            "provider, whether it verified and the names of the failed checks. 503 "
            "`verify_token_core_unavailable` when the gateway cannot be asked."
        ),
    )
    def verify_token(
        request: Request,
        idp_id: str,
        body: IdPVerifyTokenRequest,
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.IDENTITY_PROVIDERS)),
        _: Any = Depends(require_permission(Permission.IDP_SERVER_TEST)),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
        db: Session = Depends(get_db)
    ) -> IdPVerifyTokenResponse:
        admin, tenant_id, admin_type = admin_and_tenant
        idp = db.query(IdPServer).filter(
            IdPServer.id == idp_id,
            IdPServer.tenant_id == tenant_id
        ).first()
        if not idp:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Identity Provider '{idp_id}' not found"
            )
        if not body.token or len(body.token) > MAX_VERIFY_TOKEN_LENGTH:
            raise Refusal(
                422,
                "verify_token_invalid",
                f"token must be 1 to {MAX_VERIFY_TOKEN_LENGTH} characters",
            )

        def audited(verified: Optional[bool], failed: list, error: Optional[str] = None) -> None:
            # Never the token, nor anything read from it.
            details: Dict[str, Any] = {"idp_server_id": idp_id, "verified": verified, "failed_checks": failed}
            if error:
                details["error"] = error
            audit.log(
                action="idp_verify_token",
                admin=admin,
                admin_type=admin_type,
                tenant_id=tenant_id,
                success=error is None,
                resource_type="idp_server",
                resource_id=idp_id,
                details=details,
                ip_address=client_ip(request),
                user_agent=request.headers.get('user-agent'),
                request_method=request.method,
                request_path=str(request.url.path),
                db=db
            )

        try:
            answer = core_identity_client.verify_token(tenant_id, idp_id, body.token, body.resource_group_id)
            verdict = IdPVerifyTokenResponse.model_validate(answer)
        except (core_identity_client.CoreUnavailable, ValidationError) as unavailable:
            reason = (
                str(unavailable)
                if isinstance(unavailable, core_identity_client.CoreUnavailable)
                else "the core's answer is not a verification result"
            )
            audited(None, [], error=reason)
            raise Refusal(
                status.HTTP_503_SERVICE_UNAVAILABLE,
                "verify_token_core_unavailable",
                f"The token cannot be verified now: {reason}.",
            )
        audited(verdict.verified, [c.check for c in verdict.checks if c.status == "fail"])
        return verdict

    @router.post(
        "/{idp_id}/discover",
        response_model=IdPDiscoveryResponse,
        summary="Perform OIDC Discovery",
        description="Perform OpenID Connect discovery for an Identity Provider"
    )
    def discover_idp(
        request: Request,
        idp_id: str,
        update_config: bool = False,
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.IDENTITY_PROVIDERS)),
        _: Any = Depends(require_permission(Permission.IDP_SERVER_UPDATE)),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
        db: Session = Depends(get_db)
    ) -> IdPDiscoveryResponse:
        """
        Perform OIDC discovery and optionally update IdP configuration

        Path Parameters:
        - idp_id: Identity Provider ID

        Query Parameters:
        - update_config: If true, update IdP config with discovered values

        Returns:
        - Discovery results and updated configuration
        """
        admin, tenant_id, admin_type = admin_and_tenant

        try:
            # Get IdP with tenant filter
            idp = db.query(IdPServer).filter(
                IdPServer.id == idp_id,
                IdPServer.tenant_id == tenant_id
            ).first()

            if not idp:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail=f"Identity Provider '{idp_id}' not found"
                )

            _refuse_unavailable_protocol(idp, "discovered")

            if not idp.well_known_url:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="IdP does not have a well-known URL configured"
                )

            _assert_idp_urls_allowed(idp)

            # Perform discovery
            with as_tenant_of(idp):
                discovery_result = block_on(_perform_oidc_discovery(idp, timeout=10))

            if discovery_result.get('refused'):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=discovery_result['error'],
                )
            if not discovery_result['success']:
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail=f"Discovery failed: {discovery_result.get('error')}"
                )

            metadata = discovery_result['metadata']
            updates_applied = {}

            # Update IdP config if requested
            if update_config:
                if metadata.get('authorization_endpoint'):
                    idp.authorization_endpoint = metadata['authorization_endpoint']
                    updates_applied['authorization_endpoint'] = metadata['authorization_endpoint']

                if metadata.get('token_endpoint'):
                    idp.token_endpoint = metadata['token_endpoint']
                    updates_applied['token_endpoint'] = metadata['token_endpoint']

                if metadata.get('userinfo_endpoint'):
                    idp.userinfo_endpoint = metadata['userinfo_endpoint']
                    updates_applied['userinfo_endpoint'] = metadata['userinfo_endpoint']

                if metadata.get('jwks_uri'):
                    idp.jwks_uri = metadata['jwks_uri']
                    updates_applied['jwks_uri'] = metadata['jwks_uri']

                if metadata.get('scopes_supported'):
                    idp.scopes_supported = metadata['scopes_supported']
                    updates_applied['scopes_supported'] = metadata['scopes_supported']

                # What an IdP advertises gets fetched later, so it answers to
                # the same policy as a URL an admin typed, and leads into no
                # private network but the provider's own.
                _assert_idp_urls_allowed(idp)
                for name in ("authorization_endpoint", "token_endpoint", "userinfo_endpoint", "jwks_uri"):
                    if name in updates_applied:
                        assert_allowed_answer(str(updates_applied[name]), idp.well_known_url, name)

                idp.updated_at = datetime.now(timezone.utc)
                db.flush()
                db.refresh(idp)

                # Audit successful discovery-driven config update
                audit.log(
                    action="idp_discover_update",
                    admin=admin,
                    admin_type=admin_type,
                    tenant_id=tenant_id,
                    success=True,
                    resource_type="idp_server",
                    resource_id=idp_id,
                    details={
                        "idp_name": idp.name,
                        "updated_fields": list(updates_applied.keys())
                    },
                    ip_address=client_ip(request),
                    user_agent=request.headers.get('user-agent'),
                    request_method=request.method,
                    request_path=str(request.url.path),
                    db=db
                )

            logger.debug(f"Performed discovery for IdP: {idp.name}", context={
                "idp_id": idp_id,
                "tenant_id": tenant_id,
                "admin_type": getattr(admin_type, "value", admin_type),
                "update_config": update_config,
                "updates_count": len(updates_applied)
            })

            return IdPDiscoveryResponse(
                idp_id=idp_id,
                idp_name=idp.name,
                discovery_successful=True,
                authorization_endpoint=idp.authorization_endpoint,
                token_endpoint=idp.token_endpoint,
                jwks_uri=idp.jwks_uri,
                userinfo_endpoint=idp.userinfo_endpoint,
                scopes_supported=idp.scopes_supported,
                supports_pkce=idp.supports_pkce,
                supports_client_credentials=idp.supports_client_credentials,
                supports_refresh_tokens=idp.supports_refresh_tokens,
                cache_ttl_seconds=idp.discovery_cache_ttl,
                discovered_at=datetime.now(timezone.utc).isoformat()
            )

        except HTTPException:
            raise
        except Exception as e:
            logger.warning(f"Failed to discover IdP: {idp_id}", context={
                "tenant_id": tenant_id,
                "error": str(e)
            })

            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Failed to perform OIDC discovery: {str(e)}"
            )


    # =========================================================================
    # Trust bundles of a SPIFFE issuer: sources, distrust and re-trust, the
    # gateway's status, certificate verification
    # =========================================================================

    def _tenant_idp(db: Session, tenant_id: str, idp_id: str) -> IdPServer:
        idp = db.query(IdPServer).filter(IdPServer.id == idp_id, IdPServer.tenant_id == tenant_id).first()
        if idp is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Identity Provider '{idp_id}' not found")
        return idp

    def _tenant_source(db: Session, idp: IdPServer, source_id: str) -> IdPTrustBundleSource:
        source = (
            db.query(IdPTrustBundleSource)
            .filter(
                IdPTrustBundleSource.id == source_id,
                IdPTrustBundleSource.idp_server_id == idp.id,
                IdPTrustBundleSource.tenant_id == idp.tenant_id,
            )
            .first()
        )
        if source is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Trust bundle source '{source_id}' not found")
        return source

    def _actor(admin: Any) -> str:
        return str(getattr(admin, "username", None) or getattr(admin, "id", None) or "unknown")

    def _refuse_distrusted(idp: IdPServer) -> None:
        if idp.trust_bundle_distrusted_at is not None:
            raise Refusal(
                status.HTTP_409_CONFLICT,
                "trust_bundle_distrusted",
                f"The trust domain {idp.spiffe_trust_domain} is distrusted: its sources change only with its "
                "re-trust, which carries their material",
                idp_server_id=idp.id,
            )

    def _delete_snapshots(db: Session, source_ids: list) -> int:
        if not source_ids:
            return 0
        return (
            db.query(IdPTrustBundleSnapshot)
            .filter(IdPTrustBundleSnapshot.source_id.in_(source_ids))
            .delete(synchronize_session=False)
        )

    def _url_problem(url: Any) -> Optional[str]:
        """None for an endpoint URL a source may hold, else the problem."""
        import re
        from urllib.parse import urlsplit

        if not isinstance(url, str) or not url:
            return "url_invalid"
        scheme = url.split(":", 1)[0].lower() if ":" in url else ""
        if scheme != "https" or not url.startswith("https://"):
            return "url_not_https"
        if len(url) > 2048 or not re.fullmatch(r"https://[^\s?#@]+", url):
            return "url_invalid"
        try:
            parts = urlsplit(url)
        except ValueError:
            return "url_invalid"
        return None if parts.hostname else "url_invalid"

    def _checked_pem(field: str, text: Any, **context: Any) -> None:
        try:
            trust_bundle_pem.authorities(text if isinstance(text, str) else "")
        except trust_bundle_pem.PemInvalid as refused:
            raise _pem_refusal(field, refused, **context) from None

    def _validate_source(
        db: Session, idp: IdPServer, kind: str, values: Dict[str, Any], own_id: Optional[str]
    ) -> None:
        """422 `trust_bundle_invalid` for a source a save would leave wrong:
        a field its kind does not take, its endpoint URL, its endpoint
        SPIFFE ID, its bootstrap PEM, its PEM (in that order)."""
        for field in _MATERIAL_FIELDS:
            if values.get(field) is not None and field not in SOURCE_FIELDS[kind]:
                raise _bundle_refusal(field, "field_not_for_kind", f"a {kind} source takes no {field}")
        if kind in (SOURCE_KIND_HTTPS_WEB, SOURCE_KIND_HTTPS_SPIFFE):
            url = values.get("url")
            problem = _url_problem(url)
            if problem:
                raise _bundle_refusal(
                    "url", problem,
                    "url must be an https URL of at most 2048 characters with no query, fragment or user part",
                )
            _assert_url_allowed(url)
            taken = db.query(IdPTrustBundleSource.id).filter(
                IdPTrustBundleSource.idp_server_id == idp.id, IdPTrustBundleSource.url == url
            )
            if own_id is not None:
                taken = taken.filter(IdPTrustBundleSource.id != own_id)
            if taken.first() is not None:
                raise _bundle_refusal("url", "duplicate_url", "another source of this issuer has this URL")
        if kind == SOURCE_KIND_HTTPS_SPIFFE:
            endpoint = values.get("endpoint_spiffe_id")
            try:
                parsed = spiffe_id.parse(endpoint) if isinstance(endpoint, str) else None
            except spiffe_id.InvalidSpiffeId:
                parsed = None
            if parsed is None or not parsed.has_path:
                raise _bundle_refusal(
                    "endpoint_spiffe_id", "endpoint_spiffe_id_invalid",
                    "endpoint_spiffe_id must be the SPIFFE ID (with a path) the endpoint's X.509-SVID names",
                )
            bootstrap = values.get("bootstrap_pem")
            if parsed.trust_domain == idp.spiffe_trust_domain:
                if bootstrap is None:
                    raise _bundle_refusal(
                        "bootstrap_pem", "bootstrap_required",
                        "an endpoint in the issuer's own trust domain needs the bootstrap PEM that verifies it "
                        "until its first bundle",
                    )
                _checked_pem("bootstrap_pem", bootstrap)
            else:
                other = (
                    db.query(IdPServer.id)
                    .filter(
                        IdPServer.tenant_id == idp.tenant_id,
                        IdPServer.workload_kind == workload_presets.SPIFFE,
                        IdPServer.spiffe_trust_domain == parsed.trust_domain,
                    )
                    .first()
                )
                if other is None:
                    raise _bundle_refusal(
                        "endpoint_spiffe_id", "endpoint_trust_domain_unknown",
                        f"no SPIFFE issuer of this tenant has the trust domain {parsed.trust_domain}, whose "
                        "authorities would verify the endpoint",
                    )
                if bootstrap is not None:
                    raise _bundle_refusal(
                        "bootstrap_pem", "bootstrap_forbidden",
                        f"the endpoint is verified with the authorities of {parsed.trust_domain}'s issuer: no "
                        "bootstrap PEM is taken",
                    )
        if kind == SOURCE_KIND_PEM:
            if values.get("pem") is None:
                raise _bundle_refusal("pem", "pem_required", "a pem source needs its PEM")
            _checked_pem("pem", values["pem"])

    def _assert_url_allowed(url: str) -> None:
        # The core fetches the endpoint: the outbound policy refuses it at
        # write time as it does every identity provider URL.
        assert_allowed_url(url, "url")

    def _audit_source(request, db, admin, admin_type, tenant_id, action, before, after, source_id) -> None:
        admin_audit.record(
            request, db, admin, admin_type, action=action, resource_type="idp_trust_bundle_source",
            resource_id=source_id, tenant_id=tenant_id, before=before, after=after,
        )

    @router.get(
        "/{idp_id}/trust-bundle-sources",
        response_model=TrustBundleSourceListResponse,
        summary="The trust bundle sources of a SPIFFE issuer",
        description=(
            "Oldest first (`created_at`, then `id`). Each PEM document is answered as its summary (subject, "
            "SHA-256 and notAfter of each authority), never the PEM. The same objects as the issuer's "
            "`trust_bundle_sources`."
        ),
    )
    def list_trust_bundle_sources(
        idp_id: str,
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.IDENTITY_PROVIDERS)),
        _: Any = Depends(require_permission(Permission.IDP_SERVER_READ)),
        db: Session = Depends(get_db),
    ) -> TrustBundleSourceListResponse:
        _admin, tenant_id, _admin_type = admin_and_tenant
        idp = _tenant_idp(db, tenant_id, idp_id)
        items = trust_bundle_source_list(trust_bundle_sources_of(db, tenant_id, [idp.id])[idp.id])
        return TrustBundleSourceListResponse(items=items, total=len(items))

    @router.post(
        "/{idp_id}/trust-bundle-sources",
        response_model=TrustBundleSourceResponse,
        status_code=status.HTTP_201_CREATED,
        summary="Add a trust bundle source to a SPIFFE issuer",
        description=(
            "A SPIFFE bundle endpoint (`https_web`, verified under Web PKI; `https_spiffe`, verified by its "
            "X.509-SVID) or a static PEM of the trust domain's authorities; at most 8 per issuer. Refused "
            "while the trust domain is distrusted (409 `trust_bundle_distrusted`) and on an issuer with a "
            "JWKS URI (422 `idp_preset_invalid`, `jwks_uri_with_trust_bundle`). Every gateway replica loads "
            "it on the change notification."
        ),
    )
    def create_trust_bundle_source(
        request: Request,
        idp_id: str,
        body: TrustBundleSourceCreateRequest,
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.IDENTITY_PROVIDERS)),
        _: Any = Depends(require_permission(Permission.IDP_SERVER_UPDATE)),
        db: Session = Depends(get_db),
    ) -> TrustBundleSourceResponse:
        admin, tenant_id, admin_type = admin_and_tenant
        idp = _tenant_idp(db, tenant_id, idp_id)
        _refuse_unavailable_protocol(idp, "changed")
        if idp.workload_kind != workload_presets.SPIFFE:
            raise _bundle_refusal(None, "not_spiffe", "only a SPIFFE issuer has trust bundle sources")
        _refuse_distrusted(idp)
        if idp.jwks_uri:
            raise _jwks_with_bundle()
        if _source_count(db, idp) >= MAX_TRUST_BUNDLE_SOURCES:
            raise _bundle_refusal(
                None, "too_many_sources", f"a trust domain has at most {MAX_TRUST_BUNDLE_SOURCES} sources"
            )
        values = body.model_dump(include=set(_MATERIAL_FIELDS))
        _validate_source(db, idp, body.kind, values, own_id=None)
        now = datetime.now(timezone.utc)
        source = IdPTrustBundleSource(
            id=f"tbsrc-{ULID()}", tenant_id=tenant_id, idp_server_id=idp.id, kind=body.kind, label=body.label,
            url=values["url"], endpoint_spiffe_id=values["endpoint_spiffe_id"],
            bootstrap_pem=values["bootstrap_pem"], pem=values["pem"], created_at=now, updated_at=now,
        )
        db.add(source)
        try:
            db.flush()
        except IntegrityError:
            db.rollback()
            raise _bundle_refusal("url", "duplicate_url", "another source of this issuer has this URL") from None
        view = trust_bundle_source_view(source)
        _audit_source(request, db, admin, admin_type, tenant_id, "idp.trust_bundle_source.create", None, view, source.id)
        # Published after the request's commit: every replica loads the source.
        _published(request, tenant_id, idp.id, "update")
        return TrustBundleSourceResponse(**view)

    @router.patch(
        "/{idp_id}/trust-bundle-sources/{source_id}",
        response_model=TrustBundleSourceResponse,
        summary="Change a trust bundle source",
        description=(
            "Any field but its kind (422 `kind_immutable`). A change of the endpoint URL, endpoint SPIFFE ID "
            "or bootstrap PEM deletes the source's stored snapshot (a snapshot never outlives the "
            "configuration it was fetched under), and every replica reloads the source from scratch."
        ),
    )
    def update_trust_bundle_source(
        request: Request,
        idp_id: str,
        source_id: str,
        body: TrustBundleSourceUpdateRequest,
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.IDENTITY_PROVIDERS)),
        _: Any = Depends(require_permission(Permission.IDP_SERVER_UPDATE)),
        db: Session = Depends(get_db),
    ) -> TrustBundleSourceResponse:
        admin, tenant_id, admin_type = admin_and_tenant
        idp = _tenant_idp(db, tenant_id, idp_id)
        source = _tenant_source(db, idp, source_id)
        _refuse_unavailable_protocol(idp, "changed")
        _refuse_distrusted(idp)
        sent = body.model_dump(exclude_unset=True)
        if "kind" in sent and sent["kind"] != source.kind:
            raise _bundle_refusal("kind", "kind_immutable", "the kind of a source cannot change: remove it and add another")
        sent.pop("kind", None)
        if "label" in sent and sent["label"] is None:
            sent.pop("label")
        values = {field: getattr(source, field) for field in _MATERIAL_FIELDS}
        values.update({k: v for k, v in sent.items() if k in _MATERIAL_FIELDS})
        _validate_source(db, idp, source.kind, values, own_id=source.id)
        before = trust_bundle_source_view(source)
        refetch = any(values[f] != getattr(source, f) for f in _SNAPSHOT_FIELDS)
        changed = refetch or values["pem"] != source.pem or sent.get("label", source.label) != source.label
        if not changed:
            return TrustBundleSourceResponse(**before)
        for field, value in values.items():
            setattr(source, field, value)
        if "label" in sent:
            source.label = sent["label"]
        source.updated_at = datetime.now(timezone.utc)
        if refetch:
            _delete_snapshots(db, [source.id])
        try:
            db.flush()
        except IntegrityError:
            db.rollback()
            raise _bundle_refusal("url", "duplicate_url", "another source of this issuer has this URL") from None
        view = trust_bundle_source_view(source)
        _audit_source(request, db, admin, admin_type, tenant_id, "idp.trust_bundle_source.update", before, view, source.id)
        _published(request, tenant_id, idp.id, "update")
        return TrustBundleSourceResponse(**view)

    @router.delete(
        "/{idp_id}/trust-bundle-sources/{source_id}",
        status_code=status.HTTP_204_NO_CONTENT,
        summary="Remove a trust bundle source",
        description=(
            "Refused while the trust domain is distrusted (409 `trust_bundle_distrusted`); when it would "
            "leave fewer sources than the quorum (422 `quorum_above_sources`); and when it is the last "
            "source while agent identities bound to mtls use the issuer (409 `idp_change_orphans_agents`)."
        ),
    )
    def delete_trust_bundle_source(
        request: Request,
        idp_id: str,
        source_id: str,
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.IDENTITY_PROVIDERS)),
        _: Any = Depends(require_permission(Permission.IDP_SERVER_UPDATE)),
        db: Session = Depends(get_db),
    ):
        from app.database.models.agent_identity import AgentIdentity

        admin, tenant_id, admin_type = admin_and_tenant
        idp = _tenant_idp(db, tenant_id, idp_id)
        source = _tenant_source(db, idp, source_id)
        _refuse_unavailable_protocol(idp, "changed")
        _refuse_distrusted(idp)
        remaining = _source_count(db, idp) - 1
        if remaining == 0:
            bound_query = db.query(AgentIdentity.id).filter(
                AgentIdentity.tenant_id == tenant_id,
                AgentIdentity.idp_server_id == idp.id,
                AgentIdentity.credential_binding == "mtls",
                AgentIdentity.deleted_at.is_(None),
            )
            # The refusal names the first MAX_ORPHANS_NAMED and counts them all.
            bound = [
                row.id
                for row in bound_query.order_by(AgentIdentity.id).limit(workload_presets.MAX_ORPHANS_NAMED)
            ]
            if bound:
                raise Refusal(
                    status.HTTP_409_CONFLICT,
                    "idp_change_orphans_agents",
                    (
                        "This is the issuer's last trust bundle source and agent identities bound to mtls "
                        "authenticate only with its certificates; change their binding or re-point them first."
                    ),
                    agent_ids=bound,
                    agents_total=bound_query.count(),
                )
        elif remaining < idp.trust_bundle_quorum:
            raise _bundle_refusal(
                "trust_bundle_quorum",
                "quorum_above_sources",
                f"removing it would leave {remaining} source(s) for a quorum of {idp.trust_bundle_quorum}: lower "
                "the quorum first",
            )
        before = trust_bundle_source_view(source)
        db.delete(source)
        db.flush()
        _audit_source(request, db, admin, admin_type, tenant_id, "idp.trust_bundle_source.delete", before, None, source_id)
        _published(request, tenant_id, idp.id, "update")
        return None

    def _distrusted_items(db: Session, tenant_id: str, idp_id: str) -> list:
        from app.database.models.assurance_inbox import INBOX_STATE_RESOLVED, AssuranceInboxItem

        return (
            db.query(AssuranceInboxItem)
            .filter(
                AssuranceInboxItem.tenant_id == tenant_id,
                AssuranceInboxItem.fingerprint == f"{DISTRUSTED_FINGERPRINT_PREFIX}{idp_id}",
                AssuranceInboxItem.state != INBOX_STATE_RESOLVED,
            )
            .all()
        )

    def _distrust_state(idp: IdPServer) -> Dict[str, Any]:
        return {
            "trust_bundle_distrusted_at": _iso(idp.trust_bundle_distrusted_at),
            "trust_bundle_distrusted_by": idp.trust_bundle_distrusted_by,
            "trust_bundle_distrust_reason": idp.trust_bundle_distrust_reason,
            "trust_bundle_retrusted_at": _iso(idp.trust_bundle_retrusted_at),
        }

    @router.post(
        "/{idp_id}/trust-bundle/distrust",
        response_model=TrustBundleDistrustResponse,
        summary="Distrust a SPIFFE trust domain now",
        description=(
            "An emergency action: every credential of the trust domain (certificates, and JWT-SVIDs verified "
            "against its bundles) is refused by every gateway replica on the change notification, and within "
            "30 seconds by one that missed it, until a re-trust and a bundle loaded after it. The stored "
            "snapshots of its endpoint sources are deleted. Works with the gateway unreachable (a database "
            "write). Raises a critical Assurance Inbox item. 409 `trust_bundle_already_distrusted`; 422 "
            "`trust_bundle_not_configured` for an issuer with no trust bundle source."
        ),
    )
    def distrust_trust_bundle(
        request: Request,
        idp_id: str,
        body: TrustBundleDistrustRequest,
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.IDENTITY_PROVIDERS)),
        _: Any = Depends(require_permission(Permission.IDP_SERVER_UPDATE)),
        db: Session = Depends(get_db),
    ) -> TrustBundleDistrustResponse:
        from app.services.assurance_inbox import AssuranceInboxService

        admin, tenant_id, admin_type = admin_and_tenant
        idp = _tenant_idp(db, tenant_id, idp_id)
        sources = trust_bundle_sources_of(db, tenant_id, [idp.id])[idp.id]
        if idp.workload_kind != workload_presets.SPIFFE or not sources:
            raise Refusal(
                422,
                "trust_bundle_not_configured",
                "This identity provider has no trust bundle: only a SPIFFE issuer with trust bundle sources is "
                "distrusted",
                idp_server_id=idp.id,
            )
        if idp.trust_bundle_distrusted_at is not None:
            raise Refusal(
                status.HTTP_409_CONFLICT,
                "trust_bundle_already_distrusted",
                f"The trust domain {idp.spiffe_trust_domain} is already distrusted (since "
                f"{_iso(idp.trust_bundle_distrusted_at)})",
                idp_server_id=idp.id,
            )
        before = _distrust_state(idp)
        now = datetime.now(timezone.utc)
        actor = _actor(admin)
        idp.trust_bundle_distrusted_at = now
        idp.trust_bundle_distrusted_by = actor
        idp.trust_bundle_distrust_reason = body.reason
        idp.updated_at = now
        deleted = _delete_snapshots(db, [s.id for s in sources])
        db.flush()
        admin_audit.record(
            request, db, admin, admin_type, action="idp.trust_bundle.distrust", resource_type="idp_server",
            resource_id=idp.id, tenant_id=tenant_id, before=before, after=_distrust_state(idp),
            details={"reason": body.reason, "trust_domain": idp.spiffe_trust_domain, "snapshots_deleted": deleted},
        )
        AssuranceInboxService().raise_item(
            db,
            tenant_id=tenant_id,
            category=INBOX_CATEGORY_IDENTITY,
            severity="critical",
            fingerprint=f"{DISTRUSTED_FINGERPRINT_PREFIX}{idp.id}",
            title=(
                f"The trust domain {idp.spiffe_trust_domain} is distrusted: every credential of it is refused "
                "until it is re-trusted"
            )[:500],
            evidence={
                "idp_server_id": idp.id,
                "trust_domain": idp.spiffe_trust_domain,
                "distrusted_by": actor,
                "reason": body.reason,
                "actions": [
                    {"label": "Open the identity provider", "console": f"idps:{idp.id}"},
                    {"label": "What to do in a trust bundle incident", "href": TRUST_BUNDLE_DOCS},
                ],
            },
        )
        _published(request, tenant_id, idp.id, "update")
        return TrustBundleDistrustResponse(
            idp=idp_view(idp, sources),
            distrust={"distrusted_at": _iso(now), "effective_within_s": DISTRUST_EFFECTIVE_WITHIN_S},
        )

    @router.post(
        "/{idp_id}/trust-bundle/retrust",
        response_model=TrustBundleRetrustResponse,
        summary="Re-trust a distrusted SPIFFE trust domain",
        description=(
            "The trust domain typed (`confirm_trust_domain`), and the new material of every source that "
            "has material: the PEM of every pem source, the bootstrap PEM of every https_spiffe source in the "
            "issuer's own trust domain, and of no other (problems `source_material_required`, "
            "`source_material_forbidden`, `source_unknown`): a re-trust always states which authorities are "
            "trusted again. It replaces that material, deletes the stored snapshots, clears the distrust and "
            "records the re-trust instant: each replica refuses the trust domain until it has loaded a bundle "
            "at or after it (`state_hint: awaiting_fetch`). 409 `trust_bundle_not_distrusted`."
        ),
    )
    def retrust_trust_bundle(
        request: Request,
        idp_id: str,
        body: TrustBundleRetrustRequest,
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.IDENTITY_PROVIDERS)),
        _: Any = Depends(require_permission(Permission.IDP_SERVER_UPDATE)),
        db: Session = Depends(get_db),
    ) -> TrustBundleRetrustResponse:
        from app.database.models.assurance_inbox import DISPOSITION_FIXED
        from app.services.assurance_inbox import AssuranceInboxService

        admin, tenant_id, admin_type = admin_and_tenant
        idp = _tenant_idp(db, tenant_id, idp_id)
        if idp.trust_bundle_distrusted_at is None:
            raise Refusal(
                status.HTTP_409_CONFLICT,
                "trust_bundle_not_distrusted",
                f"The trust domain {idp.spiffe_trust_domain} is not distrusted",
                idp_server_id=idp.id,
            )
        if body.confirm_trust_domain != idp.spiffe_trust_domain:
            raise _bundle_refusal(
                "confirm_trust_domain", "confirm_mismatch", "confirm_trust_domain is not this issuer's trust domain"
            )
        sources = trust_bundle_sources_of(db, tenant_id, [idp.id])[idp.id]
        by_id = {s.id: s for s in sources}

        def material_field(source: IdPTrustBundleSource) -> Optional[str]:
            if source.kind == SOURCE_KIND_PEM:
                return "pem"
            if source.kind == SOURCE_KIND_HTTPS_SPIFFE and source.endpoint_spiffe_id:
                try:
                    if spiffe_id.parse(source.endpoint_spiffe_id).trust_domain == idp.spiffe_trust_domain:
                        return "bootstrap_pem"
                except spiffe_id.InvalidSpiffeId:
                    return None
            return None

        given: Dict[str, Any] = {}
        for item in body.sources:
            source = by_id.get(item.id)
            if source is None or item.id in given:
                raise _bundle_refusal(
                    "sources", "source_unknown", f"{item.id} is not a source of this issuer, or is named twice",
                )
            wanted = material_field(source)
            sent = {k: v for k, v in (("pem", item.pem), ("bootstrap_pem", item.bootstrap_pem)) if v is not None}
            if wanted is None or set(sent) - {wanted}:
                raise _bundle_refusal(
                    "sources", "source_material_forbidden",
                    f"source {item.id} ({source.kind}) takes no material at a re-trust but its own",
                )
            if wanted not in sent:
                raise _bundle_refusal("sources", "source_material_required", f"source {item.id} needs its {wanted}")
            _checked_pem(wanted, sent[wanted], source_id=item.id)
            given[item.id] = (wanted, sent[wanted])
        missing = [s.id for s in sources if material_field(s) is not None and s.id not in given]
        if missing:
            raise _bundle_refusal(
                "sources", "source_material_required",
                "every pem source and every https_spiffe source of the own trust domain needs its material: "
                + ", ".join(missing),
            )
        before = {**_distrust_state(idp), "sources": trust_bundle_source_list(sources)}
        now = datetime.now(timezone.utc)
        for source_id, (field, value) in given.items():
            setattr(by_id[source_id], field, value)
            by_id[source_id].updated_at = now
        deleted = _delete_snapshots(db, [s.id for s in sources])
        idp.trust_bundle_distrusted_at = None
        idp.trust_bundle_distrusted_by = None
        idp.trust_bundle_distrust_reason = None
        idp.trust_bundle_retrusted_at = now
        idp.updated_at = now
        db.flush()
        admin_audit.record(
            request, db, admin, admin_type, action="idp.trust_bundle.retrust", resource_type="idp_server",
            resource_id=idp.id, tenant_id=tenant_id, before=before,
            after={**_distrust_state(idp), "sources": trust_bundle_source_list(sources)},
            details={"trust_domain": idp.spiffe_trust_domain, "snapshots_deleted": deleted,
                     "sources_replaced": sorted(given)},
        )
        inbox = AssuranceInboxService()
        for item in _distrusted_items(db, tenant_id, idp.id):
            inbox.resolve(
                db, item, admin=_actor(admin), disposition=DISPOSITION_FIXED,
                note=f"Re-trusted by {_actor(admin)}: the trust domain is trusted again once a bundle loads after it.",
            )
        _published(request, tenant_id, idp.id, "update")
        return TrustBundleRetrustResponse(idp=idp_view(idp, sources))

    @router.get(
        "/{idp_id}/trust-bundle-status",
        response_model=TrustBundleStatusResponse,
        summary="The trust bundle state of a SPIFFE issuer, as one gateway instance serves it",
        description=(
            "Asks the gateway: the issuer's state, each source's (with what verified it, its last success "
            "and error code, when it goes stale), the merged X.509 and JWT authorities with their source "
            "counts and kid conflicts, the revocation caches and the tenant's denials, as seen by the instance "
            "that answers (`instance_id`; the gateway's metrics give the fleet's view). A SPIFFE issuer with no "
            "source yet answers `state: not_loaded` with `detail: no_trust_bundle_source`, without asking the "
            "gateway; 422 `trust_bundle_not_configured` for an issuer that is not SPIFFE; 503 "
            "`trust_bundle_status_core_unavailable` when the gateway cannot be asked."
        ),
    )
    def trust_bundle_status(
        idp_id: str,
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.IDENTITY_PROVIDERS)),
        _: Any = Depends(require_permission(Permission.IDP_SERVER_READ)),
        db: Session = Depends(get_db),
    ) -> TrustBundleStatusResponse:
        _admin, tenant_id, _admin_type = admin_and_tenant
        idp = _tenant_idp(db, tenant_id, idp_id)
        if idp.workload_kind != workload_presets.SPIFFE:
            raise Refusal(
                422,
                "trust_bundle_not_configured",
                "Only a SPIFFE issuer has trust bundles: this identity provider is not one",
                idp_server_id=idp.id,
            )
        if not _source_count(db, idp):
            # A valid state: the issuer exists and has no source yet. The
            # gateway reads only issuers that have one, so it is not asked.
            return TrustBundleStatusResponse(
                state="not_loaded", quorum=idp.trust_bundle_quorum, grace_s=idp.trust_bundle_grace_s,
                distrusted_at=_iso(idp.trust_bundle_distrusted_at), distrusted_by=idp.trust_bundle_distrusted_by,
                distrust_reason=idp.trust_bundle_distrust_reason, retrusted_at=_iso(idp.trust_bundle_retrusted_at),
                detail="no_trust_bundle_source",
            )
        try:
            answer = core_identity_client.trust_bundle_status(tenant_id, idp.id)
        except core_identity_client.TrustBundleUnknown:
            # The answering replica has not loaded the issuer yet (it does on
            # the change notification, or within its 30-second poll).
            return TrustBundleStatusResponse(state="not_loaded", quorum=idp.trust_bundle_quorum,
                                             grace_s=idp.trust_bundle_grace_s)
        except core_identity_client.CoreUnavailable as unavailable:
            raise Refusal(
                status.HTTP_503_SERVICE_UNAVAILABLE,
                "trust_bundle_status_core_unavailable",
                f"The gateway cannot be asked for the trust bundle state now: {unavailable}.",
            )
        try:
            return TrustBundleStatusResponse.model_validate(answer)
        except ValidationError:
            raise Refusal(
                status.HTTP_503_SERVICE_UNAVAILABLE,
                "trust_bundle_status_core_unavailable",
                "The gateway's answer is not a trust bundle status.",
            )

    @router.post(
        "/{idp_id}/verify-certificate",
        response_model=IdPVerifyCertificateResponse,
        summary="Verify a certificate",
        description=(
            "Verify a certificate chain (PEM, leaf first, at most 64 KiB) as a credential of this identity "
            "provider, check by check, with the verification the gateway authenticates with and without its "
            "side effects (a fetched revocation status is cached as on any request). A certificate is public: "
            "this checks the chain and the mapping, not possession of the key. Nothing is stored or logged "
            "beyond the audit entry (the provider, whether it verified, the names of the failed checks). 503 "
            "`verify_certificate_core_unavailable` when the gateway cannot be asked."
        ),
    )
    def verify_certificate(
        request: Request,
        idp_id: str,
        body: IdPVerifyCertificateRequest,
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.IDENTITY_PROVIDERS)),
        _: Any = Depends(require_permission(Permission.IDP_SERVER_TEST)),
        db: Session = Depends(get_db),
    ) -> IdPVerifyCertificateResponse:
        admin, tenant_id, admin_type = admin_and_tenant
        idp = _tenant_idp(db, tenant_id, idp_id)
        if not body.certificate_pem or len(body.certificate_pem.encode("utf-8")) > MAX_VERIFY_CERTIFICATE_BYTES:
            raise Refusal(
                422, "verify_certificate_invalid",
                f"certificate_pem must be 1 to {MAX_VERIFY_CERTIFICATE_BYTES} bytes of PEM",
            )

        def audited(verified: Optional[bool], failed: list, error: Optional[str] = None) -> None:
            # Never the certificate, nor anything read from it.
            details: Dict[str, Any] = {"idp_server_id": idp.id, "verified": verified, "failed_checks": failed}
            if error:
                details["error"] = error
            admin_audit.record(
                request, db, admin, admin_type, action="idp_verify_certificate", resource_type="idp_server",
                resource_id=idp.id, tenant_id=tenant_id, details=details,
                outcome=admin_audit.SUCCEEDED if error is None else admin_audit.FAILED,
            )

        try:
            answer = core_identity_client.verify_certificate(
                tenant_id, idp.id, body.certificate_pem, body.resource_group_id
            )
            # The leaf's full thumbprint, which a denial names, beside the
            # certificate's facts.
            facts = answer.get("certificate") if isinstance(answer.get("certificate"), dict) else None
            if answer.get("x5t_s256") is None and facts is not None:
                answer = {**answer, "x5t_s256": facts.get("x5t_s256")}
            verdict = IdPVerifyCertificateResponse.model_validate(answer)
        except (core_identity_client.CoreUnavailable, ValidationError) as unavailable:
            reason = (
                str(unavailable)
                if isinstance(unavailable, core_identity_client.CoreUnavailable)
                else "the gateway's answer is not a verification result"
            )
            audited(None, [], error=reason)
            raise Refusal(
                status.HTTP_503_SERVICE_UNAVAILABLE,
                "verify_certificate_core_unavailable",
                f"The certificate cannot be verified now: {reason}.",
            )
        audited(verdict.verified, [c.check for c in verdict.checks if c.status == "fail"])
        return verdict

    # Helper functions remain the same
    async def _test_idp_connectivity(idp: IdPServer, timeout: int = 10) -> Dict[str, Any]:
        """
        Test IdP connectivity

        Args:
            idp: Identity Provider instance
            timeout: Request timeout

        Returns:
            Connectivity test results
        """
        start_time = time.time()

        result = {
            'connected': False,
            'endpoints_available': {},
            'discovery_works': False,
            'response_time_ms': 0,
            'error': None
        }

        def refused(url: str, e: Exception) -> None:
            # The outbound policy's refusal is said, not just counted as down.
            if isinstance(e, OutboundRefused) and not result['error']:
                result['error'] = refusal_message(url, "Identity provider URL", e.reason)

        try:
            async with outbound_async_client(timeout=timeout, purpose="identity") as client:
                # Test well-known endpoint
                if idp.well_known_url:
                    try:
                        response = await client.get(idp.well_known_url)
                        if response.status_code == 200:
                            result['discovery_works'] = True
                            result['endpoints_available']['well_known'] = True
                        else:
                            result['endpoints_available']['well_known'] = False
                    except Exception as e:
                        result['endpoints_available']['well_known'] = False
                        refused(idp.well_known_url, e)
                        logger.debug(f"Well-known endpoint test failed: {str(e)}")

                # Test authorization endpoint
                if idp.authorization_endpoint:
                    try:
                        response = await client.get(idp.authorization_endpoint)
                        result['endpoints_available']['authorization'] = response.status_code < 500
                    except Exception as e:
                        result['endpoints_available']['authorization'] = False
                        refused(idp.authorization_endpoint, e)

                # Test token endpoint
                if idp.token_endpoint:
                    try:
                        response = await client.post(idp.token_endpoint, json={})
                        # Expect 4xx (bad request) not 5xx (server error)
                        result['endpoints_available']['token'] = response.status_code < 500
                    except Exception as e:
                        result['endpoints_available']['token'] = False
                        refused(idp.token_endpoint, e)

                # Overall connectivity
                result['connected'] = any(result['endpoints_available'].values())

        except Exception as e:
            result['error'] = str(e)
            logger.debug(f"IdP connectivity test failed: {str(e)}")

        result['response_time_ms'] = int((time.time() - start_time) * 1000)

        return result

    async def _perform_oidc_discovery(idp: IdPServer, timeout: int = 10) -> Dict[str, Any]:
        """
        Perform OIDC discovery for IdP

        Args:
            idp: Identity Provider instance
            timeout: Request timeout

        Returns:
            Discovery results
        """
        result = {
            'success': False,
            'metadata': {},
            'error': None
        }

        if not idp.well_known_url:
            result['error'] = "No well-known URL configured"
            return result

        try:
            async with outbound_async_client(timeout=timeout, purpose="identity") as client:
                response = await client.get(idp.well_known_url)

                if response.status_code == 200:
                    metadata = response.json()
                    result['success'] = True
                    result['metadata'] = metadata
                else:
                    result['error'] = f"Discovery failed with status {response.status_code}"

        except OutboundRefused as e:
            result['error'] = refusal_message(idp.well_known_url, "Identity provider URL", e.reason)
            result['refused'] = True
        except Exception as e:
            result['error'] = str(e)
            logger.debug(f"OIDC discovery failed: {str(e)}")

        return result

    return router