# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The `MCPServer` kind: an MCP server the tenant configured
(`/v1/admin/mcp-servers`).

    apiVersion: ai.brutor/config/v1
    kind: MCPServer
    metadata: {name: crm, description: The CRM's tools}
    spec:
      baseUrl: https://crm.example.com
      mcpEndpointPath: /mcp
      authType: bearer
      authToken: {secretRef: {env: CRM_MCP_TOKEN}}
      region: eu-west-1
      toolPricing: {currency: USD, defaultPerCall: 0.002, tools: {lookup_order: {perCall: 0.01}}}
      serverConfigs:                      # how it is reached and shown (/v1/admin/server-configs)
        - name: default
          isDefault: true
          displayName: CRM
    ---
    kind: MCPServer
    metadata: {name: tickets}
    spec:
      baseUrl: https://tickets.example.com
      authType: oauth_client_credentials
      serviceClientRef: {name: tickets-service}   # an OAuth app client of the tenant, by name

A configured instance only (the MCP catalogue is browsed and imported,
never declared; a server's deployment is the Enterprise Edition's and not
part of this kind). The name is the server's natural key, unique per
tenant. The settings are those of the admin API's create request, camelCase,
with its defaults; the static token of a `bearer` server is a reference
only (a server without one stores none). The identity provider and the
OAuth app client are named (`identityProviderRef`, `serviceClientRef`); of a
service-token server the identity provider is its client's.

The server's configurations (`serverConfigs`, the admin API's
`/v1/admin/server-configs`) are part of it: each, by its name (unique per
server), says how the gateway reaches the server for a user and how the
portal shows it, with the OAuth app client it signs users in with
(`oauthClientRef`, set when the configuration is created). A configuration
the document does not state is deleted, as any omitted part is. A change to
them needs the server configuration permissions (`server:config:*`), not
the server's. Which resource groups are granted a configuration is the
groups' (a `ResourceGroup` document binds a server's configuration by the
server and the configuration's name), so it is not stated here. A virtual
server's configurations are not part of any MCPServer.

What discovery finds (tools, resources, prompts, the protocol version, the
listener) is not part of the document: after the commit of an apply that
creates a server or changes what it is reached at, the control plane
discovers it (`mcp_capability_discovery`, a follow-up). Writes go through
`app/services/mcp_servers.py` and `app/services/server_configs.py`.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from fastapi import HTTPException
from pydantic import Field, ValidationError

from app.core import validation_errors

from app.api.v1.models.admin.mcp_server import ServerCreateRequest, ServerUpdateRequest
from app.api.v1.models.admin.server_config import ServerConfigCreate, ServerConfigUpdate
from app.core.admin_user.permissions import Permission
from app.core.refusal import Refusal
from app.database.models.idp_server import IdPServer
from app.database.models.mcp_server import BEARER_AUTH_TYPE, SERVICE_TOKEN_AUTH_TYPE, MCPServer
from app.database.models.oauth_app_client import OAuthAppClient
from app.database.models.server_config import ServerConfig
from app.database.tenant_rows import of_tenant
from app.services import currency_rates, mcp_servers, server_configs
from app.services.pricing import mcp_pricing
from app.api.v1.models.admin.governance_documents import McpGovernanceDocument
from app.api.v1.models.admin.mcp_limits_document import McpLimitsDocument
from app.services.config_as_code.kinds import closed, doc_case
from app.services.config_as_code.kinds.price_tables import MCP_TOOL_PRICING
from app.services.config_as_code.kinds.base import (
    FINGERPRINT,
    Context,
    KindHandler,
    KindPermissions,
    NameRef,
    Problem,
    SecretRef,
    Unplannable,
    camel_path,
    dump,
    resolve_secret,
    spec_from_request,
    stored_value,
)
from app.services.mcp.server import server_token, service_client
from app.services.tenant import outgoing

#: A stored token that does not open with this control plane's key.
UNREADABLE = "unreadable"
#: The request fields an MCPServer document does not state: its envelope,
#: its credential and references (stated by reference), the one-off review
#: of a create, what discovery derives, the version label.
NOT_SETTINGS = frozenset({
    "name", "description", "auth_token", "idp_id", "service_oauth_client_id", "metadata_review",
    "wants_listener", "version",
})
SETTINGS = tuple(f for f in ServerCreateRequest.model_fields if f not in NOT_SETTINGS)
#: The settings that are product documents, written in camelCase in files.
FILE_DOCUMENTS = ("tenant_limits", "tenant_governance")
#: What a change of makes a server's capabilities worth discovering again.
REACHED_AT = ("spec.baseUrl", "spec.mcpEndpointPath", "spec.authType", "spec.authToken", "spec.enabled",
              "spec.serviceClientRef", "spec.identityProviderRef")

#: The configuration request fields a server configuration entry does not
#: state: its backend (the server), its OAuth client (by reference) and its
#: resource groups (the groups' to grant).
CONFIG_NOT_SETTINGS = frozenset({"mcp_server_id", "virtual_server_id", "oauth_client_id", "group_ids"})
CONFIG_SETTINGS = tuple(f for f in ServerConfigCreate.model_fields if f not in CONFIG_NOT_SETTINGS)
OAUTH_AUTH_TYPES = ("oauth", "oauth2")

ServerConfigSpec = spec_from_request(
    "ServerConfigSpec",
    ServerConfigCreate,
    exclude=CONFIG_NOT_SETTINGS,
    doc="A configuration of the server: how the gateway reaches it for a user and how the portal shows it.",
    oauth_client_ref=(Optional[NameRef], Field(
        None, description="The OAuth app client users sign in with, by name (an OAuth server's configuration "
                          "needs one); set when the configuration is created")),
)

#: The members whose own keys are identifiers (a tool's name under `perTool`).
VERBATIM = frozenset({"per_tool"})

#: The server's tenant-wide limits as a file writes them: the closed MCP
#: limits document, in camelCase.
TenantLimitsDoc = closed.block(
    McpLimitsDocument,
    "Tenant-wide MCP limits of this server (camelCase): every group's limits on the server are folded with them, "
    "the most restrictive applying. An MCP limits document: execution (timeoutSeconds, maxConcurrencyPerUser, "
    "maxConcurrencyPerGroup), data (maxPayloadSizeMb), frequency (maxCallsPerMinute, maxCallsPerHour, "
    "maxCallsPerDay, burstLimit, cooldownSeconds, dailyWarningPercent) and perTool (keyed by tool name)",
    camel=True, verbatim=VERBATIM,
)
#: The server's tenant-wide governance as a file writes it (camelCase); the
#: admin API's check holds it at plan time.
TenantGovernanceDoc = closed.block(
    McpGovernanceDocument,
    "Tenant-wide default MCP governance of this server (camelCase): defaultToolAccess, defaultResourceAccess, "
    "defaultPromptAccess, defaultResourceTemplateAccess (enabled, approval_required or disabled) and "
    "approvalTimeoutSeconds, a ceiling on the approval window (min-wins with the group and filter windows); "
    "the most restrictive of it and the groups' applies",
    camel=True)

MCPServerSpec = spec_from_request(
    "MCPServerSpec",
    ServerCreateRequest,
    exclude=NOT_SETTINGS,
    doc="An MCP server the tenant configured; `metadata.name` is its name.",
    auth_token=(Optional[SecretRef], Field(None, description="The static token of a bearer server, by reference")),
    identity_provider_ref=(Optional[NameRef], Field(None, description="The tenant's identity provider, by name")),
    service_client_ref=(Optional[NameRef], Field(
        None, description="The OAuth app client of an oauth_client_credentials server, by name")),
    tool_pricing=(MCP_TOOL_PRICING.annotation, Field(None)),
    tenant_limits=(TenantLimitsDoc, Field(None)),
    tenant_governance=(TenantGovernanceDoc, Field(None)),
    server_configs=(List[ServerConfigSpec], Field(
        default_factory=list,
        description="The server's configurations, by name (unique per server); one not stated is deleted. The "
                    "resource groups granted one are the groups' (a ResourceGroup binds it).")),
)


def _by_name(ctx: Context, model: Any, name: str, what: str, document: str, path: str,
             problems: List[Problem]) -> Optional[str]:
    ids = [r.id for r in ctx.db.query(model.id).filter(model.tenant_id == ctx.tenant_id, model.name == name).all()]
    if len(ids) == 1:
        return ids[0]
    problems.append(Problem(document, path, f"{what} {name!r} " + ("is ambiguous: several have that name" if ids
                                                                   else "does not exist"),
                            "reference_ambiguous" if ids else "reference_unresolved"))
    return None


def _name(ctx: Context, model: Any, resource_id: Optional[str]) -> Optional[str]:
    if not resource_id:
        return None
    row = ctx.db.query(model.name).filter(model.tenant_id == ctx.tenant_id, model.id == resource_id).first()
    return row.name if row else None


class MCPServerKind(KindHandler):
    kind = "MCPServer"
    examples = ({
        "apiVersion": "ai.brutor/config/v1",
        "kind": "MCPServer",
        "metadata": {"name": "crm"},
        "spec": {
            "baseUrl": "https://crm.example.com",
            "mcpEndpointPath": "/mcp",
            "authType": "bearer",
            "authToken": {"secretRef": {"env": "CRM_MCP_TOKEN"}},
            "serverConfigs": [{"name": "default", "isDefault": True}],
        },
    },)
    description = "An MCP server the tenant configured, its token by reference (/v1/admin/mcp-servers)"
    spec_model = MCPServerSpec
    permissions = KindPermissions(
        read=Permission.MCP_SERVER_READ.value,
        create=Permission.MCP_SERVER_CREATE.value,
        update=Permission.MCP_SERVER_UPDATE.value,
        delete=Permission.MCP_SERVER_DELETE.value,
    )
    part_permissions = {"serverConfigs": KindPermissions(
        read=Permission.SERVER_CONFIG_READ.value,
        create=Permission.SERVER_CONFIG_CREATE.value,
        update=Permission.SERVER_CONFIG_UPDATE.value,
        delete=Permission.SERVER_CONFIG_DELETE.value,
    )}

    def permissions_for(self, action: str, live: Optional[Dict[str, Any]], desired: Optional[Dict[str, Any]],
                        changes: List[Any]) -> List[str]:
        """The server's permission for a change to the server, the server
        configuration ones for a change to its configurations (a delete of
        the server takes them along, as the admin API's delete does)."""
        part = self.part_permissions["serverConfigs"]
        before = {c["name"]: c for c in (live or {}).get("serverConfigs") or []}
        after = {c["name"]: c for c in (desired or {}).get("serverConfigs") or []}
        if action == "create":
            return [self.permissions.create, *([part.create] if after else [])]
        if action == "delete":
            return [self.permissions.delete]
        if action not in ("update", "adopt"):
            return []
        out: List[str] = []
        if action == "adopt" or not changes or any(not c.path.startswith("spec.serverConfigs") for c in changes):
            out.append(self.permissions.update)
        if set(after) - set(before):
            out.append(part.create)
        if any(before[n] != after[n] for n in set(before) & set(after)):
            out.append(part.update)
        if set(before) - set(after):
            out.append(part.delete)
        return out

    # -- documents ---------------------------------------------------------

    def _fields(self, ctx: Context, name: str, description: Optional[str], spec: Any,
                problems: List[Problem]) -> Dict[str, Any]:
        """The admin API's request fields of a document (secrets in clear)."""
        document = f"{self.kind}/{name}"
        token = resolve_secret(ctx, spec.auth_token, document, "spec.authToken", problems) if spec.auth_token else None
        if spec.auth_token is not None and spec.auth_type != BEARER_AUTH_TYPE:
            problems.append(Problem(document, "spec.authToken", mcp_servers.TOKEN_IS_A_BEARER_SERVERS))
        idp = (_by_name(ctx, IdPServer, spec.identity_provider_ref.name, "Identity provider", document,
                        "spec.identityProviderRef", problems) if spec.identity_provider_ref else None)
        client = (_by_name(ctx, OAuthAppClient, spec.service_client_ref.name, "OAuth app client", document,
                           "spec.serviceClientRef", problems) if spec.service_client_ref else None)
        return {"name": name, "description": description, "auth_token": token, "idp_id": idp,
                "service_oauth_client_id": client, **{f: getattr(spec, f) for f in SETTINGS},
                **{f: doc_case.to_product(getattr(spec, f), VERBATIM) for f in FILE_DOCUMENTS},
                "tool_pricing": MCP_TOOL_PRICING.to_product(spec.tool_pricing)}

    def normalize(self, ctx: Context, name: str, description: Optional[str], spec: Any) -> Dict[str, Any]:
        from app.services.outbound_policy import assert_allowed_url

        document = f"{self.kind}/{name}"
        problems: List[Problem] = []
        fields = self._fields(ctx, name, description, spec, problems)
        if problems:
            raise Unplannable(problems)
        live = self.find_by_name(ctx, name, False)
        aliases = {"idp_id": "identityProviderRef", "service_oauth_client_id": "serviceClientRef",
                   "auth_token": "authToken"}
        try:
            request = ServerCreateRequest(**fields)
        except ValidationError as e:
            # Where and what, never what the document holds (app/core/validation_errors.py).
            raise Unplannable([Problem(document, camel_path(err["loc"], aliases), err["msg"].removeprefix("Value error, "))
                               for err in validation_errors.problems(e, fields, ServerCreateRequest)]) from None
        try:
            assert_allowed_url(request.base_url, "MCP server base URL")
            # The identity provider the server will have (a service-token
            # server's is its client's), or the refusal the save would give.
            idp = service_client.resolve(ctx.db, ctx.tenant_id, auth_type=request.auth_type,
                                         service_oauth_client_id=request.service_oauth_client_id,
                                         idp_id=request.idp_id)
            pricing = currency_rates.normalise_table(ctx.db, ctx.tenant_id, currency_rates.KIND_MCP_SERVER,
                                                     request.tool_pricing)
            same_address = ctx.db.query(MCPServer.name).filter(
                MCPServer.tenant_id == ctx.tenant_id, MCPServer.base_url == request.base_url,
                MCPServer.mcp_endpoint_path == request.mcp_endpoint_path, MCPServer.name != name,
            ).first()
            if same_address is not None:
                problems.append(Problem(document, "spec.baseUrl", f"the MCP server {same_address.name!r} has this "
                                        "address already", "mcp_server_address_taken"))
            if live is None:
                from app.services.tenant.tenant_service import TenantService

                TenantService.check_feature_access(ctx.db, ctx.tenant_id, "mcp_servers")
        except (HTTPException, Refusal) as e:
            detail = getattr(e, "detail", None)
            if isinstance(detail, dict) and detail.get("code") == mcp_pricing.REFUSAL_CODE:
                raise Unplannable([MCP_TOOL_PRICING.problem(document, "spec.toolPricing", detail)]) from None
            message = detail.get("message") if isinstance(detail, dict) else detail
            raise Unplannable([Problem(document, "spec", str(message or e))]) from None
        configs = self._configs(ctx, document, spec, request.auth_type, idp, live, problems)
        if problems:
            raise Unplannable(problems)
        service = request.auth_type == SERVICE_TOKEN_AUTH_TYPE
        return self._normalized(
            ctx, request, pricing, token=fields["auth_token"],
            idp=_name(ctx, IdPServer, idp) if idp else None,
            client=spec.service_client_ref.name if service and spec.service_client_ref else None,
            configs=configs,
        )

    def _configs(self, ctx: Context, document: str, spec: Any, auth_type: Optional[str], idp: Optional[str],
                 live: Optional[MCPServer], problems: List[Problem]) -> List[Dict[str, Any]]:
        """The server configurations a document states, normalized, with the
        checks the admin API makes when it saves one."""
        live_configs = {c.name: c for c in self._live_configs(ctx, live)} if live is not None else {}
        seen: Dict[str, int] = {}
        defaults = 0
        out: List[Dict[str, Any]] = []
        for i, entry in enumerate(spec.server_configs):
            path = f"spec.serverConfigs[{i}]"
            if entry.name in seen:
                problems.append(Problem(document, f"{path}.name", f"the configuration {entry.name!r} is named "
                                        "twice: a name names one configuration of the server", "duplicate"))
                continue
            seen[entry.name] = i
            defaults += bool(entry.is_default)
            client_id = None
            if entry.oauth_client_ref is not None:
                client_id = _by_name(ctx, OAuthAppClient, entry.oauth_client_ref.name, "OAuth app client", document,
                                     f"{path}.oauthClientRef", problems)
                client = of_tenant(ctx.db, OAuthAppClient, ctx.tenant_id, client_id) if client_id else None
                if client is not None and idp and client.idp_id and client.idp_id != idp:
                    problems.append(Problem(document, f"{path}.oauthClientRef", "the OAuth client's identity "
                                            "provider is not the server's: select an OAuth client that uses the same "
                                            "identity provider", "identity_provider_mismatch"))
            elif (auth_type or "").lower() in OAUTH_AUTH_TYPES:
                problems.append(Problem(document, f"{path}.oauthClientRef", "the server requires OAuth "
                                        "authentication: a configuration of it names its OAuth app client",
                                        "oauth_client_required"))
            existing = live_configs.get(entry.name)
            if existing is not None and (existing.oauth_client_id or None) != client_id and (
                    client_id or entry.oauth_client_ref is None):
                problems.append(Problem(document, f"{path}.oauthClientRef", "a configuration's OAuth client is "
                                        "set when it is created: state a configuration of another name instead",
                                        "immutable"))
            out.append(self._config_document(entry.model_dump(by_alias=False),
                                             entry.oauth_client_ref.name if entry.oauth_client_ref else None))
        if defaults > 1:
            problems.append(Problem(document, "spec.serverConfigs", "at most one configuration of a server is the "
                                    "default", "duplicate_default"))
        return sorted(out, key=lambda c: c["name"])

    @staticmethod
    def _config_document(values: Dict[str, Any], client: Optional[str]) -> Dict[str, Any]:
        out = dump(ServerConfigSpec.model_validate({f: values.get(f) for f in CONFIG_SETTINGS
                                                    if values.get(f) is not None}, by_name=True))
        out["oauthClientRef"] = {"name": client} if client else None
        return out

    @staticmethod
    def _live_configs(ctx: Context, row: MCPServer) -> List[ServerConfig]:
        return ctx.db.query(ServerConfig).filter(ServerConfig.tenant_id == ctx.tenant_id,
                                                 ServerConfig.mcp_server_id == row.id).order_by(ServerConfig.name).all()

    def _normalized(self, ctx: Context, request: Any, pricing: Any, *, token: Any, idp: Optional[str],
                    client: Optional[str], configs: List[Dict[str, Any]]) -> Dict[str, Any]:
        values = {f: stored_value(MCPServer.__table__, f, getattr(request, f)) for f in SETTINGS}
        values["tool_pricing"] = MCP_TOOL_PRICING.to_file(currency_rates.declared_view(currency_rates.KIND_MCP_SERVER,
                                                                                     pricing))
        for f in FILE_DOCUMENTS:
            values[f] = doc_case.to_file(values[f], VERBATIM) if values[f] is not None else None
        out = dump(MCPServerSpec.model_validate(values, by_name=True))
        if token is _UNOPENED:
            out["authToken"] = {FINGERPRINT: UNREADABLE}
        else:
            out["authToken"] = {FINGERPRINT: ctx.fingerprint(token)} if token else None
        out["identityProviderRef"] = {"name": idp} if idp else None
        out["serviceClientRef"] = {"name": client} if client else None
        out["serverConfigs"] = configs
        return out

    def followups(self, resource: Any) -> List[str]:
        out = ["proxy_cache_invalidation"]
        if resource.action == "create" or (
            resource.action in ("update", "adopt") and any(c.path.startswith(REACHED_AT) for c in resource.changes)
        ):
            out.append("mcp_capability_discovery")
        return out

    # -- live state --------------------------------------------------------

    def find_by_name(self, ctx: Context, name: str, lock: bool) -> Optional[MCPServer]:
        q = ctx.db.query(MCPServer).filter(MCPServer.tenant_id == ctx.tenant_id, MCPServer.name == name)
        return (q.with_for_update() if lock else q).first()

    def find_by_id(self, ctx: Context, resource_id: str, lock: bool) -> Optional[MCPServer]:
        q = ctx.db.query(MCPServer).filter(MCPServer.tenant_id == ctx.tenant_id, MCPServer.id == resource_id)
        return (q.with_for_update() if lock else q).first()

    def list_live(self, ctx: Context) -> List[MCPServer]:
        return ctx.db.query(MCPServer).filter(MCPServer.tenant_id == ctx.tenant_id).order_by(MCPServer.name).all()

    def live_document(self, ctx: Context, row: MCPServer) -> Tuple[str, Optional[str], Dict[str, Any], List[str]]:
        warnings: List[str] = []
        values: Dict[str, Any] = {}
        for f in SETTINGS:
            value = getattr(row, f)
            info = ServerCreateRequest.model_fields[f]
            if value is None and not info.is_required() and info.get_default(call_default_factory=True) is not None:
                value = info.get_default(call_default_factory=True)
            values[f] = value
        try:
            token: Any = server_token.open_token(ctx.encryption_service, row)
        except server_token.TokenUnreadable:
            warnings.append(f"MCPServer/{row.name}: its stored token does not open with this control plane's key")
            token = _UNOPENED
        request = ServerCreateRequest.model_construct(**values)
        client = _name(ctx, OAuthAppClient, row.service_oauth_client_id)
        configs = [self._config_document({f: getattr(c, f) for f in CONFIG_SETTINGS},
                                         _name(ctx, OAuthAppClient, c.oauth_client_id))
                   for c in self._live_configs(ctx, row)]
        spec = self._normalized(ctx, request, row.tool_pricing, token=token, idp=_name(ctx, IdPServer, row.idp_id),
                                client=client, configs=configs)
        return row.name, row.description, spec, warnings

    def dependents(self, ctx: Context, row: MCPServer) -> List[Tuple[str, str]]:
        """The resource groups granted one of the server's configurations
        (the grants go with it)."""
        from app.database.models.resource_group import ResourceGroup, resource_group_server_configs

        names = ctx.db.query(ResourceGroup.name).join(
            resource_group_server_configs, resource_group_server_configs.c.resource_group_id == ResourceGroup.id,
        ).join(ServerConfig, ServerConfig.id == resource_group_server_configs.c.server_config_id).filter(
            ServerConfig.tenant_id == ctx.tenant_id, ServerConfig.mcp_server_id == row.id,
        ).distinct().all()
        return [("ResourceGroup", n.name) for n in sorted(names, key=lambda n: n.name)]

    def placeholder_part(self, spec: Dict[str, Any], path: Tuple[Any, ...]) -> str:
        return "TOKEN"

    # -- writes ------------------------------------------------------------

    def _write_fields(self, ctx: Context, name: str, description: Optional[str], spec: Any) -> Dict[str, Any]:
        problems: List[Problem] = []
        fields = self._fields(ctx, name, description, spec, problems)
        if problems:
            raise HTTPException(422, "; ".join(f"{p.path}: {p.message}" for p in problems))
        return fields

    def create(self, ctx: Context, name: str, description: Optional[str], spec: Any) -> MCPServer:
        # Discovery is a follow-up, after the commit.
        body = ServerCreateRequest(**self._write_fields(ctx, name, description, spec))
        server = mcp_servers.create(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, body, ctx.logger,
                                    ctx.encryption_service)
        self._write_configs(ctx, server, spec)
        return server

    def update(self, ctx: Context, row: MCPServer, name: str, description: Optional[str], spec: Any) -> MCPServer:
        # Every field set (a token not stated is removed); what discovery
        # derives is left as it is. A change to the configurations only
        # does not write the server.
        server = row
        if not ctx.changes or any(not c.path.startswith(("spec.serverConfigs", "metadata.labels"))
                                  for c in ctx.changes):
            fields = self._write_fields(ctx, name, description, spec)
            body = ServerUpdateRequest(**{f: v for f, v in fields.items() if f in ServerUpdateRequest.model_fields})
            server, _changes = mcp_servers.update(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, row,
                                                  body, ctx.logger, ctx.encryption_service)
        self._write_configs(ctx, server, spec)
        return server

    def _write_configs(self, ctx: Context, server: MCPServer, spec: Any) -> None:
        """Make the server's configurations those the document states,
        through the admin API's service: the ones it no longer states
        deleted, the changed ones updated (the ones that stop being the
        default first), the new ones created. Each writes its audit record."""
        live = {c.name: c for c in self._live_configs(ctx, server)}
        wanted = {e.name: e for e in spec.server_configs}
        args = (ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id)
        try:
            for name in sorted(set(live) - set(wanted)):
                server_configs.delete(*args, live[name], live[name].id, ctx.audit, ctx.logger)
            for name in sorted(set(live) & set(wanted), key=lambda n: (bool(wanted[n].is_default), n)):
                entry, config = wanted[name], live[name]
                values = {f: getattr(entry, f) for f in CONFIG_SETTINGS}
                if all(getattr(config, f) == v for f, v in values.items()):
                    continue
                server_configs.update(*args, config, config.id, ServerConfigUpdate(**values), ctx.audit, ctx.logger)
            for name in sorted(set(wanted) - set(live), key=lambda n: (bool(wanted[n].is_default), n)):
                entry = wanted[name]
                client = None
                if entry.oauth_client_ref is not None:
                    problems: List[Problem] = []
                    client = _by_name(ctx, OAuthAppClient, entry.oauth_client_ref.name, "OAuth app client",
                                      f"{self.kind}/{server.name}", "spec.serverConfigs", problems)
                    if problems:
                        raise HTTPException(422, "; ".join(f"{p.path}: {p.message}" for p in problems))
                server_configs.create(*args, ServerConfigCreate(
                    mcp_server_id=server.id, oauth_client_id=client, group_ids=None,
                    **{f: getattr(entry, f) for f in CONFIG_SETTINGS},
                ), ctx.audit, ctx.logger)
        except ValueError as e:
            raise HTTPException(422, f"spec.serverConfigs: {e}") from None

    def delete(self, ctx: Context, row: MCPServer) -> None:
        mcp_servers.delete(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, row, ctx.audit, ctx.logger)

    # -- follow-ups --------------------------------------------------------

    def run_followup(self, ctx: Context, followup: Any) -> Any:
        """Discover the server's capabilities, through the path the admin
        API's create and refresh take (its baseline scan and drift
        detection included), then commit what it found. A server
        discovery does not reach (OAuth, service token, disabled) is
        skipped; a failure is reported and the apply's commit stands."""
        if followup.kind != "mcp_capability_discovery":
            return super().run_followup(ctx, followup)

        def done(state: str, detail: Optional[str] = None, code: Optional[str] = None) -> Any:
            return followup.model_copy(update={"state": state, "detail": detail, "code": code})

        server = self.find_by_id(ctx, followup.resource.resource_id or "", False)
        if server is None:
            return done("skipped", "the server no longer exists")
        if server.auth_type == "oauth":
            return done("skipped", "an OAuth server is discovered through the OAuth sign-in")
        if server.auth_type == SERVICE_TOKEN_AUTH_TYPE:
            return done("skipped", service_client.SERVICE_TOKEN_NOT_HERE)
        if not server.enabled:
            return done("skipped", "the server is disabled")
        if ctx.mcp_server_manager is None:
            return done("skipped", "this composition has no MCP server manager")
        from app.core.sync_bridge import block_on
        from app.services.guardrails import metadata_review
        from app.services.outbound_http import error_text

        try:
            server_token.open_token(ctx.encryption_service, server)
            with outgoing.place() as refused:
                if refused is not None:
                    return done("failed", f"the server's tools were not read: {refused}", "too_many_outside_calls")
                discovered = block_on(ctx.mcp_server_manager.discover_capabilities(
                    server=server, db=ctx.db, out_poison_findings=[], metadata_review=None,
                    reviewer=getattr(ctx.admin, "id", None), out_review={},
                ))
            ctx.db.commit()
        except server_token.TokenUnreadable as e:
            ctx.db.rollback()
            return done("failed", str(e), "token_unreadable")
        except metadata_review.ToolMetadataRefused:
            ctx.db.rollback()
            return done("failed", "the discovered tool metadata breaks the tool-metadata baseline: review it and "
                        "discover again (POST /v1/admin/mcp-servers/{id}/discover-capabilities)",
                        "tool_metadata_injection")
        except Exception as e:  # noqa: BLE001 - reported, the apply stands
            ctx.db.rollback()
            return done("failed", f"discovery failed: {error_text(e, server.mcp_url, 'MCP server URL')}",
                        "discovery_failed")
        return done("done") if discovered else done("skipped", "discovery found nothing to record")


_UNOPENED = object()
