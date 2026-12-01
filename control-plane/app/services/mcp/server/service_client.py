# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The OAuth App Client of an MCP server that the gateway calls with a service
token (auth type `oauth_client_credentials`).

The gateway itself is the OAuth client: it obtains the server's token from
the identity provider with the client credentials grant, using the client
the server names (`mcp_servers.service_oauth_client_id`), holds it sealed in
`mcp_service_tokens` and sends it on every call. The control plane never
obtains or opens that token. What it holds to is that the client can be
used for the grant, when a server is saved and for as long as a server uses
it:

* the client is of the server's tenant and active;
* it is confidential, with a stored secret (the grant authenticates the
  client; a public client has nothing to authenticate with);
* its allowed grants name `client_credentials`;
* its identity provider is enabled, offers the grant
  (`supports_client_credentials`) and has a token endpoint.

The server's identity provider is the client's. Every other auth type has no
service client.
"""

from __future__ import annotations

from typing import Iterable, List, Optional

from sqlalchemy.orm import Session

from app.constants.oauth import ClientType, GrantType
from app.core.refusal import Refusal
from app.database.models.idp_server import IdPServer
from app.database.models.mcp_server import MCPServer, SERVICE_TOKEN_AUTH_TYPE
from app.database.models.mcp_service_token import MCPServiceToken
from app.database.models.oauth_app_client import OAuthAppClient

#: The code of a refusal to save a server whose service client cannot be used.
UNUSABLE = "service_oauth_client_unusable"

CLIENT_CREDENTIALS = GrantType.CLIENT_CREDENTIALS.value

#: Why the control plane does not discover the capabilities of such a server.
SERVICE_TOKEN_NOT_HERE = (
    "This server is called with the service token the gateway obtains for it; the control plane "
    "holds no token to call it with, so its capabilities are not discovered here."
)


def _refuse(message: str, client_id: Optional[str] = None) -> Refusal:
    context = {"service_oauth_client_id": client_id} if client_id else {}
    return Refusal(422, UNUSABLE, message, **context)


def grant_problem(client_type: Optional[str], has_secret: bool) -> Optional[str]:
    """Why a client of this type cannot hold the client credentials grant;
    None when it can. The same rule the console checks before saving."""
    if client_type != ClientType.CONFIDENTIAL.value:
        return (
            "The client_credentials grant needs a confidential client: the gateway authenticates "
            f"as the client with its secret (this client is {client_type!r})"
        )
    if not has_secret:
        return "The client_credentials grant needs a client secret: the gateway authenticates with it"
    return None


def client_problems(client: OAuthAppClient, idp: Optional[IdPServer]) -> List[str]:
    """Why `client` cannot be used to obtain a service token; empty when it can."""
    problems: List[str] = []
    if not client.is_active:
        problems.append(f"OAuth App Client '{client.name}' is not active")
    grant = grant_problem(client.client_type, client.has_secret())
    if grant:
        problems.append(f"OAuth App Client '{client.name}': {grant}")
    if CLIENT_CREDENTIALS not in (client.allowed_grant_types or []):
        problems.append(
            f"OAuth App Client '{client.name}' does not have client_credentials among its allowed grant types"
        )
    if idp is None:
        problems.append(f"OAuth App Client '{client.name}' has no identity provider")
        return problems
    if not idp.enabled:
        problems.append(f"Identity Provider '{idp.name}' is disabled")
    if not idp.supports_client_credentials:
        problems.append(
            f"Identity Provider '{idp.name}' does not offer the client credentials grant "
            "(supports_client_credentials is off)"
        )
    if not (idp.token_endpoint or "").strip():
        problems.append(f"Identity Provider '{idp.name}' has no token endpoint")
    return problems


def resolve(
    db: Session,
    tenant_id: str,
    *,
    auth_type: Optional[str],
    service_oauth_client_id: Optional[str],
    idp_id: Optional[str],
) -> Optional[str]:
    """The identity provider a server saved with these values has, or a
    refusal (422) saying why it cannot be saved.

    `idp_id` is the identity provider the request names (None: it names
    none). For the service auth type it is the client's, or the save is
    refused; for any other it is returned as it is."""
    if auth_type != SERVICE_TOKEN_AUTH_TYPE:
        if service_oauth_client_id:
            raise _refuse(
                f"service_oauth_client_id belongs to auth_type '{SERVICE_TOKEN_AUTH_TYPE}': a server with "
                f"auth_type '{auth_type}' has no service client. Send auth_type '{SERVICE_TOKEN_AUTH_TYPE}' "
                "with it, or leave it out.",
                service_oauth_client_id,
            )
        return idp_id
    if not service_oauth_client_id:
        raise _refuse(
            f"auth_type '{SERVICE_TOKEN_AUTH_TYPE}' requires service_oauth_client_id: the OAuth App Client "
            "the gateway obtains the server's service token with"
        )
    client = db.query(OAuthAppClient).filter(
        OAuthAppClient.id == service_oauth_client_id,
        OAuthAppClient.tenant_id == tenant_id,
    ).first()
    if client is None:
        raise _refuse(
            f"OAuth App Client '{service_oauth_client_id}' not found in this tenant", service_oauth_client_id
        )
    idp = db.query(IdPServer).filter(IdPServer.id == client.idp_id, IdPServer.tenant_id == tenant_id).first()
    problems = client_problems(client, idp)
    if problems:
        raise _refuse(
            "The service token of this server cannot be obtained with this client: " + "; ".join(problems) + ".",
            service_oauth_client_id,
        )
    if idp_id and idp_id != client.idp_id:
        raise _refuse(
            f"idp_id '{idp_id}' is not the identity provider of OAuth App Client '{client.name}' "
            f"('{client.idp_id}'): a server with auth_type '{SERVICE_TOKEN_AUTH_TYPE}' uses its client's",
            service_oauth_client_id,
        )
    return client.idp_id


def servers_using(db: Session, tenant_id: str, client_id: str) -> List[MCPServer]:
    """The tenant's servers whose service token is obtained with the client."""
    return (
        db.query(MCPServer)
        .filter(MCPServer.tenant_id == tenant_id, MCPServer.service_oauth_client_id == client_id)
        .order_by(MCPServer.name)
        .all()
    )


def names(servers: Iterable[MCPServer]) -> str:
    return ", ".join(s.name for s in servers)


def drop_held_token(db: Session, server_id: str) -> None:
    """Remove the token the gateway held for the server: it was obtained with
    a client the server no longer uses. (Removed, never read.)"""
    db.query(MCPServiceToken).filter(MCPServiceToken.mcp_server_id == server_id).delete(synchronize_session=False)
