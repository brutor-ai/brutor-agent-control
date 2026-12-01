// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # The user's own upstream credential for one MCP server
//!
//! An MCP server registered with per-user OAuth (`auth_type = "oauth"`) is
//! called with the token of the person on whose behalf the call is made, and
//! with nobody else's. This module decides which stored token that is, for
//! one server, and refuses when there is none.
//!
//! The lookup is per server: a virtual MCP server delegates each call to one
//! member server, and that member's call is served with the user's token for
//! that member. Every OAuth member of a virtual server is therefore served
//! with the user's own token for it, whichever members the user's other calls
//! reach.
//!
//! Which token, in this order:
//! 1. An MCP access token of the facade of **this** server, verified for the
//!    call's route (`services::mcp_access_token`): the stored token it stands
//!    for, while that credential has not been revoked since it was issued.
//! 2. The caller's gateway identity, when it is a person (`gateway_user_id`:
//!    a Portal session): the token stored for that person and this server,
//!    through the server's identity provider. The token stays in the gateway;
//!    the browser never holds it nor an MCP JWT for it.
//! 3. Otherwise there is no credential, and the call is refused with
//!    [`ConsentRequired`]: a `401 oauth_consent_required` naming the server,
//!    its identity provider and where to authorize (the facade's discovery
//!    document, and its protected-resource metadata in `WWW-Authenticate`).
//!    It is never forwarded without the credential the server requires.
//!
//! A server registered with the gateway's service token
//! (`auth_type = "oauth_client_credentials"`) is answered with that token
//! ([`Lookup::Service`], `services::service_tokens`): the upstream sees the
//! server's service account, and the call's audit row records who called.
//!
//! The decision has two halves, on either side of the call's governance.
//! [`subject`] runs before it: whose credential serves the call (the
//! subject that per-user limits and approvals are keyed on), refused at once
//! when the user holds none; it reads, and never requests, renews or opens a
//! token. [`credential`] runs after every check of the call has passed: it
//! opens or renews the user's token, or obtains the service token. A call
//! that governance refuses never acquires a token and leaves no record of
//! one.
//!
//! A server without per-user OAuth needs none of this ([`Lookup::NotPerUser`]).
//! Errors reading the stored tokens fail the call (`Lookup` is never
//! "no credential" because the database could not answer).

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Json, Response};
use serde_json::json;

use crate::models::auth::AuthContext;
use crate::models::db::McpServer;
use crate::services::SharedState;
use crate::services::mcp_access_token::{self, McpTokenClaims};

/// The `auth_type` of a server whose calls carry the user's own token.
pub const PER_USER_OAUTH: &str = "oauth";

/// The outcome of the lookup for one server.
#[derive(Debug, PartialEq, Eq)]
pub enum Lookup {
    /// The server does not use per-user OAuth.
    NotPerUser,
    /// The user's token, and the identity-provider subject it belongs to.
    Token {
        access_token: String,
        idp_user_id: String,
    },
    /// The gateway's service token for the server.
    Service(crate::services::service_tokens::Bearer),
}

/// Why the call cannot be served with the user's token.
#[derive(Debug)]
pub enum Refusal {
    /// The user holds no usable token for the server: they must authorize it.
    ConsentRequired(ConsentRequired),
    /// The server uses per-user OAuth but names no identity provider: an
    /// operator must pair it.
    NotConfigured { server_id: String },
    /// The stored tokens could not be read.
    Unavailable(sqlx::Error),
    /// The server's service token cannot be had: the call is not sent.
    ServiceToken(crate::services::service_tokens::Refusal),
}

impl std::fmt::Display for Refusal {
    /// The refusal as the call's audit row states it (never a token).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::ConsentRequired(c) => write!(
                f,
                "oauth_consent_required: no token of the caller for MCP server '{}' \
                 (identity provider '{}'); the call was not sent",
                c.server_id, c.idp_id
            ),
            Refusal::NotConfigured { server_id } => write!(
                f,
                "MCP server '{server_id}' uses per-user OAuth but has no identity provider; \
                 the call was not sent"
            ),
            Refusal::Unavailable(_) => {
                f.write_str("the user's OAuth credential could not be read; the call was not sent")
            }
            Refusal::ServiceToken(r) => write!(
                f,
                "{}: {}; the call was not sent",
                crate::services::service_tokens::UNAVAILABLE_CODE,
                r.reason()
            ),
        }
    }
}

/// What a client needs to send the user to authorize `server_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentRequired {
    pub server_id: String,
    pub server_name: String,
    pub idp_id: String,
}

/// Whether calls of `server` carry the user's own token.
pub fn is_per_user(server: &McpServer) -> bool {
    server.auth_type.as_deref() == Some(PER_USER_OAUTH)
}

/// Whose credential a call of `server` is served with, decided before the
/// call is governed and without acquiring anything: the gateway's service
/// token, no credential of this module, or one person's stored token
/// (identified by its identity-provider subject, which governance keys
/// per-user limits and approvals on).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Subject {
    /// The server does not use per-user OAuth.
    NotPerUser,
    /// The gateway's service token for the server.
    Service,
    /// The stored token of this subject at this identity provider.
    User { idp_id: String, idp_user_id: String },
}

/// The subject of a call of `server` (see the module documentation for the
/// order). Reads which stored token would serve the call, and refuses when
/// there is none; never requests, renews or opens a token. `jwt` is the MCP
/// JWT the caller presented, already verified; one issued for another tenant
/// or server is not this server's and is ignored.
pub async fn subject(
    state: &SharedState,
    auth_ctx: &AuthContext,
    tenant_id: &str,
    server: &McpServer,
    jwt: Option<&McpTokenClaims>,
) -> Result<Subject, Refusal> {
    if crate::services::service_tokens::is_service_token_server(server) {
        return Ok(Subject::Service);
    }
    if !is_per_user(server) {
        return Ok(Subject::NotPerUser);
    }
    let consent = |idp_id: &str| {
        Refusal::ConsentRequired(ConsentRequired {
            server_id: server.id.clone(),
            server_name: server.name.clone(),
            idp_id: idp_id.to_string(),
        })
    };

    if let Some(claims) = jwt.filter(|c| c.tenant_id == tenant_id && c.mcp_server_id == server.id) {
        return match mcp_access_token::credential_stands(&state.db, claims).await {
            Ok(true) => Ok(Subject::User {
                idp_id: claims.idp_id.clone(),
                idp_user_id: claims.sub.clone(),
            }),
            Ok(false) => Err(consent(&claims.idp_id)),
            Err(e) => Err(Refusal::Unavailable(e)),
        };
    }

    let Some(idp_id) = server.idp_id.as_deref().filter(|i| !i.is_empty()) else {
        return Err(Refusal::NotConfigured {
            server_id: server.id.clone(),
        });
    };
    let Some(gateway_user_id) = auth_ctx
        .gateway_user_id
        .as_deref()
        .filter(|u| !u.is_empty())
    else {
        return Err(consent(idp_id));
    };
    match state
        .oauth_token_manager
        .subject_for_gateway_user(&state.db, tenant_id, gateway_user_id, &server.id, idp_id)
        .await
    {
        Ok(Some(idp_user_id)) => Ok(Subject::User {
            idp_id: idp_id.to_string(),
            idp_user_id,
        }),
        Ok(None) => Err(consent(idp_id)),
        Err(e) => Err(Refusal::Unavailable(e)),
    }
}

/// The credential of `subject` for `server`: the user's token (renewed when
/// it has expired and can be), or the gateway's service token (obtained when
/// it holds none). Called once every check of the call has passed, so a
/// call that is refused never acquires a token.
pub async fn credential(
    state: &SharedState,
    auth_ctx: &AuthContext,
    tenant_id: &str,
    server: &McpServer,
    subject: &Subject,
) -> Result<Lookup, Refusal> {
    match subject {
        Subject::NotPerUser => Ok(Lookup::NotPerUser),
        Subject::Service => {
            crate::services::service_tokens::bearer(state, auth_ctx, tenant_id, server)
                .await
                .map(Lookup::Service)
                .map_err(Refusal::ServiceToken)
        }
        Subject::User {
            idp_id,
            idp_user_id,
        } => match state
            .oauth_token_manager
            .get_valid_token(
                &state.db,
                auth_ctx.gateway_user_id.as_deref(),
                idp_user_id,
                &server.id,
                tenant_id,
                idp_id,
                true,
            )
            .await
        {
            Some(access_token) => Ok(Lookup::Token {
                access_token,
                idp_user_id: idp_user_id.clone(),
            }),
            None => Err(Refusal::ConsentRequired(ConsentRequired {
                server_id: server.id.clone(),
                server_name: server.name.clone(),
                idp_id: idp_id.clone(),
            })),
        },
    }
}

/// [`subject`] and then its [`credential`], for a caller with nothing to
/// check in between.
pub async fn lookup(
    state: &SharedState,
    auth_ctx: &AuthContext,
    tenant_id: &str,
    server: &McpServer,
    jwt: Option<&McpTokenClaims>,
) -> Result<Lookup, Refusal> {
    let subject = subject(state, auth_ctx, tenant_id, server, jwt).await?;
    credential(state, auth_ctx, tenant_id, server, &subject).await
}

impl Refusal {
    /// The answer to the caller. `public_url` is the gateway's public base.
    pub fn response(&self, public_url: &str) -> Response {
        match self {
            Refusal::ConsentRequired(c) => consent_required_response(c, public_url),
            Refusal::NotConfigured { server_id } => {
                crate::services::error_envelope::canonical_error_response(
                    StatusCode::BAD_GATEWAY,
                    &format!(
                        "MCP server '{server_id}' uses per-user OAuth but has no identity provider; \
                     an administrator must set one"
                    ),
                )
            }
            Refusal::Unavailable(e) => {
                crate::services::db_errors::unavailable("the user's OAuth credential", e)
            }
            Refusal::ServiceToken(r) => r.response(),
        }
    }
}

/// `401 oauth_consent_required`: the user must authorize the server first.
/// The body names the server and its identity provider and gives the
/// facade's discovery document; `WWW-Authenticate` gives the facade's
/// protected-resource metadata, which a standard MCP client follows.
pub fn consent_required_response(c: &ConsentRequired, public_url: &str) -> Response {
    let facade = format!(
        "{}/v1/proxy/oauth/{}/{}",
        public_url.trim_end_matches('/'),
        c.server_id,
        c.idp_id
    );
    let body = json!({
        "error": "oauth_consent_required",
        "error_description": format!(
            "Authorize {} with its identity provider before calling it: this call needs your own \
             credential for it, and the gateway holds none.",
            c.server_name
        ),
        "mcp_server_id": c.server_id,
        "mcp_server_name": c.server_name,
        "idp_id": c.idp_id,
        "authorization_server": facade,
        "openid_configuration": format!("{facade}/.well-known/openid-configuration"),
    });
    let mut resp = (StatusCode::UNAUTHORIZED, Json(body)).into_response();
    let challenge = format!(
        "Bearer realm=\"brutor-mcp\", error=\"invalid_token\", \
         error_description=\"authorization required for this server\", \
         resource_metadata=\"{facade}/.well-known/oauth-protected-resource\""
    );
    if let Ok(value) = HeaderValue::from_str(&challenge) {
        resp.headers_mut().insert(header::WWW_AUTHENTICATE, value);
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    #[tokio::test]
    async fn the_refusal_names_the_server_its_provider_and_the_way_to_authorize() {
        let c = ConsentRequired {
            server_id: "srv-1".into(),
            server_name: "HubSpot".into(),
            idp_id: "idp-1".into(),
        };
        let resp = consent_required_response(&c, "https://gw.example/");
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let challenge = resp.headers()[header::WWW_AUTHENTICATE]
            .to_str()
            .unwrap()
            .to_string();
        assert!(challenge.contains(
            "resource_metadata=\"https://gw.example/v1/proxy/oauth/srv-1/idp-1/.well-known/oauth-protected-resource\""
        ), "{challenge}");
        let body: serde_json::Value =
            serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(body["error"], "oauth_consent_required");
        assert_eq!(body["mcp_server_id"], "srv-1");
        assert_eq!(body["idp_id"], "idp-1");
        assert_eq!(
            body["openid_configuration"],
            "https://gw.example/v1/proxy/oauth/srv-1/idp-1/.well-known/openid-configuration"
        );
    }
}
