// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # OAuth Proxy Routes
//!
//! Implements a "Mirror Proxy" for OAuth 2.0 and OpenID Connect (OIDC) flows.
//!
//! ## Why an OAuth Proxy?
//!
//! MCP servers that require OAuth authentication (e.g. GitHub, Google, Slack)
//! need users to complete an OAuth flow before the proxy can call them with
//! a valid access token. The OAuth proxy sits between the MCP client and the
//! Identity Provider (IdP) to solve two problems:
//!
//! ### 1. Discovery URL Rewriting
//!
//! Many auth servers return incomplete or missing `.well-known` documents
//! (e.g. no `oauth-protected-resource` metadata, missing endpoints in
//! `openid-configuration`). The proxy rewrites these discovery documents
//! so that all URLs point through the gateway, ensuring the OAuth
//! flow works reliably regardless of IdP quirks. This makes life much
//! easier for MCP clients — they always get well-formed discovery docs
//! with working endpoints.
//!
//! ### 2. Access Token Interception & Gateway JWT Issuance
//!
//! The real access token from the IdP **never reaches the client**. During
//! the token exchange (`authorization_code` → token), the proxy:
//!     1. Exchanges the auth code with the IdP (server-side)
//!     2. Encrypts and stores the access token + refresh token in the DB
//!        (`oauth_tokens` table, encrypted via `EncryptionService`)
//!     3. Issues a **Gateway JWT** back to the client instead
//!
//! The Gateway JWT is a short-lived, Brutor-signed token that the client
//! uses for subsequent MCP requests. When the MCP proxy receives a request
//! with a Gateway JWT, it looks up the stored OAuth token and injects it
//! into the upstream request. This means:
//!     - The real access token stays server-side (never exposed to browser/client)
//!     - Token refresh happens transparently (the proxy auto-refreshes expired tokens)
//!     - The client only ever sees the Gateway JWT
//!
//! ## Endpoints
//!
//! ```text
//! GET  /v1/proxy/oauth/{mcp_server_id}/{idp_server_id}/.well-known/oauth-protected-resource
//!      → Rewritten OAuth Protected Resource metadata
//!
//! GET  /v1/proxy/oauth/{mcp_server_id}/{idp_server_id}/.well-known/openid-configuration
//!      → Rewritten OpenID Connect discovery document
//!
//! POST /v1/proxy/oauth/{mcp_server_id}/{idp_server_id}/token
//!      → Token exchange: auth code → stored access token + Gateway JWT to client
//! ```
//!
//! ## Key Features
//!
//! - **Discovery Rewriting**: Dynamically modifies `.well-known` metadata to
//!   route all OAuth traffic through the gateway
//! - **Token Exchange**: Handles the `authorization_code` flow entirely within
//!   Rust — exchanges with IdP, stores tokens, returns Gateway JWT
//! - **Idempotency**: Uses Redis-backed locking to prevent duplicate token
//!   exchange attempts (race condition from retry-happy clients)
//! - **Universal Identity**: Normalizes user profile data from disparate
//!   Identity Providers (Google, GitHub, Microsoft, etc.) into a consistent
//!   format for the Gateway JWT claims
//!
//! ## Flow Diagram
//!
//! ```text
//! MCP Client                    Core Gateway                    IdP (GitHub, etc.)
//!     │                              │                               │
//!     │  GET .well-known/*           │                               │
//!     │─────────────────────────────>│  GET .well-known/*            │
//!     │                              │──────────────────────────────>│
//!     │                              │  (original discovery doc)     │
//!     │  (rewritten URLs)            │<──────────────────────────────│
//!     │<─────────────────────────────│                               │
//!     │                              │                               │
//!     │  (user completes OAuth       │                               │
//!     │   consent in browser)        │                               │
//!     │                              │                               │
//!     │  POST /token (auth_code)     │                               │
//!     │─────────────────────────────>│  POST /token (auth_code)      │
//!     │                              │──────────────────────────────>│
//!     │                              │  (access_token, refresh_token)│
//!     │                              │<──────────────────────────────│
//!     │                              │  encrypt + store tokens       │
//!     │  (Gateway JWT only)          │                               │
//!     │<─────────────────────────────│                               │
//!     │                              │                               │
//!     │  MCP request + Gateway JWT   │                               │
//!     │─────────────────────────────>│  inject stored access_token   │
//!     │                              │  ──> upstream MCP server      │
//! ```

use crate::services::err_response::ErrResponse;
use std::time::Instant;

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{get, post};
use serde_json::{Value, json};

use crate::middleware::tenant::TenantContext;
use crate::models::db::{IdpServer, McpServer, OAuthAppClient};
use crate::services::oauth_token_manager::{OAuthError, OAuthTokenManager};
use crate::services::proxy_logger::{self, CredentialGrant};
use crate::services::url_params::{Path, Query};
use crate::services::{SharedState, address, auth, facade_grants, mcp_access_token};

pub fn router() -> Router<SharedState> {
    Router::new()
        .route(
            "/{mcp_server_id}/{idp_server_id}/.well-known/oauth-protected-resource",
            get(oauth_protected_resource),
        )
        .route(
            "/{mcp_server_id}/{idp_server_id}/.well-known/openid-configuration",
            get(openid_configuration),
        )
        .route(
            "/{mcp_server_id}/{idp_server_id}/token",
            post(token_exchange),
        )
        .route(
            "/{mcp_server_id}/{idp_server_id}/revoke",
            post(revoke_token),
        )
        .route("/{mcp_server_id}/{idp_server_id}/tokens", get(list_tokens))
        .route(
            "/{mcp_server_id}/{idp_server_id}/register",
            post(register_client),
        )
        .route("/{mcp_server_id}/{idp_server_id}/authorize", get(authorize))
        .route(
            "/{mcp_server_id}/{idp_server_id}/callback",
            get(cimd_callback),
        )
}

#[utoipa::path(
    get,
    path = "/v1/proxy/oauth/{mcp_server_id}/{idp_server_id}/.well-known/oauth-protected-resource",
    tag = "OAuth",
    summary = "OAuth Protected Resource metadata",
    description = "Returns OAuth discovery metadata with gateway-rewritten URLs.",
    params(
        ("mcp_server_id" = String, Path, description = "MCP server ID"),
        ("idp_server_id" = String, Path, description = "Identity Provider ID"),
    ),
    responses(
        (status = 200, description = "OAuth protected resource metadata"),
        (status = 404, description = "Server or IdP not found"),
    )
)]
pub(crate) async fn oauth_protected_resource(
    State(state): State<SharedState>,
    tenant: Option<axum::Extension<TenantContext>>,
    Path((mcp_server_id, idp_server_id)): Path<(String, String)>,
) -> Response {
    let tenant_id = match extract_tenant_id(&state, tenant, &mcp_server_id).await {
        Ok(id) => id,
        Err(resp) => return resp.into(),
    };

    match protected_resource_metadata(&state, &tenant_id, &mcp_server_id, &idp_server_id).await {
        Ok(doc) => Json(doc).into_response(),
        Err(resp) => resp.into(),
    }
}

/// The protected-resource metadata (RFC 9728) of MCP server `mcp_server_id`
/// whose authorization server is the facade of the pair with `idp_server_id`:
/// what `/.well-known/oauth-protected-resource` of the facade answers, and
/// what the server's own governed route answers at its well-known path, so a
/// client never leaves the gateway's token custody. `Err` is the refusal
/// (an unknown server or identity provider of the tenant).
pub async fn protected_resource_metadata(
    state: &SharedState,
    tenant_id: &str,
    mcp_server_id: &str,
    idp_server_id: &str,
) -> Result<Value, ErrResponse> {
    load_mcp_server(state, mcp_server_id, tenant_id).await?;
    let idp = load_idp(state, idp_server_id, tenant_id).await?;
    let gateway_base = gateway_base(state);
    Ok(json!({
        // The governed route, never the upstream: a token is issued for the
        // route the client calls (RFC 8707), and the upstream is not one.
        "resource": mcp_access_token::resource(&gateway_base, "mcp", mcp_server_id),
        "authorization_servers": [
            format!("{gateway_base}/v1/proxy/oauth/{mcp_server_id}/{idp_server_id}")
        ],
        "bearer_methods_supported": ["header"],
        "scopes_supported": idp.scopes_supported.clone().unwrap_or(json!(["openid", "profile", "email"])),
    }))
}

#[utoipa::path(
    get,
    path = "/v1/proxy/oauth/{mcp_server_id}/{idp_server_id}/.well-known/openid-configuration",
    tag = "OAuth",
    summary = "OpenID Connect discovery",
    description = "Returns OIDC discovery metadata with token_endpoint rewritten to the gateway.",
    params(
        ("mcp_server_id" = String, Path, description = "MCP server ID"),
        ("idp_server_id" = String, Path, description = "Identity Provider ID"),
    ),
    responses(
        (status = 200, description = "OIDC configuration"),
        (status = 404, description = "Server or IdP not found"),
    )
)]
pub(crate) async fn openid_configuration(
    State(state): State<SharedState>,
    tenant: Option<axum::Extension<TenantContext>>,
    Path((mcp_server_id, idp_server_id)): Path<(String, String)>,
) -> Response {
    let tenant_id = match extract_tenant_id(&state, tenant, &mcp_server_id).await {
        Ok(id) => id,
        Err(resp) => return resp.into(),
    };

    let _mcp_server = match load_mcp_server(&state, &mcp_server_id, &tenant_id).await {
        Ok(s) => s,
        Err(resp) => return resp.into(),
    };

    let idp = match load_idp(&state, &idp_server_id, &tenant_id).await {
        Ok(s) => s,
        Err(resp) => return resp.into(),
    };

    let gateway_base = gateway_base(&state);
    let gateway_issuer = format!("{gateway_base}/v1/proxy/oauth/{mcp_server_id}/{idp_server_id}");

    // Start with cached IdP config if available, or build from stored endpoints
    let mut config = idp
        .cached_config
        .clone()
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();

    // Rewrite endpoints through gateway
    config.insert("issuer".into(), Value::String(gateway_issuer.clone()));
    config.insert(
        "token_endpoint".into(),
        Value::String(format!("{gateway_issuer}/token")),
    );

    // What the IdP's own document says of its authorization responses is not
    // this server's: the facade answers them.
    config.remove("authorization_response_iss_parameter_supported");

    // Authorize runs through the gateway: every client is bridged, so every
    // authorization response is sent by the facade's callback, which has
    // checked the IdP's `iss` and names the facade in its own. Only
    // advertised when the IdP has an authorize endpoint to land on.
    if idp
        .authorization_endpoint
        .as_deref()
        .is_some_and(|e| !e.is_empty())
    {
        config.insert(
            "authorization_endpoint".into(),
            Value::String(format!("{gateway_issuer}/authorize")),
        );
        config.insert(
            "authorization_response_iss_parameter_supported".into(),
            Value::Bool(true),
        );
        // CIMD requires the bridge (URL client ids mean nothing to the
        // IdP) and the bridge requires DCR upstream for its own client.
        config.insert(
            "client_id_metadata_document_supported".into(),
            Value::Bool(
                idp.registration_endpoint
                    .as_deref()
                    .is_some_and(|e| !e.is_empty()),
            ),
        );
    }
    // The keys this issuer's tokens are signed with: the tenant's token
    // signing keys (its JWK Set), never the identity provider's, whose
    // tokens never reach the client.
    config.insert(
        "jwks_uri".into(),
        Value::String(format!(
            "{gateway_base}{}{}",
            crate::services::token_service::jwks::PATH_PREFIX,
            address::tenant_in_url(&tenant_id)
        )),
    );
    if let Some(ref userinfo) = idp.userinfo_endpoint {
        config.insert("userinfo_endpoint".into(), Value::String(userinfo.clone()));
    }

    // Standard OIDC fields
    config
        .entry("response_types_supported".to_string())
        .or_insert(json!(["code"]));
    // What this token endpoint grants, never what the IdP behind it offers.
    config.insert(
        "grant_types_supported".to_string(),
        json!(["authorization_code", "refresh_token"]),
    );
    config
        .entry("token_endpoint_auth_methods_supported".to_string())
        .or_insert(json!(["client_secret_post", "none"]));
    config
        .entry("code_challenge_methods_supported".to_string())
        .or_insert(json!(["S256"]));

    if let Some(ref scopes) = idp.scopes_supported {
        config
            .entry("scopes_supported".to_string())
            .or_insert(scopes.clone());
    }

    // The registration endpoint (the facade's relay), when the IdP has one
    // and the operator opened registration for it.
    if idp
        .registration_endpoint
        .as_deref()
        .is_some_and(|e| !e.is_empty())
        && registration_mode(&idp) != RegistrationMode::Disabled
    {
        config.insert(
            "registration_endpoint".into(),
            Value::String(format!("{gateway_issuer}/register")),
        );
    }

    Json(Value::Object(config)).into_response()
}

#[utoipa::path(
    post,
    path = "/v1/proxy/oauth/{mcp_server_id}/{idp_server_id}/token",
    tag = "OAuth",
    summary = "OAuth token exchange",
    description = "Exchanges an authorization code for tokens, stores encrypted tokens, and returns an MCP JWT.",
    params(
        ("mcp_server_id" = String, Path, description = "MCP server ID"),
        ("idp_server_id" = String, Path, description = "Identity Provider ID"),
    ),
    responses(
        (status = 200, description = "Token exchange result with MCP JWT"),
        (status = 400, description = "Invalid request or grant type"),
        (status = 404, description = "Server, IdP, or OAuth client not found"),
    ),
    security(("api_key" = []), ("bearer" = []))
)]
pub(crate) async fn token_exchange(
    State(state): State<SharedState>,
    client_addr: crate::routes::request::Caller,
    headers: HeaderMap,
    tenant: Option<axum::Extension<TenantContext>>,
    Path((mcp_server_id, idp_server_id)): Path<(String, String)>,
    body: Body,
) -> Response {
    let start = Instant::now();
    let correlation_id = headers
        .get(crate::constants::headers::X_CORRELATION_ID)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let correlation_id = if correlation_id.is_empty() {
        uuid::Uuid::new_v4().to_string()
    } else {
        correlation_id
    };

    let tenant_id = match extract_tenant_id(&state, tenant, &mcp_server_id).await {
        Ok(id) => id,
        Err(resp) => return resp.into(),
    };
    // A credential exchange from here on, whatever becomes of the request:
    // classified as a token request until its grant is read, then by the
    // grant. Dropped before the exchange wrote its row, the guard writes it
    // as interrupted with that subtype (`proxy_logger::ExchangeInFlight`).
    let mut in_flight = proxy_logger::ExchangeInFlight::begin(
        &state,
        CredentialGrant::TokenRequest,
        crate::models::auth::AuthContext {
            client_ip: client_addr.ip(),
            ..anonymous_auth(&tenant_id)
        },
        format!("/{mcp_server_id}/{idp_server_id}/token"),
        correlation_id.clone(),
    )
    .for_server(&mcp_server_id, &idp_server_id);
    // Every way the request ends below (each return included) completes the
    // exchange; only a dropped request leaves the guard armed.
    let response = async {
        // Authenticate request (optional for token exchange: OAuth clients
        // present no gateway credential). A lookup that FAILED is not "no
        // credential": the token would be stored without its gateway user.
        let auth_ctx = match auth::authenticate_request(
            &headers,
            &tenant_id,
            &state.db,
            &state.credential_verifiers,
            &client_addr,
            false,
        )
        .await
        {
            Ok(ctx) => Some(ctx),
            Err(auth::AuthError::Internal(e) | auth::AuthError::Unavailable(e)) => {
                tracing::error!(error = %e, "oauth token exchange: authentication lookup failed");
                return db_unavailable();
            }
            Err(_) => None,
        };
        if let Some(ctx) = &auth_ctx {
            in_flight.set_caller(ctx.clone());
        }

        let gateway_user_id = auth_ctx.as_ref().and_then(|a| a.gateway_user_id.clone());

        // Parse form body
        let body_bytes = match axum::body::to_bytes(body, 1024 * 1024).await {
            Ok(b) => b,
            Err(e) => return error_response(StatusCode::BAD_REQUEST, &e.to_string()),
        };

        let form: std::collections::HashMap<String, String> =
            serde_urlencoded::from_bytes(&body_bytes).unwrap_or_default();

        let grant_type = form.get("grant_type").map(|s| s.as_str()).unwrap_or("");
        // The grant is read: the call is classified by it, its intent included
        // (the row of the call as interrupted if the gateway stops now).
        if let Some(grant) = CredentialGrant::from_grant_type(grant_type) {
            in_flight.classify(grant);
            crate::services::audit_admission::classify_call(grant.subtype());
        }

        // -----------------------------------------------------------------------
        // Route based on grant_type
        // -----------------------------------------------------------------------
        match grant_type {
            "authorization_code" => {
                handle_authorization_code(
                    &state,
                    &headers,
                    &tenant_id,
                    &mcp_server_id,
                    &idp_server_id,
                    &form,
                    gateway_user_id,
                    auth_ctx,
                    &correlation_id,
                    start,
                )
                .await
            }
            "refresh_token" => {
                handle_refresh_token(
                    &state,
                    &headers,
                    &tenant_id,
                    &mcp_server_id,
                    &idp_server_id,
                    &form,
                    auth_ctx,
                    &correlation_id,
                    start,
                )
                .await
            }
            "client_credentials" => {
                let (status, error, description) =
                    crate::services::service_tokens::caller_client_credentials_refusal();
                token_error(status, error, &description)
            }
            other => error_response(
                StatusCode::BAD_REQUEST,
                &format!(
                    "Unsupported grant_type: {other}. Supported: authorization_code, refresh_token"
                ),
            ),
        }
    }
    .await;
    in_flight.finish();
    response
}

/// What an authorization-code exchange produced: the subject and the
/// upstream tokens, stored (encrypted) for the user. The upstream tokens never
/// leave the gateway; the caller decides what the client is answered.
pub(crate) struct Exchanged {
    pub user_info: crate::services::oauth_token_manager::UserInfo,
    pub tokens: crate::services::oauth_token_manager::ExtractedTokens,
}

/// What one authorization-code exchange sends the IdP, and how the client
/// proved itself.
pub(crate) struct UpstreamLeg<'a> {
    pub(crate) code: &'a str,
    pub(crate) client_id: &'a str,
    pub(crate) redirect_uri: Option<&'a str>,
    pub(crate) client_secret_form: Option<&'a str>,
    pub(crate) code_verifier: Option<&'a str>,
    pub(crate) client_pkce: bool,
    /// The client is confidential: `client_secret_form` is the secret it
    /// authenticated with, which the gateway verifies against the one it
    /// holds (an OAuth App Client), or the identity provider verifies (a
    /// client registered there through the facade). Never filled in from
    /// the stored secret for a caller that presented none.
    pub(crate) client_confidential: bool,
    pub(crate) cimd_bridge_secret: Option<Option<String>>,
}

/// Who an exchange is made for, and its audit context.
pub(crate) struct ExchangeCaller<'a> {
    pub(crate) gateway_user_id: Option<&'a str>,
    pub(crate) auth_ctx: Option<&'a crate::models::auth::AuthContext>,
    pub(crate) correlation_id: &'a str,
    pub(crate) start: Instant,
    /// The exchange is a person connecting the server from the Portal: the
    /// subject the provider names is linked to them (`services::federation_link`)
    /// before anything is stored, and a conflicting link refuses the exchange.
    pub(crate) link_person: bool,
}

/// Exchange `code` at the IdP for `mcp_server` and `idp`, refuse a subject
/// that names nobody, store the tokens for the user (`gateway_user_id` when
/// the exchange was made by a person signed in to the gateway) and discover
/// the server's capabilities on its first token. `cimd_bridge_secret` is
/// `Some` for a bridged code (its own client secret, if any); otherwise the
/// client's secret is resolved as for every registered client.
/// `client_pkce` says whether the client proved itself with PKCE at the
/// gateway (a bridged flow always sends the IdP the gateway's own verifier,
/// which says nothing about whether the client needs its secret). `Err` is
/// the answer to send; nothing is stored then.
pub(crate) async fn exchange_and_store(
    state: &SharedState,
    tenant_id: &str,
    mcp_server: &McpServer,
    idp: &IdpServer,
    leg: UpstreamLeg<'_>,
    caller: ExchangeCaller<'_>,
) -> Result<Exchanged, ErrResponse> {
    let UpstreamLeg {
        code,
        client_id,
        redirect_uri,
        client_secret_form,
        code_verifier,
        client_pkce,
        client_confidential,
        cimd_bridge_secret,
    } = leg;
    let ExchangeCaller {
        gateway_user_id,
        auth_ctx,
        correlation_id,
        start,
        link_person,
    } = caller;
    let (mcp_server_id, idp_server_id) = (mcp_server.id.as_str(), idp.id.as_str());
    // Resolve client_secret (CIMD bridge already carries its own)
    let client_secret = if let Some(cimd_bridge_secret) = cimd_bridge_secret {
        // The bridge bound the code to the pair it
        // was started on; whether the tenant configured that pair is a
        // separate question, asked here as for every other client.
        require_server_idp_pairing(state, tenant_id, mcp_server, idp).await?;
        cimd_bridge_secret
    } else {
        match resolve_client_secret(
            state,
            tenant_id,
            mcp_server,
            idp,
            client_id,
            client_secret_form,
            client_pkce,
            client_confidential,
        )
        .await
        {
            Ok(secret) => secret,
            Err(resp) => {
                return Err(resp);
            }
        }
    };

    // Exchange authorization code with IdP
    let tokens = match state
        .oauth_token_manager
        .exchange_authorization_code(
            idp,
            code,
            client_id,
            redirect_uri,
            client_secret.as_deref(),
            code_verifier,
        )
        .await
    {
        Ok(t) => t,
        Err(e) => {
            let mut log = proxy_logger::build_proxy_log(
                "oauth",
                auth_ctx.unwrap_or(&anonymous_auth(tenant_id)),
                "POST",
                &format!("/{mcp_server_id}/{idp_server_id}/token"),
                None,
                Some(mcp_server_id),
                e.status_code().as_u16(),
                start.elapsed().as_millis() as f64,
                false,
                Some(&e.to_string()),
                correlation_id,
            );
            proxy_logger::mark_credential_grant(&mut log, CredentialGrant::AuthorizationCode);
            state
                .background_writer
                .write_proxy_log(state.db.clone(), log);

            return Err(error_response(e.status_code(), &e.to_string()).into());
        }
    };

    // The subject is the one the identity provider states: its userinfo
    // answer to the access token it just issued. Nothing else stands in for
    // it. A gateway user's own id is no subject at the provider: filing the
    // credential under it would take over the stored row (and the facade
    // tokens) of the provider's user who has that subject, and link the
    // person to a subject they never proved. Without a
    // subject the provider stated, nothing is stored and nobody is linked.
    let user_info = match idp.userinfo_endpoint.as_deref().filter(|e| !e.is_empty()) {
        Some(userinfo_ep) => match state
            .oauth_token_manager
            .get_user_info(&tokens.access_token, userinfo_ep)
            .await
        {
            Ok(info) if !info.user_id.is_empty() && info.user_id != "unknown" => info,
            Ok(_) => {
                return Err(subject_unavailable(
                    idp,
                    mcp_server_id,
                    "the identity provider's userinfo answer names no subject",
                )
                .into());
            }
            Err(e) => {
                tracing::warn!(
                    userinfo_endpoint = %userinfo_ep,
                    error = %e,
                    "the identity provider's userinfo call failed: no subject, nothing stored"
                );
                return Err(subject_unavailable(
                    idp,
                    mcp_server_id,
                    "the identity provider's userinfo call failed",
                )
                .into());
            }
        },
        None => {
            return Err(subject_unavailable(
                idp,
                mcp_server_id,
                "the identity provider has no userinfo_endpoint",
            )
            .into());
        }
    };
    // A person connecting from the Portal: the subject the provider names is
    // theirs, linked before anything is stored.
    if link_person && let (Some(person), Some(auth_ctx)) = (gateway_user_id, auth_ctx) {
        link_person_or_refuse(
            state,
            auth_ctx,
            tenant_id,
            LinkAttempt {
                person,
                idp_server_id,
                subject: &user_info.user_id,
                endpoint: &format!("/oauth/{mcp_server_id}/{idp_server_id}/connect"),
            },
            correlation_id,
        )
        .await?;
    }

    // Whose credential it is: the gateway user who made the exchange, else
    // the end user the subject is federated as, so the person's credential is
    // found for them on every route (a virtual server's members included),
    // whichever client authorized it.
    let federated = match gateway_user_id {
        Some(_) => None,
        None => match mcp_access_token::federated_user(
            &state.db,
            tenant_id,
            idp_server_id,
            &user_info.user_id,
        )
        .await
        {
            Ok(mcp_access_token::Federation::User(user)) => Some(user.id.to_string()),
            Ok(_) => None,
            Err(e) => return Err(lookup_failed("the federated end user", e).into()),
        },
    };
    let gateway_user_id = gateway_user_id.or(federated.as_deref());

    // Store encrypted tokens
    if let Err(e) = state
        .oauth_token_manager
        .store_token(
            &state.db,
            gateway_user_id,
            &user_info.user_id,
            mcp_server_id,
            tenant_id,
            idp_server_id,
            &tokens,
            Some(client_id),
            client_secret.as_deref(),
            // SEP-2352 — bind the stored credential to the issuer it
            // was minted under.
            Some(&idp.issuer),
        )
        .await
    {
        return Err(error_response(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()).into());
    }

    // Discover capabilities if not yet discovered
    // For OAuth-protected MCP servers, this is the first time we have a valid access token
    if !has_capabilities(mcp_server) {
        tracing::debug!(
            mcp_server_id,
            mcp_server_name = %mcp_server.name,
            "Discovering capabilities for OAuth MCP server (first token exchange)"
        );
        match discover_capabilities(state, mcp_server, &tokens.access_token).await {
            Ok(discovery) => {
                if let Err(e) = sqlx::query(
                    "UPDATE mcp_servers SET capabilities = $1, wants_listener = $2, \
                     protocol_version = $3, dialect = $4, discovered_at = NOW() WHERE id = $5",
                )
                .bind(&discovery.capabilities)
                .bind(discovery.wants_listener)
                .bind(&discovery.protocol_version)
                .bind(&discovery.dialect)
                .bind(&mcp_server.id)
                .execute(&state.db)
                .await
                {
                    tracing::warn!(
                        mcp_server_id,
                        error = %e,
                        "Failed to store discovered capabilities"
                    );
                } else {
                    tracing::debug!(
                        mcp_server_id,
                        tools = discovery
                            .capabilities
                            .get("tools")
                            .and_then(|v| v.as_array())
                            .map(|a| a.len())
                            .unwrap_or(0),
                        resources = discovery
                            .capabilities
                            .get("resources")
                            .and_then(|v| v.as_array())
                            .map(|a| a.len())
                            .unwrap_or(0),
                        prompts = discovery
                            .capabilities
                            .get("prompts")
                            .and_then(|v| v.as_array())
                            .map(|a| a.len())
                            .unwrap_or(0),
                        resource_templates = discovery
                            .capabilities
                            .get("resource_templates")
                            .and_then(|v| v.as_array())
                            .map(|a| a.len())
                            .unwrap_or(0),
                        wants_listener = discovery.wants_listener,
                        "Capabilities discovered and stored"
                    );
                }
            }
            Err(e) => {
                tracing::warn!(
                    mcp_server_id,
                    error = %e,
                    "Capability discovery failed — server will work but capabilities unknown"
                );
            }
        }
    }

    Ok(Exchanged { user_info, tokens })
}

/// The refusal of an exchange whose subject the identity provider did not
/// state (`why`): nothing is stored, and the operator is told what to fix.
fn subject_unavailable(idp: &IdpServer, mcp_server_id: &str, why: &str) -> Response {
    tracing::error!(
        idp_name = %idp.name,
        mcp_server_id,
        "OAuth exchange refused: {why}; an unattributable credential is never stored"
    );
    error_response(
        StatusCode::BAD_REQUEST,
        &format!(
            "oauth_subject_unavailable: {why}. The stored token is filed under the subject the \
             identity provider states in its userinfo answer; configure a working \
             `userinfo_endpoint` on the IdP."
        ),
    )
}

/// A person's attempt to link a subject: `subject` of `idp_server_id` for
/// `person` (an end user id), made on `endpoint`.
struct LinkAttempt<'a> {
    person: &'a str,
    idp_server_id: &'a str,
    subject: &'a str,
    endpoint: &'a str,
}

/// Link the subject of `attempt` to its person, audited; `Err` is the
/// refusal to answer (a conflicting link: 409).
async fn link_person_or_refuse(
    state: &SharedState,
    auth_ctx: &crate::models::auth::AuthContext,
    tenant_id: &str,
    attempt: LinkAttempt<'_>,
    correlation_id: &str,
) -> Result<(), ErrResponse> {
    use crate::services::federation_link::{self as fl, AuditEvent, Linked, Refused};
    let LinkAttempt {
        person,
        idp_server_id,
        subject,
        endpoint,
    } = attempt;
    let outcome = match person.parse::<i32>() {
        Ok(id) => fl::link(&state.db, tenant_id, id, idp_server_id, subject)
            .await
            .map_err(|e| lookup_failed("the federation link", e))?,
        Err(_) => Err(Refused::NoPerson),
    };
    match outcome {
        Ok(Linked::New) => {
            fl::audit(
                state,
                auth_ctx,
                endpoint,
                "POST",
                StatusCode::OK.as_u16(),
                correlation_id,
                &AuditEvent::Linked {
                    idp_server_id,
                    subject,
                },
            );
            Ok(())
        }
        Ok(Linked::Already) => Ok(()),
        Err(refusal) => {
            let status = match refusal {
                Refused::SubjectTaken | Refused::PersonLinkedElsewhere { .. } => {
                    StatusCode::CONFLICT
                }
                Refused::NoPerson => StatusCode::FORBIDDEN,
                Refused::NoProvider => StatusCode::NOT_FOUND,
                Refused::SubjectUnstorable => StatusCode::BAD_REQUEST,
            };
            tracing::warn!(
                idp_id = %idp_server_id,
                reason = refusal.code(),
                "federation link refused"
            );
            fl::audit(
                state,
                auth_ctx,
                endpoint,
                "POST",
                status.as_u16(),
                correlation_id,
                &AuditEvent::Refused {
                    idp_server_id,
                    subject,
                    refusal: &refusal,
                },
            );
            Err(super::request::coded_refusal(status, refusal.code(), &refusal.message()).into())
        }
    }
}

/// What a person signed in to the gateway sends to connect an MCP server:
/// the authorization response their browser received from the server's
/// identity provider, and the PKCE verifier of the request.
#[derive(Debug, Clone, serde::Deserialize, utoipa::ToSchema)]
pub struct PersonAuthorization {
    pub code: String,
    pub client_id: String,
    pub redirect_uri: String,
    #[serde(default)]
    pub code_verifier: Option<String>,
    /// The `iss` of the authorization response, when it had one.
    #[serde(default)]
    pub iss: Option<String>,
}

/// Connect MCP server `mcp_server_id` for the person `auth_ctx` names, with
/// the identity provider `idp_server_id`: the authorization response is
/// checked (its issuer must be the provider's, the mix-up defence), the code
/// is exchanged and the tokens are stored for that person, on the keyring.
/// The tokens stay in the gateway: the answer is who the provider says the
/// person is, nothing that is a credential. The gateway uses the stored
/// token on that person's calls to the server, directly or through a virtual
/// server (`services::member_credentials`).
pub async fn connect_for_person(
    state: &SharedState,
    auth_ctx: &crate::models::auth::AuthContext,
    mcp_server_id: &str,
    idp_server_id: &str,
    authorization: &PersonAuthorization,
) -> Result<crate::services::oauth_token_manager::UserInfo, ErrResponse> {
    let tenant_id = auth_ctx.tenant_id.as_str();
    let Some(gateway_user_id) = auth_ctx
        .gateway_user_id
        .as_deref()
        .filter(|u| !u.is_empty())
    else {
        return Err(error_response(
            StatusCode::UNAUTHORIZED,
            "Connecting an MCP server needs a person signed in",
        )
        .into());
    };
    if authorization.code.is_empty() || authorization.client_id.is_empty() {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "Missing required parameters: code, client_id",
        )
        .into());
    }
    let mcp_server = load_mcp_server(state, mcp_server_id, tenant_id).await?;
    let idp = load_idp(state, idp_server_id, tenant_id).await?;
    if let Err(refusal) = crate::services::oauth_iss::check(
        authorization.iss.as_deref(),
        &idp.issuer,
        crate::services::oauth_iss::advertised(idp.cached_config.as_ref()),
    ) {
        tracing::warn!(
            idp_id = %idp_server_id,
            mcp_server_id,
            reason = %refusal,
            "authorization response refused: its issuer is not the identity provider's"
        );
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            &format!("authorization_response_refused: {refusal}"),
        )
        .into());
    }
    let correlation_id = uuid::Uuid::new_v4().to_string();
    // An authorization-code exchange from here on: dropped before it wrote
    // its row, the guard writes it as interrupted, with the grant's subtype.
    let in_flight = proxy_logger::ExchangeInFlight::begin(
        state,
        CredentialGrant::AuthorizationCode,
        auth_ctx.clone(),
        format!("/{mcp_server_id}/{idp_server_id}/token"),
        correlation_id.clone(),
    )
    .for_server(mcp_server_id, idp_server_id);
    let exchanged = exchange_and_store(
        state,
        tenant_id,
        &mcp_server,
        &idp,
        UpstreamLeg {
            code: &authorization.code,
            client_id: &authorization.client_id,
            redirect_uri: Some(&authorization.redirect_uri),
            client_secret_form: None,
            code_verifier: authorization.code_verifier.as_deref(),
            client_pkce: authorization.code_verifier.is_some(),
            // The gateway itself is the client of a Portal connect, for a
            // signed-in person: it uses the secret it holds.
            client_confidential: false,
            cimd_bridge_secret: None,
        },
        ExchangeCaller {
            gateway_user_id: Some(gateway_user_id),
            auth_ctx: Some(auth_ctx),
            correlation_id: &correlation_id,
            start: Instant::now(),
            link_person: true,
        },
    )
    .await;
    in_flight.finish();
    Ok(exchanged?.user_info)
}

/// Disconnect MCP server `mcp_server_id` for the person `auth_ctx` names:
/// every token stored for them for that server is revoked (the stored
/// material cleared). Answers how many were.
pub async fn disconnect_for_person(
    state: &SharedState,
    auth_ctx: &crate::models::auth::AuthContext,
    mcp_server_id: &str,
) -> Result<u64, ErrResponse> {
    let Some(gateway_user_id) = auth_ctx
        .gateway_user_id
        .as_deref()
        .filter(|u| !u.is_empty())
    else {
        return Err(error_response(
            StatusCode::UNAUTHORIZED,
            "Disconnecting an MCP server needs a person signed in",
        )
        .into());
    };
    sqlx::query(
        "UPDATE oauth_tokens SET revoked = true, revoked_at = NOW(), \
         encrypted_access_token = NULL, encrypted_refresh_token = NULL, updated_at = NOW() \
         WHERE tenant_id = $1 AND gateway_user_id = $2 AND mcp_server_id = $3 AND revoked = false",
    )
    .bind(&auth_ctx.tenant_id)
    .bind(gateway_user_id)
    .bind(mcp_server_id)
    .execute(&state.db)
    .await
    .map(|r| r.rows_affected())
    .map_err(|e| lookup_failed("the stored OAuth tokens", e))
    .map_err(Into::into)
}

/// Whether the person `auth_ctx` names holds a live token for each of
/// `mcp_server_ids` (expired ones with a refresh token count: the gateway
/// refreshes them on use). For the Portal's "connected" state; reveals no
/// token.
pub async fn connected_for_person(
    state: &SharedState,
    auth_ctx: &crate::models::auth::AuthContext,
    mcp_server_ids: &[String],
) -> Result<std::collections::HashSet<String>, ErrResponse> {
    let Some(gateway_user_id) = auth_ctx
        .gateway_user_id
        .as_deref()
        .filter(|u| !u.is_empty())
    else {
        return Ok(Default::default());
    };
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT DISTINCT mcp_server_id FROM oauth_tokens \
         WHERE tenant_id = $1 AND gateway_user_id = $2 AND mcp_server_id = ANY($3) \
           AND revoked = false AND (expires_at > NOW() OR encrypted_refresh_token IS NOT NULL)",
    )
    .bind(&auth_ctx.tenant_id)
    .bind(gateway_user_id)
    .bind(mcp_server_ids)
    .fetch_all(&state.db)
    .await
    .map_err(|e| lookup_failed("the stored OAuth tokens", e))?;
    Ok(rows.into_iter().map(|(id,)| id).collect())
}

/// How the client authenticated at the token endpoint (RFC 6749 §2.3.1):
/// `client_secret_basic` (an `Authorization: Basic` header) or
/// `client_secret_post` (`client_secret` in the form), never both.
struct ClientAuthentication {
    /// The client id the request names: the Basic header's, else the
    /// form's.
    client_id: Option<String>,
    /// The secret it presented, if any.
    secret: Option<String>,
}

/// The client authentication of a token request, or the refusal of one
/// that uses two methods or a malformed header.
fn client_authentication(
    headers: &HeaderMap,
    form: &std::collections::HashMap<String, String>,
) -> Result<ClientAuthentication, ErrResponse> {
    use base64::Engine as _;
    let form_id = form.get("client_id").filter(|c| !c.is_empty()).cloned();
    let form_secret = form.get("client_secret").filter(|s| !s.is_empty()).cloned();
    let basic = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            v.strip_prefix("Basic ")
                .or_else(|| v.strip_prefix("basic "))
        });
    let Some(basic) = basic else {
        return Ok(ClientAuthentication {
            client_id: form_id,
            secret: form_secret,
        });
    };
    if form_secret.is_some() {
        return Err(token_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "The client authenticated with more than one method (an Authorization header and \
             client_secret): use one.",
        )
        .into());
    }
    let malformed =
        || client_refused("The Authorization: Basic header is not a client id and secret.");
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(basic.trim())
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .ok_or_else(malformed)?;
    let (id, secret) = decoded.split_once(':').ok_or_else(malformed)?;
    // Both halves are form-urlencoded (RFC 6749 §2.3.1).
    let decode = |s: &str| -> Result<String, ErrResponse> {
        let pair: Vec<(String, String)> =
            serde_urlencoded::from_str(&format!("v={s}")).map_err(|_| malformed())?;
        Ok(pair.into_iter().next().map(|(_, v)| v).unwrap_or_default())
    };
    let (id, secret) = (decode(id)?, decode(secret)?);
    if id.is_empty() {
        return Err(malformed().into());
    }
    if form_id.as_deref().is_some_and(|f| f != id) {
        return Err(client_refused(
            "The client_id of the form is not the one of the Authorization header.",
        )
        .into());
    }
    Ok(ClientAuthentication {
        client_id: Some(id),
        secret: Some(secret).filter(|s| !s.is_empty()),
    })
}

/// 401 `invalid_client` (RFC 6749 §5.2), with the Basic challenge.
fn client_refused(description: &str) -> Response {
    let mut resp = token_error(StatusCode::UNAUTHORIZED, "invalid_client", description);
    resp.headers_mut().insert(
        axum::http::header::WWW_AUTHENTICATE,
        axum::http::HeaderValue::from_static("Basic realm=\"oauth\""),
    );
    resp
}

/// Whether the client of a bridged flow is confidential: it must then
/// authenticate at the token endpoint. A CIMD client is public; any other is
/// confidential when it was so at the authorize step, or is so now (a
/// facade-registered client with a secret, or an OAuth App Client of type
/// `confidential`).
async fn bridged_client_is_confidential(
    state: &SharedState,
    bridge: &crate::services::cimd::BridgeState,
) -> Result<bool, ErrResponse> {
    if matches!(
        bridge.client,
        crate::services::cimd::BridgedClient::Cimd { .. }
    ) {
        return Ok(false);
    }
    let now = known_client(
        state,
        &bridge.tenant_id,
        &bridge.idp_server_id,
        &bridge.client_id,
    )
    .await?
    .is_some_and(|k| !k.public);
    Ok(bridge.client_confidential || now)
}

/// The store of the facade's grants, or the refusal when there is none.
fn grant_store(
    state: &SharedState,
) -> Result<crate::services::cache::usage_state::store::StoreConn, ErrResponse> {
    state
        .redis
        .clone()
        .ok_or_else(|| exchange_claim_unavailable("no Redis is configured"))
        .map_err(Into::into)
}

fn grant_store_unavailable(e: &facade_grants::Unavailable) -> Response {
    tracing::error!(error = %e, "oauth: the facade's grant store did not answer");
    let mut resp = token_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
        "grant_store_unavailable: the authorization server could not read or record its grants, \
         so nothing was issued; retry",
    );
    resp.headers_mut().insert(
        axum::http::header::RETRY_AFTER,
        axum::http::HeaderValue::from_static("5"),
    );
    resp
}

/// Revoke what a grant issued: the grant, and the stored credential behind
/// it, which refuses every access and refresh token issued for it
/// (`credential_generation`). Best effort beyond the grant: a credential row
/// that cannot be revoked is logged, and its tokens still need the grant to
/// refresh.
async fn revoke_grant(state: &SharedState, grant: &facade_grants::Grant, why: &str) {
    tracing::warn!(
        tenant_id = %grant.tenant_id,
        mcp_server_id = %grant.mcp_server_id,
        idp_id = %grant.idp_id,
        client_id = %grant.client_id,
        "oauth: {why}: the grant and the stored credential are revoked"
    );
    if let Ok(mut redis) = grant_store(state)
        && let Err(e) = facade_grants::revoke(&mut redis, &grant.id).await
    {
        tracing::error!(error = %e, "oauth: a grant could not be revoked");
    }
    if let Err(e) = state
        .oauth_token_manager
        .revoke_token(
            &state.db,
            &grant.subject,
            &grant.mcp_server_id,
            &grant.tenant_id,
            &grant.idp_id,
        )
        .await
    {
        tracing::error!(error = %e, "oauth: a stored credential could not be revoked");
    }
}

/// A code presented again, or one that is not redeemable (RFC 6749
/// §4.1.2): `invalid_grant`, and what its first redemption issued is
/// revoked.
async fn refuse_reused_code(state: &SharedState, code: &str) -> Response {
    let mut redis = match grant_store(state) {
        Ok(r) => r,
        Err(resp) => return resp.into(),
    };
    match facade_grants::replayed(&mut redis, code).await {
        Ok(Some(facade_grants::Redemption::Grant(id))) => {
            match facade_grants::load(&mut redis, &id).await {
                Ok(Some(grant)) => {
                    revoke_grant(state, &grant, "an authorization code was reused").await
                }
                Ok(None) => {}
                Err(e) => return grant_store_unavailable(&e),
            }
        }
        Ok(Some(facade_grants::Redemption::Pending)) => {
            tracing::warn!("oauth: an authorization code was reused while it was being redeemed");
        }
        Ok(Some(facade_grants::Redemption::Replayed) | None) => {}
        Err(e) => return grant_store_unavailable(&e),
    }
    unknown_code()
}

fn unknown_code() -> Response {
    token_error(
        StatusCode::BAD_REQUEST,
        "invalid_grant",
        "Unknown, expired, or already-used authorization code. A code works once; the tokens \
         issued from a code used again are revoked.",
    )
}

/// The redemption of `facade_code` failed before anything was issued: the
/// code is put back for its remaining life, unless it was reused meanwhile.
async fn release_code(
    state: &SharedState,
    facade_code: &str,
    cs: &crate::services::cimd::CodeState,
) {
    let Ok(mut redis) = grant_store(state) else {
        return;
    };
    match facade_grants::abandon_redemption(&mut redis, facade_code).await {
        Ok(true) => put_back_code(state, facade_code, cs).await,
        Ok(false) => {}
        Err(e) => tracing::warn!(error = %e, "oauth: a code's redemption could not be released"),
    }
}

/// Handle grant_type=authorization_code
async fn handle_authorization_code(
    state: &SharedState,
    headers: &HeaderMap,
    tenant_id: &str,
    mcp_server_id: &str,
    idp_server_id: &str,
    form: &std::collections::HashMap<String, String>,
    gateway_user_id: Option<String>,
    auth_ctx: Option<crate::models::auth::AuthContext>,
    correlation_id: &str,
    start: Instant,
) -> Response {
    let client_auth = match client_authentication(headers, form) {
        Ok(a) => a,
        Err(resp) => return resp.into(),
    };
    let mut code = form.get("code").cloned().unwrap_or_default();
    let mut client_id = client_auth.client_id.clone().unwrap_or_default();
    let mut redirect_uri = form.get("redirect_uri").cloned();
    let presented_secret = client_auth.secret.clone();
    let mut code_verifier = form.get("code_verifier").cloned();
    // CIMD bridge: set when the code is gateway-minted; the
    // upstream exchange then uses the gateway-owned IdP client.
    let mut cimd_bridge_secret: Option<String> = None;
    let mut is_cimd_bridge = false;
    // The facade's code, and what it stood for: put back when the upstream
    // exchange fails, so the client that proved its PKCE can retry until the
    // code's own deadline.
    let facade_code = code.clone();
    let redeemed: crate::services::cimd::CodeState;
    let client_confidential: bool;

    if code.is_empty() || client_id.is_empty() {
        return error_response(
            StatusCode::BAD_REQUEST,
            "Missing required parameters: code, client_id",
        );
    }
    // Every authorization response passes through the facade, which checks
    // the IdP's issuer and mints the code the client redeems here. A code
    // the IdP answered to the client directly was never seen by the
    // gateway, and is refused before anything is sent upstream.
    if !code.starts_with(crate::services::cimd::GW_CODE_PREFIX) {
        return token_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "This authorization code was not issued by this authorization server: start the \
             authorization at its authorization_endpoint.",
        );
    }

    // Load servers
    let mcp_server = match load_mcp_server(state, mcp_server_id, tenant_id).await {
        Ok(s) => s,
        Err(resp) => return resp.into(),
    };

    let idp = match load_idp(state, idp_server_id, tenant_id).await {
        Ok(s) => s,
        Err(resp) => return resp.into(),
    };

    // The exchange is claimed before the code goes anywhere. Without a claim
    // (no Redis, Redis down or stalled, a record it cannot read) the exchange
    // is refused: making it could exchange one code twice. A claim that
    // finds the exchange completed is a code used again.
    let idempotency_key = OAuthTokenManager::create_idempotency_key(
        idp_server_id,
        &code,
        mcp_server_id,
        &client_id,
        code_verifier.as_deref().or(presented_secret.as_deref()),
    );
    let Some(mut redis_conn) = state.redis.clone() else {
        return exchange_claim_unavailable("no Redis is configured");
    };
    match OAuthTokenManager::check_idempotency(&mut redis_conn, &idempotency_key).await {
        Ok(Some(_completed)) => return refuse_reused_code(state, &facade_code).await,
        Ok(None) => {}
        Err(OAuthError::ExchangeClaimUnavailable(reason)) => {
            return exchange_claim_unavailable(&reason);
        }
        Err(e) => {
            return error_response(e.status_code(), &e.to_string());
        }
    }

    // Bridge leg 3: the `gwc_…` code was minted by the facade's callback.
    // Verify the CLIENT's PKCE against the challenge captured at authorize,
    // then swap in the stored upstream leg (IdP code, the client id the IdP
    // knows, the facade's callback and the gateway's verifier).
    {
        let mut redis = redis_conn.clone();
        let taken: Result<Option<crate::services::cimd::CodeState>, String> =
            crate::services::cimd::redis_take_json(
                &mut redis,
                &format!("{}{code}", crate::services::cimd::CODE_KEY_PREFIX),
            )
            .await;
        let cs = match taken {
            Ok(Some(cs)) => cs,
            // Spent, expired or never issued: a code used again revokes
            // what its first redemption issued.
            Ok(None) => {
                cleanup_idempotency(state, &idempotency_key).await;
                return refuse_reused_code(state, &facade_code).await;
            }
            Err(e) => {
                cleanup_idempotency(state, &idempotency_key).await;
                return error_response(StatusCode::INTERNAL_SERVER_ERROR, &e);
            }
        };
        // The code's redemption is recorded for as long as a grant it
        // opens can live, so a later use of it is known as a reuse.
        let record_ttl = u64::try_from(state.config.oauth_refresh_token_lifetime_secs)
            .unwrap_or(1)
            .saturating_add(crate::services::cimd::BRIDGE_TTL_SECS);
        match facade_grants::begin_redemption(&mut redis, &facade_code, record_ttl).await {
            Ok(true) => {}
            Ok(false) => {
                cleanup_idempotency(state, &idempotency_key).await;
                return refuse_reused_code(state, &facade_code).await;
            }
            Err(e) => {
                cleanup_idempotency(state, &idempotency_key).await;
                return grant_store_unavailable(&e);
            }
        }
        // A code is redeemed where it was issued: redeemed elsewhere,
        // the upstream credential would be filed under another
        // server or another tenant.
        if cs.bridge.tenant_id != tenant_id
            || cs.bridge.mcp_server_id != mcp_server_id
            || cs.bridge.idp_server_id != idp_server_id
        {
            cleanup_idempotency(state, &idempotency_key).await;
            // At a tenant's own address, a code of another tenant is one that
            // was never issued.
            if cs.bridge.tenant_id != tenant_id && address::current().is_some() {
                return unknown_code();
            }
            return error_response(
                StatusCode::BAD_REQUEST,
                "authorization code was not issued for this server",
            );
        }
        if cs.bridge.client_id != client_id {
            cleanup_idempotency(state, &idempotency_key).await;
            return error_response(
                StatusCode::BAD_REQUEST,
                "client_id does not match the authorization request",
            );
        }
        // RFC 6749 §4.1.3: a redirect_uri named here must be the one
        // the authorization request used.
        if redirect_uri
            .as_deref()
            .is_some_and(|sent| sent != cs.bridge.client_redirect_uri)
        {
            cleanup_idempotency(state, &idempotency_key).await;
            return error_response(
                StatusCode::BAD_REQUEST,
                "redirect_uri does not match the authorization request",
            );
        }
        // RFC 8707 §2.2: the token request names the resource the
        // authorization was for, or none.
        if let (Some(sent), Some(authorized)) =
            (form.get("resource"), cs.bridge.resource.as_deref())
            && sent.trim_end_matches('/') != authorized
        {
            cleanup_idempotency(state, &idempotency_key).await;
            return invalid_target();
        }
        // The client's PKCE (S256, required of every client at the
        // authorize step) is verified here, against the challenge it sent
        // the facade; the IdP sees the gateway's own.
        match (
            cs.bridge.client_code_challenge.as_deref(),
            code_verifier.as_deref(),
        ) {
            (Some(challenge), Some(verifier)) => {
                if !crate::services::cimd::verify_s256(verifier, challenge) {
                    cleanup_idempotency(state, &idempotency_key).await;
                    return error_response(StatusCode::BAD_REQUEST, "PKCE verification failed");
                }
            }
            (Some(_), None) => {
                cleanup_idempotency(state, &idempotency_key).await;
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "code_verifier is required: the authorization request used PKCE",
                );
            }
            (None, _) => {
                cleanup_idempotency(state, &idempotency_key).await;
                return token_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "The authorization request used no PKCE, which this authorization server \
                     requires of every client.",
                );
            }
        }
        // A confidential client authenticates (RFC 6749 §3.2.1): the code
        // alone is never a bearer. Its secret is verified against the one
        // the gateway holds for it, or by the identity provider for a
        // client registered there through the facade.
        client_confidential = match bridged_client_is_confidential(state, &cs.bridge).await {
            Ok(c) => c,
            Err(resp) => {
                cleanup_idempotency(state, &idempotency_key).await;
                release_code(state, &facade_code, &cs).await;
                return resp.into();
            }
        };
        if client_confidential && presented_secret.is_none() {
            cleanup_idempotency(state, &idempotency_key).await;
            release_code(state, &facade_code, &cs).await;
            return client_refused(
                "This client is confidential: authenticate it (client_secret_basic or \
                 client_secret_post).",
            );
        }
        if let crate::services::cimd::BridgedClient::Cimd {
            cimd_client_row,
            idp_client_secret_enc,
            ..
        } = &cs.bridge.client
        {
            cimd_bridge_secret = match idp_client_secret_enc.as_deref() {
                Some(enc) => match state.encryption.decrypt_row(
                    crate::services::encryption::Row::new(
                        "oauth_cimd_clients",
                        "idp_client_secret_encrypted",
                        cimd_client_row,
                        Some(&cs.bridge.tenant_id),
                    ),
                    enc,
                ) {
                    Ok(secret) => Some(secret),
                    Err(e) => {
                        cleanup_idempotency(state, &idempotency_key).await;
                        return error_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            &format!("CIMD client secret decryption failed: {e}"),
                        );
                    }
                },
                None => None,
            };
            is_cimd_bridge = true;
        }
        redeemed = cs.clone();
        code = cs.upstream_code;
        client_id = cs.bridge.idp_client_id;
        redirect_uri = Some(cs.bridge.gateway_callback);
        code_verifier = Some(cs.bridge.gateway_verifier);
    }

    // The code was this client's: whether the tenant's standing allows it a
    // token is asked now (`tenant_gate`), and the layer answers a refusal.
    if let Err(refused) = judge_person(state, tenant_id).await {
        cleanup_idempotency(state, &idempotency_key).await;
        release_code(state, &facade_code, &redeemed).await;
        return refused.into();
    }

    // The one governed route the access token will be a credential on.
    let requested_resource = form
        .get("resource")
        .map(String::as_str)
        .or(redeemed.bridge.resource.as_deref());
    let audience = match token_audience(state, tenant_id, mcp_server_id, requested_resource).await {
        Ok(Some(audience)) => audience,
        Ok(None) => {
            cleanup_idempotency(state, &idempotency_key).await;
            return invalid_target();
        }
        Err(resp) => {
            cleanup_idempotency(state, &idempotency_key).await;
            release_code(state, &facade_code, &redeemed).await;
            return resp.into();
        }
    };

    let exchanged = match exchange_and_store(
        state,
        tenant_id,
        &mcp_server,
        &idp,
        UpstreamLeg {
            code: &code,
            client_id: &client_id,
            redirect_uri: redirect_uri.as_deref(),
            client_secret_form: presented_secret.as_deref(),
            code_verifier: code_verifier.as_deref(),
            // The client's own proof at the facade, not the gateway's verifier.
            client_pkce: redeemed.bridge.client_code_challenge.is_some(),
            client_confidential,
            cimd_bridge_secret: is_cimd_bridge.then_some(cimd_bridge_secret),
        },
        ExchangeCaller {
            gateway_user_id: gateway_user_id.as_deref(),
            auth_ctx: auth_ctx.as_ref(),
            correlation_id,
            start,
            link_person: false,
        },
    )
    .await
    {
        Ok(e) => e,
        Err(resp) => {
            cleanup_idempotency(state, &idempotency_key).await;
            release_code(state, &facade_code, &redeemed).await;
            return resp.into();
        }
    };
    let Exchanged {
        user_info, tokens, ..
    } = exchanged;

    // The grant this redemption opens: the client, how it proved itself,
    // the stored credential, and its absolute end.
    let has_refresh = tokens.refresh_token.is_some();
    let grant = facade_grants::Grant {
        id: facade_grants::new_id(),
        client_id: redeemed.bridge.client_id.clone(),
        client_secret_sha256: presented_secret
            .as_deref()
            .filter(|_| client_confidential)
            .map(facade_grants::digest),
        tenant_id: tenant_id.to_string(),
        subject: user_info.user_id.clone(),
        mcp_server_id: mcp_server_id.to_string(),
        idp_id: idp_server_id.to_string(),
        expires_at: brutor_time::UtcDateTime::now().unix_seconds()
            + state.config.oauth_refresh_token_lifetime_secs,
    };
    let refresh_jti = uuid::Uuid::new_v4().to_string();

    // The facade's tokens for the credential just stored.
    let issued = match issue_tokens(
        state,
        &mcp_access_token::Grant {
            tenant_id,
            subject: &user_info.user_id,
            mcp_server_id,
            idp_id: idp_server_id,
            audience: &audience,
            credential_generation: "",
            client_id: Some(redeemed.bridge.client_id.as_str()),
            username: user_info.username.as_deref(),
            email: user_info.email.as_deref(),
            name: user_info.name.as_deref(),
            refresh: has_refresh.then_some(mcp_access_token::RefreshGrant {
                family: &grant.id,
                jti: &refresh_jti,
                expires_at: grant.expires_at,
            }),
        },
    )
    .await
    {
        Ok(issued) => issued,
        Err(resp) => {
            cleanup_idempotency(state, &idempotency_key).await;
            return resp.into();
        }
    };

    // The grant opens, then the code's redemption completes. A code reused
    // while this ran is answered nothing, and what it would have issued is
    // revoked.
    let mut redis = redis_conn.clone();
    if let Err(e) = facade_grants::open(&mut redis, &grant, &refresh_jti).await {
        return grant_store_unavailable(&e);
    }
    match facade_grants::complete_redemption(&mut redis, &facade_code, &grant.id).await {
        Ok(true) => {}
        Ok(false) => {
            revoke_grant(
                state,
                &grant,
                "an authorization code was reused while it was redeemed",
            )
            .await;
            return token_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                "The authorization code was used again while it was being redeemed: nothing is \
                 issued, and the stored credential is revoked.",
            );
        }
        Err(e) => {
            revoke_grant(state, &grant, "a code's redemption could not be recorded").await;
            return grant_store_unavailable(&e);
        }
    }

    // Build response
    let result = json!({
        "access_token": issued.access_token,
        "token_type": "Bearer",
        "expires_in": issued.expires_in,
        "scope": tokens.scope.as_deref().unwrap_or(""),
        // The IdP's refresh token stays server-side like its access token.
        // The client's handle for the refresh grant is the facade's own
        // refresh token, which only `handle_refresh_token` accepts.
        "refresh_token": issued.refresh_token,
        "user": {
            "user_id": user_info.user_id,
            "username": user_info.username,
            "email": user_info.email,
            "name": user_info.name,
        },
        "token_info": {
            "type": "mcp_auth",
            "description": "Use this token for all requests to MCP server via the gateway",
            "oauth_stored": true,
            "auto_refresh": has_refresh,
        }
    });

    // The exchange is completed: a later claim of it is a reuse. The
    // record holds no token.
    OAuthTokenManager::mark_exchange_completed(&mut redis_conn, &idempotency_key).await;

    // Background logging
    let mut log = proxy_logger::build_proxy_log(
        "oauth",
        auth_ctx.as_ref().unwrap_or(&anonymous_auth(tenant_id)),
        "POST",
        &format!("/{mcp_server_id}/{idp_server_id}/token"),
        idp.token_endpoint.as_deref(),
        Some(mcp_server_id),
        200,
        start.elapsed().as_millis() as f64,
        true,
        None,
        correlation_id,
    );
    proxy_logger::mark_credential_grant(&mut log, CredentialGrant::AuthorizationCode);
    log.idp_user_id = Some(user_info.user_id.clone());
    log.idp_user_username = user_info.username.clone();
    log.idp_user_email = user_info.email.clone();
    log.idp_server_id = Some(idp_server_id.to_string());
    state
        .background_writer
        .write_proxy_log(state.db.clone(), log);

    let metric = proxy_logger::build_proxy_metric(
        "oauth",
        auth_ctx.as_ref().unwrap_or(&anonymous_auth(tenant_id)),
        "POST",
        &format!("/{mcp_server_id}/{idp_server_id}/token"),
        "oauth_token_exchange",
        Some(mcp_server_id),
        200,
        start.elapsed().as_millis() as f64,
        true,
        correlation_id,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    );
    state
        .background_writer
        .write_proxy_metric(state.db.clone(), metric);

    Json(result).into_response()
}

fn refresh_refused(description: &str) -> Response {
    token_error(StatusCode::BAD_REQUEST, "invalid_grant", description)
}

/// Handle grant_type=refresh_token
async fn handle_refresh_token(
    state: &SharedState,
    headers: &HeaderMap,
    tenant_id: &str,
    mcp_server_id: &str,
    idp_server_id: &str,
    form: &std::collections::HashMap<String, String>,
    auth_ctx: Option<crate::models::auth::AuthContext>,
    correlation_id: &str,
    start: Instant,
) -> Response {
    // The client sends the facade's refresh token, and nothing else: an
    // access token, live or expired, is never one.
    let refresh_token = form.get("refresh_token").map(|s| s.as_str()).unwrap_or("");
    if refresh_token.is_empty() {
        return error_response(
            StatusCode::BAD_REQUEST,
            "Missing required parameter: refresh_token",
        );
    }
    let client_auth = match client_authentication(headers, form) {
        Ok(a) => a,
        Err(resp) => return resp.into(),
    };

    let claims = match facade_token(
        state,
        tenant_id,
        refresh_token,
        mcp_access_token::Use::Refresh,
    )
    .await
    {
        Ok(c) => c,
        Err(mcp_access_token::Invalid::Unavailable) => return keys_unavailable(),
        Err(e) => return refresh_refused(&format!("Invalid refresh token: {e}")),
    };

    // A refresh token is redeemed at the facade that issued it.
    if claims.mcp_server_id != mcp_server_id || claims.idp_id != idp_server_id {
        return refresh_refused("The refresh token was not issued by this authorization server");
    }
    // ... by the client it was issued to (RFC 6749 §6), which names itself.
    let Some(client_id) = client_auth.client_id.as_deref() else {
        return client_refused("client_id is required: the refresh token is bound to its client.");
    };
    if claims.client_id.as_deref() != Some(client_id) {
        return refresh_refused("The refresh token was not issued to this client.");
    }
    // ... while its grant stands.
    let mut redis = match grant_store(state) {
        Ok(r) => r,
        Err(resp) => return resp.into(),
    };
    let family = claims.fam.clone().unwrap_or_default();
    let grant = match facade_grants::load(&mut redis, &family).await {
        Ok(Some(g)) => g,
        Ok(None) => {
            return refresh_refused(
                "The refresh token's grant has ended or was revoked: authorize again.",
            );
        }
        Err(e) => return grant_store_unavailable(&e),
    };
    if grant.client_id != client_id
        || grant.tenant_id != claims.tenant_id
        || grant.subject != claims.sub
        || grant.mcp_server_id != claims.mcp_server_id
        || grant.idp_id != claims.idp_id
    {
        return refresh_refused("The refresh token does not belong to its grant.");
    }
    // A confidential client proves itself again, with the secret it proved
    // itself with at the code's redemption.
    if let Some(stored) = grant.client_secret_sha256.as_deref() {
        match client_auth.secret.as_deref() {
            Some(presented) if facade_grants::secret_matches(stored, presented) => {}
            Some(_) => return client_refused("The client's secret is not valid."),
            None => {
                return client_refused(
                    "This client is confidential: authenticate it (client_secret_basic or \
                     client_secret_post).",
                );
            }
        }
    }
    // Revoked since it was issued (even if authorized again): refused.
    match mcp_access_token::credential_stands(&state.db, &claims).await {
        Ok(true) => {}
        Ok(false) => {
            return refresh_refused("The refresh token's credential was revoked: authorize again.");
        }
        Err(e) => return lookup_failed("the stored credential", e),
    }
    // ... and while the person it speaks for stands, asked on every refresh
    // as on every use of its access tokens (`auth::facade_token_person`): a
    // grant of a person who was deactivated, deleted or unlinked, or whose
    // sessions were ended since, ends with them; the grant and the stored
    // credential are revoked, so standing again does not bring it back.
    match auth::facade_token_person(&state.db, &state.credential_verifiers, tenant_id, &claims)
        .await
    {
        Ok(_) => {}
        Err(auth::AuthError::Unavailable(e) | auth::AuthError::Internal(e)) => {
            tracing::error!(error = %e, "oauth: the person of a refresh token could not be read");
            return db_unavailable();
        }
        Err(refused) => {
            revoke_grant(state, &grant, "the person of the grant no longer stands").await;
            return refresh_refused(&format!(
                "The person this grant was issued for no longer stands ({refused}): its grant \
                 and the stored credential are revoked."
            ));
        }
    }
    if let Err(refused) = judge_person(state, tenant_id).await {
        return refused.into();
    }
    // The resource it was issued for must still be one this facade serves.
    let audience = match token_audience(state, tenant_id, mcp_server_id, Some(&claims.aud)).await {
        Ok(Some(audience)) => audience,
        Ok(None) => return invalid_target(),
        Err(resp) => return resp.into(),
    };

    // The refresh token works once: it is swapped for the next one in one
    // step. One that is not the current one is a reuse (a copy was taken):
    // the grant and the stored credential are revoked.
    let next_jti = uuid::Uuid::new_v4().to_string();
    match facade_grants::rotate(&mut redis, &grant.id, &claims.jti, &next_jti).await {
        Ok(facade_grants::Rotation::Rotated) => {}
        Ok(facade_grants::Rotation::Reused) => {
            revoke_grant(state, &grant, "a rotated refresh token was used again").await;
            return refresh_refused(
                "The refresh token was already used: its grant and the stored credential are \
                 revoked. Authorize again.",
            );
        }
        Ok(facade_grants::Rotation::Gone) => {
            return refresh_refused(
                "The refresh token's grant has ended or was revoked: authorize again.",
            );
        }
        Err(e) => return grant_store_unavailable(&e),
    }

    let refreshed = match state
        .oauth_token_manager
        .refresh_for_reissue(&state.db, &claims)
        .await
    {
        Ok(has_refresh) => issue_tokens(
            state,
            &mcp_access_token::Grant {
                tenant_id,
                subject: &claims.sub,
                mcp_server_id,
                idp_id: idp_server_id,
                audience: &audience,
                credential_generation: "",
                client_id: claims.client_id.as_deref(),
                username: claims.username.as_deref(),
                email: claims.email.as_deref(),
                name: claims.name.as_deref(),
                refresh: Some(mcp_access_token::RefreshGrant {
                    family: &grant.id,
                    jti: &next_jti,
                    expires_at: grant.expires_at,
                }),
            },
        )
        .await
        .map(|issued| (issued, has_refresh))
        .map_err(Ok),
        Err(e) => Err(Err(e)),
    };
    if refreshed.is_err() {
        // Nothing was issued: the client's refresh token works again.
        if let Err(e) = facade_grants::unrotate(&mut redis, &grant.id, &next_jti, &claims.jti).await
        {
            tracing::warn!(error = %e, "oauth: a refresh token could not be restored after a failed refresh");
        }
    }
    match refreshed {
        Ok((issued, has_refresh)) => {
            let result = json!({
                "access_token": issued.access_token,
                "token_type": "Bearer",
                "expires_in": issued.expires_in,
                "refresh_token": issued.refresh_token,
                "token_info": {
                    "type": "mcp_auth",
                    "description": "Refreshed MCP access token",
                    "oauth_stored": true,
                    "auto_refresh": has_refresh,
                }
            });

            // Background logging
            let mut log = proxy_logger::build_proxy_log(
                "oauth",
                auth_ctx.as_ref().unwrap_or(&anonymous_auth(tenant_id)),
                "POST",
                &format!("/{mcp_server_id}/{idp_server_id}/token"),
                None,
                Some(mcp_server_id),
                200,
                start.elapsed().as_millis() as f64,
                true,
                None,
                correlation_id,
            );
            proxy_logger::mark_credential_grant(&mut log, CredentialGrant::RefreshToken);
            log.idp_user_id = Some(claims.sub.clone());
            log.idp_user_username = claims.username.clone();
            log.idp_user_email = claims.email.clone();
            log.idp_server_id = Some(idp_server_id.to_string());
            state
                .background_writer
                .write_proxy_log(state.db.clone(), log);

            Json(result).into_response()
        }
        Err(Ok(refusal)) => refusal.into(),
        Err(Err(e)) => {
            let mut log = proxy_logger::build_proxy_log(
                "oauth",
                auth_ctx.as_ref().unwrap_or(&anonymous_auth(tenant_id)),
                "POST",
                &format!("/{mcp_server_id}/{idp_server_id}/token"),
                None,
                Some(mcp_server_id),
                e.status_code().as_u16(),
                start.elapsed().as_millis() as f64,
                false,
                Some(&e.to_string()),
                correlation_id,
            );
            proxy_logger::mark_credential_grant(&mut log, CredentialGrant::RefreshToken);
            log.idp_user_id = Some(claims.sub.clone());
            log.idp_server_id = Some(idp_server_id.to_string());
            state
                .background_writer
                .write_proxy_log(state.db.clone(), log);

            error_response(e.status_code(), &e.to_string())
        }
    }
}

// ---------------------------------------------------------------------------
// Token revocation
// ---------------------------------------------------------------------------

#[utoipa::path(
    post,
    path = "/v1/proxy/oauth/{mcp_server_id}/{idp_server_id}/revoke",
    tag = "OAuth",
    summary = "Revoke OAuth token",
    description = "Revokes the stored OAuth token for the authenticated user.",
    params(
        ("mcp_server_id" = String, Path, description = "MCP server ID"),
        ("idp_server_id" = String, Path, description = "Identity Provider ID"),
    ),
    responses(
        (status = 200, description = "Token revoked"),
        (status = 401, description = "Invalid or missing token"),
        (status = 404, description = "No token found to revoke"),
    ),
    security(("bearer" = []))
)]
pub(crate) async fn revoke_token(
    State(state): State<SharedState>,
    headers: HeaderMap,
    tenant: Option<axum::Extension<TenantContext>>,
    Path((mcp_server_id, idp_server_id)): Path<(String, String)>,
    body: Body,
) -> Response {
    let tenant_id = match extract_tenant_id(&state, tenant, &mcp_server_id).await {
        Ok(id) => id,
        Err(resp) => return resp.into(),
    };

    // Accept MCP JWT from Authorization header or from request body (token field)
    let mcp_jwt = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(String::from);

    let mcp_jwt = if let Some(jwt) = mcp_jwt {
        jwt
    } else {
        // Try form body
        let body_bytes = match axum::body::to_bytes(body, 1024 * 64).await {
            Ok(b) => b,
            Err(e) => return error_response(StatusCode::BAD_REQUEST, &e.to_string()),
        };
        let form: std::collections::HashMap<String, String> =
            serde_urlencoded::from_bytes(&body_bytes).unwrap_or_default();
        match form.get("token") {
            Some(t) if !t.is_empty() => t.clone(),
            _ => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "Missing token: provide MCP JWT in Authorization header or 'token' form field",
                );
            }
        }
    };

    // Either token the facade issued names the credential it stands for
    // (RFC 7009: the client may revoke with its access or its refresh token).
    let usage = mcp_access_token::kind_of(&mcp_jwt).unwrap_or(mcp_access_token::Use::Access);
    let claims = match facade_token(&state, &tenant_id, &mcp_jwt, usage).await {
        Ok(c) => c,
        Err(mcp_access_token::Invalid::Unavailable) => return keys_unavailable(),
        Err(e) => {
            return error_response(StatusCode::UNAUTHORIZED, &format!("Invalid token: {e}"));
        }
    };

    // A JWT speaks for its own tenant, server and IdP. The revocation below
    // keys on the subject, which is an IdP id: the same subject in another
    // tenant, or under another IdP of this tenant,
    // is another person's credential.
    if claims.tenant_id != tenant_id
        || claims.mcp_server_id != mcp_server_id
        || claims.idp_id != idp_server_id
    {
        return error_response(
            StatusCode::FORBIDDEN,
            "Token was not issued for this tenant, server and identity provider",
        );
    }

    match state
        .oauth_token_manager
        .revoke_token(
            &state.db,
            &claims.sub,
            &mcp_server_id,
            &tenant_id,
            &claims.idp_id,
        )
        .await
    {
        Ok(true) => {
            tracing::debug!(
                user_id = %claims.sub,
                mcp_server_id = %mcp_server_id,
                "OAuth token revoked"
            );
            Json(json!({"revoked": true})).into_response()
        }
        Ok(false) => error_response(StatusCode::NOT_FOUND, "No active token found to revoke"),
        Err(e) => error_response(e.status_code(), &e.to_string()),
    }
}

// ---------------------------------------------------------------------------
// Token listing
// ---------------------------------------------------------------------------

#[utoipa::path(
    get,
    path = "/v1/proxy/oauth/{mcp_server_id}/{idp_server_id}/tokens",
    tag = "OAuth",
    summary = "List OAuth tokens for user",
    description = "Returns metadata about stored OAuth tokens for the authenticated user.",
    params(
        ("mcp_server_id" = String, Path, description = "MCP server ID"),
        ("idp_server_id" = String, Path, description = "Identity Provider ID"),
    ),
    responses(
        (status = 200, description = "List of token metadata"),
        (status = 401, description = "Authentication required"),
    ),
    security(("bearer" = []), ("api_key" = []))
)]
pub(crate) async fn list_tokens(
    State(state): State<SharedState>,
    client_addr: crate::routes::request::Caller,
    headers: HeaderMap,
    tenant: Option<axum::Extension<TenantContext>>,
    Path((mcp_server_id, idp_server_id)): Path<(String, String)>,
) -> Response {
    let tenant_id = match extract_tenant_id(&state, tenant, &mcp_server_id).await {
        Ok(id) => id,
        Err(resp) => return resp.into(),
    };

    // An access token this facade issued is a credential for the caller's own
    // token list, here at the facade that issued it and nowhere else
    // (`authenticate_request` refuses it on every route but its own MCP
    // route), as the request's only credential: beside any other it is
    // refused (`auth::mcp_token_alone`, 400 `mcp_token_not_alone`). Verified
    // here: signature, issuer, tenant, expiry, and that the stored credential
    // it stands for still stands.
    let bearer = match auth::mcp_token_alone(
        &headers,
        &state.credential_verifiers,
        &client_addr,
        &tenant_id,
    ) {
        Ok(bearer) => bearer,
        Err(e) => return error_response(e.status_code(), &e.to_string()),
    };
    let mcp_claims = match bearer {
        Some(b) => match facade_token(&state, &tenant_id, b, mcp_access_token::Use::Access).await {
            Err(mcp_access_token::Invalid::Unavailable) => return keys_unavailable(),
            Ok(c) if c.mcp_server_id == mcp_server_id && c.idp_id == idp_server_id => {
                match mcp_access_token::credential_stands(&state.db, &c).await {
                    // The person it speaks for must stand, on every use.
                    Ok(true) => match auth::facade_token_person(
                        &state.db,
                        &state.credential_verifiers,
                        &tenant_id,
                        &c,
                    )
                    .await
                    {
                        Ok(_) => Some(c),
                        Err(e) => return error_response(e.status_code(), &e.to_string()),
                    },
                    Ok(false) => {
                        return error_response(
                            StatusCode::UNAUTHORIZED,
                            "The token's credential was revoked",
                        );
                    }
                    Err(e) => return lookup_failed("the stored credential", e),
                }
            }
            Ok(_) => {
                return error_response(
                    StatusCode::UNAUTHORIZED,
                    "Token was not issued by this authorization server",
                );
            }
            Err(e) => {
                return error_response(StatusCode::UNAUTHORIZED, &format!("Invalid token: {e}"));
            }
        },
        None => None,
    };

    // The IdP whose subject the caller is: the token's own,
    // so the same subject string of another IdP — another person —
    // is not listed. A gateway session names a gateway user, not an IdP
    // subject, and lists what is stored under that user.
    let (idp_user_id, listed_idp) = match mcp_claims {
        Some(claims) => (Some(claims.sub), Some(claims.idp_id)),
        None => {
            let mut auth_ctx = match auth::authenticate_request(
                &headers,
                &tenant_id,
                &state.db,
                &state.credential_verifiers,
                &client_addr,
                true, // require auth
            )
            .await
            {
                Ok(ctx) => ctx,
                Err(e) => {
                    return error_response(StatusCode::UNAUTHORIZED, &e.to_string());
                }
            };
            if let Err(e) =
                crate::services::identity_policy::judge_call(&state, &mut auth_ctx).await
            {
                return crate::services::identity_policy::refusal_response(
                    &e,
                    error_response(e.status_code(), &e.to_string()),
                )
                .await;
            }
            (auth_ctx.idp_user_id.or(auth_ctx.gateway_user_id), None)
        }
    };

    let idp_user_id = match idp_user_id {
        Some(id) => id,
        None => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "Cannot determine user identity for token listing",
            );
        }
    };

    match state
        .oauth_token_manager
        .get_all_tokens_for_user(&state.db, &idp_user_id, &tenant_id, listed_idp.as_deref())
        .await
    {
        Ok(tokens) => Json(json!({
            "user_id": idp_user_id,
            "tenant_id": tenant_id,
            "tokens": tokens,
        }))
        .into_response(),
        Err(e) => error_response(e.status_code(), &e.to_string()),
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

async fn load_mcp_server(
    state: &SharedState,
    id: &str,
    tenant_id: &str,
) -> Result<McpServer, ErrResponse> {
    let server: Option<McpServer> = sqlx::query_as(
        "SELECT * FROM mcp_servers WHERE id = $1 AND tenant_id = $2 AND enabled = true",
    )
    .bind(id)
    .bind(tenant_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| lookup_failed("mcp server", e))?;

    let server = server
        .ok_or_else(|| error_response(StatusCode::NOT_FOUND, "MCP server not found or disabled"))?;
    // Capability discovery POSTs to the base joined with the endpoint path;
    // that URL is judged, as by the MCP proxy's own server resolution.
    crate::services::mcp_upstream_url::target(
        &server.base_url,
        server.mcp_endpoint_path.as_deref(),
        None,
    )
    .map_err(|_| {
        error_response(
            StatusCode::FORBIDDEN,
            "MCP server destination is refused by the outbound policy",
        )
    })?;
    Ok(server)
}

async fn load_idp(
    state: &SharedState,
    id: &str,
    tenant_id: &str,
) -> Result<IdpServer, ErrResponse> {
    let idp: Option<IdpServer> = sqlx::query_as(
        "SELECT * FROM idp_servers WHERE id = $1 AND tenant_id = $2 AND enabled = true \
         AND protocol = 'oidc'",
    )
    .bind(id)
    .bind(tenant_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| lookup_failed("identity provider", e))?;

    let idp = idp.ok_or_else(|| {
        error_response(
            StatusCode::NOT_FOUND,
            "Identity Provider not found or disabled",
        )
    })?;
    // The proxy calls this IdP's token / registration / userinfo
    // endpoints; refuse one whose endpoints the outbound policy denies.
    crate::services::oauth_token_manager::check_idp_destinations(&idp).map_err(|_| {
        error_response(
            StatusCode::FORBIDDEN,
            "Identity Provider endpoint is refused by the outbound policy",
        )
    })?;
    Ok(idp)
}

/// Is `idp` an identity provider the tenant configured for `mcp_server`?
///
/// The token route's path names both, and the two
/// were only ever checked one at a time (each exists, is enabled and belongs
/// to the tenant). What pairs them is configuration the control plane writes:
/// the server's own `idp_id`, or an active OAuth client of that IdP attached
/// to the server through a `server_configs` row. Without either, a credential
/// issued by the IdP has no business being filed under the server. A lookup
/// that fails refuses.
async fn require_server_idp_pairing(
    state: &SharedState,
    tenant_id: &str,
    mcp_server: &McpServer,
    idp: &IdpServer,
) -> Result<(), ErrResponse> {
    if mcp_server.idp_id.as_deref() == Some(idp.id.as_str()) {
        return Ok(());
    }
    let linked: bool = sqlx::query_scalar(
        r#"SELECT EXISTS (
               SELECT 1 FROM oauth_app_clients oac
               JOIN server_configs sc ON oac.id = sc.oauth_client_id
               WHERE sc.mcp_server_id = $1 AND sc.tenant_id = $2
                 AND oac.tenant_id = $2 AND oac.idp_id = $3
                 AND oac.is_active = true
           )"#,
    )
    .bind(&mcp_server.id)
    .bind(tenant_id)
    .bind(&idp.id)
    .fetch_one(&state.db)
    .await
    .map_err(|e| lookup_failed("server and identity provider pairing", e))?;
    if linked {
        return Ok(());
    }
    tracing::warn!(
        mcp_server_id = %mcp_server.id,
        idp_id = %idp.id,
        "OAuth code exchange refused: the identity provider is not configured for this MCP server"
    );
    Err(error_response(
        StatusCode::FORBIDDEN,
        "Identity Provider is not configured for this MCP server",
    )
    .into())
}

/// Resolve client_secret from form data or database.
///
/// Every `Ok` of this function has established that the server and the IdP
/// are paired: by the client row itself, whose join
/// links the two, or by [`require_server_idp_pairing`] for a client that has
/// no row (a dynamically registered or public PKCE client, or one that sends
/// its own secret).
async fn resolve_client_secret(
    state: &SharedState,
    tenant_id: &str,
    mcp_server: &McpServer,
    idp: &IdpServer,
    client_id: &str,
    form_secret: Option<&str>,
    is_pkce: bool,
    confidential: bool,
) -> Result<Option<String>, ErrResponse> {
    let (mcp_server_id, idp_server_id) = (mcp_server.id.as_str(), idp.id.as_str());
    let form_secret = form_secret.filter(|secret| !secret.is_empty());

    // Look up OAuthAppClient to determine if we need a secret
    let oauth_client: Option<OAuthAppClient> = sqlx::query_as(
        r#"SELECT oac.* FROM oauth_app_clients oac
           JOIN server_configs sc ON oac.id = sc.oauth_client_id
           WHERE sc.mcp_server_id = $1 AND sc.tenant_id = $2
             AND oac.idp_id = $3 AND oac.client_id = $4
             AND oac.is_active = true
           LIMIT 1"#,
    )
    .bind(mcp_server_id)
    .bind(tenant_id)
    .bind(idp_server_id)
    .bind(client_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| lookup_failed("oauth client", e))?;

    let oauth_client = match oauth_client {
        Some(c) => c,
        None => {
            // No client row for this client id. A client that brings its own
            // proof (a secret in the form, or PKCE for a public client) needs
            // none — but the server and the IdP must still be a configured
            // pair. This returned `Ok` for any enabled IdP of the tenant.
            // A confidential client registered at the IdP through the
            // facade: the IdP verifies the secret it presented (the gateway
            // holds none).
            if confidential && form_secret.is_none() {
                return Err(client_refused(
                    "This client is confidential: authenticate it (client_secret_basic or \
                     client_secret_post).",
                )
                .into());
            }
            if form_secret.is_some() || is_pkce {
                require_server_idp_pairing(state, tenant_id, mcp_server, idp).await?;
                return Ok(form_secret.map(String::from));
            }

            // Run diagnostic queries to give a specific reason
            let reason = diagnose_oauth_client_not_found(
                state,
                tenant_id,
                mcp_server_id,
                idp_server_id,
                client_id,
            )
            .await;

            return Err(error_response(
                StatusCode::NOT_FOUND,
                &format!("OAuth client configuration not found: {reason}"),
            )
            .into());
        }
    };

    // A confidential client of the facade authenticates with the secret the
    // gateway holds for it: verified here, before anything is sent upstream.
    // The stored secret is never filled in for a caller that presented none.
    if confidential {
        let Some(presented) = form_secret else {
            return Err(client_refused(
                "This client is confidential: authenticate it (client_secret_basic or \
                 client_secret_post).",
            )
            .into());
        };
        let Some(ref encrypted) = oauth_client.encrypted_client_secret else {
            return Err(error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Confidential client has no stored secret",
            )
            .into());
        };
        let stored = state
            .encryption
            .decrypt_row(
                crate::services::encryption::Row::new(
                    "oauth_app_clients",
                    "encrypted_client_secret",
                    &oauth_client.id,
                    Some(&oauth_client.tenant_id),
                ),
                encrypted,
            )
            .map_err(|e| {
                error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("Failed to decrypt client secret: {e}"),
                )
            })?;
        if !facade_grants::secret_matches(&facade_grants::digest(&stored), presented) {
            return Err(client_refused("The client's secret is not valid.").into());
        }
        return Ok(Some(stored));
    }

    // If provided in form, use it
    if let Some(secret) = form_secret {
        return Ok(Some(secret.to_string()));
    }

    // PKCE flows with plain public clients don't need a secret
    if is_pkce && !oauth_client.needs_secret_for_pkce() {
        return Ok(None);
    }

    // Decrypt stored secret
    match oauth_client.encrypted_client_secret {
        Some(ref encrypted) => {
            let decrypted = state
                .encryption
                .decrypt_row(
                    crate::services::encryption::Row::new(
                        "oauth_app_clients",
                        "encrypted_client_secret",
                        &oauth_client.id,
                        Some(&oauth_client.tenant_id),
                    ),
                    encrypted,
                )
                .map_err(|e| {
                    error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &format!("Failed to decrypt client secret: {e}"),
                    )
                })?;
            Ok(Some(decrypted))
        }
        None => {
            if oauth_client.is_confidential() {
                Err(error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Confidential client has no stored secret",
                )
                .into())
            } else {
                Ok(None)
            }
        }
    }
}

/// Diagnose why the OAuth client lookup failed and return a human-readable reason.
async fn diagnose_oauth_client_not_found(
    state: &SharedState,
    tenant_id: &str,
    mcp_server_id: &str,
    idp_server_id: &str,
    client_id: &str,
) -> String {
    // Check if server_config exists for this MCP server
    let sc_exists: Result<Option<(String,)>, sqlx::Error> = sqlx::query_as(
        "SELECT oauth_client_id FROM server_configs WHERE mcp_server_id = $1 AND tenant_id = $2 LIMIT 1",
    )
    .bind(mcp_server_id)
    .bind(tenant_id)
    .fetch_optional(&state.db)
    .await;
    let sc_exists = match sc_exists {
        Ok(row) => row,
        Err(e) => return format!("server_config lookup failed: {e}"),
    };

    let oauth_client_id = match sc_exists {
        Some((ref id,)) => id.clone(),
        None => {
            return format!(
                "no server_config found for mcp_server_id='{}' in tenant '{}'",
                mcp_server_id, tenant_id,
            );
        }
    };

    // Check if the OAuth client record exists at all
    let oac: Result<Option<(bool, String, String)>, sqlx::Error> = sqlx::query_as(
        "SELECT is_active, idp_id, client_id FROM oauth_app_clients WHERE id = $1 AND tenant_id = $2 LIMIT 1",
    )
    .bind(&oauth_client_id)
    .bind(tenant_id)
    .fetch_optional(&state.db)
    .await;
    let oac = match oac {
        Ok(row) => row,
        Err(e) => return format!("oauth_app_clients lookup failed: {e}"),
    };

    match oac {
        None => {
            format!(
                "server_config references oauth_client_id='{}' but no such oauth_app_clients record exists",
                oauth_client_id,
            )
        }
        Some((is_active, ref stored_idp_id, ref stored_client_id)) => {
            let mut issues = Vec::new();
            if !is_active {
                issues
                    .push("oauth client is_active=false (must be activated by admin)".to_string());
            }
            if stored_idp_id != idp_server_id {
                issues.push(format!(
                    "idp_id mismatch: stored='{}', requested='{}'",
                    stored_idp_id, idp_server_id,
                ));
            }
            if stored_client_id != client_id {
                issues.push(format!(
                    "client_id mismatch: stored='{}', requested='{}'",
                    stored_client_id, client_id,
                ));
            }
            if issues.is_empty() {
                "unknown reason (all fields appear to match)".to_string()
            } else {
                issues.join("; ")
            }
        }
    }
}

/// Clean up idempotency state on error.
async fn cleanup_idempotency(state: &SharedState, key: &str) {
    if let Some(ref redis) = state.redis {
        let mut redis_conn = redis.clone();
        OAuthTokenManager::cleanup_idempotency(&mut redis_conn, key).await;
    }
}

/// Whether the tenant's standing allows the person a token, who is in no AI
/// System (`tenant_gate::judge_caller`).
async fn judge_person(state: &SharedState, tenant_id: &str) -> Result<(), ErrResponse> {
    use crate::services::tenant_gate::{Caller, judge_caller};
    judge_caller(&state.db, tenant_id, Caller::PERSON)
        .await
        .map_err(|refused| error_response(refused.status_code(), &refused.to_string()).into())
}

/// Extract tenant ID from middleware context, or fall back to looking up the
/// MCP server's tenant_id in the database.  The fallback is needed because
/// OAuth endpoints are exempt from the tenant middleware (discovery endpoints
/// are unauthenticated per RFC 8414 / OpenID Connect Discovery, and the token
/// exchange may arrive without X-Tenant-ID from some clients).
async fn extract_tenant_id(
    state: &SharedState,
    tenant: Option<axum::Extension<TenantContext>>,
    mcp_server_id: &str,
) -> Result<String, ErrResponse> {
    // Prefer the middleware-resolved tenant if available
    if let Some(t) = tenant {
        return Ok(t.tenant_id.clone());
    }
    // At a tenant's own address it is that tenant: a server of another is
    // then not found, as one that does not exist.
    if let Some(tenant_id) = address::tenant() {
        return Ok(tenant_id);
    }

    // Fallback: resolve tenant from the MCP server record
    let result: Option<(String,)> =
        sqlx::query_as("SELECT tenant_id FROM mcp_servers WHERE id = $1")
            .bind(mcp_server_id)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| lookup_failed("mcp server tenant", e))?;

    result
        .map(|(tid,)| tid)
        .ok_or_else(|| error_response(StatusCode::BAD_REQUEST, "Missing tenant context"))
        .map_err(Into::into)
}

/// The base of every URL the OAuth routes advertise (issuer, metadata,
/// redirect URIs): `BRUTOR_GATEWAY_PUBLIC_URL`, or the tenant's own address
/// from the table where tenants have some (`services::address`). Never a request
/// header: a caller must not choose the issuer or token endpoint a client is
/// told to use. Behind a proxy, a public URL that is missing or says
/// localhost is the operator's setting to fix (the gateway warns at start).
/// `token` verified as a `usage` token this gateway's facade issued for
/// `tenant_id`, now, under that tenant's token signing keys.
async fn facade_token(
    state: &SharedState,
    tenant_id: &str,
    token: &str,
    usage: mcp_access_token::Use,
) -> Result<mcp_access_token::McpTokenClaims, mcp_access_token::Invalid> {
    mcp_access_token::verify(
        state.oauth_token_manager.mcp_token_keys(),
        &address::issuer_of(token, &state.config.public_url),
        tenant_id,
        token,
        usage,
        brutor_time::UtcDateTime::now().unix_seconds(),
    )
    .await
}

/// The tenant's token signing keys could not be read, or it has none that
/// signs: no facade token is issued or accepted (503).
fn keys_unavailable() -> Response {
    error_response(
        StatusCode::SERVICE_UNAVAILABLE,
        "the token signing keys could not be read, or the tenant has none that signs; retry",
    )
}

/// The resources (RFC 8707) a token of the facade of `mcp_server` may be
/// issued for: the server's governed MCP route, and the route of each
/// enabled virtual server of the tenant that has the server as a member
/// (the virtual server names this facade as one of its authorization
/// servers). `requested` is the client's `resource`; `None` asks for the
/// server's own route. `Ok(None)`: not a resource of this facade
/// (`invalid_target`).
async fn token_audience(
    state: &SharedState,
    tenant_id: &str,
    mcp_server_id: &str,
    requested: Option<&str>,
) -> Result<Option<String>, ErrResponse> {
    // A resource is named by the address its client knows: any of the
    // tenant's own, where tenants have addresses.
    let public = match requested {
        Some(requested) => address::own_in(requested, &state.config.public_url),
        None => address::asked_url(&state.config.public_url),
    };
    let public = public.as_ref();
    let own = mcp_access_token::resource(public, "mcp", mcp_server_id);
    let Some(requested) = requested.map(|r| r.trim_end_matches('/')) else {
        return Ok(Some(own));
    };
    if requested == own {
        return Ok(Some(own));
    }
    let vmcp_prefix = mcp_access_token::resource(public, "vmcp", "");
    let Some(virtual_server_id) = requested
        .strip_prefix(vmcp_prefix.as_str())
        .filter(|id| !id.is_empty() && !id.contains('/'))
    else {
        return Ok(None);
    };
    let capabilities: Option<Option<Value>> = sqlx::query_scalar(
        "SELECT capabilities FROM virtual_servers WHERE id = $1 AND tenant_id = $2 AND enabled = true",
    )
    .bind(virtual_server_id)
    .bind(tenant_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| lookup_failed("the virtual server", e))?;
    let Some(capabilities) = capabilities else {
        return Ok(None);
    };
    let capabilities = capabilities.unwrap_or(Value::Null);
    let member = crate::services::vmcp_catalog::Kind::ALL.iter().any(|kind| {
        crate::services::vmcp_catalog::names_by_server(&capabilities, *kind)
            .contains_key(mcp_server_id)
    });
    Ok(member.then(|| requested.to_string()))
}

/// Issue the facade's access and refresh tokens for `grant`, carrying the
/// current generation of the stored credential (whatever `grant` says of
/// it). A credential that is gone or revoked meanwhile gets none.
async fn issue_tokens(
    state: &SharedState,
    grant: &mcp_access_token::Grant<'_>,
) -> Result<mcp_access_token::Issued, ErrResponse> {
    let generation = match mcp_access_token::current_generation(
        &state.db,
        grant.tenant_id,
        grant.subject,
        grant.mcp_server_id,
        grant.idp_id,
    )
    .await
    {
        Ok(Some(g)) => g,
        Ok(None) => {
            return Err(token_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                "The stored credential is revoked: authorize again.",
            )
            .into());
        }
        Err(e) => return Err(lookup_failed("the stored credential", e).into()),
    };
    let grant = mcp_access_token::Grant {
        credential_generation: &generation,
        ..grant.clone()
    };
    mcp_access_token::issue(
        state.oauth_token_manager.mcp_token_keys(),
        &address::asked_url(&state.config.public_url),
        &grant,
        brutor_time::UtcDateTime::now().unix_seconds(),
        state.config.jwt_expires_in,
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, tenant_id = grant.tenant_id, "oauth: no MCP token issued");
        keys_unavailable()
    })
    .map_err(Into::into)
}

fn invalid_target() -> Response {
    token_error(
        StatusCode::BAD_REQUEST,
        "invalid_target",
        "The resource is not a governed route this authorization server issues tokens for: \
         the MCP route of this server, or the route of a virtual MCP server it is a member of.",
    )
}

fn gateway_base(state: &crate::services::AppState) -> String {
    address::asked_url(&state.config.public_url)
        .trim_end_matches('/')
        .to_string()
}

fn anonymous_auth(tenant_id: &str) -> crate::models::auth::AuthContext {
    crate::models::auth::AuthContext {
        credential_kind: crate::models::auth::CredentialKind::Anonymous,
        credential_assurance: None,
        credential_ref: None,
        credential_detail: Default::default(),
        identity_verdict: None,
        auth_type: crate::models::auth::AuthType::Anonymous,
        tenant_id: tenant_id.to_string(),
        gateway_user_id: None,
        gateway_username: Some("anonymous".into()),
        gateway_tenant_id: Some(tenant_id.to_string()),
        idp_user_id: None,
        idp_username: None,
        idp_email: None,
        api_key_id: None,
        api_key_name: None,
        api_key_scope: None,
        api_key_group_id: None,
        api_key_is_platform: false,
        api_key_user_id: None,
        allowed_skill_ids: None,
        client_ip: None,
        session_key: None,
        resolved_group_id: None,
        actor_agent_id: None,
        session_token_type: None,
        agent_impl: crate::services::agent_impl::request_carriers(),
        admission_hold: None,
        fallback_admission: None,
    }
}

/// Put a facade code back after its upstream exchange failed, for its
/// remaining lifetime (none left: it stays spent). Best effort: a code that
/// cannot be put back is spent, and the client authorizes again.
async fn put_back_code(state: &SharedState, code: &str, cs: &crate::services::cimd::CodeState) {
    let Some(ttl) = cs.remaining_secs(brutor_time::UtcDateTime::now().unix_seconds()) else {
        return;
    };
    let Some(mut redis) = state.redis.clone() else {
        return;
    };
    if let Err(e) = crate::services::cimd::redis_put_json(
        &mut redis,
        &format!("{}{code}", crate::services::cimd::CODE_KEY_PREFIX),
        cs,
        ttl,
    )
    .await
    {
        tracing::warn!(error = %e, "a facade code could not be put back after a failed exchange");
    }
}

/// An RFC 6749 §5.2 error answer of the token endpoint.
fn token_error(status: StatusCode, error: &str, description: &str) -> Response {
    (
        status,
        Json(json!({"error": error, "error_description": description})),
    )
        .into_response()
}

/// `503 temporarily_unavailable` (RFC 6749 §5.2 extension): the exchange
/// could not be claimed, so it was not made. The description starts with the
/// refusal's code; `Retry-After` says when to try again.
fn exchange_claim_unavailable(reason: &str) -> Response {
    tracing::error!(
        reason,
        "oauth: token exchange refused, the exchange claim is unavailable"
    );
    let mut resp = token_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
        "exchange_claim_unavailable: the exchange could not be recorded as in progress, so the \
         code was not sent to the identity provider; retry",
    );
    resp.headers_mut().insert(
        axum::http::header::RETRY_AFTER,
        axum::http::HeaderValue::from_static("5"),
    );
    resp
}

fn error_response(status: StatusCode, message: &str) -> Response {
    crate::services::error_envelope::canonical_error_response(status, message)
}

/// A configuration lookup failed: 503, never "not found". Telling an OAuth
/// client its server, IdP or client registration does not exist because the
/// database blipped sends it down the wrong recovery path.
fn db_unavailable() -> Response {
    error_response(
        StatusCode::SERVICE_UNAVAILABLE,
        "configuration store temporarily unavailable; retry",
    )
}

/// [`db_unavailable`], logging which lookup failed.
fn lookup_failed(what: &str, e: sqlx::Error) -> Response {
    tracing::error!(error = %e, lookup = what, "oauth: database lookup failed");
    db_unavailable()
}

// =============================================================================
// MCP Capability Discovery
// =============================================================================

/// Check whether the MCP server already has discovered capabilities.
///
/// Returns false for:
///   - NULL capabilities
///   - empty object `{}`
///   - object where all values are empty arrays (e.g. `{"tools":[],"resources":[]}`)
///     which indicates a previous failed/incomplete discovery
///     SEP-2549: honor an upstream's advertised
///     `ttlMs`. Stateless discovery embeds `_brutor: {ttl_ms, fetched_epoch}`
///     in the capabilities JSON; when the window has lapsed, the lazy
///     background refresh re-discovers. Servers without the marker (legacy
///     dialect, rows discovered without one) never expire this way — they refresh via
///     push invalidation exactly as before.
pub(crate) fn capabilities_expired(server: &McpServer) -> bool {
    let Some(caps) = &server.capabilities else {
        return false;
    };
    let (Some(ttl_ms), Some(fetched)) = (
        caps.pointer("/_brutor/ttl_ms").and_then(|v| v.as_u64()),
        caps.pointer("/_brutor/fetched_epoch")
            .and_then(|v| v.as_u64()),
    ) else {
        return false;
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    now.saturating_sub(fetched) > ttl_ms / 1000
}

pub(crate) fn has_capabilities(server: &McpServer) -> bool {
    match &server.capabilities {
        None => false,
        Some(v) => {
            if let Some(obj) = v.as_object() {
                if obj.is_empty() {
                    return false;
                }
                // Check if ALL capability arrays are empty — means nothing was actually discovered
                let all_empty = obj
                    .values()
                    .all(|val| val.as_array().map(|a| a.is_empty()).unwrap_or(false));
                !all_empty
            } else {
                false
            }
        }
    }
}

/// Result of a single capability-discovery cycle.
///
/// Exposes:
///   * `capabilities`: the resolved tools/resources/prompts/
///     resource_templates JSON, suitable for storing in
///     `mcp_servers.capabilities` (same shape as before — no
///     downstream change in semantics).
///   * `wants_listener`: derived from the *initialize* response
///     and **independent** of whether the lists are populated.
///     A server can have zero tools today and still want the
///     listener (because it may push `tools.listChanged` later);
///     conversely a server with a hundred tools but no
///     `listChanged`/`subscribe`/`logging` flag declared has
///     nothing to push and the listener is provably useless.
///     This flag is what gates the gateway's 405 short-circuit
///     and the portal SDK's listener policy.
pub(crate) struct CapabilityDiscovery {
    pub capabilities: Value,
    pub wants_listener: bool,
    /// Newest MCP protocol version the upstream negotiated
    /// (persisted to `mcp_servers.protocol_version`). `None` when the
    /// server answered but named no version.
    pub protocol_version: Option<String>,
    /// Wire dialect: `stateless` (2026-07-28 `server/discover` answered)
    /// or `handshake` (legacy initialize flow). Persisted to
    /// `mcp_servers.dialect`; the proxy speaks this dialect upstream.
    pub dialect: Option<String>,
}

/// Inspect the `result.capabilities` object from an MCP
/// `initialize` response and decide whether the server wants
/// its SSE listener channel opened.
///
/// Per the MCP spec, the listener is OPTIONAL and only useful
/// for servers that emit at least one of:
///   * `tools.listChanged`
///   * `resources.listChanged` or `resources.subscribe`
///   * `prompts.listChanged`
///   * `logging` (any value — its presence means the server
///     emits log notifications)
///
/// Anything else — empty `capabilities`, only `experimental`,
/// or just info-only fields — means the server has nothing to
/// push and we save everyone the round-trip.
///
/// Defensive default: when we can't parse the initialize
/// response (malformed, surprise wire format), return `true`
/// — that preserves the old "always open the listener"
/// behaviour for unknown servers, the same way the gate's
/// `unwrap_or(true)` does.
fn derive_wants_listener(init_body: &Value) -> bool {
    let caps = match init_body.get("result").and_then(|r| r.get("capabilities")) {
        Some(c) => c,
        None => return true, // Unknown shape — assume listener wanted.
    };
    if !caps.is_object() {
        return true;
    }

    let any_list_changed = ["tools", "resources", "prompts"].iter().any(|k| {
        caps.get(*k)
            .and_then(|v| v.get("listChanged"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    });
    let resources_subscribe = caps
        .get("resources")
        .and_then(|v| v.get("subscribe"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let logging_present = caps.get("logging").is_some();

    any_list_changed || resources_subscribe || logging_present
}

/// Discover capabilities (tools, resources, prompts, resource_templates) from
/// an MCP server using the Streamable HTTP transport.
///
/// Sends JSON-RPC `initialize`, then `tools/list`, `resources/list`,
/// `prompts/list`, and `resources/templates/list`.  Each list call is
/// best-effort — if the server doesn't support a capability the error is
/// logged and we move on.
///
/// Also derives the `wants_listener` flag from the initialize
/// response (see [`derive_wants_listener`]) so callers can
/// persist it to `mcp_servers.wants_listener` in the same write
/// that stores the capabilities JSON. This is the canonical
/// place to compute the flag — every server passes through here
/// once it has a usable token.
pub(crate) async fn discover_capabilities(
    state: &SharedState,
    server: &McpServer,
    access_token: &str,
) -> Result<CapabilityDiscovery, String> {
    // The base joined with the endpoint path by a URL parser, and the joined
    // URL judged by the outbound policy (`services::mcp_upstream_url`).
    let target_url = crate::services::mcp_upstream_url::target(
        &server.base_url,
        server.mcp_endpoint_path.as_deref(),
        None,
    )
    .map_err(|denied| denied.to_string())?
    .to_string();

    // Era detection, per the spec's own flow: probe
    // `server/discover` first; a DiscoverResult means the upstream is a
    // stateless 2026-07-28 server; any error/absence falls back to the
    // legacy initialize handshake. Flag-gated so the probe traffic only
    // starts when stateless support is switched on.
    use crate::constants::mcp_protocol as mp;
    struct ModernProbe {
        version: String,
        ttl_ms: Option<u64>,
        /// SEP-2133: negotiated extensions map from
        /// the DiscoverResult (e.g. `io.modelcontextprotocol/tasks`).
        extensions: Option<Value>,
    }
    // Always probe the modern `server/discover` first, then
    // fall back to the legacy handshake below. Detecting a stateless-only
    // upstream depends on this probe running, so it's unconditional (a
    // bare scope keeps the probe's locals contained).
    let mut modern_version: Option<ModernProbe> = None;
    {
        let probe = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "server/discover",
            "params": {
                "_meta": {
                    mp::meta::PROTOCOL_VERSION: mp::V2026_07_28,
                    mp::meta::CLIENT_CAPABILITIES: {},
                    mp::meta::CLIENT_INFO: {
                        "name": "brutor-gateway-core",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }
            }
        });
        match send_jsonrpc(
            &state.http_client(crate::services::tenant_networks::Purpose::Mcp),
            &target_url,
            &probe,
            access_token,
            None,
            Some(mp::V2026_07_28),
        )
        .await
        {
            Ok(resp) => {
                let supported: Vec<String> = resp
                    .body
                    .get("result")
                    .and_then(|r| r.get("supportedVersions"))
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();
                let ttl_ms = resp.body.pointer("/result/ttlMs").and_then(|v| v.as_u64());
                let extensions = resp
                    .body
                    .pointer("/result/capabilities/extensions")
                    .filter(|e| e.is_object())
                    .cloned();
                modern_version = supported
                    .iter()
                    .find(|v| v.as_str() == mp::V2026_07_28)
                    .or_else(|| supported.first())
                    .cloned()
                    .map(|version| ModernProbe {
                        version,
                        ttl_ms,
                        extensions,
                    });
                if let Some(ref probe) = modern_version {
                    tracing::info!(
                        mcp_server_id = %server.id,
                        protocol_version = %probe.version,
                        ttl_ms = ?probe.ttl_ms,
                        extensions = ?probe.extensions,
                        "server/discover answered — upstream speaks the stateless dialect"
                    );
                }
            }
            Err(e) => {
                tracing::debug!(
                    mcp_server_id = %server.id,
                    error = %e,
                    "server/discover probe failed — falling back to legacy handshake"
                );
            }
        }
    }

    if let Some(probe) = modern_version {
        let ModernProbe {
            version,
            ttl_ms: discover_ttl_ms,
            extensions,
        } = probe;
        // Stateless flow: no handshake, no session, no GET listener
        // (modern servers 405 it). Every list request carries `_meta`.
        let mv = Some(version.as_str());
        let tools = discover_list(
            &state.http_client(crate::services::tenant_networks::Purpose::Mcp),
            &target_url,
            access_token,
            None,
            "tools/list",
            "tools",
            mv,
        )
        .await;
        let resources = discover_list(
            &state.http_client(crate::services::tenant_networks::Purpose::Mcp),
            &target_url,
            access_token,
            None,
            "resources/list",
            "resources",
            mv,
        )
        .await;
        let prompts = discover_list(
            &state.http_client(crate::services::tenant_networks::Purpose::Mcp),
            &target_url,
            access_token,
            None,
            "prompts/list",
            "prompts",
            mv,
        )
        .await;
        let resource_templates = discover_list(
            &state.http_client(crate::services::tenant_networks::Purpose::Mcp),
            &target_url,
            access_token,
            None,
            "resources/templates/list",
            "resourceTemplates",
            mv,
        )
        .await;
        // SEP-2549 — remember the upstream's advertised freshness
        // window so the lazy refresh honors it (`capabilities_expired`).
        let now_epoch = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut capabilities = json!({
            "tools": tools,
            "resources": resources,
            "prompts": prompts,
            "resource_templates": resource_templates,
        });
        if let Some(ttl_ms) = discover_ttl_ms {
            capabilities["_brutor"] = json!({"ttl_ms": ttl_ms, "fetched_epoch": now_epoch});
        }
        // SEP-2133 — persist the negotiated extensions map so admins
        // (and future per-extension policy) can see what an upstream
        // speaks: MCP Apps, Tasks, auth extensions, vendor extensions.
        if let Some(ext) = extensions {
            capabilities["extensions"] = ext;
        }
        return Ok(CapabilityDiscovery {
            capabilities,
            wants_listener: false,
            protocol_version: Some(version),
            dialect: Some(mp::dialect::STATELESS.to_string()),
        });
    }

    // Step 1: Initialize (legacy handshake dialect)
    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {
                "name": "brutor-gateway-core",
                "version": env!("CARGO_PKG_VERSION")
            }
        }
    });

    let init_resp = send_jsonrpc(
        &state.http_client(crate::services::tenant_networks::Purpose::Mcp),
        &target_url,
        &init_req,
        access_token,
        None,
        None,
    )
    .await?;

    // Extract Mcp-Session-Id from response if provided (needed for subsequent requests)
    let session_id = init_resp.session_id;

    // The version the upstream actually negotiated — persisted so the
    // proxy knows which dialect/version each server speaks.
    let negotiated_version: Option<String> = init_resp
        .body
        .get("result")
        .and_then(|r| r.get("protocolVersion"))
        .and_then(|v| v.as_str())
        .map(String::from);

    // Derive the listener-affinity flag from the initialize
    // response BEFORE we move on — once the discovery proceeds
    // to the list calls, we no longer hold the init body.
    let wants_listener = derive_wants_listener(&init_resp.body);
    tracing::debug!(
        mcp_server_id = %server.id,
        wants_listener,
        "Derived wants_listener from initialize-response capabilities"
    );

    // Step 2: Send initialized notification
    let initialized_notif = json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    });
    // Fire-and-forget notification (no id = no response expected)
    let _ = send_jsonrpc(
        &state.http_client(crate::services::tenant_networks::Purpose::Mcp),
        &target_url,
        &initialized_notif,
        access_token,
        session_id.as_deref(),
        None,
    )
    .await;

    // Step 3: Discover each capability type
    let tools = discover_list(
        &state.http_client(crate::services::tenant_networks::Purpose::Mcp),
        &target_url,
        access_token,
        session_id.as_deref(),
        "tools/list",
        "tools",
        None,
    )
    .await;
    let resources = discover_list(
        &state.http_client(crate::services::tenant_networks::Purpose::Mcp),
        &target_url,
        access_token,
        session_id.as_deref(),
        "resources/list",
        "resources",
        None,
    )
    .await;
    let prompts = discover_list(
        &state.http_client(crate::services::tenant_networks::Purpose::Mcp),
        &target_url,
        access_token,
        session_id.as_deref(),
        "prompts/list",
        "prompts",
        None,
    )
    .await;
    let resource_templates = discover_list(
        &state.http_client(crate::services::tenant_networks::Purpose::Mcp),
        &target_url,
        access_token,
        session_id.as_deref(),
        "resources/templates/list",
        "resourceTemplates",
        None,
    )
    .await;

    Ok(CapabilityDiscovery {
        capabilities: json!({
            "tools": tools,
            "resources": resources,
            "prompts": prompts,
            "resource_templates": resource_templates,
        }),
        wants_listener,
        protocol_version: negotiated_version,
        dialect: Some(mp::dialect::HANDSHAKE.to_string()),
    })
}

struct JsonRpcResponse {
    body: Value,
    session_id: Option<String>,
}

/// Send a JSON-RPC request to the MCP server and return the parsed response.
async fn send_jsonrpc(
    client: &reqwest::Client,
    url: &str,
    payload: &Value,
    access_token: &str,
    session_id: Option<&str>,
    modern_version: Option<&str>,
) -> Result<JsonRpcResponse, String> {
    let mut req = client
        .post(url)
        .header("Content-Type", "application/json")
        .header("Accept", "application/json, text/event-stream")
        .header("Authorization", format!("Bearer {access_token}"))
        .json(payload);

    if let Some(sid) = session_id {
        req = req.header("Mcp-Session-Id", sid);
    }

    // Speaking the 2026-07-28 dialect: the version header is
    // required on every POST, Mcp-Method on every request. (Mcp-Name is
    // only defined for tools/call / resources/read / prompts/get — none
    // of which discovery sends.)
    if let Some(version) = modern_version {
        req = req.header(
            crate::constants::mcp_protocol::headers::PROTOCOL_VERSION,
            version,
        );
        if let Some(method) = payload.get("method").and_then(|m| m.as_str()) {
            req = req.header(crate::constants::mcp_protocol::headers::METHOD, method);
        }
    }

    let resp = req.send().await.map_err(|e| {
        format!(
            "HTTP request failed: {}",
            crate::services::outbound_policy::told(e)
        )
    })?;

    let session_id = resp
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(String::from);

    let status = resp.status();
    let content_type = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let resp_text = resp
        .text()
        .await
        .map_err(|e| format!("Failed to read response: {e}"))?;

    if !status.is_success() {
        return Err(format!("Server returned {status}: {resp_text}"));
    }

    // Handle SSE responses — some servers return text/event-stream even for
    // non-streaming requests.  Extract the first JSON-RPC result from the
    // event stream.
    let body = if content_type.contains("text/event-stream") {
        parse_sse_jsonrpc(&resp_text)?
    } else {
        serde_json::from_str(&resp_text).map_err(|e| format!("Invalid JSON response: {e}"))?
    };

    Ok(JsonRpcResponse { body, session_id })
}

/// Parse the first JSON-RPC result out of an SSE event stream.
fn parse_sse_jsonrpc(sse_text: &str) -> Result<Value, String> {
    for line in sse_text.lines() {
        if let Some(data) = line.strip_prefix("data: ") {
            let data = data.trim();
            if data.is_empty() {
                continue;
            }
            if let Ok(parsed) = serde_json::from_str::<Value>(data) {
                // Return the first valid JSON-RPC message that has a result
                if parsed.get("result").is_some() || parsed.get("error").is_some() {
                    return Ok(parsed);
                }
            }
        }
    }
    Err("No JSON-RPC result found in SSE stream".into())
}

/// Discover a single capability list (e.g. tools/list → "tools" array).
/// Returns an empty array on any error.
async fn discover_list(
    client: &reqwest::Client,
    url: &str,
    access_token: &str,
    session_id: Option<&str>,
    method: &str,
    result_key: &str,
    modern_version: Option<&str>,
) -> Vec<Value> {
    // 2026-07-28 requests must carry protocolVersion + clientCapabilities
    // in params._meta on EVERY request; legacy requests keep empty params.
    let params = match modern_version {
        Some(version) => json!({
            "_meta": {
                crate::constants::mcp_protocol::meta::PROTOCOL_VERSION: version,
                crate::constants::mcp_protocol::meta::CLIENT_CAPABILITIES: {},
                crate::constants::mcp_protocol::meta::CLIENT_INFO: {
                    "name": "brutor-gateway-core",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }
        }),
        None => json!({}),
    };
    let req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": method,
        "params": params
    });

    match send_jsonrpc(client, url, &req, access_token, session_id, modern_version).await {
        Ok(resp) => resp
            .body
            .get("result")
            .and_then(|r| r.get(result_key))
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default(),
        Err(e) => {
            tracing::debug!(method, error = %e, "Capability list discovery failed (server may not support this)");
            vec![]
        }
    }
}

// ════════════════════════════════════════════════════════════════════
// The authorize bridge (see `services::cimd`): every authorization
// request the facade receives goes upstream with the gateway's callback,
// PKCE and state, so every authorization response passes through it.
// ════════════════════════════════════════════════════════════════════

/// A client the IdP knows, as the facade resolves it at authorize time.
struct KnownClient {
    /// The redirect URIs the client may be sent back to.
    redirect_uris: Vec<String>,
    /// A public client (no secret): PKCE S256 is required of it.
    public: bool,
}

/// The client `client_id` of the tenant's IdP `idp_id`: one registered
/// through the facade (`oauth_facade_clients`), else an active OAuth App
/// Client of the tenant for that IdP. `Ok(None)`: the facade does not know
/// it.
async fn known_client(
    state: &SharedState,
    tenant_id: &str,
    idp_id: &str,
    client_id: &str,
) -> Result<Option<KnownClient>, ErrResponse> {
    let registered: Option<(Value, String)> = sqlx::query_as(
        "SELECT redirect_uris::jsonb, token_endpoint_auth_method FROM oauth_facade_clients \
         WHERE tenant_id = $1 AND idp_id = $2 AND client_id = $3",
    )
    .bind(tenant_id)
    .bind(idp_id)
    .bind(client_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| lookup_failed("the facade's registered clients", e))?;
    if let Some((uris, method)) = registered {
        return Ok(Some(KnownClient {
            redirect_uris: string_list(&uris),
            public: method == "none",
        }));
    }
    let app: Option<(Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT redirect_uri, client_type FROM oauth_app_clients \
         WHERE tenant_id = $1 AND idp_id = $2 AND client_id = $3 AND is_active = true \
         ORDER BY id LIMIT 1",
    )
    .bind(tenant_id)
    .bind(idp_id)
    .bind(client_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| lookup_failed("the OAuth App Clients", e))?;
    Ok(app.map(|(redirect, client_type)| KnownClient {
        redirect_uris: redirect.into_iter().filter(|r| !r.is_empty()).collect(),
        public: client_type.as_deref() != Some("confidential"),
    }))
}

fn string_list(v: &Value) -> Vec<String> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(|u| u.as_str().map(String::from))
        .collect()
}

/// An OAuth error answer of the authorize step (RFC 6749 §4.1.2.1 is for
/// a valid redirect URI; these are refused before one is established).
fn authorize_refused(status: StatusCode, error: &str, description: &str) -> Response {
    (
        status,
        Json(json!({"error": error, "error_description": description})),
    )
        .into_response()
}

/// Inbound authorize endpoint, advertised in the facade's discovery
/// document. Every client is bridged: a CIMD client with the gateway-owned
/// IdP client of its document, any other with its own client id, which the
/// facade must know (registered through its `/register`, or an OAuth App
/// Client of the tenant). The redirect URI must be one the client
/// registered.
pub(crate) async fn authorize(
    State(state): State<SharedState>,
    client_addr: crate::routes::request::Caller,
    Path((mcp_server_id, idp_server_id)): Path<(String, String)>,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> Response {
    let tenant_id = match extract_tenant_id(&state, None, &mcp_server_id).await {
        Ok(id) => id,
        Err(resp) => return resp.into(),
    };
    let idp = match load_idp(&state, &idp_server_id, &tenant_id).await {
        Ok(s) => s,
        Err(resp) => return resp.into(),
    };
    let Some(idp_authorize) = idp.authorization_endpoint.clone().filter(|e| !e.is_empty()) else {
        return error_response(StatusCode::BAD_REQUEST, "IdP has no authorization endpoint");
    };

    let client_id = params.get("client_id").cloned().unwrap_or_default();
    let is_cimd = crate::services::cimd::is_cimd_client_id(&client_id);

    // The request's shape is checked first: a malformed authorize is a 400
    // whether or not the bridge's Redis backend is available.
    if client_id.is_empty() {
        return authorize_refused(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "client_id is required",
        );
    }
    if params.get("response_type").map(String::as_str) != Some("code") {
        return error_response(StatusCode::BAD_REQUEST, "response_type must be 'code'");
    }
    // PKCE (S256) is required of every client, public or confidential
    // (OAuth 2.1, the MCP authorization profile): a code is never redeemable
    // without the verifier of the client that started the flow.
    let code_challenge = params.get("code_challenge").cloned();
    if code_challenge.is_none() {
        return authorize_refused(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "PKCE is required: send code_challenge with code_challenge_method S256.",
        );
    }
    if code_challenge.is_some()
        && params.get("code_challenge_method").map(String::as_str) != Some("S256")
    {
        return error_response(
            StatusCode::BAD_REQUEST,
            "code_challenge_method must be S256",
        );
    }
    let Some(redirect_uri) = params.get("redirect_uri").cloned() else {
        return error_response(StatusCode::BAD_REQUEST, "redirect_uri is required");
    };

    // A registered client is resolved before Redis is needed: an unknown
    // client or a redirect URI it did not register is refused as such.
    let known = if is_cimd {
        None
    } else {
        match known_client(&state, &tenant_id, &idp_server_id, &client_id).await {
            Ok(Some(k)) => Some(k),
            Ok(None) => {
                return authorize_refused(
                    StatusCode::BAD_REQUEST,
                    "invalid_client",
                    "This client is not known to this authorization server: register it at its \
                     registration_endpoint, or use an OAuth App Client of the tenant.",
                );
            }
            Err(resp) => return resp.into(),
        }
    };
    if let Some(ref k) = known
        && !k.redirect_uris.iter().any(|u| u == &redirect_uri)
    {
        return authorize_refused(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "redirect_uri is not one this client registered",
        );
    }

    let Some(redis) = state.redis.clone() else {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "The authorization bridge requires Redis",
        );
    };
    let mut redis = redis;

    // The resource the client asks authorization for (RFC 8707): a governed
    // route this facade issues tokens for, checked before the person signs in.
    let resource = match params.get("resource") {
        Some(requested) => {
            match token_audience(&state, &tenant_id, &mcp_server_id, Some(requested)).await {
                Ok(Some(audience)) => Some(audience),
                Ok(None) => {
                    return authorize_refused(
                        StatusCode::BAD_REQUEST,
                        "invalid_target",
                        "The resource is not a governed route this authorization server issues \
                         tokens for.",
                    );
                }
                Err(resp) => return resp.into(),
            }
        }
        None => None,
    };

    let gateway_base = gateway_base(&state);
    let gateway_issuer = format!("{gateway_base}/v1/proxy/oauth/{mcp_server_id}/{idp_server_id}");
    let gateway_callback = format!("{gateway_issuer}/callback");

    let (client, idp_client_id) = if is_cimd {
        // Fetch + validate the metadata document (SSRF-guarded), each fetch
        // counted against the CIMD fetch rate limit first. Why a fetch
        // failed is logged, never answered: the endpoint is unauthenticated,
        // and the reason would tell anyone which ports and statuses a host has.
        if let Err(resp) =
            charge_cimd_fetch_limits(&state, &tenant_id, client_addr.ip().as_deref(), &client_id)
                .await
        {
            return resp.into();
        }
        let doc_json = match crate::services::cimd::fetch_document(&client_id).await {
            Ok(d) => d,
            Err(e) => {
                tracing::warn!(cimd_url = %client_id, error = %e, "CIMD document fetch rejected");
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "The client's metadata document (client_id) could not be fetched",
                );
            }
        };
        let doc = match crate::services::cimd::validate_doc(&client_id, &doc_json) {
            Ok(d) => d,
            Err(e) => return error_response(StatusCode::BAD_REQUEST, &e),
        };
        if !doc.redirect_uris.iter().any(|u| u == &redirect_uri) {
            return error_response(
                StatusCode::BAD_REQUEST,
                "redirect_uri is not listed in the CIMD document",
            );
        }
        // One gateway-owned IdP client per (idp, cimd_url), created lazily.
        let (cimd_client_row, idp_client_id, idp_client_secret_enc) = match ensure_cimd_idp_client(
            &state,
            &tenant_id,
            &idp,
            &client_id,
            &doc,
            &gateway_callback,
            &doc_json,
        )
        .await
        {
            Ok(found) => found,
            Err(e) => return error_response(StatusCode::BAD_GATEWAY, &e),
        };
        (
            crate::services::cimd::BridgedClient::Cimd {
                cimd_url: client_id.clone(),
                cimd_client_row,
                idp_client_secret_enc,
            },
            idp_client_id,
        )
    } else {
        (
            crate::services::cimd::BridgedClient::Registered,
            client_id.clone(),
        )
    };

    // Stash the client leg; send the user-agent upstream with OUR leg.
    let gateway_verifier = crate::services::cimd::random_token(32);
    let bridge_id = crate::services::cimd::random_token(24);
    let bridge = crate::services::cimd::BridgeState {
        tenant_id: tenant_id.clone(),
        mcp_server_id: mcp_server_id.clone(),
        idp_server_id: idp_server_id.clone(),
        client_id: client_id.clone(),
        client,
        client_redirect_uri: redirect_uri,
        client_state: params.get("state").cloned(),
        client_code_challenge: code_challenge,
        client_confidential: known.as_ref().is_some_and(|k| !k.public),
        gateway_verifier: gateway_verifier.clone(),
        gateway_callback: gateway_callback.clone(),
        idp_client_id: idp_client_id.clone(),
        resource,
    };
    if let Err(e) = crate::services::cimd::redis_put_json(
        &mut redis,
        &format!("{}{bridge_id}", crate::services::cimd::BRIDGE_KEY_PREFIX),
        &bridge,
        crate::services::cimd::BRIDGE_TTL_SECS,
    )
    .await
    {
        return error_response(StatusCode::INTERNAL_SERVER_ERROR, &e);
    }

    let mut upstream = vec![
        ("response_type".to_string(), "code".to_string()),
        ("client_id".to_string(), idp_client_id),
        ("redirect_uri".to_string(), gateway_callback),
        ("state".to_string(), bridge_id),
        (
            "code_challenge".to_string(),
            crate::services::cimd::s256_challenge(&gateway_verifier),
        ),
        ("code_challenge_method".to_string(), "S256".to_string()),
    ];
    // `resource` is the gateway's own route, the resource of this facade's
    // tokens: the identity provider is not its authorization server.
    for passthrough in ["scope", "audience", "prompt", "login_hint", "nonce"] {
        if let Some(v) = params.get(passthrough) {
            upstream.push((passthrough.to_string(), v.clone()));
        }
    }
    let qs = serde_urlencoded::to_string(&upstream).unwrap_or_default();
    let sep = if idp_authorize.contains('?') {
        '&'
    } else {
        '?'
    };
    tracing::info!(
        client_id = %client_id,
        cimd = is_cimd,
        idp_id = %idp_server_id,
        "authorization request bridged to the IdP"
    );
    axum::response::Redirect::temporary(&format!("{idp_authorize}{sep}{qs}")).into_response()
}

/// IdP redirect target of every bridged flow: check the IdP's `iss`, swap
/// the IdP code for a gateway `gwc_…` code and send the user-agent back to
/// the client's own redirect_uri, naming the facade as the issuer.
pub(crate) async fn cimd_callback(
    State(state): State<SharedState>,
    Path((mcp_server_id, idp_server_id)): Path<(String, String)>,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> Response {
    let Some(redis) = state.redis.clone() else {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "The authorization bridge requires Redis",
        );
    };
    let mut redis = redis;

    let Some(bridge_id) = params.get("state") else {
        return error_response(StatusCode::BAD_REQUEST, "Missing state");
    };
    let bridge: crate::services::cimd::BridgeState = match crate::services::cimd::redis_take_json(
        &mut redis,
        &format!("{}{bridge_id}", crate::services::cimd::BRIDGE_KEY_PREFIX),
    )
    .await
    {
        Ok(Some(b)) => b,
        Ok(None) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "Unknown or expired authorization request",
            );
        }
        Err(e) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, &e),
    };

    // The state opened a flow for one server and IdP; it completes there, and
    // at the address of the same tenant.
    if bridge.mcp_server_id != mcp_server_id
        || bridge.idp_server_id != idp_server_id
        || address::tenant().is_some_and(|own| own != bridge.tenant_id)
    {
        return error_response(
            StatusCode::BAD_REQUEST,
            "Unknown or expired authorization request",
        );
    }

    // The facade names itself on every authorization response it sends
    // (success and error alike); the client compares it with the `issuer` of
    // the facade's discovery document.
    let facade_issuer = format!(
        "{}/v1/proxy/oauth/{mcp_server_id}/{idp_server_id}",
        gateway_base(&state)
    );
    let back_to_client = |mut q: Vec<(String, String)>, client_state: Option<String>| {
        if let Some(s) = client_state {
            q.push(("state".to_string(), s));
        }
        q.push(("iss".to_string(), facade_issuer.clone()));
        let qs = serde_urlencoded::to_string(&q).unwrap_or_default();
        let sep = if bridge.client_redirect_uri.contains('?') {
            '&'
        } else {
            '?'
        };
        axum::response::Redirect::temporary(&format!("{}{sep}{qs}", bridge.client_redirect_uri))
            .into_response()
    };

    // The gateway is the identity provider's client here: the provider's
    // answer must name the provider (mix-up defence), before anything of it
    // is used, an error included.
    let idp = match load_idp(&state, &idp_server_id, &bridge.tenant_id).await {
        Ok(i) => i,
        Err(resp) => return resp.into(),
    };
    if let Err(refusal) = crate::services::oauth_iss::check(
        params.get("iss").map(String::as_str),
        &idp.issuer,
        crate::services::oauth_iss::advertised(idp.cached_config.as_ref()),
    ) {
        tracing::warn!(
            idp_id = %idp_server_id,
            mcp_server_id = %mcp_server_id,
            reason = %refusal,
            "authorization response refused: its issuer is not the identity provider's"
        );
        return back_to_client(
            vec![
                ("error".to_string(), "access_denied".to_string()),
                (
                    "error_description".to_string(),
                    format!("The identity provider's answer was refused: {refusal}."),
                ),
            ],
            bridge.client_state.clone(),
        );
    }

    // IdP-side error → propagate to the client per RFC 6749 §4.1.2.1.
    if let Some(error) = params.get("error") {
        let mut q = vec![("error".to_string(), error.clone())];
        if let Some(d) = params.get("error_description") {
            q.push(("error_description".to_string(), d.clone()));
        }
        return back_to_client(q, bridge.client_state.clone());
    }

    let Some(upstream_code) = params.get("code").cloned() else {
        return error_response(StatusCode::BAD_REQUEST, "Missing code");
    };

    let gw_code = format!(
        "{}{}",
        crate::services::cimd::GW_CODE_PREFIX,
        crate::services::cimd::random_token(32)
    );
    let client_state = bridge.client_state.clone();
    let code_state = crate::services::cimd::CodeState {
        bridge: bridge.clone(),
        upstream_code,
        expires_at: brutor_time::UtcDateTime::now().unix_seconds()
            + i64::try_from(crate::services::cimd::CODE_TTL_SECS).unwrap_or(i64::MAX),
    };
    if let Err(e) = crate::services::cimd::redis_put_json(
        &mut redis,
        &format!("{}{gw_code}", crate::services::cimd::CODE_KEY_PREFIX),
        &code_state,
        crate::services::cimd::CODE_TTL_SECS,
    )
    .await
    {
        return error_response(StatusCode::INTERNAL_SERVER_ERROR, &e);
    }

    back_to_client(vec![("code".to_string(), gw_code)], client_state)
}

/// Lazily DCR one gateway-owned client at the IdP per (idp, cimd_url)
/// and persist it in `oauth_cimd_clients`. Subsequent authorizes
/// reuse the row; the fetched document is cached on it too.
async fn ensure_cimd_idp_client(
    state: &SharedState,
    tenant_id: &str,
    idp: &IdpServer,
    cimd_url: &str,
    doc: &crate::services::cimd::CimdDoc,
    gateway_callback: &str,
    raw_doc: &Value,
) -> Result<(String, String, Option<String>), String> {
    let existing: Option<(String, String, Option<String>)> = sqlx::query_as(
        "SELECT id, idp_client_id, idp_client_secret_encrypted FROM oauth_cimd_clients \
         WHERE tenant_id = $1 AND idp_id = $2 AND cimd_url = $3",
    )
    .bind(tenant_id)
    .bind(&idp.id)
    .bind(cimd_url)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| format!("cimd client lookup failed: {e}"))?;

    if let Some((row_id, client_id, secret_enc)) = existing {
        // Refresh the cached doc opportunistically (best-effort).
        let _ = sqlx::query(
            "UPDATE oauth_cimd_clients SET doc = $1, doc_fetched_at = NOW() \
             WHERE tenant_id = $2 AND idp_id = $3 AND cimd_url = $4",
        )
        .bind(raw_doc)
        .bind(tenant_id)
        .bind(&idp.id)
        .bind(cimd_url)
        .execute(&state.db)
        .await;
        return Ok((row_id, client_id, secret_enc));
    }

    let registration_endpoint = idp
        .registration_endpoint
        .clone()
        .filter(|e| !e.is_empty())
        .ok_or("IdP does not support dynamic client registration — CIMD bridging unavailable")?;

    let display_name = doc
        .client_name
        .clone()
        .unwrap_or_else(|| cimd_url.to_string());
    let registration = json!({
        "client_name": format!("Brutor CIMD bridge — {display_name}"),
        "redirect_uris": [gateway_callback],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "client_secret_post",
        "application_type": "web"
    });
    let resp = state
        .http_client(crate::services::tenant_networks::Purpose::Identity)
        .post(&registration_endpoint)
        .header("content-type", "application/json")
        .json(&registration)
        .send()
        .await
        .map_err(|e| {
            format!(
                "IdP registration for CIMD bridge failed: {}",
                crate::services::outbound_policy::told(e)
            )
        })?;
    if !resp.status().is_success() {
        return Err(format!(
            "IdP registration for CIMD bridge returned {}",
            resp.status()
        ));
    }
    let body: Value = resp
        .json()
        .await
        .map_err(|e| format!("IdP registration response invalid: {e}"))?;
    let idp_client_id = body
        .get("client_id")
        .and_then(|v| v.as_str())
        .ok_or("IdP registration response missing client_id")?
        .to_string();
    // The row's id is chosen first: the secret is sealed for that row. A
    // concurrent authorize that registered the same (idp, cimd_url) first
    // keeps its row, and this one uses it (its own IdP client is left
    // unused, as any lost race leaves one).
    let row_id = format!("cimd-{}", crate::services::cimd::random_token(12));
    let secret_enc = match body.get("client_secret").and_then(|v| v.as_str()) {
        Some(secret) => Some(
            state
                .encryption
                .encrypt_row(
                    crate::services::encryption::Row::new(
                        "oauth_cimd_clients",
                        "idp_client_secret_encrypted",
                        &row_id,
                        Some(tenant_id),
                    ),
                    secret,
                )
                .map_err(|e| format!("secret encryption failed: {e}"))?,
        ),
        None => None,
    };

    let inserted: Option<(String,)> = sqlx::query_as(
        "INSERT INTO oauth_cimd_clients \
         (id, tenant_id, idp_id, cimd_url, idp_client_id, idp_client_secret_encrypted, doc, doc_fetched_at, created_at, updated_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, NOW(), NOW(), NOW()) \
         ON CONFLICT (tenant_id, idp_id, cimd_url) DO NOTHING RETURNING id",
    )
    .bind(&row_id)
    .bind(tenant_id)
    .bind(&idp.id)
    .bind(cimd_url)
    .bind(&idp_client_id)
    .bind(&secret_enc)
    .bind(raw_doc)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| format!("cimd client persist failed: {e}"))?;
    if inserted.is_none() {
        let winner: (String, String, Option<String>) = sqlx::query_as(
            "SELECT id, idp_client_id, idp_client_secret_encrypted FROM oauth_cimd_clients \
             WHERE tenant_id = $1 AND idp_id = $2 AND cimd_url = $3",
        )
        .bind(tenant_id)
        .bind(&idp.id)
        .bind(cimd_url)
        .fetch_one(&state.db)
        .await
        .map_err(|e| format!("cimd client lookup failed: {e}"))?;
        return Ok(winner);
    }

    tracing::info!(
        cimd_url,
        idp_id = %idp.id,
        "Registered gateway-owned IdP client for CIMD bridge"
    );
    Ok((row_id, idp_client_id, secret_enc))
}

/// Dynamic client registration (RFC 7591) through the facade: the client
/// is registered at the IdP with the facade's callback as its only
/// redirect URI, and the redirect URIs it asked for are kept by the gateway
/// (`oauth_facade_clients`), where the facade's authorize step sends the
/// user back. A secret the IdP issues goes to the client, which presents it
/// at the facade's token endpoint; the gateway stores none.
pub(crate) async fn register_client(
    State(state): State<SharedState>,
    client_addr: crate::routes::request::Caller,
    Path((mcp_server_id, idp_server_id)): Path<(String, String)>,
    headers: HeaderMap,
    body: axum::body::Body,
) -> Response {
    let tenant_id = match headers
        .get("x-tenant-id")
        .and_then(|v| v.to_str().ok())
        .map(String::from)
    {
        Some(t) => t,
        None => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "Missing tenant context"})),
            )
                .into_response();
        }
    };

    // Load IdP
    let idp: Result<Option<IdpServer>, sqlx::Error> = sqlx::query_as(
        "SELECT * FROM idp_servers WHERE id = $1 AND tenant_id = $2 AND enabled = true \
         AND protocol = 'oidc'",
    )
    .bind(&idp_server_id)
    .bind(&tenant_id)
    .fetch_optional(&state.db)
    .await;
    let idp = match idp {
        Ok(row) => row,
        Err(e) => {
            tracing::error!(error = %e, "oauth: identity provider lookup failed");
            return db_unavailable();
        }
    };

    let idp = match idp {
        Some(i) => i,
        None => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({"error": "Identity provider not found"})),
            )
                .into_response();
        }
    };
    // Refuse an IdP whose endpoints the outbound policy denies.
    let idp = match crate::services::oauth_token_manager::check_idp_destinations(&idp) {
        Ok(()) => idp,
        Err(_) => {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"error": "Identity provider endpoint is refused by the outbound policy"})),
            )
                .into_response();
        }
    };

    let registration_endpoint = match idp.registration_endpoint {
        Some(ref ep) if !ep.is_empty() => ep.clone(),
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "IdP does not support dynamic client registration"})),
            )
                .into_response();
        }
    };

    // Who may register (`dcr_mode`, set per provider by an administrator):
    // nobody until the operator says so. The rate limit is charged first,
    // so a refused try counts too.
    if let Err(resp) =
        charge_registration_limits(&state, &tenant_id, client_addr.ip().as_deref()).await
    {
        return resp.into();
    }
    match registration_mode(&idp) {
        RegistrationMode::Disabled => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({
                    "error": "invalid_client_metadata",
                    "error_description": "Dynamic client registration is off for this identity \
                                          provider, or the provider does not exist.",
                })),
            )
                .into_response();
        }
        RegistrationMode::InitialAccessToken => {
            match spend_initial_access_token(&state, &idp, &headers).await {
                Ok(true) => {}
                Ok(false) => {
                    let mut resp = (
                        StatusCode::UNAUTHORIZED,
                        Json(json!({
                            "error": "invalid_token",
                            "error_description": "This provider registers clients with an \
                                                  initial access token only: send \
                                                  Authorization: Bearer <initial access token>.",
                        })),
                    )
                        .into_response();
                    resp.headers_mut().insert(
                        axum::http::header::WWW_AUTHENTICATE,
                        axum::http::HeaderValue::from_static("Bearer error=\"invalid_token\""),
                    );
                    return resp;
                }
                Err(e) => {
                    tracing::error!(error = %e, "oauth: an initial access token could not be read");
                    return db_unavailable();
                }
            }
        }
        RegistrationMode::Open => {}
    }

    // The server must be the tenant's: the facade's callback names it.
    if let Err(resp) = load_mcp_server(&state, &mcp_server_id, &tenant_id).await {
        return resp.into();
    }

    let body_bytes = match axum::body::to_bytes(body, 64 * 1024).await {
        Ok(b) => b,
        Err(e) => {
            return registration_refused(
                "invalid_client_metadata",
                &format!("Invalid request body: {e}"),
            );
        }
    };
    let Ok(Value::Object(mut reg)) = serde_json::from_slice::<Value>(&body_bytes) else {
        return registration_refused(
            "invalid_client_metadata",
            "The registration request must be a JSON object",
        );
    };
    // RFC 7591 §2: the redirect URIs are the client's. They are kept here;
    // the IdP is given the facade's callback only, so every authorization
    // response for this client passes through the gateway.
    let client_redirects = reg
        .get("redirect_uris")
        .map(string_list)
        .unwrap_or_default();
    if client_redirects.is_empty() {
        return registration_refused(
            "invalid_redirect_uri",
            "redirect_uris must name at least one URI",
        );
    }
    if let Some(bad) = client_redirects
        .iter()
        .find(|u| u.contains('#') || reqwest::Url::parse(u).is_err())
    {
        return registration_refused(
            "invalid_redirect_uri",
            &format!("redirect_uri '{bad}' is not an absolute URI without a fragment"),
        );
    }

    // `application_type` shaping: CLI/desktop MCP clients frequently omit
    // it and IdPs then default to "web". When absent, it is inferred from
    // the client's redirect URIs (loopback or a custom scheme: "native").
    if !reg.contains_key("application_type") {
        let is_native = client_redirects.iter().any(|u| {
            u.starts_with("http://localhost")
                || u.starts_with("http://127.0.0.1")
                || (!u.starts_with("http://") && !u.starts_with("https://"))
        });
        let app_type = if is_native { "native" } else { "web" };
        tracing::info!(
            inferred_application_type = app_type,
            "registration had no application_type: inferred from its redirect_uris"
        );
        reg.insert("application_type".into(), Value::String(app_type.into()));
    }
    let gateway_callback = format!(
        "{}/v1/proxy/oauth/{mcp_server_id}/{idp_server_id}/callback",
        gateway_base(&state)
    );
    reg.insert("redirect_uris".into(), json!([gateway_callback]));

    let resp = match state
        .http_client(crate::services::tenant_networks::Purpose::Identity)
        .post(&registration_endpoint)
        .header("content-type", "application/json")
        .json(&Value::Object(reg.clone()))
        .send()
        .await
        .map_err(crate::services::outbound_policy::told)
    {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(idp_id = %idp_server_id, error = %e, "registration at the IdP failed");
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({"error": format!("Failed to reach IdP registration endpoint: {e}")})),
            )
                .into_response();
        }
    };
    let status = resp.status();
    let resp_body = resp.bytes().await.unwrap_or_default();
    if !status.is_success() {
        // The IdP's refusal is the client's to read (RFC 7591 §3.2.2).
        return axum::response::Response::builder()
            .status(status.as_u16())
            .header("content-type", "application/json")
            .body(Body::from(resp_body))
            .unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response());
    }
    let Ok(Value::Object(mut answer)) = serde_json::from_slice::<Value>(&resp_body) else {
        return (
            StatusCode::BAD_GATEWAY,
            Json(json!({"error": "The IdP's registration answer is not a JSON object"})),
        )
            .into_response();
    };
    let Some(issued_client_id) = answer
        .get("client_id")
        .and_then(Value::as_str)
        .filter(|c| !c.is_empty())
        .map(String::from)
    else {
        return (
            StatusCode::BAD_GATEWAY,
            Json(json!({"error": "The IdP's registration answer has no client_id"})),
        )
            .into_response();
    };
    // RFC 7591 §2: absent, the method is `client_secret_basic`.
    let auth_method = answer
        .get("token_endpoint_auth_method")
        .or_else(|| reg.get("token_endpoint_auth_method"))
        .and_then(Value::as_str)
        .unwrap_or("client_secret_basic")
        .to_string();
    let client_name = answer
        .get("client_name")
        .or_else(|| reg.get("client_name"))
        .and_then(Value::as_str)
        .map(String::from);
    let row_id = format!("fc-{}", crate::services::cimd::random_token(12));
    // A client id the facade keeps already is never rewritten: whoever
    // registers cannot move another client's redirect URIs.
    let stored = sqlx::query(
        "INSERT INTO oauth_facade_clients \
         (id, tenant_id, idp_id, client_id, redirect_uris, token_endpoint_auth_method, client_name, created_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, NOW()) \
         ON CONFLICT (tenant_id, idp_id, client_id) DO NOTHING",
    )
    .bind(&row_id)
    .bind(&tenant_id)
    .bind(&idp_server_id)
    .bind(&issued_client_id)
    .bind(sqlx::types::Json(&client_redirects))
    .bind(&auth_method)
    .bind(&client_name)
    .execute(&state.db)
    .await;
    match stored {
        Ok(done) if done.rows_affected() == 1 => {}
        Ok(_) => {
            tracing::error!(
                idp_id = %idp_server_id,
                client_id = %issued_client_id,
                "oauth: the IdP issued a client id the facade keeps already; refused"
            );
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({"error": "The IdP issued a client_id that is registered already"})),
            )
                .into_response();
        }
        Err(e) => {
            tracing::error!(error = %e, "oauth: storing the facade's registered client failed");
            return db_unavailable();
        }
    }
    tracing::info!(
        idp_id = %idp_server_id,
        client_id = %issued_client_id,
        "client registered through the facade"
    );
    // The client is told what it registered: its own redirect URIs.
    answer.insert("redirect_uris".into(), json!(client_redirects));
    (
        StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::CREATED),
        Json(Value::Object(answer)),
    )
        .into_response()
}

/// Who may register a client of an identity provider through the facade
/// (`idp_servers.dcr_mode`, which the Control Plane's own registration
/// endpoint honours too). An unknown value is the most restrictive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RegistrationMode {
    Disabled,
    InitialAccessToken,
    Open,
}

fn registration_mode(idp: &IdpServer) -> RegistrationMode {
    match idp.dcr_mode.as_deref() {
        Some("open") => RegistrationMode::Open,
        Some("initial_access_token") => RegistrationMode::InitialAccessToken,
        _ => RegistrationMode::Disabled,
    }
}

/// Spend one use of the initial access token the request carries
/// (`Authorization: Bearer`) for `idp`: one conditional UPDATE, so the last
/// use cannot be spent twice. `Ok(false)`: no token, or not a live one
/// (unknown, of another provider, expired, revoked, used up).
async fn spend_initial_access_token(
    state: &SharedState,
    idp: &IdpServer,
    headers: &HeaderMap,
) -> Result<bool, sqlx::Error> {
    let Some(token) = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())
    else {
        return Ok(false);
    };
    let spent: Option<String> = sqlx::query_scalar(
        "UPDATE dcr_initial_access_tokens SET uses = uses + 1, last_used_at = now() \
          WHERE token_sha256 = $1 AND tenant_id = $2 AND idp_id = $3 \
            AND revoked_at IS NULL AND expires_at > now() AND uses < max_uses \
          RETURNING id",
    )
    .bind(facade_grants::digest(token))
    .bind(&idp.tenant_id)
    .bind(&idp.id)
    .fetch_optional(&state.db)
    .await?;
    Ok(spent.is_some())
}

/// The registration rate limit: per address and per tenant, per hour (the
/// Control Plane's `dcr_register` policy).
const REGISTRATION_LIMITS: [(&str, u64); 2] = [("ip", 10), ("tenant", 100)];
const REGISTRATION_WINDOW_SECS: i64 = 3600;

/// The Redis keys the registration rate limit counts in at `now`, for
/// `tenant_id` and the client address `ip`.
pub fn registration_limit_keys(tenant_id: &str, ip: Option<&str>, now: i64) -> Vec<String> {
    let window = now / REGISTRATION_WINDOW_SECS;
    REGISTRATION_LIMITS
        .iter()
        .filter_map(|(scope, _)| {
            let who = match *scope {
                "ip" => ip?,
                _ => tenant_id,
            };
            Some(format!(
                "brutor:oauth:facade:register:{scope}:{}:{window}",
                facade_grants::digest(who)
            ))
        })
        .collect()
}

/// Charge one registration against the limits; 429 with `Retry-After` past
/// one, 503 when the counts cannot be kept (never an unlimited relay).
async fn charge_registration_limits(
    state: &SharedState,
    tenant_id: &str,
    ip: Option<&str>,
) -> Result<(), ErrResponse> {
    let now = brutor_time::UtcDateTime::now().unix_seconds();
    let keys = registration_limit_keys(tenant_id, ip, now);
    let limits = REGISTRATION_LIMITS
        .iter()
        .filter(|(scope, _)| *scope != "ip" || ip.is_some())
        .map(|(_, limit)| *limit);
    charge_window_limits(
        state,
        keys.into_iter().zip(limits),
        REGISTRATION_WINDOW_SECS,
        now,
        "Too many client registrations: try again later.",
        "registration",
    )
    .await
}

/// The CIMD fetch rate limit of the (unauthenticated) authorize endpoint:
/// each fetch of a client's metadata document counts per client address,
/// per document URL within the tenant, and per tenant, per ten minutes.
const CIMD_FETCH_LIMITS: [(&str, u64); 3] = [("ip", 30), ("client", 120), ("tenant", 600)];
const CIMD_FETCH_WINDOW_SECS: i64 = 600;

/// The Redis keys the CIMD fetch rate limit counts in at `now`, for
/// `tenant_id`, the client address `ip` and the document URL `client_id`.
pub fn cimd_fetch_limit_keys(
    tenant_id: &str,
    ip: Option<&str>,
    client_id: &str,
    now: i64,
) -> Vec<String> {
    let window = now / CIMD_FETCH_WINDOW_SECS;
    CIMD_FETCH_LIMITS
        .iter()
        .filter_map(|(scope, _)| {
            let who = match *scope {
                "ip" => ip?.to_string(),
                "client" => format!("{tenant_id}\n{client_id}"),
                _ => tenant_id.to_string(),
            };
            Some(format!(
                "brutor:oauth:facade:cimd:{scope}:{}:{window}",
                facade_grants::digest(&who)
            ))
        })
        .collect()
}

/// Charge one CIMD document fetch, before it is made. `Err`: the `429`
/// answer (with `Retry-After`), or a `503` when the count cannot be kept.
async fn charge_cimd_fetch_limits(
    state: &SharedState,
    tenant_id: &str,
    ip: Option<&str>,
    client_id: &str,
) -> Result<(), ErrResponse> {
    let now = brutor_time::UtcDateTime::now().unix_seconds();
    let keys = cimd_fetch_limit_keys(tenant_id, ip, client_id, now);
    let limits = CIMD_FETCH_LIMITS
        .iter()
        .filter(|(scope, _)| *scope != "ip" || ip.is_some())
        .map(|(_, limit)| *limit);
    charge_window_limits(
        state,
        keys.into_iter().zip(limits),
        CIMD_FETCH_WINDOW_SECS,
        now,
        "Too many client metadata document fetches: try again later.",
        "CIMD fetch",
    )
    .await
}

/// Count one use in each fixed-window counter of `limits` (key, limit):
/// an atomic `INCR` with the window's expiry, refused (`429` with
/// `Retry-After`, `description` as its text) as soon as one counter passes
/// its limit. A count that cannot be kept refuses (`503`): fail closed.
async fn charge_window_limits(
    state: &SharedState,
    limits: impl Iterator<Item = (String, u64)>,
    window_secs: i64,
    now: i64,
    description: &str,
    what: &str,
) -> Result<(), ErrResponse> {
    let Some(mut redis) = state.redis.clone() else {
        return Err(db_unavailable().into());
    };
    for (key, limit) in limits {
        let used: Result<(u64,), redis::RedisError> = redis::pipe()
            .atomic()
            .incr(&key, 1)
            .expire(&key, window_secs)
            .ignore()
            .query_async(&mut redis)
            .await;
        match used {
            Ok((used,)) if used <= limit => {}
            Ok(_) => {
                let left = window_secs - now % window_secs;
                let mut resp = (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(json!({
                        "error": "too_many_requests",
                        "error_description": description,
                    })),
                )
                    .into_response();
                if let Ok(v) = axum::http::HeaderValue::from_str(&left.max(1).to_string()) {
                    resp.headers_mut()
                        .insert(axum::http::header::RETRY_AFTER, v);
                }
                return Err(resp.into());
            }
            Err(e) => {
                tracing::error!(error = %e, what, "oauth: a rate limit could not be kept");
                return Err(db_unavailable().into());
            }
        }
    }
    Ok(())
}

/// An RFC 7591 §3.2.2 error answer of the registration endpoint.
fn registration_refused(error: &str, description: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({"error": error, "error_description": description})),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listener_is_wanted_only_for_what_a_server_can_push() {
        for caps in [
            json!({"tools": {"listChanged": true}}),
            json!({"resources": {"listChanged": true}}),
            json!({"prompts": {"listChanged": true}}),
            json!({"resources": {"subscribe": true}}),
            json!({"logging": {}}),
        ] {
            assert!(
                derive_wants_listener(&json!({"result": {"capabilities": caps.clone()}})),
                "{caps}"
            );
        }
        for caps in [
            json!({}),
            json!({"tools": {"listChanged": false}}),
            json!({"experimental": {}}),
        ] {
            assert!(
                !derive_wants_listener(&json!({"result": {"capabilities": caps.clone()}})),
                "{caps}"
            );
        }
        // Unknown shapes keep the old behaviour: assume it is wanted.
        assert!(derive_wants_listener(&json!({"result": {}})));
        assert!(derive_wants_listener(
            &json!({"result": {"capabilities": []}})
        ));
        assert!(derive_wants_listener(&json!({})));
    }

    #[test]
    fn the_first_jsonrpc_answer_is_taken_from_an_sse_stream() {
        let v = parse_sse_jsonrpc(
            "event: x\ndata: \ndata: not-json\ndata: {\"method\":\"note\"}\n\
             data: {\"id\":1,\"result\":{\"a\":1}}\ndata: {\"id\":2,\"result\":{\"a\":2}}\n",
        )
        .unwrap();
        assert_eq!(v["result"]["a"], 1);
        assert!(parse_sse_jsonrpc("data: {\"error\":{\"code\":1}}").is_ok());
        assert!(parse_sse_jsonrpc("data: {\"method\":\"note\"}\n").is_err());
        assert!(parse_sse_jsonrpc("").is_err());
    }

    #[test]
    fn the_anonymous_context_carries_no_identity() {
        let a = anonymous_auth("t");
        assert_eq!(a.tenant_id, "t");
        assert!(a.gateway_user_id.is_none());
        assert!(a.api_key_id.is_none());
        assert_eq!(a.auth_type, crate::models::auth::AuthType::Anonymous);
    }

    #[cfg(feature = "db-tests")]
    mod cimd_registration {
        use super::*;
        use crate::config::AppConfig;
        use crate::services::AppState;
        use crate::services::telemetry::TelemetryState;
        use std::sync::Arc;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        const CIMD: &str = "https://cli.example.com/client.json";

        fn state(pool: sqlx::PgPool) -> SharedState {
            Arc::new(AppState::new(
                AppConfig::for_test("postgresql://placeholder/replaced".to_string()),
                pool,
                None,
                reqwest::Client::new(),
                crate::services::upstream_send::ProviderClient::for_local_upstreams()
                    .expect("a provider client"),
                TelemetryState {
                    prometheus_handle: None,
                },
            ))
        }

        async fn seed_tenant(pool: &sqlx::PgPool) {
            sqlx::query(
                "INSERT INTO tenants (id, name, display_name, primary_contact_email, is_active, \
                 is_default, is_trial, suspended, features, settings) \
                 VALUES ('t', 't', 't', 'a@test.local', true, false, false, false, '{}'::json, \
                 '{}'::json) ON CONFLICT (id) DO NOTHING",
            )
            .execute(pool)
            .await
            .unwrap();
        }

        async fn idp(pool: &sqlx::PgPool, registration: Option<&str>) -> IdpServer {
            seed_tenant(pool).await;
            sqlx::query(
                "INSERT INTO idp_servers (id, tenant_id, name, issuer, type, registration_endpoint, \
                 supports_pkce, supports_refresh_tokens, supports_client_credentials, \
                 token_endpoint_auth_methods, scopes_supported, response_types_supported, \
                 grant_types_supported, discovery_cache_ttl, enabled, verified, protocol) \
                 VALUES ('idp', 't', 'idp', 'https://i', 'oidc', $1, true, true, false, '[]'::json, \
                 '[]'::json, '[]'::json, '[]'::json, 3600, true, false, 'oidc')",
            )
            .bind(registration)
            .execute(pool)
            .await
            .unwrap();
            sqlx::query_as("SELECT * FROM idp_servers WHERE id = 'idp'")
                .fetch_one(pool)
                .await
                .unwrap()
        }

        fn doc() -> crate::services::cimd::CimdDoc {
            crate::services::cimd::CimdDoc {
                client_id: CIMD.into(),
                redirect_uris: vec!["http://127.0.0.1/cb".into()],
                client_name: Some("CLI".into()),
            }
        }

        async fn ensure(
            s: &SharedState,
            i: &IdpServer,
        ) -> Result<(String, String, Option<String>), String> {
            ensure_cimd_idp_client(s, "t", i, CIMD, &doc(), "https://gw/cb", &json!({"v": 1})).await
        }

        /// One gateway-owned client per (idp, document): registered once, its
        /// secret stored encrypted, reused after.
        #[sqlx::test(migrations = "tests/migrations")]
        async fn a_client_is_registered_once_and_its_secret_encrypted(pool: sqlx::PgPool) {
            let mock = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/reg"))
                .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                    "client_id": "gw-client", "client_secret": "gw-secret",
                })))
                .expect(1)
                .mount(&mock)
                .await;
            let i = idp(&pool, Some(&format!("{}/reg", mock.uri()))).await;
            let s = state(pool.clone());

            let (row, id, secret) = ensure(&s, &i).await.unwrap();
            assert_eq!(id, "gw-client");
            let secret = secret.expect("a secret");
            assert_ne!(secret, "gw-secret", "stored encrypted");
            fn sealed_for(key: &str) -> crate::services::encryption::Row<'_> {
                crate::services::encryption::Row::new(
                    "oauth_cimd_clients",
                    "idp_client_secret_encrypted",
                    key,
                    Some("t"),
                )
            }
            assert_eq!(
                s.encryption.decrypt_row(sealed_for(&row), &secret).unwrap(),
                "gw-secret"
            );
            // Sealed for its row: under another row's id it does not open.
            assert!(
                s.encryption
                    .decrypt_row(sealed_for("cimd-another"), &secret)
                    .is_err()
            );
            let stored: String = sqlx::query_scalar(
                "SELECT idp_client_secret_encrypted FROM oauth_cimd_clients WHERE id = $1",
            )
            .bind(&row)
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(stored, secret);

            let sent: Value =
                serde_json::from_slice(&mock.received_requests().await.unwrap()[0].body).unwrap();
            assert_eq!(sent["redirect_uris"], json!(["https://gw/cb"]));
            assert!(sent["client_name"].as_str().unwrap().contains("CLI"));

            // The second call reuses the row, and refreshes the cached document.
            let (again_row, again, _) = ensure_cimd_idp_client(
                &s,
                "t",
                &i,
                CIMD,
                &doc(),
                "https://gw/cb",
                &json!({"v": 2}),
            )
            .await
            .unwrap();
            assert_eq!(
                (again_row.as_str(), again.as_str()),
                (row.as_str(), "gw-client")
            );
            let stored: Value =
                sqlx::query_scalar("SELECT doc::json FROM oauth_cimd_clients WHERE cimd_url = $1")
                    .bind(CIMD)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            assert_eq!(stored["v"], 2);
        }

        #[sqlx::test(migrations = "tests/migrations")]
        async fn registration_failures_are_refused_and_nothing_is_stored(pool: sqlx::PgPool) {
            let i = idp(&pool, None).await;
            let s = state(pool.clone());
            assert!(ensure(&s, &i).await.unwrap_err().contains("dynamic client"));

            let mock = MockServer::start().await;
            let mut i = i;
            i.registration_endpoint = Some(format!("{}/reg", mock.uri()));
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(500))
                .up_to_n_times(1)
                .mount(&mock)
                .await;
            assert!(ensure(&s, &i).await.unwrap_err().contains("500"));
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(200).set_body_string("nope"))
                .up_to_n_times(1)
                .mount(&mock)
                .await;
            assert!(ensure(&s, &i).await.unwrap_err().contains("invalid"));
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
                .up_to_n_times(1)
                .mount(&mock)
                .await;
            assert!(
                ensure(&s, &i)
                    .await
                    .unwrap_err()
                    .contains("missing client_id")
            );

            i.registration_endpoint = Some("http://127.0.0.1:1/reg".into());
            assert!(ensure(&s, &i).await.unwrap_err().contains("failed"));

            let n: i64 = sqlx::query_scalar("SELECT count(*) FROM oauth_cimd_clients")
                .fetch_one(&pool)
                .await
                .unwrap();
            assert_eq!(n, 0);
        }

        /// A public client (no secret) is a valid registration.
        #[sqlx::test(migrations = "tests/migrations")]
        async fn a_public_registration_has_no_secret(pool: sqlx::PgPool) {
            let mock = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(
                    ResponseTemplate::new(200).set_body_json(json!({"client_id": "public"})),
                )
                .mount(&mock)
                .await;
            let i = idp(&pool, Some(&format!("{}/reg", mock.uri()))).await;
            let (_, id, secret) = ensure(&state(pool.clone()), &i).await.unwrap();
            assert_eq!((id.as_str(), secret), ("public", None));
        }

        /// The capability freshness window, on real rows.
        #[sqlx::test(migrations = "tests/migrations")]
        async fn capability_state_on_a_server_row(pool: sqlx::PgPool) {
            seed_tenant(&pool).await;
            sqlx::query(
                "INSERT INTO mcp_servers (id, tenant_id, name, base_url, mcp_endpoint_path, enabled) \
                 VALUES ('s', 't', 's', 'https://u', '', true)",
            )
            .execute(&pool)
            .await
            .unwrap();
            let row = |caps: Option<Value>| {
                let pool = pool.clone();
                async move {
                    sqlx::query("UPDATE mcp_servers SET capabilities = $1 WHERE id = 's'")
                        .bind(caps)
                        .execute(&pool)
                        .await
                        .unwrap();
                    let s: McpServer = sqlx::query_as("SELECT * FROM mcp_servers WHERE id = 's'")
                        .fetch_one(&pool)
                        .await
                        .unwrap();
                    s
                }
            };
            assert!(!has_capabilities(&row(None).await));
            assert!(!has_capabilities(&row(Some(json!({}))).await));
            assert!(!has_capabilities(
                &row(Some(json!({"tools": [], "resources": []}))).await
            ));
            assert!(!has_capabilities(&row(Some(json!([1]))).await));
            assert!(has_capabilities(
                &row(Some(json!({"tools": [{"name": "t"}]}))).await
            ));
            assert!(has_capabilities(
                &row(Some(json!({"note": "not an array"}))).await
            ));

            assert!(!capabilities_expired(&row(None).await));
            assert!(!capabilities_expired(
                &row(Some(json!({"tools": []}))).await
            ));
            let now = brutor_time::UtcDateTime::now().unix_seconds();
            let fresh = json!({"_brutor": {"ttl_ms": 60_000, "fetched_epoch": now}});
            assert!(!capabilities_expired(&row(Some(fresh)).await));
            let stale = json!({"_brutor": {"ttl_ms": 60_000, "fetched_epoch": now - 3600}});
            assert!(capabilities_expired(&row(Some(stale)).await));
        }
    }
}
