// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # Request helpers: who is calling, and from where
//!
//! Community helpers used by every surface that serves a person (files,
//! images, audio, video, approvals, run feedback, the portal routes) and by
//! every surface that logs a caller's address (LLM, MCP, A2A, batch).
//! One copy, where the portal, the route helpers and `mcp.rs` each had their
//! own: every surface resolves the address the same way.
//!
//! Two answers to "who is calling":
//!
//! * [`extract_portal_user`] — a person: the portal session token, the only
//!   human credential the gateway knows. Its verifier is installed by the
//!   Portal extension; a Community gateway has none, so the routes that ask
//!   for a person (approve, reject, run feedback) answer 401 there.
//! * [`extract_media_caller`] — the caller of a file, image, audio or video
//!   route: an API key, governed as on the chat
//!   routes, or a portal session where the Portal is composed.

use crate::services::err_response::ErrResponse;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{ConnectInfo, FromRequestParts, OriginalUri};
use axum::http::request::Parts;
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json, Router};
use serde_json::json;

use crate::middleware::tenant::TenantContext;
use crate::models::auth::{AuthContext, AuthType};
use crate::mtls::{Listener, PresentedCertificate, ProxyPeer, VerifiedPeer};
use crate::services::SharedState;
use crate::services::auth;
use crate::services::credential_verifier::TOKEN_TYPE_PORTAL;
use crate::services::dpop::PopServices;
use crate::services::trusted_proxies::TrustedProxies;

/// Standard error response helper. Adds the RFC 6750 §3 Bearer
/// challenge on 401 so SDKs know which scheme to retry with.
fn error(status: StatusCode, msg: &str) -> Response {
    let mut resp = (status, Json(json!({"error": msg}))).into_response();
    if status == StatusCode::UNAUTHORIZED {
        crate::services::error_envelope::attach_bearer_challenge(&mut resp);
    }
    resp
}

/// A refusal that says in a machine-readable `code`, beside the `error`
/// sentence, what was refused: `{"error": "<sentence>", "code": "<code>"}`.
/// A 401 carries the RFC 6750 §3 Bearer challenge. The one place a coded
/// refusal of the person-serving routes is built.
pub fn coded_refusal(status: StatusCode, code: &str, msg: &str) -> Response {
    let mut resp = (status, Json(json!({"error": msg, "code": code}))).into_response();
    if status == StatusCode::UNAUTHORIZED {
        crate::services::error_envelope::attach_bearer_challenge(&mut resp);
    }
    resp
}

/// Why a route that serves a signed-in person refuses the session a request
/// carries. A client reads the `code` to tell a session that is over (sign
/// in again) from a refusal that is about something else: a 401 with none
/// of these codes is not about the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionRefusal {
    /// The token's expiry has passed.
    Expired,
    /// The session was signed out.
    Revoked,
    /// The session was issued before its user's cutoff: a password change,
    /// or an administrator's cutoff.
    Ended,
    /// The credential is not a portal session (another kind of session
    /// token, an API key).
    NotAPortalCaller,
    /// The session's account is deactivated.
    AccountInactive,
    /// The session is of another tenant than the request's.
    TenantMismatch,
    /// The session's account does not exist in the request's tenant.
    AccountNotFound,
    /// The request carries no credential at all.
    Required,
    /// A token that is not one this gateway issued.
    Invalid,
}

impl SessionRefusal {
    /// Every refusal, for the tests that pin the codes.
    pub const ALL: [SessionRefusal; 9] = [
        Self::Expired,
        Self::Revoked,
        Self::Ended,
        Self::NotAPortalCaller,
        Self::AccountInactive,
        Self::TenantMismatch,
        Self::AccountNotFound,
        Self::Required,
        Self::Invalid,
    ];

    /// The machine-readable code. A credential that is not a session of
    /// the type the route serves is `not_a_<type>_session`, named from the
    /// token type (`TOKEN_TYPE_PORTAL`).
    pub fn code(self) -> std::borrow::Cow<'static, str> {
        match self {
            Self::Expired => "session_expired".into(),
            Self::Revoked => "session_revoked".into(),
            Self::Ended => "session_ended".into(),
            Self::NotAPortalCaller => format!("not_a_{TOKEN_TYPE_PORTAL}_session").into(),
            Self::AccountInactive => "account_inactive".into(),
            Self::TenantMismatch => "tenant_mismatch".into(),
            Self::AccountNotFound => "account_not_found".into(),
            Self::Required => "session_required".into(),
            Self::Invalid => "session_invalid".into(),
        }
    }

    pub fn status(self) -> StatusCode {
        match self {
            Self::Expired
            | Self::Revoked
            | Self::Ended
            | Self::NotAPortalCaller
            | Self::Required
            | Self::Invalid => StatusCode::UNAUTHORIZED,
            Self::AccountInactive | Self::TenantMismatch => StatusCode::FORBIDDEN,
            Self::AccountNotFound => StatusCode::NOT_FOUND,
        }
    }

    /// The refusal an authentication error is, when it is about the session.
    /// `None` for an error that says nothing about it (a lookup that failed,
    /// a caller no group governs): those are answered without a code.
    pub fn of(e: &auth::AuthError) -> Option<Self> {
        use auth::AuthError;
        match e {
            AuthError::ExpiredJwt => Some(Self::Expired),
            AuthError::SessionRevoked(_) => Some(Self::Revoked),
            AuthError::SessionEnded(_) | AuthError::SessionCookieEnded(_) => Some(Self::Ended),
            AuthError::NotASessionOfType(_) => Some(Self::NotAPortalCaller),
            AuthError::TenantMismatch => Some(Self::TenantMismatch),
            AuthError::AccountInactive => Some(Self::AccountInactive),
            AuthError::Unauthenticated => Some(Self::Required),
            AuthError::InvalidJwt(_) | AuthError::InvalidToken(_) | AuthError::InvalidApiKey(_) => {
                Some(Self::Invalid)
            }
            AuthError::UnboundKey(_)
            | AuthError::CsrfFailed
            | AuthError::McpSubjectNotLinked(_)
            | AuthError::McpTokenNotAlone(_)
            | AuthError::KeyNetworkNotAllowed(_)
            | AuthError::GroupNotMember
            | AuthError::AgentNotBound
            | AuthError::GroupRequired
            | AuthError::CredentialAssuranceInsufficient(_)
            | AuthError::NetworkPolicyRefused(_)
            | AuthError::TenantStanding(_)
            | AuthError::Internal(_)
            | AuthError::Unavailable(_)
            | AuthError::InvalidClientCertificate(_)
            | AuthError::InvalidDpopProof(_)
            | AuthError::UseDpopNonce(_)
            | AuthError::CredentialBindingRequired(_)
            | AuthError::DpopReplayCacheUnavailable
            | AuthError::DpopNonceKeyUnavailable
            | AuthError::TrustBundleUnavailable
            | AuthError::CertificateStatusUnavailable
            | AuthError::ForwardedCertificateUnavailable => None,
        }
    }

    /// The answer: this refusal's status and code, with `msg` as the
    /// sentence.
    pub fn response(self, msg: &str) -> Response {
        coded_refusal(self.status(), &self.code(), msg)
    }
}

/// The request names no tenant and carries no token that names one.
pub const NO_TENANT_OR_SESSION: &str =
    "Missing or invalid credentials. Provide X-Tenant-ID header or a valid bearer token.";

/// The answer to an authentication error on a route that serves a signed-in
/// person: the error's status and sentence, with the session refusal's code
/// when the error is one ([`SessionRefusal::of`]).
pub fn session_auth_refusal(e: &auth::AuthError) -> Response {
    match SessionRefusal::of(e) {
        Some(refusal) => coded_refusal(e.status_code(), &refusal.code(), &e.to_string()),
        None => error(e.status_code(), &e.to_string()),
    }
}

/// The caller's IP address, as `BRUTOR_TRUSTED_PROXIES` decides it
/// ([`TrustedProxies::client_ip`]): the peer's address, or the right-most
/// untrusted `X-Forwarded-For` entry when the peer is a trusted proxy. `None`
/// without a peer (a request that did not come over a connection).
pub fn extract_client_ip(
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    trusted: &TrustedProxies,
) -> Option<String> {
    peer.map(|p| trusted.client_ip(headers, p.ip()).to_string())
}

/// Who is calling, and over what: the extractor every handler takes for its
/// audit rows, proxy log, run and agent identities and logs, and hands to
/// `auth::authenticate_request`. The only reader of the peer address and of
/// the connection's facts (`tests/trusted_proxies_guard.rs`).
///
/// * the caller's IP address ([`Caller::ip`]); `None` without a peer;
/// * the listener the request arrived on, and the client certificate it
///   presents: the one verified in the mTLS handshake, on the mTLS listener;
///   none on the plain and proxy listeners (on the proxy listener a
///   forwarded certificate is read, by `trusted_proxies`, from the hop of
///   [`Caller::proxy_hop`]);
/// * the request's method and its path as received (`OriginalUri`);
/// * the state's proof-of-possession services.
///
/// A forwarded header from a peer that is not a trusted proxy is reported
/// (`trusted_proxies::report_untrusted`: metric, log, the tenant's Assurance
/// Inbox) and, with `BRUTOR_TRUSTED_PROXIES_STRICT_ENABLED`, refused with 400
/// `forwarded_header_from_untrusted_peer`: the address would be the
/// proxy's. A connection whose certificate failed the X.509-SVID profile has
/// every request refused with 401 `invalid_client_certificate`.
#[derive(Debug, Clone)]
pub struct Caller {
    ip: Option<String>,
    listener: Listener,
    method: Method,
    path: String,
    certificate: Option<PresentedCertificate>,
    proxy: Option<ProxyHop>,
    pop: Arc<PopServices>,
    /// The certificate a virtual MCP server's carried possession of method
    /// `mtls` vouched for, once it was accepted for this request
    /// (`services::auth`); never from anything else.
    carried: Option<Arc<crate::mtls::svid::SvidIdentity>>,
}

/// The hop of a request on the proxy listener: the TLS peer (a proxy whose
/// client certificate chained to a proxy CA and matched a pin in the
/// handshake) and its TCP address, which must also be in
/// `BRUTOR_TRUSTED_PROXIES` for a forwarded certificate to be read
/// (`trusted_proxies` judges it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyHop {
    pub peer: Arc<ProxyPeer>,
    pub tcp_peer: std::net::IpAddr,
}

impl Caller {
    /// The caller of a request that came over no connection (a test, or a
    /// request built in process): the plain listener and no certificate.
    pub fn detached(
        ip: Option<String>,
        method: Method,
        path: impl Into<String>,
        pop: Arc<PopServices>,
    ) -> Self {
        Self {
            ip,
            listener: Listener::Plain,
            method,
            path: path.into(),
            certificate: None,
            proxy: None,
            pop,
            carried: None,
        }
    }

    /// This caller, with the certificate an accepted carried possession
    /// vouched for in place of a presented one.
    pub(crate) fn with_carried_certificate(
        &self,
        carried: crate::mtls::svid::SvidIdentity,
    ) -> Self {
        Self {
            carried: Some(Arc::new(carried)),
            ..self.clone()
        }
    }

    /// The certificate an accepted carried possession vouched for, if any.
    pub fn carried_certificate(&self) -> Option<&crate::mtls::svid::SvidIdentity> {
        self.carried.as_deref()
    }

    /// The address, for an `AuthContext` or a log row.
    pub fn ip(&self) -> Option<String> {
        self.ip.clone()
    }

    /// The listener the request arrived on.
    pub fn listener(&self) -> Listener {
        self.listener
    }

    /// The request's method.
    pub fn method(&self) -> &Method {
        &self.method
    }

    /// The request's path as received, before any routing rewrote it.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The client certificate the request presents, if any.
    pub fn certificate(&self) -> Option<&PresentedCertificate> {
        self.certificate.as_ref()
    }

    /// The pinned proxy hop of a request on the proxy listener; `None` on
    /// every other listener.
    pub fn proxy_hop(&self) -> Option<&ProxyHop> {
        self.proxy.as_ref()
    }

    /// The state's proof-of-possession services.
    pub fn pop(&self) -> &Arc<PopServices> {
        &self.pop
    }

    /// The hop the request arrived over, for the forwarded-certificate rule
    /// (`trusted_proxies::forwarded_certificate`): its listener and, on the
    /// proxy listener, the pinned proxy's TCP address.
    pub fn forwarding_hop(&self) -> crate::services::trusted_proxies::Hop {
        crate::services::trusted_proxies::Hop {
            listener: self.listener,
            proxy_tcp_peer: self.proxy.as_ref().map(|hop| hop.tcp_peer),
        }
    }
}

/// What a connection established, inserted on each of its requests by
/// [`connection_service`] and read only by [`Caller`]. Absent: the plain
/// listener, no certificate.
#[derive(Debug, Clone)]
pub struct ConnectionFacts {
    listener: Listener,
    /// The mTLS listener's workload certificate.
    verified: Option<Arc<VerifiedPeer>>,
    /// The proxy listener's pinned proxy.
    proxy: Option<Arc<ProxyPeer>>,
}

/// The listener a request arrived on and its TCP peer, for what stands before
/// the application and has no [`Caller`] yet (`services::address`).
pub fn arrived_by(extensions: &axum::http::Extensions) -> (Listener, Option<std::net::IpAddr>) {
    let listener = extensions
        .get::<ConnectionFacts>()
        .map_or(Listener::Plain, |facts| facts.listener);
    let peer = extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(peer)| peer.ip());
    (listener, peer)
}

/// The application router as one TLS connection serves it (the TLS
/// listeners' accept loop, `mtls::listener`): each request gets the
/// connection's peer address (`ConnectInfo`, as the plain listener inserts
/// it) and its [`ConnectionFacts`].
pub(crate) fn connection_service(
    router: Router,
    peer: SocketAddr,
    listener: Listener,
    verified: Option<Arc<VerifiedPeer>>,
    proxy: Option<Arc<ProxyPeer>>,
) -> Router {
    router
        .layer(Extension(ConnectionFacts {
            listener,
            verified,
            proxy,
        }))
        .layer(Extension(ConnectInfo(peer)))
}

impl FromRequestParts<SharedState> for Caller {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &SharedState,
    ) -> Result<Self, Self::Rejection> {
        let peer = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ConnectInfo(peer)| *peer);
        let trusted = &state.config.trusted_proxies;
        if let Some(found) = peer.and_then(|p| trusted.untrusted_forwarding(&parts.headers, p.ip()))
        {
            let tenant = parts
                .extensions
                .get::<TenantContext>()
                .map(|t| t.tenant_id.as_str());
            crate::services::trusted_proxies::report_untrusted(&state.db, tenant, &found);
            if trusted.is_strict() {
                return Err(coded_refusal(
                    StatusCode::BAD_REQUEST,
                    crate::services::trusted_proxies::UNTRUSTED_FORWARDING_CODE,
                    "the request carries a forwarded header from a peer that is not a trusted \
                     proxy (BRUTOR_TRUSTED_PROXIES); send it directly, or through a listed proxy",
                ));
            }
        }
        let connection = connection_of(parts, peer)?;
        Ok(Self {
            ip: extract_client_ip(&parts.headers, peer, &state.config.trusted_proxies),
            listener: connection.listener,
            method: connection.method,
            path: connection.path,
            certificate: connection.certificate,
            proxy: connection.proxy,
            pop: state.pop.clone(),
            carried: None,
        })
    }
}

/// What a request's connection gives its [`Caller`].
struct Connection {
    listener: Listener,
    method: Method,
    path: String,
    certificate: Option<PresentedCertificate>,
    proxy: Option<ProxyHop>,
}

/// The request's listener, method, path as received, client certificate
/// and proxy hop, from its connection's facts. A connection whose
/// certificate failed the X.509-SVID profile refuses the request.
fn connection_of(parts: &Parts, peer: Option<SocketAddr>) -> Result<Connection, ErrResponse> {
    let facts = parts.extensions.get::<ConnectionFacts>();
    let (listener, certificate, proxy) = match facts {
        None => (Listener::Plain, None, None),
        Some(facts) => {
            let certificate = match facts.verified.as_deref() {
                None => None,
                Some(VerifiedPeer::Presented(certificate)) => Some(certificate.clone()),
                Some(VerifiedPeer::Refused(reason)) => {
                    return Err(coded_refusal(
                        reason.status(),
                        reason.error_code(),
                        &format!("invalid_client_certificate: {reason}"),
                    )
                    .into());
                }
            };
            // A proxy-listener connection always came over its TCP peer;
            // without one (a request built in process) it has no hop.
            let proxy = facts
                .proxy
                .as_ref()
                .zip(peer)
                .map(|(proxy, peer)| ProxyHop {
                    peer: proxy.clone(),
                    tcp_peer: peer.ip(),
                });
            (facts.listener, certificate, proxy)
        }
    };
    let path = match parts.extensions.get::<OriginalUri>() {
        Some(OriginalUri(uri)) => uri.path().to_string(),
        None => parts.uri.path().to_string(),
    };
    Ok(Connection {
        listener,
        method: parts.method.clone(),
        path,
        certificate,
        proxy,
    })
}

/// The [`Caller`] of a service-to-service route that resolves no client
/// address: the control plane's routes (audit, evidence, assurance checks,
/// model health, approvals decided internally, the internal token
/// verification), each of which first requires a service principal or the
/// platform service key, and records no address. The caller's IP is `None`
/// and forwarded headers are not read; the listener, method, path,
/// certificate and proxy hop are the request's, as for [`Caller`].
///
/// Only such a route may take it: `tests/unaddressed_caller_guard.rs`
/// holds the list, and that each listed handler requires the service
/// credential before anything else.
#[derive(Debug, Clone)]
pub struct UnaddressedCaller(pub Caller);

impl FromRequestParts<SharedState> for UnaddressedCaller {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &SharedState,
    ) -> Result<Self, Self::Rejection> {
        let peer = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ConnectInfo(peer)| *peer);
        let connection = connection_of(parts, peer)?;
        Ok(Self(Caller {
            ip: None,
            listener: connection.listener,
            method: connection.method,
            path: connection.path,
            certificate: connection.certificate,
            proxy: connection.proxy,
            pop: state.pop.clone(),
            carried: None,
        }))
    }
}

/// For portal endpoints, promote `Authorization: Bearer <token>` to
/// `X-Gateway-Authorization` when the latter is absent. This lets end-user
/// frontends use the standard Authorization header while the auth waterfall
/// still recognises the token as a Gateway JWT.
pub fn portal_headers(headers: &HeaderMap) -> HeaderMap {
    if headers.contains_key("x-gateway-authorization") {
        return headers.clone();
    }
    if let Some(auth_val) = headers.get("authorization") {
        let mut h = headers.clone();
        h.insert("x-gateway-authorization", auth_val.clone());
        return h;
    }
    headers.clone()
}

// ============================================================================
// Portal user authentication
// ============================================================================

/// Authenticate a portal user from request headers and return
/// `(tenant_id, user_id, username)`.
///
/// Checks:
/// - Valid tenant context
/// - Valid Gateway JWT
/// - User exists and is active
pub async fn extract_portal_user(
    state: &SharedState,
    headers: &HeaderMap,
    tenant: &Option<axum::Extension<TenantContext>>,
    caller: &Caller,
) -> Result<(String, String, String), ErrResponse> {
    let (tenant_id, auth_ctx) = authenticate_caller(state, headers, tenant, caller).await?;
    portal_user_of(state, headers, tenant_id, auth_ctx).await
}

/// The request's tenant and its authenticated caller, whatever kind of
/// credential it carries. Not yet a decision that the route serves them.
async fn authenticate_caller(
    state: &SharedState,
    headers: &HeaderMap,
    tenant: &Option<axum::Extension<TenantContext>>,
    caller: &Caller,
) -> Result<(String, AuthContext), ErrResponse> {
    let tenant_id = match tenant {
        Some(t) => t.tenant_id.clone(),
        None => {
            return Err(SessionRefusal::Invalid
                .response(NO_TENANT_OR_SESSION)
                .into());
        }
    };

    let effective_headers = portal_headers(headers);

    let auth_ctx = auth::authenticate_request(
        &effective_headers,
        &tenant_id,
        &state.db,
        &state.credential_verifiers,
        caller,
        true,
    )
    .await
    .map_err(|e| session_auth_refusal(&e))?;
    Ok((tenant_id, auth_ctx))
}

pub const ACCOUNT_INACTIVE: &str = "User account is inactive";
pub const ACCOUNT_NOT_FOUND: &str = "User not found";

/// The end user id of the portal session `auth_ctx` was made from, or the
/// refusal: the credential must be a session token, of the portal type, that
/// names its user. Whether that account exists and is active is the
/// caller's next question.
pub fn portal_user_id(auth_ctx: &AuthContext) -> Result<String, ErrResponse> {
    if auth_ctx.auth_type != AuthType::GatewayJwt {
        return Err(SessionRefusal::NotAPortalCaller
            .response("Gateway JWT authentication required")
            .into());
    }
    auth::require_token_type(auth_ctx, TOKEN_TYPE_PORTAL).map_err(|e| session_auth_refusal(&e))?;
    auth_ctx
        .gateway_user_id
        .clone()
        .ok_or_else(|| SessionRefusal::Invalid.response("No user identity in token"))
        .map_err(Into::into)
}

/// The portal user an authenticated caller is, or the refusal.
async fn portal_user_of(
    state: &SharedState,
    headers: &HeaderMap,
    tenant_id: String,
    auth_ctx: AuthContext,
) -> Result<(String, String, String), ErrResponse> {
    // Internal health-check probes from the control plane carry a
    // global-scope API key + the `X-Brutor-Internal-Health-Check`
    // header. Accept those as a synthetic "internal" portal user
    // so the multimodal routes can finish a probe even though the
    // probe doesn't carry a JWT (it can't — there's no end-user
    // session behind a control-plane health check). Only honoured
    // when both flags line up; a browser-origin request can't
    // forge `X-Brutor-Internal-Health-Check` to gain access
    // because the global key is required.
    // Only the platform service key (a tenant admin cannot mint one).
    let is_health_probe =
        auth_ctx.api_key_is_platform && headers.get("x-brutor-internal-health-check").is_some();
    if is_health_probe {
        return Ok((tenant_id, "0".to_string(), "internal-probe".to_string()));
    }

    let user_id = portal_user_id(&auth_ctx)?;
    let username = auth_ctx.gateway_username.unwrap_or_default();
    require_active_portal_user(state, &tenant_id, &user_id).await?;
    Ok((tenant_id, user_id, username))
}

/// A Portal session as the gateway's own call routes see it: the caller's
/// context exactly as `/v1/proxy/*` authenticates and judges it (the active
/// group it names in `X-Resource-Group` included), and the end user it is.
pub struct PortalCaller {
    pub tenant_id: String,
    pub user_id: String,
    pub username: String,
    pub auth_ctx: AuthContext,
}

/// Authenticate a Portal session as the call routes do (the credential,
/// which must be a Portal session, then the identity policy's judgement), for a Portal route that answers what
/// the session may call: it asks the call path's own rules with this
/// context. Refused like [`extract_portal_user`]; the platform's health
/// probe is no Portal session.
pub async fn authenticate_portal_caller(
    state: &SharedState,
    headers: &HeaderMap,
    tenant: &Option<axum::Extension<TenantContext>>,
    caller: &Caller,
) -> Result<PortalCaller, ErrResponse> {
    let (tenant_id, mut auth_ctx) = authenticate_caller(state, headers, tenant, caller).await?;
    // A credential that is no Portal session is refused as one (401) before
    // anything is judged of it.
    let user_id = portal_user_id(&auth_ctx)?;
    if let Err(e) = crate::services::identity_policy::judge_call(state, &mut auth_ctx).await {
        return Err(crate::services::identity_policy::refusal_response(
            &e,
            session_auth_refusal(&e),
        )
        .await
        .into());
    }
    require_active_portal_user(state, &tenant_id, &user_id).await?;
    Ok(PortalCaller {
        tenant_id,
        user_id,
        username: auth_ctx.gateway_username.clone().unwrap_or_default(),
        auth_ctx,
    })
}

/// The account behind a Portal session exists in the tenant and is active.
async fn require_active_portal_user(
    state: &SharedState,
    tenant_id: &str,
    user_id: &str,
) -> Result<(), ErrResponse> {
    // Check user is active. A lookup error refuses (503); it used to read
    // as "no such user".
    let user_active: Option<(bool,)> =
        sqlx::query_as("SELECT is_active FROM end_users WHERE id = $1::int AND tenant_id = $2")
            .bind(user_id)
            .bind(tenant_id)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, %tenant_id, "portal user lookup failed");
                error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "User lookup is unavailable; try again",
                )
            })?;

    match user_active {
        Some((false,)) => {
            return Err(SessionRefusal::AccountInactive
                .response(ACCOUNT_INACTIVE)
                .into());
        }
        None => {
            return Err(SessionRefusal::AccountNotFound
                .response(ACCOUNT_NOT_FOUND)
                .into());
        }
        _ => {}
    }
    Ok(())
}

/// The workload agent an authenticated caller is, or the refusal.
///
/// `auth::authenticate_request` made the context from a token it verified
/// against an identity provider of the request's tenant (signature, issuer,
/// expiry, audience) and resolved to an enabled, active, unrevoked agent of
/// that tenant; a token of another tenant's provider, an expired or altered
/// one, and one of an unknown or disabled agent never get here (401).
///
/// The agent acts in its own resource group — the one authentication
/// resolved (`auth::agent_acting_group`): the member group it named, else its
/// only one; an agent in no group, or in several that named none, was
/// refused there (403) — and that group is the actor the route
/// counts the call against, as a group key's is.
/// On a route that names a model the preflight that follows decides the
/// rest from the same token, as on chat: model access through the group,
/// the agent's grants, the AI System's autonomy, limits, guardrails.
fn workload_agent_of(
    tenant_id: String,
    auth_ctx: AuthContext,
) -> Result<(String, String, String), ErrResponse> {
    let Some(agent_id) = auth_ctx.actor_agent_id else {
        return Err(error(StatusCode::UNAUTHORIZED, "The token names no agent").into());
    };
    // Authentication made no workload context without its acting group; a
    // context without one is refused as authentication refuses it.
    let Some(group) = auth_ctx.resolved_group_id else {
        return Err(session_auth_refusal(&auth::AuthError::AgentNotBound).into());
    };
    Ok((tenant_id, group, agent_id))
}

// ============================================================================
// The caller of a file, image, audio or video route
// ============================================================================

/// Whether the route goes on to the LLM preflight
/// (`multimodal_pipeline::multimodal_preflight`), which authenticates the
/// same request again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Preflight {
    /// The route names a model: the preflight follows and decides model
    /// access, quotas and guardrails for this caller, as on a chat route.
    Follows,
    /// The route names no model (files, a video job's status): this is the
    /// only authentication of the request.
    None,
}

/// Authenticate the caller of a file, image, audio (speech, transcription)
/// or video route and return `(tenant_id, actor_id, name)`.
///
/// Accepted:
///
/// * **an API key** that `auth::authenticate_request` accepts — enabled, not
///   revoked, not expired, bound to an active resource group (or the
///   platform service key), and a key of the request's tenant. The actor is
///   the key's end user when it has one, otherwise its resource group: the
///   identity the chat routes count the call against. Everything a chat
///   route decides for a key (model access through the key's group, every
///   limit, guardrails, the audit row) is decided by the preflight that
///   follows, from the same credential;
/// * **a portal session** of an active end user, where the Portal is
///   composed ([`extract_portal_user`], unchanged);
/// * the platform's health probe, as before.
///
/// * **a workload-identity token**: an agent's own
///   IdP-issued token, verified against an identity provider of the
///   request's tenant ([`workload_agent_of`]), as on the chat routes.
///
/// Refused (401): every other credential — an administrator's or a service's
/// session token, no credential — and a key whose tenant is not the
/// request's: the tenant that owns the key. Another tenant's key is never
/// handed this tenant's files or jobs.
pub async fn extract_media_caller(
    state: &SharedState,
    headers: &HeaderMap,
    tenant: &Option<axum::Extension<TenantContext>>,
    caller: &Caller,
    preflight: Preflight,
) -> Result<(String, String, String), ErrResponse> {
    let (tenant_id, mut auth_ctx) = authenticate_caller(state, headers, tenant, caller).await?;
    // The credential against the call's identity policy, for every route that
    // authenticates its caller here (files, images, audio, video).
    if let Err(e) = crate::services::identity_policy::judge_call(state, &mut auth_ctx).await {
        return Err(crate::services::identity_policy::refusal_response(
            &e,
            session_auth_refusal(&e),
        )
        .await
        .into());
    }
    // An agent with its own workload token, or with the Brutor token it was
    // issued for one.
    if auth_ctx.is_workload_agent() {
        return workload_agent_of(tenant_id, auth_ctx);
    }
    if auth_ctx.auth_type != AuthType::ApiKey {
        return portal_user_of(state, headers, tenant_id, auth_ctx).await;
    }
    if auth_ctx.tenant_id != tenant_id {
        tracing::warn!(
            api_key_id = ?auth_ctx.api_key_id,
            key_tenant = %auth_ctx.tenant_id,
            requested_tenant = %tenant_id,
            "API key refused on a media route: not a key of the request's tenant"
        );
        return Err(error(
            StatusCode::UNAUTHORIZED,
            "API key is not valid for this tenant",
        )
        .into());
    }
    // The key must be the request's tenant's own. `auth_ctx.tenant_id` is the
    // tenant the key ACTS for: a shared (`global`-scope) key of another
    // tenant acts for whichever tenant the request names unless the operator
    // pinned it. On a chat route such a key is then refused at model access
    // (its group is the other tenant's). A file or a video job is held to
    // its tenant and nothing else, so here the key's owner is checked. The
    // platform service key (seeded by the control plane, never minted by a
    // tenant) serves every tenant, as it does on the chat routes.
    if !auth_ctx.api_key_is_platform {
        let key_id = auth_ctx.api_key_id.as_deref().unwrap_or_default();
        let owner: Option<String> =
            sqlx::query_scalar("SELECT tenant_id FROM api_keys WHERE id = $1")
                .bind(key_id)
                .fetch_optional(&state.db)
                .await
                .map_err(|e| {
                    tracing::error!(error = %e, %tenant_id, "API key owner lookup failed");
                    error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "API key lookup is unavailable; try again",
                    )
                })?;
        if owner.as_deref() != Some(tenant_id.as_str()) {
            tracing::warn!(
                api_key_id = %key_id,
                requested_tenant = %tenant_id,
                "API key refused on a media route: a key of another tenant"
            );
            return Err(error(
                StatusCode::UNAUTHORIZED,
                "API key is not valid for this tenant",
            )
            .into());
        }
    }
    // The preflight authenticates this request again and counts the key's
    // use there; this authentication is the same use, not a second one.
    if preflight == Preflight::Follows
        && let Some(key_id) = auth_ctx.api_key_id.as_deref()
    {
        crate::services::api_key_usage::uncount(key_id);
    }
    // The key's end user when it has one, otherwise its resource group (the
    // platform service key, which has neither, is itself).
    let actor_id = match auth_ctx.gateway_user_id.clone() {
        Some(id) => id,
        None => {
            return Err(error(
                StatusCode::UNAUTHORIZED,
                "API key names no end user and no resource group",
            )
            .into());
        }
    };
    let name = auth_ctx.gateway_username.unwrap_or_default();
    Ok((tenant_id, actor_id, name))
}

/// Get the resource group IDs a user belongs to.
///
/// Unions **direct** membership (`resource_group_memberships`)
/// with **EndUserGroup-mediated** access (`resource_group_end_user_groups`
/// → `end_user_group_members`). Without the second edge a user whose only
/// access is via an end-user group sees none of the group's resources in
/// the portal. The same two edges as `usage::user_groups_ordered`.
/// A database error is returned, never "member of no group".
pub async fn get_user_group_ids(
    db: &sqlx::PgPool,
    user_id: &str,
    tenant_id: &str,
) -> Result<Vec<String>, sqlx::Error> {
    let rows: Vec<(String,)> = sqlx::query_as(
        r#"SELECT rg.id
           FROM resource_groups rg
           WHERE rg.tenant_id = $2
             AND rg.id IN (
                 SELECT group_id
                 FROM resource_group_memberships
                 WHERE user_id = $1::int
                   AND tenant_id = $2
                 UNION
                 SELECT rgeug.resource_group_id
                 FROM resource_group_end_user_groups rgeug
                 JOIN end_user_group_members eugm
                   ON eugm.end_user_group_id = rgeug.end_user_group_id
                 WHERE eugm.end_user_id = $1::int
             )"#,
    )
    .bind(user_id)
    .bind(tenant_id)
    .fetch_all(db)
    .await?;

    Ok(rows.into_iter().map(|(gid,)| gid).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use axum::routing::get;
    use rustls::pki_types::CertificateDer;
    use tower::ServiceExt;

    use crate::mtls::{CertRefusal, ConnectionState, HandshakeLimits, ProxyPin};

    /// What a handler's `Caller` saw, as one line.
    async fn seen(caller: Caller) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}",
            caller.ip().unwrap_or_else(|| "none".into()),
            caller.listener().as_str(),
            caller.method(),
            caller.path(),
            caller.certificate().map_or("none", |c| c.source().as_str()),
            caller.proxy_hop().map_or("none".to_string(), |h| format!(
                "{}@{}",
                h.peer.pin, h.tcp_peer
            )),
        )
    }

    fn app() -> Router {
        let state: SharedState = Arc::new(crate::services::cache::invalidation_rig::bare_state());
        Router::new()
            .nest("/v1", Router::new().route("/who", get(seen)))
            .with_state(state)
    }

    async fn answer(router: Router) -> (StatusCode, String) {
        let response = router
            .oneshot(Request::get("/v1/who").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1 << 16)
            .await
            .unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    fn peer() -> SocketAddr {
        "198.51.100.7:40000".parse().unwrap()
    }

    /// A leaf of the X.509-SVID profile (self-signed: the handshake judged
    /// the chain; the profile is all a connection's facts need).
    fn svid() -> CertificateDer<'static> {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.subject_alt_names = vec![rcgen::SanType::URI(
            "spiffe://example.org/w".try_into().unwrap(),
        )];
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        params.not_before = time::OffsetDateTime::now_utc();
        params.not_after = params.not_before + time::Duration::minutes(30);
        let key = rcgen::KeyPair::generate().unwrap();
        params.self_signed(&key).unwrap().der().clone()
    }

    #[tokio::test]
    async fn a_request_without_connection_facts_is_a_plain_one() {
        let router = app().layer(Extension(ConnectInfo(peer())));
        assert_eq!(
            answer(router).await,
            (
                StatusCode::OK,
                "198.51.100.7|plain|GET|/v1/who|none|none".into()
            )
        );
    }

    #[tokio::test]
    async fn the_connection_service_hands_each_request_its_connection() {
        let plain = connection_service(app(), peer(), Listener::Plain, None, None);
        assert_eq!(
            answer(plain).await,
            (
                StatusCode::OK,
                "198.51.100.7|plain|GET|/v1/who|none|none".into()
            )
        );

        let verified = Arc::new(VerifiedPeer::from_handshake(
            &[svid()],
            &HandshakeLimits::DEFAULT,
            Arc::new(ConnectionState::new()),
        ));
        assert!(matches!(*verified, VerifiedPeer::Presented(_)));
        let mtls = connection_service(app(), peer(), Listener::Mtls, Some(verified), None);
        assert_eq!(
            answer(mtls).await,
            (
                StatusCode::OK,
                "198.51.100.7|mtls|GET|/v1/who|direct|none".into()
            )
        );

        let pinned = Arc::new(ProxyPeer {
            pin: ProxyPin::Dns("envoy.internal".into()),
            leaf_x5t_s256: "x".repeat(43),
        });
        let proxy = connection_service(app(), peer(), Listener::Proxy, None, Some(pinned));
        assert_eq!(
            answer(proxy).await,
            (
                StatusCode::OK,
                "198.51.100.7|proxy|GET|/v1/who|none|dns:envoy.internal@198.51.100.7".into()
            )
        );
    }

    #[tokio::test]
    async fn a_connection_whose_certificate_was_refused_refuses_every_request() {
        let refused = Arc::new(VerifiedPeer::Refused(CertRefusal::San));
        let router = connection_service(app(), peer(), Listener::Mtls, Some(refused), None);
        let (status, body) = answer(router).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(
            body.contains("invalid_client_certificate: certificate_san"),
            "{body}"
        );
    }
}
