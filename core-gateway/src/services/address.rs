// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # The address a request came to, where addresses belong to tenants
//!
//! An installation has one address for everybody (`BRUTOR_GATEWAY_PUBLIC_URL`):
//! nothing here is set, and every function below answers with what it was
//! given. An extension whose tenants have an address each installs
//! [`TenantAddresses`] (`AppState::addresses`). It then stands in front of the
//! application ([`in_front_of`]), says whose the address of a request is
//! before anything looks at a credential, and puts it here for that request
//! ([`RequestAddress`]). From then on the address has the last word: a
//! credential, a header or a path that means another tenant is refused.
//!
//! **Who asks.**
//!
//! * The tenant layer, for the tenant of the request ([`tenant`]).
//! * Whoever has verified a credential: [`admits`]. One that does not belong
//!   to the address is answered as one that nobody has, in the same words.
//!   `auth::authenticate_request` and `authenticate_mcp_request` ask for
//!   every credential they take; a route with a credential of its own (a
//!   link, a code) asks itself.
//! * The mTLS listener, before it asks for a certificate
//!   ([`TenantAddresses::connection`]): the tenant whose authorities the
//!   handshake is verified against.
//! * Whoever serves an object to somebody without a credential (an icon):
//!   [`tenant`], as a condition of the lookup.
//! * The origin checks, for the pages that may call this address: [`origins`].
//! * Whoever writes an address down (an issuer, a link, a card), for the
//!   tenant's own: [`gateway_url`], with [`tenant_in_url`] where a path has
//!   the tenant. It never comes from the request: `configured` is the
//!   installation's one address, which it is where tenants have none.
//! * Whoever compares an address somebody else sent (a token's issuer, a
//!   resource, a proof): [`own_in`], [`received`].
//!
//! All of it is of the request being served (a task local). Work that is
//! spawned and calls this gateway again carries [`own_call`] with the headers
//! it was given.

use std::borrow::Cow;
use std::sync::Arc;

use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use axum::extract::Request;
use axum::http::HeaderMap;
use axum::response::Response;
use tower::ServiceExt;

use crate::mtls::by_tenant::{OwnConnection, TurnedAway};
use crate::services::open_work::{HeldBody, Hold};
use crate::services::{SharedState, outbound_policy, tenant_limits};

/// In the path of a published address: the tenant whose address it is.
pub const SELF: &str = "self";

/// What a tenant's addresses are, from the table of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Published {
    pub tenant_id: String,
    /// The gateway's, as it is written down.
    pub gateway: String,
    /// The mutual TLS listener's.
    pub mtls: String,
    /// Every address a token of the tenant may name: of the gateway and the
    /// mutual TLS listener, the one written down and the ones kept.
    pub live: Vec<String>,
    /// The hosts of the gateway's among them: what an AWS caller signs.
    pub gateway_hosts: Vec<String>,
    /// The applications of a Microsoft Entra directory whose tokens are for
    /// this tenant and for no other (`services::workload_audience::folded`).
    pub applications: Vec<String>,
    /// The pages that may use the tenant's addresses with a session.
    pub origins: Vec<String>,
}

/// Whose credentials an address takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Callers {
    /// Its tenant's, and nobody else's.
    Tenants,
    /// The platform service key's: an address of the installation's own
    /// services.
    Platform,
    /// This process, for a request it has admitted already.
    OwnCall,
    /// Nobody's: a probe.
    Nobody,
    /// An administrator's of the installation itself, who belongs to no
    /// tenant and was let through for the tenant the request names.
    Installation,
}

/// The address of one request.
#[derive(Clone)]
pub struct RequestAddress {
    /// The tenant whose address it is.
    pub tenant_id: Option<String>,
    pub callers: Callers,
    /// The addresses of the tenant the request is for: the address's, or the
    /// one our own service names. `None`: it has none.
    pub published: Option<Arc<Published>>,
    /// The gateway's address under the name this request came by, from the
    /// table: what a client that knows the tenant by that name compares with.
    pub asked: Option<String>,
    /// The Portal's address under the same name.
    pub portal: Option<String>,
    /// The address the request was sent to, from the table.
    pub received: Option<String>,
    /// The answer of an address that is nobody's.
    pub nobodys: fn(&HeaderMap) -> Response,
    /// The request may be served until this is stopped: then its answer is
    /// cut, or, when it has not begun, replaced by the reason. `None`: as
    /// long as it takes.
    pub until: Option<Arc<Hold>>,
}

impl RequestAddress {
    /// The tenant the request is for: the address's, or the one our own
    /// service names.
    fn tenant(&self) -> Option<&str> {
        let named = self.published.as_ref().map(|own| own.tenant_id.as_str());
        self.tenant_id.as_deref().or(named)
    }
}

/// The tenants' addresses.
#[async_trait]
pub trait TenantAddresses: Send + Sync {
    /// Whose the address of `request` is, or the answer to it. What the
    /// request says of a tenant besides has to agree; the request returned
    /// names it in `X-Tenant-ID` and in the path.
    async fn admit(
        &self,
        state: &SharedState,
        request: Request,
    ) -> Result<(Request, RequestAddress), Response>;

    /// Whose a connection of the mTLS listener is, by the `server_name` its
    /// handshake asks for; asked before a certificate is
    /// (`mtls::by_tenant`).
    async fn connection(
        &self,
        state: &SharedState,
        server_name: Option<&str>,
    ) -> Result<OwnConnection, TurnedAway>;

    /// A host as the tenants' mTLS addresses are, to see whether the server's
    /// certificate is good for them.
    fn any_mtls_host(&self) -> Option<String>;

    /// The addresses have changed: the control plane said so.
    fn forget(&self);
}

tokio::task_local! {
    static CURRENT: Arc<RequestAddress>;
}

/// Serve `request` as one that came to `address`.
pub async fn at<F: Future>(address: RequestAddress, request: F) -> F::Output {
    CURRENT.scope(Arc::new(address), request).await
}

/// `app` behind the tenants' addresses, before every layer of it.
pub fn in_front_of(app: Router, addresses: Arc<dyn TenantAddresses>, state: SharedState) -> Router {
    Router::new().fallback(move |request: Request| async move {
        match addresses.admit(&state, request).await {
            Ok((request, address)) => {
                let (until, path) = (address.until.clone(), request.uri().path().to_string());
                // Where the tenant's settings may lead, for all of the request.
                let policy = match address.tenant() {
                    Some(tenant_id) => tenant_limits::policy_of(&state, tenant_id).await,
                    None => None,
                };
                let served = async {
                    let served = outbound_policy::under(policy.clone(), app.oneshot(request));
                    match at(address, served).await {
                        Ok(response) => outbound_policy::body_under(policy, response),
                        Err(never) => match never {},
                    }
                };
                match until {
                    None => served.await,
                    Some(hold) => served_until(&hold, path, served).await,
                }
            }
            Err(answer) => answer,
        }
    })
}

/// What `served` answers, for as long as `hold` is not stopped.
async fn served_until(
    hold: &Hold,
    path: String,
    served: impl Future<Output = Response>,
) -> Response {
    let response = tokio::select! {
        biased;
        why = hold.stopped() => return why.answer(&path, serde_json::Value::Null),
        response = served => response,
    };
    let (parts, body) = response.into_parts();
    // An answer that is whole is sent; only what is still being made is held.
    if http_body::Body::size_hint(&body).exact().is_some() {
        return Response::from_parts(parts, body);
    }
    let events_of = crate::services::proxy_headers::is_event_stream(&parts.headers).then_some(path);
    let body = HeldBody::cut_at_once(body, hold.again(), events_of);
    Response::from_parts(parts, Body::from_stream(body))
}

/// The address of this request; `None` where addresses are nobody's.
pub fn current() -> Option<Arc<RequestAddress>> {
    CURRENT.try_with(Arc::clone).ok()
}

/// The tenant whose address this request came to.
pub fn tenant() -> Option<String> {
    CURRENT.try_with(|at| at.tenant_id.clone()).ok().flatten()
}

/// Whether a verified credential belongs to the address of this request.
/// `platform`: the platform service key. `tenant_id`: the credential's own.
pub fn admits(platform: bool, tenant_id: Option<&str>) -> bool {
    CURRENT
        .try_with(|at| match at.callers {
            Callers::Nobody => false,
            Callers::Installation => !platform && tenant_id.is_none(),
            Callers::Platform => platform,
            Callers::Tenants => {
                !platform && tenant_id.is_some() && tenant_id == at.tenant_id.as_deref()
            }
            Callers::OwnCall => {
                platform || (tenant_id.is_some() && tenant_id == at.tenant_id.as_deref())
            }
        })
        .unwrap_or(true)
}

/// The answer of an address that is nobody's, to a request with these headers.
/// An empty 404 where addresses are nobody's: nobody asks there.
pub fn nobodys(asked: &HeaderMap) -> Response {
    match current() {
        Some(at) => (at.nobodys)(asked),
        None => {
            let mut response = Response::new(Body::empty());
            *response.status_mut() = axum::http::StatusCode::NOT_FOUND;
            response
        }
    }
}

/// Whether a stranger may be at the other end: the address is a tenant's.
pub fn is_public() -> bool {
    CURRENT
        .try_with(|at| at.callers == Callers::Tenants)
        .unwrap_or(false)
}

/// Whether the request is a caller's, and not one of this gateway to itself
/// or of the installation's own services. So is every request where addresses
/// are nobody's.
pub fn is_a_callers() -> bool {
    current().is_none_or(|at| at.callers == Callers::Tenants)
}

/// Whether the request came to the Portal's address and not to the gateway's.
pub fn is_the_portals() -> bool {
    current().is_some_and(|at| at.received.is_some() && at.received == at.portal)
}

/// The addresses of the tenant this request is for, where it has some.
pub fn published() -> Option<Arc<Published>> {
    CURRENT.try_with(|at| at.published.clone()).ok().flatten()
}

/// The gateway's address as the request's tenant is told it: in a token, a
/// link, a list.
pub fn gateway_url(configured: &str) -> Cow<'_, str> {
    published().map_or(Cow::Borrowed(configured), |own| {
        Cow::Owned(own.gateway.clone())
    })
}

/// The gateway's address in a document the client compares with the address
/// it asked at (RFC 8414 section 3.3, RFC 9728 section 3.3, RFC 9207): the
/// tenant's own, by the name the client knows. After a change of name the old
/// address goes on, and so do the clients that were set up with it.
pub fn asked_url(configured: &str) -> Cow<'_, str> {
    let Some(own) = published() else {
        return Cow::Borrowed(configured);
    };
    let asked = CURRENT.try_with(|at| at.asked.clone()).ok().flatten();
    Cow::Owned(asked.unwrap_or_else(|| own.gateway.clone()))
}

/// The one of the tenant's own live addresses that `url` begins with; the
/// one written down when it begins with none, which it then does not match.
pub fn own_in<'a>(url: &str, configured: &'a str) -> Cow<'a, str> {
    let Some(own) = published() else {
        return Cow::Borrowed(configured);
    };
    let found = own.live.iter().find(|live| {
        url.strip_prefix(live.as_str())
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    });
    Cow::Owned(found.unwrap_or(&own.gateway).clone())
}

/// [`own_in`] for the issuer a token names, read without verifying it: the
/// address to verify it for.
pub fn issuer_of<'a>(token: &str, configured: &'a str) -> Cow<'a, str> {
    if published().is_none() {
        return Cow::Borrowed(configured);
    }
    let issuer = crate::services::mcp_access_token::unverified_claim(token, "iss");
    own_in(issuer.as_deref().unwrap_or_default(), configured)
}

/// Whether a token names one of the tenant's own live addresses as its issuer;
/// `true` where addresses are nobody's, and the one is compared as ever.
pub fn issued_here(token: &str) -> bool {
    let issuer = || crate::services::mcp_access_token::unverified_claim(token, "iss");
    published().is_none_or(|own| issuer().is_some_and(|issuer| own.live.contains(&issuer)))
}

/// The mutual TLS listener's address as the request's tenant is told it;
/// `None` where there is no such listener.
pub fn mtls_url(configured: Option<&str>) -> Option<String> {
    let configured = configured?;
    Some(published().map_or_else(|| configured.to_string(), |own| own.mtls.clone()))
}

/// The Portal's address, by the name this request came by: the page a
/// person is sent back to has to be the one they are signed in at.
pub fn portal_url(configured: Option<&str>) -> Option<String> {
    let own = CURRENT.try_with(|at| at.portal.clone()).ok().flatten();
    own.or_else(|| configured.map(str::to_string))
}

/// What a published path has where it names `tenant_id`.
pub fn tenant_in_url(tenant_id: &str) -> &str {
    match published() {
        Some(own) if own.tenant_id == tenant_id => SELF,
        _ => tenant_id,
    }
}

/// The address this request was sent to, for the proof that names it;
/// `None` where addresses are nobody's.
pub fn received() -> Option<String> {
    CURRENT.try_with(|at| at.received.clone()).ok().flatten()
}

/// The origins of the pages that may use this address with a session.
/// `configured`: `BRUTOR_CORS_ORIGINS`, where addresses are nobody's.
pub fn origins(configured: &[String]) -> Cow<'_, [String]> {
    match current() {
        None => Cow::Borrowed(configured),
        Some(at) => Cow::Owned(
            at.published
                .as_ref()
                .map(|own| own.origins.clone())
                .unwrap_or_default(),
        ),
    }
}

/// The header that says of a request this process sends to itself that it was
/// admitted: which address it came to is not in it, the tenant is in
/// `X-Tenant-ID`. `None` where addresses are nobody's. Never passed on:
/// [`TenantAddresses::admit`] takes it away.
pub fn own_call() -> Option<(&'static str, String)> {
    current().map(|_| {
        (
            OWN_CALL,
            crate::services::internal_call::token().to_string(),
        )
    })
}

/// The header of [`own_call`].
pub const OWN_CALL: &str = "x-brutor-own-call";

#[cfg(test)]
mod tests {
    use super::*;

    fn published() -> Arc<Published> {
        Arc::new(Published {
            tenant_id: "ten-a".into(),
            gateway: "https://new.gw.example".into(),
            mtls: "https://new.mtls.example".into(),
            live: vec![
                "https://new.gw.example".into(),
                "https://new.mtls.example".into(),
                "https://old.gw.example".into(),
            ],
            gateway_hosts: vec!["new.gw.example".into(), "old.gw.example".into()],
            applications: Vec::new(),
            origins: vec!["https://new.chat.example".into()],
        })
    }

    fn address(callers: Callers) -> RequestAddress {
        RequestAddress {
            tenant_id: Some("ten-a".into()),
            callers,
            published: Some(published()),
            asked: Some("https://old.gw.example".into()),
            portal: Some("https://old.chat.example".into()),
            received: Some("https://old.mtls.example".into()),
            nobodys: |_| Response::default(),
            until: None,
        }
    }

    const ONE: &str = "https://one.example/";

    #[test]
    fn where_addresses_are_nobodys_everything_is_as_configured() {
        assert_eq!(gateway_url(ONE), ONE);
        assert_eq!(asked_url(ONE), ONE);
        assert_eq!(own_in("https://evil.example", ONE), ONE);
        assert_eq!(issuer_of("a.b.c", ONE), ONE);
        assert!(issued_here("a.b.c"));
        assert_eq!(mtls_url(Some(ONE)).as_deref(), Some(ONE));
        assert_eq!(portal_url(None), None);
        assert_eq!(tenant_in_url("ten-a"), "ten-a");
        let configured = vec!["https://page.example".to_string()];
        assert_eq!(origins(&configured), configured);
        assert!(admits(true, None) && admits(false, None) && admits(false, Some("ten-b")));
        assert!(!is_public() && tenant().is_none() && received().is_none() && own_call().is_none());
    }

    #[tokio::test]
    async fn at_a_tenants_address_its_own_is_written_down() {
        at(address(Callers::Tenants), async {
            assert_eq!(gateway_url(ONE), "https://new.gw.example");
            assert_eq!(asked_url(ONE), "https://old.gw.example");
            assert_eq!(tenant_in_url("ten-a"), "self");
            assert_eq!(mtls_url(None), None);
            assert_eq!(
                portal_url(None).as_deref(),
                Some("https://old.chat.example")
            );
            for (url, own) in [
                ("https://old.gw.example/v1/x", "https://old.gw.example"),
                ("https://old.gw.example", "https://old.gw.example"),
                ("https://old.gw.example.evil/x", "https://new.gw.example"),
                ("https://other.example", "https://new.gw.example"),
            ] {
                assert_eq!(own_in(url, ONE), own, "{url}");
            }
            assert_eq!(tenant_in_url("ten-b"), "ten-b");
        })
        .await;
    }

    #[tokio::test]
    async fn an_address_takes_its_own_credentials_and_no_other() {
        for (callers, service_key, tenants) in [
            (Callers::Tenants, false, true),
            (Callers::Platform, true, false),
            (Callers::OwnCall, true, true),
            (Callers::Nobody, false, false),
            (Callers::Installation, false, false),
        ] {
            at(address(callers), async {
                assert_eq!(admits(true, Some("ten-a")), service_key, "{callers:?}");
                assert_eq!(admits(false, Some("ten-a")), tenants, "{callers:?}");
                assert!(!admits(false, Some("ten-b")), "{callers:?}");
                // A session of no tenant is an administrator's of the installation.
                assert_eq!(
                    admits(false, None),
                    callers == Callers::Installation,
                    "{callers:?}: nobody's"
                );
            })
            .await;
        }
    }
}
