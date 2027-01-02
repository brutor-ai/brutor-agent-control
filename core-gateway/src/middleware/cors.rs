// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Cross-origin policy.
//!
//! The router used to carry `CorsLayer::permissive()`: any web page could
//! read any response a browser could fetch from the proxy, including the
//! then unauthenticated `/health` (component state), `/v1/version` and the
//! API docs, from a browser that can reach a private deployment.
//!
//! The origins the operator lists in `BRUTOR_CORS_ORIGINS` (required, no
//! default, never a wildcard; the control plane reads the same variable) are
//! the installation's own pages: the Portal, the Admin Console. Every other
//! origin is a stranger.
//!
//! * **A listed origin** is answered for itself on every route
//!   (`Access-Control-Allow-Origin` its own origin, never `*`) **with
//!   credentials** (`Access-Control-Allow-Credentials: true`): the Portal's
//!   session is an HttpOnly cookie, and its chat calls the protocol routes
//!   with it. The response's own header names are exposed (a credentialed
//!   response cannot expose `*`).
//! * **A stranger** may read the **protocol routes** ([`OPEN_PREFIXES`]: the
//!   LLM, MCP, A2A and OAuth surfaces and `/.well-known`), never with
//!   credentials (`Access-Control-Allow-Origin: *`, which a browser never
//!   combines with a cookie). Browser-based clients (MCP Inspector, web apps
//!   holding their own API key, OAuth discovery) call them from origins the
//!   operator cannot list; they authenticate with a header the page must
//!   already hold, so an open origin grants nothing the page did not have.
//!   Every other route (the Portal API, health, version, docs, runs, audit,
//!   assurance, evidence, ingest, public theme, assets) answers a stranger
//!   with no CORS header at all, and its preflight with 403. A new route is
//!   in this class unless it is added to the open list on purpose.
//! * **`Vary: Origin`** on every response, and `Vary` on the preflight
//!   request headers on every preflight: the answer to one origin is not the
//!   answer to another, and a shared cache must not hand one to the other.
//!
//! Whether a response carries credentials is decided in one place,
//! [`credentials_allowed`].

use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::body::Body;
use axum::http::header::{self, HeaderMap, HeaderName, HeaderValue};
use axum::http::{Method, Request, Response, StatusCode};
use tower::{Layer, Service};

/// Path prefixes any origin may read (without credentials).
pub const OPEN_PREFIXES: &[&str] = &[
    "/v1/proxy/",
    "/v1/messages",
    "/v1beta/",
    "/a2a/",
    "/.well-known/",
];

/// How long a browser may keep a preflight's answer, in seconds.
pub const PREFLIGHT_MAX_AGE_SECS: u32 = 600;

/// Whether `path` is a protocol route any origin may read.
pub fn is_open_path(path: &str) -> bool {
    OPEN_PREFIXES.iter().any(|p| path.starts_with(p))
}

/// Whether a response to a request from an origin that is `listed` in
/// `BRUTOR_CORS_ORIGINS` carries `Access-Control-Allow-Credentials`, on
/// `path`. The owner's rule: a listed origin, on every route, the protocol
/// routes included; never an origin that is not listed.
pub fn credentials_allowed(listed: bool, _path: &str) -> bool {
    listed
}

/// Why `value` is not an origin a browser sends (`scheme://host[:port]`,
/// `http` or `https`, no path, not even `/`, no query, fragment, user or
/// wildcard); `None` when it is one. Never quotes the value.
pub fn origin_mismatch(value: &str) -> Option<&'static str> {
    if value.contains('*') {
        return Some("a wildcard is not an origin: list each origin");
    }
    let rest = if let Some(r) = value.strip_prefix("https://") {
        r
    } else if let Some(r) = value.strip_prefix("http://") {
        r
    } else {
        return Some("the scheme must be http:// or https://");
    };
    if rest.contains(['/', '?', '#']) {
        return Some("an origin has no path (not even a trailing /), query or fragment");
    }
    if rest.contains('@') {
        return Some("an origin has no user");
    }
    let (host, port) = if let Some(v6) = rest.strip_prefix('[') {
        let Some((addr, after)) = v6.split_once(']') else {
            return Some("an IPv6 host is written [address]");
        };
        if addr.parse::<std::net::Ipv6Addr>().is_err() {
            return Some("an IPv6 host is written [address]");
        }
        match after {
            "" => (addr, None),
            p if p.starts_with(':') => (addr, Some(&p[1..])),
            _ => return Some("not an origin"),
        }
    } else {
        match rest.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (rest, None),
        }
    };
    if host.is_empty() {
        return Some("name one host");
    }
    if !rest.starts_with('[')
        && !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return Some("the host has characters a host name does not");
    }
    if let Some(port) = port
        && !matches!(port.parse::<u32>(), Ok(1..=65535) if !port.starts_with('+'))
    {
        return Some("the port must be 1 to 65535");
    }
    if value.bytes().any(|b| b.is_ascii_uppercase()) {
        return Some("write the origin in lower case, as a browser sends it");
    }
    None
}

/// Parse `BRUTOR_CORS_ORIGINS` (comma-separated). `Err` names the first
/// entry (by position, never by value) that is not an origin, or says the
/// list is empty.
pub fn parse_origins(raw: &str) -> Result<Vec<String>, String> {
    let entries: Vec<&str> = raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if entries.is_empty() {
        return Err("list at least one origin".to_string());
    }
    let mut out: Vec<String> = Vec::with_capacity(entries.len());
    for (i, entry) in entries.iter().enumerate() {
        if let Some(why) = origin_mismatch(entry) {
            return Err(format!("entry {}: {why}", i + 1));
        }
        if !out.iter().any(|o| o == entry) {
            out.push((*entry).to_string());
        }
    }
    Ok(out)
}

/// The layer for the main router (see the module documentation).
pub fn layer(origins: &[String]) -> CorsPolicyLayer {
    CorsPolicyLayer {
        origins: Arc::from(origins.to_vec()),
    }
}

/// The cross-origin policy of [`layer`].
#[derive(Clone, Debug)]
pub struct CorsPolicyLayer {
    origins: Arc<[String]>,
}

impl<S> Layer<S> for CorsPolicyLayer {
    type Service = CorsPolicy<S>;

    fn layer(&self, inner: S) -> Self::Service {
        CorsPolicy {
            inner,
            origins: self.origins.clone(),
        }
    }
}

/// The service of [`CorsPolicyLayer`].
#[derive(Clone, Debug)]
pub struct CorsPolicy<S> {
    inner: S,
    origins: Arc<[String]>,
}

/// What a request's origin is allowed on its path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Grant {
    /// No CORS header: not a cross-origin read anyone is allowed.
    None,
    /// `Access-Control-Allow-Origin: *`, no credentials.
    Open,
    /// The request's own origin, with credentials.
    Credentialed,
    /// The request's own origin, without credentials.
    Origin,
}

impl<S> CorsPolicy<S> {
    fn grant(&self, origin: Option<&HeaderValue>, path: &str) -> Grant {
        let Some(origin) = origin.and_then(|o| o.to_str().ok()) else {
            return Grant::None;
        };
        let listed = crate::services::address::origins(&self.origins)
            .iter()
            .any(|allowed| allowed == origin);
        if listed {
            if credentials_allowed(true, path) {
                Grant::Credentialed
            } else {
                Grant::Origin
            }
        } else if is_open_path(path) {
            if credentials_allowed(false, path) {
                // Never: an origin that is not listed has no session to use.
                Grant::Origin
            } else {
                Grant::Open
            }
        } else {
            Grant::None
        }
    }
}

const VARY_ORIGIN: HeaderValue = HeaderValue::from_static("origin");
const VARY_PREFLIGHT: HeaderValue = HeaderValue::from_static(
    "origin, access-control-request-method, access-control-request-headers",
);

fn allow_origin(headers: &mut HeaderMap, grant: Grant, origin: Option<&HeaderValue>) {
    match (grant, origin) {
        (Grant::Open, _) => {
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_ORIGIN,
                HeaderValue::from_static("*"),
            );
        }
        (Grant::Credentialed, Some(o)) => {
            headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, o.clone());
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
                HeaderValue::from_static("true"),
            );
        }
        (Grant::Origin, Some(o)) => {
            headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, o.clone());
        }
        _ => {}
    }
}

/// The names of the response's headers a page may read: all of them but
/// the cookies (a browser never shows those to a script) and the CORS
/// headers themselves.
fn exposed_names(headers: &HeaderMap) -> Option<HeaderValue> {
    let mut names: Vec<&str> = Vec::new();
    for name in headers.keys() {
        let n = name.as_str();
        if n == "set-cookie" || n.starts_with("access-control-") || n == "vary" {
            continue;
        }
        if !names.contains(&n) {
            names.push(n);
        }
    }
    if names.is_empty() {
        return None;
    }
    HeaderValue::from_str(&names.join(", ")).ok()
}

fn preflight(grant: Grant, origin: Option<&HeaderValue>, request: &HeaderMap) -> Response<Body> {
    let status = if grant == Grant::None {
        StatusCode::FORBIDDEN
    } else {
        StatusCode::NO_CONTENT
    };
    let mut response = Response::new(Body::empty());
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(header::VARY, VARY_PREFLIGHT);
    if grant == Grant::None {
        return response;
    }
    allow_origin(headers, grant, origin);
    if let Some(method) = request.get(header::ACCESS_CONTROL_REQUEST_METHOD)
        && method.to_str().is_ok_and(|m| m.parse::<Method>().is_ok())
    {
        headers.insert(header::ACCESS_CONTROL_ALLOW_METHODS, method.clone());
    }
    if let Some(asked) = request.get(header::ACCESS_CONTROL_REQUEST_HEADERS)
        && asked.to_str().is_ok_and(|list| {
            list.split(',')
                .map(str::trim)
                .filter(|h| !h.is_empty())
                .all(|h| HeaderName::from_bytes(h.as_bytes()).is_ok())
        })
    {
        headers.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, asked.clone());
    }
    headers.insert(
        header::ACCESS_CONTROL_MAX_AGE,
        HeaderValue::from(PREFLIGHT_MAX_AGE_SECS),
    );
    response
}

impl<S> Service<Request<Body>> for CorsPolicy<S>
where
    S: Service<Request<Body>, Response = Response<Body>, Error = Infallible>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
{
    type Response = Response<Body>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Response<Body>, Infallible>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<Body>) -> Self::Future {
        let origin = req.headers().get(header::ORIGIN).cloned();
        let grant = self.grant(origin.as_ref(), req.uri().path());

        if req.method() == Method::OPTIONS
            && origin.is_some()
            && req
                .headers()
                .contains_key(header::ACCESS_CONTROL_REQUEST_METHOD)
        {
            let response = preflight(grant, origin.as_ref(), req.headers());
            return Box::pin(async move { Ok(response) });
        }

        let mut inner = self.inner.clone();
        Box::pin(async move {
            let mut response = inner.call(req).await?;
            let exposed = match grant {
                Grant::None => None,
                Grant::Open => Some(HeaderValue::from_static("*")),
                Grant::Credentialed | Grant::Origin => exposed_names(response.headers()),
            };
            let headers = response.headers_mut();
            // A handler's own CORS headers never stand: the policy is here.
            for name in [
                header::ACCESS_CONTROL_ALLOW_ORIGIN,
                header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
                header::ACCESS_CONTROL_EXPOSE_HEADERS,
            ] {
                headers.remove(name);
            }
            allow_origin(headers, grant, origin.as_ref());
            if let Some(exposed) = exposed {
                headers.insert(header::ACCESS_CONTROL_EXPOSE_HEADERS, exposed);
            }
            let varies_on_origin = headers.get_all(header::VARY).iter().any(|v| {
                v.to_str().is_ok_and(|v| {
                    v.split(',')
                        .any(|p| p.trim().eq_ignore_ascii_case("origin") || p.trim() == "*")
                })
            });
            if !varies_on_origin {
                headers.append(header::VARY, VARY_ORIGIN);
            }
            Ok(response)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::routing::{get, post};
    use tower::ServiceExt;

    const PORTAL: &str = "https://portal.example.com";
    const STRANGER: &str = "https://evil.example.net";

    #[test]
    fn the_origins_are_required_and_each_must_be_an_origin() {
        assert_eq!(
            parse_origins("https://portal.example.com, http://localhost:3002").unwrap(),
            vec!["https://portal.example.com", "http://localhost:3002"]
        );
        assert_eq!(
            parse_origins("http://[::1]:3001,https://a.b,https://a.b").unwrap(),
            vec!["http://[::1]:3001", "https://a.b"]
        );
        for empty in ["", " , ", ","] {
            assert!(parse_origins(empty).is_err(), "{empty:?}");
        }
        for bad in [
            "*",
            "https://*.example.com",
            "https://portal.example.com/",
            "https://portal.example.com/app",
            "https://portal.example.com?x=1",
            "https://portal.example.com#f",
            "ftp://portal.example.com",
            "portal.example.com",
            "https://",
            "https://user@portal.example.com",
            "https://portal.example.com:0",
            "https://portal.example.com:65536",
            "https://portal.example.com:",
            "https://portal.example.com:+80",
            "https://Portal.example.com",
            "https://[not-v6]",
            "https://por tal.example.com",
        ] {
            let why = parse_origins(&format!("https://ok.example.com,{bad}")).unwrap_err();
            assert!(why.starts_with("entry 2: "), "{bad}: {why}");
            assert!(!why.contains(bad), "the refusal quoted the value: {why}");
        }
    }

    #[test]
    fn protocol_paths_are_open_and_the_rest_is_not() {
        for p in [
            "/v1/proxy/mcp/srv",
            "/v1/proxy/llm/chat/completions",
            "/v1/proxy/oauth/register",
            "/v1/messages",
            "/v1beta/models/gemini:generateContent",
            "/a2a/agent",
            "/.well-known/oauth-protected-resource",
        ] {
            assert!(is_open_path(p), "{p}");
        }
        for p in [
            "/v1/portal/models",
            "/v1/portal/auth/login",
            "/health",
            "/v1/version",
            "/docs",
            "/api-docs/openapi.json",
            "/v1/runs/x",
            "/v1/evidence/seal",
            "/v1/public/tenants/t/theme",
            "/metrics",
        ] {
            assert!(!is_open_path(p), "{p}");
        }
    }

    #[test]
    fn credentials_go_to_listed_origins_on_every_route_and_never_to_another() {
        for path in ["/v1/portal/auth/session", "/v1/proxy/llm/chat/completions"] {
            assert!(credentials_allowed(true, path), "{path}");
            assert!(!credentials_allowed(false, path), "{path}");
        }
    }

    fn app() -> Router {
        Router::new()
            .route(
                "/v1/portal/auth/session",
                get(|| async { ([("x-request-id", "r1"), ("set-cookie", "a=b")], "ok") }),
            )
            .route(
                "/v1/proxy/llm/chat/completions",
                post(|| async { ([("x-brutor-run-id", "run1")], "ok") }),
            )
            .route("/health", get(|| async { "ok" }))
            .layer(layer(&[PORTAL.to_string()]))
    }

    async fn send(method: Method, path: &str, headers: &[(&str, &str)]) -> Response<Body> {
        let mut req = Request::builder().method(method).uri(path);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        app()
            .oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    fn h<'a>(r: &'a Response<Body>, name: &str) -> Option<&'a str> {
        r.headers().get(name).map(|v| v.to_str().unwrap())
    }

    fn varies_on_origin(r: &Response<Body>) -> bool {
        r.headers()
            .get_all("vary")
            .iter()
            .any(|v| v.to_str().unwrap().contains("origin"))
    }

    #[tokio::test]
    async fn a_listed_origin_gets_its_own_origin_and_credentials_on_a_portal_route() {
        let r = send(
            Method::GET,
            "/v1/portal/auth/session",
            &[("origin", PORTAL)],
        )
        .await;
        assert_eq!(h(&r, "access-control-allow-origin"), Some(PORTAL));
        assert_eq!(h(&r, "access-control-allow-credentials"), Some("true"));
        let exposed = h(&r, "access-control-expose-headers").unwrap();
        assert!(exposed.contains("x-request-id") && !exposed.contains("set-cookie"));
        assert!(!exposed.contains('*'));
        assert!(varies_on_origin(&r));
    }

    #[tokio::test]
    async fn a_listed_origin_gets_credentials_on_a_protocol_route_too() {
        let r = send(
            Method::POST,
            "/v1/proxy/llm/chat/completions",
            &[("origin", PORTAL)],
        )
        .await;
        assert_eq!(h(&r, "access-control-allow-origin"), Some(PORTAL));
        assert_eq!(h(&r, "access-control-allow-credentials"), Some("true"));
        assert!(
            h(&r, "access-control-expose-headers")
                .unwrap()
                .contains("x-brutor-run-id")
        );
        assert!(varies_on_origin(&r));
    }

    #[tokio::test]
    async fn a_stranger_reads_a_protocol_route_without_credentials() {
        let r = send(
            Method::POST,
            "/v1/proxy/llm/chat/completions",
            &[("origin", STRANGER)],
        )
        .await;
        assert_eq!(h(&r, "access-control-allow-origin"), Some("*"));
        assert_eq!(h(&r, "access-control-allow-credentials"), None);
        assert_eq!(h(&r, "access-control-expose-headers"), Some("*"));
        assert!(varies_on_origin(&r));
        let r = send(
            Method::OPTIONS,
            "/v1/proxy/llm/chat/completions",
            &[
                ("origin", STRANGER),
                ("access-control-request-method", "POST"),
                (
                    "access-control-request-headers",
                    "authorization, content-type",
                ),
            ],
        )
        .await;
        assert_eq!(r.status(), StatusCode::NO_CONTENT);
        assert_eq!(h(&r, "access-control-allow-origin"), Some("*"));
        assert_eq!(h(&r, "access-control-allow-credentials"), None);
        assert_eq!(
            h(&r, "access-control-allow-headers"),
            Some("authorization, content-type")
        );
    }

    #[tokio::test]
    async fn a_stranger_gets_nothing_on_a_portal_route_and_its_preflight_is_refused() {
        let r = send(
            Method::GET,
            "/v1/portal/auth/session",
            &[("origin", STRANGER)],
        )
        .await;
        assert_eq!(h(&r, "access-control-allow-origin"), None);
        assert_eq!(h(&r, "access-control-allow-credentials"), None);
        assert!(varies_on_origin(&r));
        let r = send(
            Method::OPTIONS,
            "/v1/portal/auth/session",
            &[
                ("origin", STRANGER),
                ("access-control-request-method", "POST"),
            ],
        )
        .await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        assert_eq!(h(&r, "access-control-allow-origin"), None);
        assert!(
            h(&r, "vary")
                .unwrap()
                .contains("access-control-request-method")
        );
    }

    #[tokio::test]
    async fn a_listed_preflight_allows_the_csrf_header_with_credentials() {
        let r = send(
            Method::OPTIONS,
            "/v1/portal/auth/logout",
            &[
                ("origin", PORTAL),
                ("access-control-request-method", "POST"),
                (
                    "access-control-request-headers",
                    "content-type, x-csrf-token",
                ),
            ],
        )
        .await;
        assert_eq!(r.status(), StatusCode::NO_CONTENT);
        assert_eq!(h(&r, "access-control-allow-origin"), Some(PORTAL));
        assert_eq!(h(&r, "access-control-allow-credentials"), Some("true"));
        assert_eq!(h(&r, "access-control-allow-methods"), Some("POST"));
        assert!(
            h(&r, "access-control-allow-headers")
                .unwrap()
                .contains("x-csrf-token")
        );
        assert_eq!(h(&r, "access-control-max-age"), Some("600"));
        assert_eq!(
            h(&r, "vary"),
            Some("origin, access-control-request-method, access-control-request-headers")
        );
    }

    #[tokio::test]
    async fn a_request_without_origin_gets_no_cors_header_but_varies_on_origin() {
        for path in ["/health", "/v1/proxy/llm/chat/completions"] {
            let method = if path == "/health" {
                Method::GET
            } else {
                Method::POST
            };
            let r = send(method, path, &[]).await;
            assert_eq!(h(&r, "access-control-allow-origin"), None, "{path}");
            assert!(varies_on_origin(&r), "{path}");
        }
    }

    /// A browser client reads `DPoP-Nonce` and `WWW-Authenticate` of an
    /// answer (RFC 9449 §8, RFC 9449 §7.1): an answer to a listed origin
    /// exposes them by name. A wildcard would expose nothing to a
    /// credentialed request (the Fetch standard reads `*` literally there),
    /// and a listed origin's requests carry the Portal's session cookie.
    #[tokio::test]
    async fn the_dpop_answer_headers_are_exposed_to_a_listed_origin() {
        let app = Router::new()
            .route(
                "/v1/chat/completions",
                post(|| async {
                    (
                        StatusCode::UNAUTHORIZED,
                        [
                            ("dpop-nonce", "n1.x.y"),
                            ("www-authenticate", "DPoP error=\"use_dpop_nonce\""),
                            ("retry-after", "1"),
                            ("x-correlation-id", "c-1"),
                        ],
                    )
                }),
            )
            .layer(layer(&[PORTAL.to_string()]));
        let r = app
            .oneshot(
                Request::post("/v1/chat/completions")
                    .header("origin", PORTAL)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let exposed: Vec<String> = h(&r, "access-control-expose-headers")
            .unwrap()
            .split(',')
            .map(|n| n.trim().to_ascii_lowercase())
            .collect();
        for name in [
            "dpop-nonce",
            "www-authenticate",
            "retry-after",
            "x-correlation-id",
        ] {
            assert!(exposed.iter().any(|n| n == name), "{name} in {exposed:?}");
        }
        assert!(!exposed.iter().any(|n| n == "*"), "{exposed:?}");
        assert_eq!(h(&r, "access-control-allow-credentials"), Some("true"));
        assert_eq!(h(&r, "dpop-nonce"), Some("n1.x.y"));
    }
}
