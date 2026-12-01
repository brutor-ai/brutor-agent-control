// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # What crosses the proxy boundary, in each direction
//!
//! The one place that decides which of a caller's request headers reach an
//! upstream, and which of an upstream's response headers reach the caller,
//! on the three proxied surfaces ([`Surface`]): the MCP proxy, the HTTP-API
//! traffic on the same route (a body that is not JSON-RPC, on any sub-path)
//! and A2A outbound.
//!
//! ## Requests: an allow-list
//!
//! [`caller_headers_for_upstream`] copies a caller's header only when its
//! name is on the surface's list. Everything else stays in the gateway,
//! whatever its name or case and however often it is repeated: the caller's
//! `Cookie` (the Portal session), its `Authorization` and `X-API-Key`, the
//! CSRF header, `X-Forwarded-*`, `Forwarded`, `X-Real-IP` and the forwarded
//! client certificate, Brutor's own credential, tenant, approval, run and
//! delegation headers, `Origin`, `Referer` and the browser's `Sec-*`
//! metadata, `baggage`, and any header a future client invents. A deny-list
//! fails open on the first name nobody thought of; this list fails closed.
//!
//! None of the lists names a credential. An upstream's `Authorization` is
//! set after the copy, by the surface, from the credential configured for
//! that upstream (a per-user OAuth token, a service token, a static token)
//! or not at all.
//!
//! A single-valued header that arrives more than once is sent once, with
//! the first value: the one the gateway read. An upstream never receives a
//! value the gateway did not see as the request's.
//!
//! ## Responses: an allow-list, a content type the surface serves, and
//! ## headers that keep the answer inert
//!
//! [`relay_response_headers`] copies an upstream's response header only
//! when its name is on the list. An upstream therefore never sets a cookie
//! (`Set-Cookie`, `Set-Cookie2`) or any other state of the gateway's origin
//! (`Clear-Site-Data`, `Alt-Svc`, `Strict-Transport-Security`, reporting
//! endpoints, preload links, redirects, a `WWW-Authenticate` that names its
//! own authorization server), and never forges a header the gateway sets.
//! The content type is one the surface serves (JSON or an event stream) or
//! the answer is served as `text/plain`. Every relayed answer carries
//! `X-Content-Type-Options: nosniff` and `Content-Security-Policy: sandbox`.

use axum::http::{HeaderMap, HeaderName, HeaderValue};

/// A proxied surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Surface {
    /// One JSON-RPC message on `/v1/proxy/mcp/{id}`.
    Mcp,
    /// Anything else on that route: a body that is not JSON-RPC (or none),
    /// on any sub-path, forwarded as plain HTTP. The MCP transport's own
    /// `GET` (the listener stream) and `DELETE` (the session's end) are this.
    HttpApi,
    /// `POST /v1/proxy/a2a/outbound`, to the delegate agent.
    A2a,
}

/// How a header may be repeated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Arity {
    /// One value: the first one the caller sent is forwarded, alone.
    Single,
    /// A list (RFC 9110 §5.3): every value is forwarded, in order.
    List,
}

use Arity::{List, Single};

/// The MCP transport's request headers (Streamable HTTP) and the W3C trace
/// context. `Accept` is replaced by the surface's own value afterwards; the
/// SEP-2243 routing headers (`Mcp-Method`, `Mcp-Name`) are derived from the
/// verified body, never copied.
const MCP_REQUEST: &[(&str, Arity)] = &[
    ("accept", List),
    ("content-type", Single),
    ("mcp-protocol-version", Single),
    ("mcp-session-id", Single),
    ("last-event-id", Single),
    ("traceparent", Single),
    ("tracestate", List),
];

/// The MCP transport's headers plus the end-to-end HTTP request semantics an
/// API needs: conditional and range requests, content negotiation by
/// language, preferences and idempotency keys.
const HTTP_API_REQUEST: &[(&str, Arity)] = &[
    ("accept", List),
    ("content-type", Single),
    ("mcp-protocol-version", Single),
    ("mcp-session-id", Single),
    ("last-event-id", Single),
    ("traceparent", Single),
    ("tracestate", List),
    ("accept-language", List),
    ("cache-control", List),
    ("if-match", List),
    ("if-none-match", List),
    ("if-modified-since", Single),
    ("if-unmodified-since", Single),
    ("if-range", Single),
    ("range", Single),
    ("prefer", List),
    ("idempotency-key", Single),
];

/// A2A outbound builds its own request (content type, correlation id, A2A
/// version and extensions, the signed delegation chain); of the caller's
/// headers the delegate receives the W3C trace context and the language.
const A2A_REQUEST: &[(&str, Arity)] = &[
    ("traceparent", Single),
    ("tracestate", List),
    ("accept-language", List),
];

fn request_list(surface: Surface) -> &'static [(&'static str, Arity)] {
    match surface {
        Surface::Mcp => MCP_REQUEST,
        Surface::HttpApi => HTTP_API_REQUEST,
        Surface::A2a => A2A_REQUEST,
    }
}

/// The caller's headers that `surface` forwards to an upstream: those on its
/// allow-list, each single-valued one once (the first value). Header names
/// compare case-insensitively (an `http::HeaderName` is lower case).
pub fn caller_headers_for_upstream(surface: Surface, inbound: &HeaderMap) -> HeaderMap {
    let mut out = HeaderMap::new();
    for (name, arity) in request_list(surface) {
        let name = HeaderName::from_static(name);
        let mut values = inbound.get_all(&name).iter();
        match arity {
            Single => {
                if let Some(v) = values.next() {
                    out.insert(name, v.clone());
                }
            }
            List => {
                for v in values {
                    out.append(name.clone(), v.clone());
                }
            }
        }
    }
    out
}

/// The upstream response headers relayed to the caller, besides the content
/// type (decided by [`relayed_content_type`]): the MCP session and protocol
/// version, caching and validators, when to retry, and rate-limit state.
const RESPONSE: &[&str] = &[
    "mcp-session-id",
    "mcp-protocol-version",
    "cache-control",
    "expires",
    "etag",
    "last-modified",
    "retry-after",
    "content-language",
    "ratelimit",
    "ratelimit-policy",
    "x-ratelimit-limit",
    "x-ratelimit-remaining",
    "x-ratelimit-reset",
];

/// For the HTTP-API surface, also the range answer's headers.
const HTTP_API_RESPONSE: &[&str] = &["accept-ranges", "content-range"];

/// What an answer in a content type the surface does not serve is served as.
pub const INERT_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// The CSP of every relayed answer: no script, no plugin, no form, no
/// same-origin access, whatever the body is.
pub const RELAYED_CSP: &str = "sandbox; default-src 'none'; frame-ancestors 'none'";

/// The media type of a `Content-Type` value: its `type/subtype`, lower case,
/// without parameters. `None` when there is none or it is not text.
pub fn media_type(value: &HeaderValue) -> Option<String> {
    let v = value.to_str().ok()?;
    let essence = v.split(';').next()?.trim().to_ascii_lowercase();
    let (ty, sub) = essence.split_once('/')?;
    if ty.is_empty() || sub.is_empty() || sub.contains('/') {
        return None;
    }
    Some(essence)
}

/// Whether the media type is one the proxied surfaces serve: JSON (with a
/// `+json` structured suffix, such as `application/problem+json`) or an
/// event stream.
fn served(media_type: &str) -> bool {
    match media_type.split_once('/') {
        Some(("application", "json")) | Some(("text", "event-stream")) => true,
        Some(("application", sub)) => sub.ends_with("+json"),
        _ => false,
    }
}

/// Whether an upstream answer is an event stream: its media type, not a
/// substring of its `Content-Type` value.
pub fn is_event_stream(upstream: &HeaderMap) -> bool {
    upstream
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(media_type)
        .is_some_and(|m| m == "text/event-stream")
}

/// The `Content-Type` an upstream answer is relayed with: the upstream's,
/// when it is one the surface serves; [`INERT_CONTENT_TYPE`] otherwise (a
/// type the surface does not serve, none, or one that cannot be read).
pub fn relayed_content_type(upstream: &HeaderMap) -> HeaderValue {
    match upstream.get(axum::http::header::CONTENT_TYPE) {
        Some(v) if media_type(v).is_some_and(|m| served(&m)) => v.clone(),
        _ => HeaderValue::from_static(INERT_CONTENT_TYPE),
    }
}

/// The headers an upstream answer is relayed to the caller with: the
/// allowed upstream headers, the content type the surface serves, and
/// `X-Content-Type-Options: nosniff` and [`RELAYED_CSP`]. The surface adds
/// its own headers (correlation id, run policy) afterwards.
pub fn relay_response_headers(surface: Surface, upstream: &HeaderMap) -> HeaderMap {
    let mut out = HeaderMap::new();
    let extra: &[&str] = match surface {
        Surface::HttpApi => HTTP_API_RESPONSE,
        Surface::Mcp | Surface::A2a => &[],
    };
    for name in RESPONSE.iter().chain(extra) {
        let name = HeaderName::from_static(name);
        for v in upstream.get_all(&name) {
            out.append(name.clone(), v.clone());
        }
    }
    out.insert(
        axum::http::header::CONTENT_TYPE,
        relayed_content_type(upstream),
    );
    out.insert(
        axum::http::header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    out.insert(
        axum::http::header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(RELAYED_CSP),
    );
    out
}

#[cfg(test)]
#[path = "proxy_headers_tests.rs"]
mod tests;
