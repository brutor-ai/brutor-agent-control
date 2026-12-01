// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The RFC 6750 §3 challenge of every 401 the application answers.
//!
//! A 401 used to carry one fixed challenge (`Bearer realm="brutor",
//! error="invalid_token"`, or none at all on the routes that built their own
//! answer), whatever was refused, with the refusal's sentence only in the
//! body. This layer gives each 401 its own challenge, once, wherever in the
//! application it was answered:
//!
//! * the request carried no credential: `Bearer realm="…"` and no error
//!   (RFC 6750: a resource server SHOULD NOT include error information when
//!   the request lacks any authentication information);
//! * it carried one: `Bearer realm="…", error="invalid_token",
//!   error_description="…"`, the description being the body's sentence
//!   (`error.message`, `error_description`, `message`, or a string `error`),
//!   reduced to the characters RFC 6750 allows in it
//!   (`error_envelope::bearer_description`).
//!
//! A route's own realm is kept (the MCP proxy's `brutor-mcp`); a challenge of
//! another scheme (`Basic`) is left as it is. The body is unchanged.

use axum::body::Body;
use axum::extract::Request;
use axum::http::{HeaderMap, StatusCode, header::WWW_AUTHENTICATE};
use axum::middleware::Next;
use axum::response::Response;

use crate::services::error_envelope::{BEARER_REALM, bearer_challenge};

/// The largest 401 body read for its sentence. A 401 is a short refusal;
/// past this the challenge says only that the credential was refused.
const MAX_BODY: usize = 64 * 1024;

/// The headers a credential of the gateway arrives in.
const CREDENTIAL_HEADERS: &[&str] = &[
    "authorization",
    "x-api-key",
    "x-gateway-authorization",
    "x-goog-api-key",
    "api-key",
];

/// Whether the request carries a credential: a credential header, or a
/// credential in the query (`key`, `api_key`, `access_token`).
pub fn carries_credential(headers: &HeaderMap, query: Option<&str>) -> bool {
    CREDENTIAL_HEADERS
        .iter()
        .any(|h| headers.get(*h).is_some_and(|v| !v.is_empty()))
        || query.is_some_and(|q| {
            q.split('&').any(|pair| {
                let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
                matches!(name, "key" | "api_key" | "access_token") && !value.is_empty()
            })
        })
}

/// The realm of a Bearer challenge, if it names one.
fn realm_of(challenge: &str) -> Option<&str> {
    let rest = challenge.split_once("realm=\"")?.1;
    rest.split_once('"').map(|(realm, _)| realm)
}

/// The `resource_metadata` (RFC 9728 §5.1) a route's own challenge names:
/// where a client finds the authorization server for the resource.
fn resource_metadata_of(challenge: &str) -> Option<&str> {
    let rest = challenge.split_once("resource_metadata=\"")?.1;
    rest.split_once('"').map(|(url, _)| url)
}

/// `challenge` with the route's `resource_metadata` kept on it.
fn keeping_resource_metadata(
    challenge: axum::http::HeaderValue,
    resource_metadata: Option<&str>,
) -> axum::http::HeaderValue {
    let Some(url) = resource_metadata else {
        return challenge;
    };
    let text = format!(
        "{}, resource_metadata=\"{url}\"",
        challenge.to_str().unwrap_or_default()
    );
    axum::http::HeaderValue::from_str(&text).unwrap_or(challenge)
}

/// The sentence a refusal body states.
pub fn sentence_of(body: &[u8]) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    value
        .pointer("/error/message")
        .or_else(|| value.get("error_description"))
        .or_else(|| value.get("message"))
        .or_else(|| value.get("error").filter(|e| e.is_string()))
        .and_then(serde_json::Value::as_str)
        .map(str::to_string)
}

/// The layer: answer every 401 with its own challenge.
pub async fn bearer_challenges(req: Request, next: Next) -> Response {
    let presented = carries_credential(req.headers(), req.uri().query());
    let response = next.run(req).await;
    if response.status() != StatusCode::UNAUTHORIZED
        || response
            .extensions()
            .get::<crate::services::dpop::NoBearerChallenge>()
            .is_some()
    {
        return response;
    }
    let existing = response
        .headers()
        .get(WWW_AUTHENTICATE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    if existing
        .as_deref()
        .is_some_and(|c| !c.trim_start().starts_with("Bearer"))
    {
        return response;
    }
    let realm = existing
        .as_deref()
        .and_then(realm_of)
        .unwrap_or(BEARER_REALM)
        .to_string();
    let resource_metadata = existing
        .as_deref()
        .and_then(resource_metadata_of)
        .map(str::to_string);
    let (mut parts, body) = response.into_parts();
    if !presented {
        parts.headers.insert(
            WWW_AUTHENTICATE,
            keeping_resource_metadata(bearer_challenge(&realm, None), resource_metadata.as_deref()),
        );
        return Response::from_parts(parts, body);
    }
    // Read only a body known to be short (every refusal the gateway builds
    // is): one of unknown or larger size is passed on untouched, and the
    // challenge says only that the credential was refused.
    use axum::body::HttpBody as _;
    let short = body
        .size_hint()
        .upper()
        .is_some_and(|n| n <= MAX_BODY as u64);
    let (body, sentence) = if short {
        match axum::body::to_bytes(body, MAX_BODY).await {
            Ok(bytes) => {
                let sentence = sentence_of(&bytes);
                (Body::from(bytes), sentence)
            }
            Err(_) => (Body::empty(), None),
        }
    } else {
        (body, None)
    };
    let sentence = sentence.unwrap_or_else(|| "the credential was refused".to_string());
    parts.headers.insert(
        WWW_AUTHENTICATE,
        keeping_resource_metadata(
            bearer_challenge(&realm, Some(&sentence)),
            resource_metadata.as_deref(),
        ),
    );
    parts.headers.remove(axum::http::header::CONTENT_LENGTH);
    Response::from_parts(parts, body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::routing::get;
    use tower::ServiceExt;

    fn app() -> Router {
        Router::new()
            .route(
                "/plain",
                get(|| async {
                    (
                        StatusCode::UNAUTHORIZED,
                        axum::Json(
                            serde_json::json!({"error": {"message": "API key is \"revoked\""}}),
                        ),
                    )
                }),
            )
            .route(
                "/mcp",
                get(|| async {
                    let mut r = axum::response::IntoResponse::into_response((
                        StatusCode::UNAUTHORIZED,
                        axum::Json(serde_json::json!({
                            "error": "oauth_reauth_required",
                            "error_description": "OAuth token expired — re-authenticate",
                        })),
                    ));
                    r.headers_mut().insert(
                        WWW_AUTHENTICATE,
                        "Bearer realm=\"brutor-mcp\", error=\"invalid_token\""
                            .parse()
                            .unwrap(),
                    );
                    r
                }),
            )
            .route(
                "/basic",
                get(|| async {
                    let mut r =
                        axum::response::IntoResponse::into_response(StatusCode::UNAUTHORIZED);
                    r.headers_mut()
                        .insert(WWW_AUTHENTICATE, "Basic realm=\"x\"".parse().unwrap());
                    r
                }),
            )
            .route(
                "/consent",
                get(|| async {
                    let mut r = axum::response::IntoResponse::into_response((
                        StatusCode::UNAUTHORIZED,
                        axum::Json(serde_json::json!({
                            "error": "oauth_consent_required",
                            "error_description": "Authorize it first",
                        })),
                    ));
                    r.headers_mut().insert(
                        WWW_AUTHENTICATE,
                        "Bearer realm=\"brutor-mcp\", error=\"invalid_token\", \
                         resource_metadata=\"https://gw.example/v1/proxy/oauth/s/i/.well-known/oauth-protected-resource\""
                            .parse()
                            .unwrap(),
                    );
                    r
                }),
            )
            .route("/ok", get(|| async { "fine" }))
            .layer(axum::middleware::from_fn(bearer_challenges))
    }

    async fn ask(path: &str, key: Option<&str>) -> (StatusCode, Option<String>, String) {
        let mut req = axum::http::Request::get(path);
        if let Some(key) = key {
            req = req.header("x-api-key", key);
        }
        let resp = app()
            .oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let challenge = resp
            .headers()
            .get(WWW_AUTHENTICATE)
            .map(|v| v.to_str().unwrap().to_string());
        let body = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        (
            status,
            challenge,
            String::from_utf8_lossy(&body).to_string(),
        )
    }

    #[tokio::test]
    async fn a_refused_credential_is_told_why_and_the_body_is_kept() {
        let (status, challenge, body) = ask("/plain", Some("sk")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(
            challenge.as_deref(),
            Some(
                r#"Bearer realm="brutor", error="invalid_token", error_description="API key is 'revoked'""#
            )
        );
        assert!(body.contains(r#"API key is \"revoked\""#), "{body}");
    }

    #[tokio::test]
    async fn no_credential_gets_no_error_information() {
        let (_, challenge, _) = ask("/plain", None).await;
        assert_eq!(challenge.as_deref(), Some(r#"Bearer realm="brutor""#));
        let (_, challenge, _) = ask("/plain?key=sk", None).await;
        assert!(
            challenge.unwrap().contains("error_description"),
            "a key in the query is a credential"
        );
    }

    #[tokio::test]
    async fn a_routes_realm_is_kept_and_another_scheme_left_alone() {
        let (_, challenge, _) = ask("/mcp", Some("sk")).await;
        assert_eq!(
            challenge.as_deref(),
            Some(
                r#"Bearer realm="brutor-mcp", error="invalid_token", error_description="OAuth token expired - re-authenticate""#
            )
        );
        let (_, challenge, _) = ask("/basic", Some("sk")).await;
        assert_eq!(challenge.as_deref(), Some(r#"Basic realm="x""#));
        let (status, challenge, _) = ask("/ok", Some("sk")).await;
        assert_eq!((status, challenge), (StatusCode::OK, None));
    }

    /// The route's `resource_metadata` survives the rewrite, with or without
    /// a credential on the request: it is how a client finds where to
    /// authorize.
    #[tokio::test]
    async fn the_resource_metadata_of_a_route_is_kept() {
        for key in [None, Some("sk_brutor_api_x")] {
            let (status, challenge, _) = ask("/consent", key).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            let challenge = challenge.unwrap();
            assert!(
                challenge.starts_with("Bearer realm=\"brutor-mcp\""),
                "{challenge}"
            );
            assert!(
                challenge.ends_with(
                    ", resource_metadata=\"https://gw.example/v1/proxy/oauth/s/i/.well-known/oauth-protected-resource\""
                ),
                "{challenge}"
            );
        }
    }
}
