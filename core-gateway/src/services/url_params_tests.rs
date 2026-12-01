// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Tests of [`super`], through a router (a path's parameters exist only
//! once a route matched).

use super::*;
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::routing::get;
use serde::Deserialize;
use std::collections::HashMap;
use tower::ServiceExt;

#[derive(Deserialize, Debug)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Pending,
    Done,
}

#[derive(Deserialize, Debug)]
struct Filters {
    #[serde(default)]
    kind: Option<Kind>,
    #[serde(default)]
    limit: Option<u32>,
    // Read only by the deserialiser: what matters is how it refuses.
    #[serde(default, rename = "at")]
    _at: Option<Quoting>,
    #[serde(default)]
    name: Option<String>,
}

/// Like `uuid`/`chrono` parse errors: a type's own message that prints
/// what it refused.
#[derive(Debug)]
struct Quoting;
impl<'de> Deserialize<'de> for Quoting {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Err(serde::de::Error::custom(format!("{s} is not a date")))
    }
}

#[derive(Deserialize, Debug)]
struct Ids {
    id: u32,
}

fn app() -> Router {
    Router::new()
        .route(
            "/q",
            get(|Query(f): Query<Filters>| async move {
                format!("{:?}/{:?}/{}", f.kind, f.limit, f.name.unwrap_or_default())
            }),
        )
        .route(
            "/map",
            get(|Query(m): Query<HashMap<String, Kind>>| async move { format!("{}", m.len()) }),
        )
        .route(
            "/n/{id}",
            get(|Path(id): Path<u32>| async move { id.to_string() }),
        )
        .route(
            "/s/{id}",
            get(|Path(ids): Path<Ids>| async move { ids.id.to_string() }),
        )
        .route(
            "/t/{a}/{b}",
            get(|Path((a, b)): Path<(u32, u32)>| async move { format!("{a}/{b}") }),
        )
        .route(
            "/k/{kind}",
            get(|Path(k): Path<Kind>| async move { format!("{k:?}") }),
        )
        .route(
            "/d/{at}",
            get(|Path(_): Path<Quoting>| async move { "taken" }),
        )
        .route(
            "/w/{a}",
            get(|Path(_): Path<(String, String)>| async move { "taken" }),
        )
        .route(
            "/str/{id}",
            get(|id: Path<String>| async move { id.0.clone() }),
        )
}

async fn get_text(uri: &str) -> (StatusCode, String) {
    let res = app()
        .oneshot(Request::get(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 16)
        .await
        .unwrap();
    (status, String::from_utf8(bytes.to_vec()).unwrap())
}

/// What axum's own extractor answers, for the refusals that carry no value.
async fn axum_text(uri: &str) -> (StatusCode, String) {
    let app = Router::new()
        .route(
            "/q",
            get(|axum::extract::Query(_): axum::extract::Query<Filters>| async { "" }),
        )
        .route(
            "/w/{a}",
            get(|axum::extract::Path(_): axum::extract::Path<(String, String)>| async { "" }),
        );
    let res = app
        .oneshot(Request::get(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 16)
        .await
        .unwrap();
    (status, String::from_utf8(bytes.to_vec()).unwrap())
}

#[tokio::test]
async fn parameters_of_the_right_shape_are_taken() {
    assert_eq!(
        get_text("/q?kind=done&limit=7&name=a%20b").await,
        (StatusCode::OK, "Some(Done)/Some(7)/a b".to_owned())
    );
    assert_eq!(get_text("/q").await, (StatusCode::OK, "None/None/".into()));
    assert_eq!(get_text("/map?a=pending&b=done").await.1, "2");
    assert_eq!(get_text("/n/42").await, (StatusCode::OK, "42".into()));
    assert_eq!(get_text("/s/42").await, (StatusCode::OK, "42".into()));
    assert_eq!(get_text("/t/1/2").await, (StatusCode::OK, "1/2".into()));
    assert_eq!(
        get_text("/k/pending").await,
        (StatusCode::OK, "Pending".into())
    );
    assert_eq!(
        get_text("/str/hunter%202").await,
        (StatusCode::OK, "hunter 2".into())
    );
}

/// Every way a query string's refusal can quote a value: the value is cut
/// (also in its percent-decoded form), the parameter's name and the rest of
/// axum's text stay.
#[tokio::test]
async fn a_query_refusal_names_where_and_never_what() {
    for (uri, secret, want) in [
        (
            "/q?kind=hunter2-secret",
            "hunter2-secret",
            "Failed to deserialize query string: kind: unknown variant [redacted], expected `pending` or `done`",
        ),
        (
            "/q?kind=hunter%32-secret",
            "hunter2-secret",
            "Failed to deserialize query string: kind: unknown variant [redacted], expected `pending` or `done`",
        ),
        (
            "/q?at=hunter2%20tomorrow",
            "hunter2",
            "Failed to deserialize query string: at: [redacted] is not a date",
        ),
        ("/q?limit=12", "\u{0}", ""),
        (
            "/map?b=s3cr3t-value",
            "s3cr3t-value",
            "Failed to deserialize query string: b: unknown variant [redacted], expected `pending` or `done`",
        ),
        // A member of the failing parameter's vocabulary, sent only where
        // it is a member, is a word of the schema: it stays.
        (
            "/map?a=pending&b=s3cr3t-value",
            "s3cr3t-value",
            "Failed to deserialize query string: b: unknown variant [redacted], expected `pending` or `done`",
        ),
        // Sent as free text (or as a near miss), the same word is cut
        // wherever it occurs: no free-text value survives.
        (
            "/q?name=pending&kind=s3cr3t-value",
            "s3cr3t-value",
            "Failed to deserialize query string: kind: unknown variant [redacted], expected [redacted] or `done`",
        ),
        (
            "/map?a=pending&c=pending&b=Pending",
            "Pending",
            "Failed to deserialize query string: b: unknown variant [redacted], expected `pending` or `done`",
        ),
        (
            "/map?a=pending&b=pending%20",
            "pending ",
            "Failed to deserialize query string: b: unknown variant [redacted], expected `pending` or `done`",
        ),
    ] {
        let (status, text) = get_text(uri).await;
        if want.is_empty() {
            assert_eq!(status, StatusCode::OK, "{uri}: {text}");
            continue;
        }
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {text}");
        assert!(!text.contains(secret), "{uri} repeated the value: {text}");
        assert_eq!(text, want, "{uri}");
    }
}

/// A refusal that quotes no value reads exactly as axum's.
#[tokio::test]
async fn a_query_refusal_without_a_value_is_axums() {
    for uri in ["/q?limit=abc", "/q?limit=99999999999", "/q?limit=1&limit=2"] {
        assert_eq!(get_text(uri).await, axum_text(uri).await, "{uri}");
    }
}

/// Every way a path's refusal quotes a value: the value is cut, the
/// parameter's name and the rest of axum's text stay.
#[tokio::test]
async fn a_path_refusal_names_where_and_never_what() {
    for (uri, secret, want) in [
        (
            "/n/hunter2-secret",
            "hunter2-secret",
            "Invalid URL: Cannot parse [redacted] to a `u32`",
        ),
        (
            "/n/hunter%32-secret",
            "hunter2-secret",
            "Invalid URL: Cannot parse [redacted] to a `u32`",
        ),
        (
            "/s/hunter2-secret",
            "hunter2-secret",
            "Invalid URL: Cannot parse `id` with value [redacted] to a `u32`",
        ),
        (
            "/t/1/hunter2-secret",
            "hunter2-secret",
            "Invalid URL: Cannot parse value at index 1 with value [redacted] to a `u32`",
        ),
        (
            "/k/hunter2-secret",
            "hunter2-secret",
            "Invalid URL: unknown variant [redacted], expected `pending` or `done`",
        ),
        (
            "/d/hunter2%20tomorrow",
            "hunter2",
            "Invalid URL: [redacted] is not a date",
        ),
    ] {
        let (status, text) = get_text(uri).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {text}");
        assert!(!text.contains(secret), "{uri} repeated the value: {text}");
        assert_eq!(text, want, "{uri}");
    }
}

/// A route whose path does not fit the extractor is the server's fault:
/// axum's 500 and text, which quote no value.
#[tokio::test]
async fn a_path_of_the_wrong_arity_is_axums_500() {
    let ours = get_text("/w/hunter2-secret").await;
    assert_eq!(ours.0, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(ours, axum_text("/w/hunter2-secret").await);
}

#[test]
fn from_query_is_the_extractor_without_a_request() {
    let f: Filters = from_query("kind=pending&limit=3").unwrap();
    assert!(matches!(f.kind, Some(Kind::Pending)));
    let refused = from_query::<Filters>("kind=hunter2-secret").unwrap_err();
    let text = refused.text().to_owned();
    assert!(!text.contains("hunter2"), "{text}");
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
}
