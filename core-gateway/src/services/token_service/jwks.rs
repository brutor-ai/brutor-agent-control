// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The tenant's token signing keys as a JWK Set (RFC 7517):
//! `GET /.well-known/brutor-token-keys/{tenant_id}`.
//!
//! A relying party that verifies Brutor tokens itself reads the public keys
//! here and picks one by the token's `kid`. The set holds the keys that
//! verify at the time of the request: the tenant's active key, and each
//! retiring key until its `retire_after` (the overlap of a rotation). A
//! retired key is never in it. Only public members are published.
//!
//! Unauthenticated: public keys are public, and a relying party has no
//! credential of the tenant's. The set is cached by the gateway for at most
//! 60 s, as verification is, and may be cached by a reader for as long.
//! A tenant without a key that verifies is a 404; a store that cannot be
//! read is a 503, never an empty set.

use axum::Router;
use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde::Serialize;

use crate::services::SharedState;
use crate::services::token_service::signing_keys;
use crate::services::url_params::Path;

/// The JWK Set's path (as mounted by [`router`]).
pub const PATH: &str = "/.well-known/brutor-token-keys/{tenant_id}";
/// The prefix of [`PATH`].
pub const PATH_PREFIX: &str = "/.well-known/brutor-token-keys/";
/// The longest tenant id looked up.
const MAX_TENANT_ID: usize = 255;

/// The JWK Set route.
pub fn router() -> Router<SharedState> {
    // A literal path: the route tables of the test suite read it from here.
    Router::new().route("/.well-known/brutor-token-keys/{tenant_id}", get(jwks))
}

/// An RFC 7517 JWK Set.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct JwkSet {
    /// The public keys, each with `kty` `EC`, `crv` `P-256`, `x`, `y`,
    /// `kid`, `alg` `ES256` and `use` `sig`.
    #[schema(value_type = Vec<Object>)]
    pub keys: Vec<serde_json::Value>,
}

fn refusal(status: StatusCode, message: &str) -> Response {
    (status, axum::Json(serde_json::json!({ "error": message }))).into_response()
}

/// The tenant's JWK Set.
#[utoipa::path(
    get,
    path = "/.well-known/brutor-token-keys/{tenant_id}",
    tag = "OAuth",
    summary = "The public keys that verify a tenant's Brutor tokens",
    description = "Unauthenticated. An RFC 7517 JWK Set of the tenant's token signing keys that \
                   verify now: the active key and each retiring key before its end. Select the \
                   key by the token's `kid`.",
    params(("tenant_id" = String, Path, description = "Tenant ID")),
    responses(
        (status = 200, description = "The JWK Set", body = JwkSet, content_type = "application/jwk-set+json"),
        (status = 404, description = "The tenant has no key that verifies"),
        (status = 503, description = "The keys could not be read"),
    ),
)]
pub async fn jwks(State(state): State<SharedState>, Path(tenant_id): Path<String>) -> Response {
    if tenant_id.is_empty() || tenant_id.len() > MAX_TENANT_ID {
        return refusal(StatusCode::NOT_FOUND, "no token signing keys");
    }
    let now = brutor_time::UtcDateTime::now().unix_seconds();
    let keys = match signing_keys::jwk_set(&state.db, &tenant_id, now).await {
        Ok(keys) => keys,
        Err(e) => {
            tracing::error!(error = %e, %tenant_id, "token keys: the JWK Set could not be read");
            return refusal(
                StatusCode::SERVICE_UNAVAILABLE,
                "the token signing keys could not be read",
            );
        }
    };
    if keys.is_empty() {
        return refusal(StatusCode::NOT_FOUND, "no token signing keys");
    }
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/jwk-set+json"),
            (header::CACHE_CONTROL, "public, max-age=60"),
        ],
        axum::Json(JwkSet { keys }),
    )
        .into_response()
}
