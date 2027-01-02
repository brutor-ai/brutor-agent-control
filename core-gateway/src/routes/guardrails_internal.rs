// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The guardrail Test the control plane calls with the platform service
//! key: `POST /v1/internal/guardrails/test` runs one saved configuration of
//! the caller's tenant (enabled or not) against content on one check surface
//! in the production orchestrator, and answers its verdict
//! (`services::guardrails::test_run`).
//!
//! Nothing is written: no proxy log row, no evidence, no metric. The content
//! is never logged and never returned except as the redacted content a
//! `redact` verdict forwards.

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::post;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::middleware::tenant::TenantContext;
use crate::services::SharedState;
use crate::services::guardrails::test_run;

/// The route's path. [`router`] declares it whole: it is merged, not nested.
pub const TEST_PATH: &str = "/v1/internal/guardrails/test";

/// The longest content accepted, in bytes (the control plane's limit).
pub const MAX_CONTENT_BYTES: usize = 100_000;

/// The internal guardrail routes (merged into the application as they are).
pub fn router() -> Router<SharedState> {
    Router::new().route(TEST_PATH, post(test))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TestRequest {
    config_id: String,
    surface: String,
    content: String,
}

fn refusal(status: StatusCode, code: &str, message: &str, extra: Value) -> Response {
    let mut error = json!({"code": code, "message": message});
    if let (Some(e), Value::Object(more)) = (error.as_object_mut(), extra) {
        e.extend(more);
    }
    (status, Json(json!({ "error": error }))).into_response()
}

async fn test(
    State(state): State<SharedState>,
    headers: HeaderMap,
    caller: crate::routes::request::Caller,
    tenant: Option<axum::Extension<TenantContext>>,
    body: axum::body::Bytes,
) -> Response {
    let Some(axum::Extension(tenant)) = tenant else {
        return refusal(
            StatusCode::UNAUTHORIZED,
            "tenant_required",
            "tenant context required",
            Value::Null,
        );
    };
    let tenant_id = tenant.tenant_id;
    if let Err(denied) =
        crate::services::service_auth::require_platform_key(&state, &headers, &tenant_id, &caller)
            .await
    {
        return denied.into();
    }
    // The body is never echoed, and a parse error says nothing of it.
    let Ok(request) = serde_json::from_slice::<TestRequest>(&body) else {
        return refusal(
            StatusCode::UNPROCESSABLE_ENTITY,
            "guardrail_test_malformed",
            "the body must be {\"config_id\", \"surface\", \"content\"}",
            Value::Null,
        );
    };
    if request.content.is_empty() || request.content.len() > MAX_CONTENT_BYTES {
        return refusal(
            StatusCode::UNPROCESSABLE_ENTITY,
            "guardrail_test_malformed",
            "the content must be 1 to 100000 bytes",
            Value::Null,
        );
    }
    if !test_run::is_check_surface(&request.surface) {
        return refusal(
            StatusCode::UNPROCESSABLE_ENTITY,
            "guardrail_surface_unknown",
            "the surface is not a check surface",
            json!({"surface": request.surface}),
        );
    }
    let config = match state
        .guardrails_cache
        .load_for_test(&tenant_id, &request.config_id, &state.db)
        .await
    {
        Ok(Some(config)) => config,
        Ok(None) => {
            return refusal(
                StatusCode::NOT_FOUND,
                "guardrail_config_not_found",
                "no guardrail configuration of this tenant has this id",
                json!({"config_id": request.config_id}),
            );
        }
        Err(e) => {
            tracing::error!(error = %e, "guardrail test: configuration unreadable");
            return refusal(
                StatusCode::SERVICE_UNAVAILABLE,
                "guardrail_test_unavailable",
                "the configuration could not be read",
                Value::Null,
            );
        }
    };
    let unknown = test_run::unknown_providers(&config, &request.surface);
    if !unknown.is_empty() {
        return refusal(
            StatusCode::UNPROCESSABLE_ENTITY,
            "guardrail_provider_unknown",
            "this configuration names a provider the gateway does not have",
            json!({"providers": unknown}),
        );
    }
    let break_glass =
        crate::services::guardrails::refresh_break_glass(&config.tenant_id, &state.db).await;
    let verdict = test_run::run(
        &config,
        &request.surface,
        &request.content,
        state.http_client(crate::services::tenant_networks::Purpose::Guardrails),
        break_glass,
    )
    .await;
    (StatusCode::OK, Json(verdict)).into_response()
}
