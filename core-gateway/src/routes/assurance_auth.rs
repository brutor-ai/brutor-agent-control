// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Who may call the `/v1/assurance` routes: the control plane's service key
//! (or an admin session) valid for the tenant the request names. One
//! implementation for every route of the nest.

use crate::services::err_response::ErrResponse;
use axum::Json;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use serde_json::json;

use crate::middleware::tenant::TenantContext;
use crate::services::SharedState;
use crate::services::service_auth::require_service_principal;

/// SECURITY: a `TenantContext` alone is not a credential — the tenant
/// middleware builds one from a bare `X-Tenant-ID` header. The assurance
/// routes read a tenant's run ledger and history and evaluate
/// caller-supplied rules, so the caller must also be the control plane's
/// service key or an admin session valid for that tenant.
pub(crate) async fn authorised_tenant(
    state: &SharedState,
    headers: &HeaderMap,
    tenant: Option<&axum::Extension<TenantContext>>,
    caller: &crate::routes::request::Caller,
) -> Result<String, ErrResponse> {
    let tenant_id = match tenant {
        Some(ctx) => ctx.0.tenant_id.clone(),
        None => {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "tenant context required" })),
            )
                .into_response()
                .into());
        }
    };
    let (_ctx, principal) = require_service_principal(state, headers, &tenant_id, caller).await?;
    principal.require_tenant_scope(&tenant_id)?;
    Ok(tenant_id)
}
