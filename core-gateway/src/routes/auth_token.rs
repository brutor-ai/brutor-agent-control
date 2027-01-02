// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The token exchange, `POST /v1/auth/token` (RFC 8693): a verified workload
//! subject token in, a short-lived Brutor token out. The service is
//! `services::token_service`.
//!
//! The subject token is the credential: the request carries no
//! `Authorization` header and no client authentication. The tenant is the
//! request's (`X-Tenant-ID`, required); `X-Resource-Group` names the acting
//! group when the agent is a member of several. The exchange judges no
//! identity policy: the issued token is judged on every use.

use axum::Router;
use axum::body::Body;
use axum::extract::{Extension, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde::Serialize;

use crate::middleware::tenant::TenantContext;
use crate::routes::request;
use crate::services::SharedState;
use crate::services::token_service::aws_sts::{HttpSts, Sts};
use crate::services::token_service::exchange::{self, Caller, Refusal};

/// The exchange's path (as mounted by [`router`]).
pub const PATH: &str = "/v1/auth/token";

/// The exchange's routes.
pub fn router() -> Router<SharedState> {
    // A literal path: the route tables of the test suite read it from here.
    Router::new().route("/v1/auth/token", post(token))
}

/// The form of a token exchange request (`application/x-www-form-urlencoded`).
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct TokenExchangeForm {
    /// `urn:ietf:params:oauth:grant-type:token-exchange`.
    pub grant_type: String,
    /// The workload's own token (at most 16 KiB), or for an AWS IAM identity
    /// provider the base64url (no padding) JSON of a signed STS
    /// `GetCallerIdentity` request.
    pub subject_token: String,
    /// `urn:ietf:params:oauth:token-type:jwt`, `…:id_token`, `…:access_token`
    /// or `urn:brutor:aws-sts-signed-request`.
    pub subject_token_type: String,
    /// Absent, or `urn:ietf:params:oauth:token-type:access_token`.
    pub requested_token_type: Option<String>,
}

/// An issued Brutor token.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct TokenExchangeResponse {
    /// The Brutor token: present it as `Authorization: Bearer` on governed
    /// routes until it expires.
    pub access_token: String,
    /// `urn:ietf:params:oauth:token-type:access_token`.
    pub issued_token_type: &'static str,
    /// `DPoP` when the exchange carried a DPoP proof (the token is bound to
    /// its key: present it with the `DPoP` scheme and a proof on every use),
    /// else `Bearer`.
    pub token_type: &'static str,
    /// Seconds until the token expires (at most 900).
    pub expires_in: i64,
}

/// A refused exchange (RFC 6749 §5.2, plus `brutor_code`).
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct TokenExchangeError {
    /// The OAuth error.
    pub error: &'static str,
    /// `<brutor_code>: <sentence>`.
    pub error_description: String,
    /// Which rule refused the exchange.
    pub brutor_code: &'static str,
}

#[utoipa::path(
    post,
    path = "/v1/auth/token",
    tag = "OAuth",
    summary = "Exchange a workload token for a Brutor token",
    description = "RFC 8693 token exchange. The subject token (a workload's own JWT, or a signed \
                   AWS STS GetCallerIdentity request) is verified and must name an agent identity \
                   of the tenant that stands; the answer is a Brutor token for the agent's acting \
                   resource group, valid for at most 900 seconds and never longer than the subject \
                   or the group's identity policy allow. No Authorization header. With a DPoP proof \
                   (RFC 9449, with the server nonce of the DPoP-Nonce header) the token is bound to \
                   the proof's key (cnf.jkt) and token_type is DPoP; every answer to a request with \
                   a DPoP header carries DPoP-Nonce.",
    params(
        ("X-Tenant-ID" = String, Header, description = "The tenant"),
        ("X-Resource-Group" = Option<String>, Header, description = "The acting resource group, when the agent is a member of several"),
        ("DPoP" = Option<String>, Header, description = "A DPoP proof (RFC 9449) for POST of this URL, with the server's nonce: the token is bound to its key"),
    ),
    request_body(content = TokenExchangeForm, content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 200, description = "The issued token", body = TokenExchangeResponse),
        (status = 400, description = "The request or the subject was refused", body = TokenExchangeError),
        (status = 403, description = "The agent has no acting group here", body = TokenExchangeError),
        (status = 503, description = "The token service is temporarily unavailable", body = TokenExchangeError),
    )
)]
pub async fn token(
    State(state): State<SharedState>,
    tenant: Option<Extension<TenantContext>>,
    client_ip: request::Caller,
    request: Request,
) -> Response {
    serve(
        &state,
        &HttpSts::aws(),
        tenant.map(|Extension(t)| t),
        client_ip,
        request,
    )
    .await
}

/// The exchange, with the STS it asks. The route asks AWS STS; a test
/// passes a stand-in.
pub async fn serve(
    state: &SharedState,
    sts: &dyn Sts,
    tenant: Option<TenantContext>,
    client_ip: request::Caller,
    request: Request,
) -> Response {
    let (parts, body) = request.into_parts();
    // The tenant layer requires one on this path; without it, nothing.
    let Some(tenant) = tenant else {
        return refusal(Refusal::RequestInvalid);
    };
    let dpop = crate::services::dpop::carries_proof(&parts.headers);
    // A token exchange from here on, whatever becomes of the request: dropped
    // before the exchange wrote its row, the guard writes it as interrupted,
    // with the exchange's subtype.
    let requested_group = crate::services::auth::active_group_from_headers(&parts.headers);
    let in_flight = exchange::in_flight(
        state,
        &Caller {
            tenant_id: &tenant.tenant_id,
            requested_group: requested_group.as_deref(),
            client_ip: client_ip.ip(),
        },
    );
    let mut response = exchange_answer(state, sts, &tenant, &client_ip, parts, body).await;
    in_flight.finish();
    // Every answer to a request with a DPoP header carries the token
    // endpoint's current nonce (RFC 9449 §8).
    if dpop {
        crate::services::dpop::attach_nonce(
            &mut response,
            client_ip.pop(),
            &tenant.tenant_id,
            crate::services::dpop_nonce::NonceAudience::Token,
        );
    }
    response
}

/// The exchange's answer, before the nonce.
async fn exchange_answer(
    state: &SharedState,
    sts: &dyn Sts,
    tenant: &TenantContext,
    client_ip: &request::Caller,
    parts: axum::http::request::Parts,
    body: Body,
) -> Response {
    let content_type = parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok());
    let authorization = parts.headers.contains_key(header::AUTHORIZATION);
    let requested_group = crate::services::auth::active_group_from_headers(&parts.headers);
    let caller = Caller {
        tenant_id: &tenant.tenant_id,
        requested_group: requested_group.as_deref(),
        client_ip: client_ip.ip(),
    };
    // A request that is not an exchange form is a refused exchange too, and
    // is written as one (`exchange::record_form_refusal`).
    let form_refused = |refused: Refusal| {
        exchange::record_form_refusal(state, &caller, refused);
        refusal(refused)
    };
    // One byte past the bound is enough to know the body is too large.
    let Ok(body) = axum::body::to_bytes(body, exchange::MAX_BODY_BYTES + 1).await else {
        return form_refused(Refusal::RequestInvalid);
    };
    let form = match exchange::parse_form(content_type, authorization, &body) {
        Ok(form) => form,
        Err(refused) => return form_refused(refused),
    };
    // A DPoP proof is judged completely, its replay write included, before
    // the subject token and the agent's binding.
    let proof = if crate::services::dpop::carries_proof(&parts.headers) {
        let htu_base = client_ip.pop().htu_base(client_ip.listener());
        let proof_request = crate::services::dpop::ProofRequest {
            tenant_id: &tenant.tenant_id,
            method: parts.method.as_str(),
            path: client_ip.path(),
            htu_base: htu_base.as_deref(),
            audience: crate::services::dpop_nonce::NonceAudience::Token,
            bound: None,
        };
        match client_ip
            .pop()
            .verify_proof(&parts.headers, &proof_request)
            .await
        {
            Ok(proof) => Some(proof),
            Err(failure) => return proof_refused(state, &caller, failure),
        }
    } else {
        None
    };
    match exchange::exchange(state, sts, &caller, &form, proof.as_ref()).await {
        Ok(issued) => no_store(
            StatusCode::OK,
            &TokenExchangeResponse {
                access_token: issued.access_token,
                issued_token_type: exchange::TOKEN_TYPE_ACCESS_TOKEN,
                token_type: if issued.dpop_bound { "DPoP" } else { "Bearer" },
                expires_in: issued.expires_in,
            },
        ),
        Err(refused) => {
            tracing::info!(tenant_id = %tenant.tenant_id, brutor_code = refused.code(), "token exchange refused");
            refusal(refused)
        }
    }
}

/// The answer to a refused DPoP proof at the exchange (RFC 9449 §5 and
/// RFC 9449 §8): `400 invalid_dpop_proof`, `400 use_dpop_nonce`, or `503
/// temporarily_unavailable`; each but the nonce answer writes its row.
fn proof_refused(
    state: &SharedState,
    caller: &Caller<'_>,
    failure: crate::services::dpop::ProofFailure,
) -> Response {
    use crate::services::dpop::ProofFailure;
    let (status, error, code, description) = match &failure {
        ProofFailure::Refused(why) => (
            StatusCode::BAD_REQUEST,
            "invalid_dpop_proof",
            why.code(),
            format!("{}: {}", why.code(), why.sentence()),
        ),
        ProofFailure::Nonce(why) => (
            StatusCode::BAD_REQUEST,
            "use_dpop_nonce",
            why.code(),
            format!("use_dpop_nonce: {}: {}", why.code(), why.sentence()),
        ),
        ProofFailure::ReplayCacheUnavailable => (
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            "dpop_replay_cache_unavailable",
            "dpop_replay_cache_unavailable: the DPoP replay cache cannot be asked whether the \
             proof was used before; try again"
                .to_string(),
        ),
        ProofFailure::NonceKeyUnavailable => (
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            "dpop_nonce_key_unavailable",
            "dpop_nonce_key_unavailable: no DPoP nonce key is available; try again".to_string(),
        ),
    };
    if !matches!(failure, ProofFailure::Nonce(_)) {
        exchange::record_proof_refusal(state, caller, code, status, &description);
    }
    tracing::info!(tenant_id = %caller.tenant_id, brutor_code = code, "token exchange refused: DPoP proof");
    let mut response = no_store(
        status,
        &TokenExchangeError {
            error,
            error_description: description,
            brutor_code: code,
        },
    );
    if status == StatusCode::SERVICE_UNAVAILABLE {
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    }
    response
}

fn refusal(refused: Refusal) -> Response {
    no_store(
        refused.status(),
        &TokenExchangeError {
            error: refused.error(),
            error_description: refused.description(),
            brutor_code: refused.code(),
        },
    )
}

/// A JSON answer no cache keeps (RFC 6749 §5.1).
fn no_store(status: StatusCode, body: &impl Serialize) -> Response {
    let Ok(json) = serde_json::to_vec(body) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let mut response = Response::new(Body::from(json));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    response
}
