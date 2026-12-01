// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # `POST /v1/integrations/findings` on the mTLS listener
//!
//! A partner that authenticates with its X.509-SVID posts its findings here,
//! on the mTLS listener (`BRUTOR_GATEWAY_MTLS_LISTEN_ADDR`) and nowhere else:
//! [`router`] is merged into the mTLS listener's application alone
//! (`app::mtls_router_with`; `tests/integration_route_listener_guard.rs`
//! holds it there). The Control Plane serves the same path for partners
//! that post with a workload-identity token or a shared secret.
//!
//! In this order, the first failure answers:
//!
//! 1. no forward configured (`BRUTOR_CONTROL_PLANE_INTERNAL_URL` unset):
//!    503 `integration_mtls_unavailable`;
//! 2. the certificate of this connection, presented directly on the mTLS
//!    listener (the handshake verified its chain against the union of the
//!    trust bundles), `X-Tenant-ID`, and the certificate verified for that
//!    tenant (its trust domain's provider and bundle, grace, distrust, the
//!    deny list, revocation): 401 `integration_credential_invalid` when any
//!    of these fails, one answer whatever failed (no oracle); a bundle or
//!    revocation status that cannot be read now is 503 with `Retry-After`;
//! 3. the tenant's `mtls` integration credential naming the certificate's
//!    SPIFFE ID under the provider that verified it, not revoked and not
//!    expired: 401 `integration_credential_invalid` otherwise;
//! 4. the body at most 64 KiB (a declared length over it before anything is
//!    read, then a capped read, chunked bodies included). A larger body is
//!    refused and never forwarded; the Control Plane gets the fixed-shape
//!    refusal notice instead (`integration_forward::TooLargeNotice`: the
//!    declared or observed size, nothing the partner sent), so its abuse
//!    controls count the refusal as the public route's: the burst limit,
//!    `rejected_abuse` and suspension. Its answer to the notice is the
//!    partner's when it is one the public route gives an oversize body
//!    (401 or 403 for the credential, 429 over the burst limit, the counted
//!    413); anything else, or no Control Plane, is the gateway's own 413
//!    `payload_too_large` (the body is refused whatever the Control Plane
//!    answers), with an error for the operator;
//! 5. the body forwarded unchanged to the Control Plane's internal route
//!    (`services::integration_forward`), which re-checks the credential and
//!    runs the one ingest; its answer is relayed unchanged. A Control Plane
//!    that cannot be reached is 503 `integration_mtls_unavailable` with
//!    `Retry-After`; one that refuses the gateway itself (its service key,
//!    a URL that is not the route) is the same 503 to the partner, and an
//!    error and a platform alert for the operator.
//!
//! No header of the partner's reaches the Control Plane but its
//! `Content-Type`: the credential header, the service key and the tenant
//! are the gateway's own, so a forged `X-Brutor-Integration-Credential` or
//! `Authorization` is never forwarded.
//!
//! The tenant layer resolves no tenant on this path
//! (`services::tenant_paths`): the route verifies the certificate for the
//! tenant `X-Tenant-ID` names, and an unknown tenant is the same 401 as an
//! unknown credential, as on the Control Plane's public route.

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use futures::StreamExt;
use serde_json::json;

use crate::mtls::{CertificateSource, Listener, svid};
use crate::routes::request::Caller;
use crate::services::SharedState;
use crate::services::integration_forward::{
    BODY_CAP_BYTES, FINDINGS_PATH, ForwardError, Relayed, TooLargeNotice, notice_answer_relayed,
};

/// How long a partner waits before retrying a forward that found no Control
/// Plane.
const UNAVAILABLE_RETRY_AFTER_SECS: u64 = 30;

/// How long a partner waits before retrying when its credential could not be
/// read.
const CREDENTIAL_RETRY_AFTER_SECS: u64 = 5;

/// The longest `X-Tenant-ID` (the tenants' column).
const MAX_TENANT_ID_LEN: usize = 255;

/// The partner route: merged into the mTLS listener's application only.
pub fn router() -> Router<SharedState> {
    Router::new().route(FINDINGS_PATH, post(post_finding))
}

/// A coded refusal in the Control Plane's shape
/// (`{"detail": {"code", "message"}}`), so a partner reads the same answer
/// whichever way it posts.
fn refusal(status: StatusCode, code: &'static str, message: &str) -> Response {
    metrics::counter!("brutor_integration_mtls_findings_total", "outcome" => code).increment(1);
    (
        status,
        axum::Json(json!({"detail": {"code": code, "message": message}})),
    )
        .into_response()
}

fn with_retry_after(mut response: Response, secs: u64) -> Response {
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from(secs));
    response
}

/// The one answer of every failure before the credential is known, and of
/// a credential that does not stand.
fn invalid() -> Response {
    let mut response = refusal(
        StatusCode::UNAUTHORIZED,
        "integration_credential_invalid",
        "The integration credential is missing, unknown, revoked, expired or not of this tenant.",
    );
    response
        .headers_mut()
        .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    response
}

fn unavailable(message: &str) -> Response {
    refusal(
        StatusCode::SERVICE_UNAVAILABLE,
        "integration_mtls_unavailable",
        message,
    )
}

fn too_large() -> Response {
    refusal(
        StatusCode::PAYLOAD_TOO_LARGE,
        "payload_too_large",
        &format!("A finding is at most {BODY_CAP_BYTES} bytes."),
    )
}

/// `X-Tenant-ID`, when it names a tenant at all.
fn tenant_of(headers: &HeaderMap) -> Option<&str> {
    let tenant = headers.get("x-tenant-id")?.to_str().ok()?.trim();
    (!tenant.is_empty() && tenant.len() <= MAX_TENANT_ID_LEN).then_some(tenant)
}

/// The declared length when it is over the cap (a length that does not
/// parse is left to the capped read).
fn declared_too_large(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|n| *n > BODY_CAP_BYTES as u64)
}

enum BodyRefusal {
    /// Over the cap: the bytes read when it passed it.
    TooLarge(u64),
    Unreadable,
}

/// The body, read until it is over [`BODY_CAP_BYTES`] (then refused, the
/// rest never read), chunked or not.
async fn capped_body(body: Body) -> Result<bytes::Bytes, BodyRefusal> {
    let mut stream = body.into_data_stream();
    let mut read = bytes::BytesMut::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| BodyRefusal::Unreadable)?;
        let observed = read.len() + chunk.len();
        if observed > BODY_CAP_BYTES {
            return Err(BodyRefusal::TooLarge(observed as u64));
        }
        read.extend_from_slice(&chunk);
    }
    Ok(read.freeze())
}

fn relay(relayed: Relayed) -> Response {
    let mut response = Response::new(Body::from(relayed.body));
    *response.status_mut() = relayed.status;
    *response.headers_mut() = relayed.headers;
    response
}

/// An error and a platform alert: the Control Plane refused what the
/// gateway sent it (an installation fault, never the partner's).
fn alert_operator(state: &SharedState, tenant_id: &str, code: &str, message: String) {
    tracing::error!("{message}");
    crate::services::system_alerts::spawn_raise(
        state.db.clone(),
        crate::services::system_alerts::SystemAlertInput::internal_error(
            Some(tenant_id.to_string()),
            "routes.integrations.forward",
            Some(code.to_string()),
            message,
        ),
    );
}

/// A body over the cap: refused, and noticed to the Control Plane so that
/// its abuse controls count it. The partner gets the Control Plane's answer
/// when it is one the public route gives an oversize body, else the
/// gateway's own 413.
async fn refuse_too_large(
    state: &SharedState,
    tenant_id: &str,
    credential_id: &str,
    notice: TooLargeNotice,
) -> Response {
    let outcome = |label: &'static str| {
        metrics::counter!("brutor_integration_mtls_refusal_notices_total", "outcome" => label)
            .increment(1);
    };
    match state
        .integration_forward
        .notify_too_large(tenant_id, credential_id, notice)
        .await
    {
        Ok(relayed) if notice_answer_relayed(relayed.status) => {
            outcome("counted");
            metrics::counter!(
                "brutor_integration_mtls_findings_total",
                "outcome" => "payload_too_large"
            )
            .increment(1);
            relay(relayed)
        }
        Ok(relayed) if relayed.status.is_server_error() => {
            outcome("undelivered");
            tracing::warn!(
                status = %relayed.status,
                "partner finding refused as too large: the Control Plane could not take the notice; \
                 the refusal was not counted toward the credential's abuse limits"
            );
            too_large()
        }
        Ok(relayed) => {
            outcome("not_counted");
            alert_operator(
                state,
                tenant_id,
                "integration_refusal_notice_refused",
                format!(
                    "The Control Plane answered the gateway's notice of a partner finding refused as \
                     too large with {}: the refusal was not counted toward the credential's abuse \
                     limits. The Control Plane's internal route is not the one this gateway expects.",
                    relayed.status
                ),
            );
            too_large()
        }
        Err(ForwardError::RefusedTheGateway(status)) => {
            outcome("not_counted");
            alert_operator(
                state,
                tenant_id,
                "integration_forward_refused",
                format!(
                    "The Control Plane's internal route refused the gateway's notice of a partner \
                     finding refused as too large with {status}: BRUTOR_GATEWAY_SERVICE_API_KEY is \
                     not the key the Control Plane holds and registered, or \
                     BRUTOR_CONTROL_PLANE_INTERNAL_URL does not lead to the Control Plane. The \
                     refusal was not counted toward the credential's abuse limits."
                ),
            );
            too_large()
        }
        Err(ForwardError::Unreachable(reason)) => {
            outcome("undelivered");
            tracing::warn!(
                reason = %reason,
                "partner finding refused as too large: the notice did not reach the Control Plane; \
                 the refusal was not counted toward the credential's abuse limits"
            );
            too_large()
        }
        Err(ForwardError::Unconfigured) => too_large(),
    }
}

async fn post_finding(
    State(state): State<SharedState>,
    caller: Result<Caller, Response>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let forward = &state.integration_forward;
    if !forward.is_configured() {
        return unavailable(
            "Findings of partners authenticated by certificate are not forwarded by this \
             installation (BRUTOR_CONTROL_PLANE_INTERNAL_URL is not set).",
        );
    }

    // The certificate of this connection, presented to this listener.
    let caller = match caller {
        Ok(caller) => caller,
        // A handshake-time refusal of the certificate: before the
        // credential is known, the one answer.
        Err(rejection) if rejection.status() == StatusCode::UNAUTHORIZED => return invalid(),
        Err(rejection) => return rejection,
    };
    let Some(certificate) = caller
        .certificate()
        .filter(|_| caller.listener() == Listener::Mtls)
        .filter(|c| c.source() == CertificateSource::Direct)
    else {
        return invalid();
    };
    let Some(tenant_id) = tenant_of(&headers) else {
        return invalid();
    };
    let now = brutor_time::UtcDateTime::now();
    let identity =
        match svid::verify_for_tenant(state.pop.trust(), tenant_id, certificate, now).await {
            Ok(identity) => identity,
            Err(refused) if refused.status() == StatusCode::SERVICE_UNAVAILABLE => {
                return with_retry_after(
                    refusal(
                        StatusCode::SERVICE_UNAVAILABLE,
                        refused.code(),
                        "The certificate's trust bundle or revocation status cannot be read \
                         now; the finding was not accepted. Try again.",
                    ),
                    refused
                        .retry_after_secs()
                        .unwrap_or(UNAVAILABLE_RETRY_AFTER_SECS),
                );
            }
            Err(_) => return invalid(),
        };

    // The tenant's credential for this certificate.
    let credential = match forward
        .credential(
            &state.db,
            tenant_id,
            &identity.spiffe_id,
            &identity.idp_server_id,
        )
        .await
    {
        Ok(Some(credential)) if credential.stands(now) => credential,
        Ok(_) => return invalid(),
        Err(e) => {
            tracing::error!(error = %e, "integration credential lookup failed");
            return with_retry_after(
                refusal(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "integration_credential_unavailable",
                    "The integration credential cannot be read now; the finding was not \
                     accepted. Try again.",
                ),
                CREDENTIAL_RETRY_AFTER_SECS,
            );
        }
    };

    // The body, capped; a larger one refused and noticed.
    if let Some(declared) = declared_too_large(&headers) {
        return refuse_too_large(
            &state,
            tenant_id,
            &credential.id,
            TooLargeNotice::declared(declared),
        )
        .await;
    }
    let body = match capped_body(body).await {
        Ok(body) => body,
        Err(BodyRefusal::TooLarge(observed)) => {
            return refuse_too_large(
                &state,
                tenant_id,
                &credential.id,
                TooLargeNotice::observed(observed),
            )
            .await;
        }
        // A body the partner cut: nothing to forward.
        Err(BodyRefusal::Unreadable) => {
            return refusal(
                StatusCode::BAD_REQUEST,
                "body_unreadable",
                "The request body could not be read.",
            );
        }
    };

    // The forward; the Control Plane's answer relayed unchanged.
    match forward
        .forward(
            tenant_id,
            &credential.id,
            headers.get(header::CONTENT_TYPE),
            body,
        )
        .await
    {
        Ok(relayed) => {
            metrics::counter!(
                "brutor_integration_mtls_findings_total",
                "outcome" => "relayed"
            )
            .increment(1);
            relay(relayed)
        }
        Err(ForwardError::Unconfigured) => unavailable(
            "Findings of partners authenticated by certificate are not forwarded by this \
             installation.",
        ),
        Err(ForwardError::Unreachable(reason)) => {
            tracing::error!(reason = %reason, "partner finding: the Control Plane forward failed");
            with_retry_after(
                unavailable(
                    "The finding could not be delivered now; it was not accepted. Try again.",
                ),
                UNAVAILABLE_RETRY_AFTER_SECS,
            )
        }
        Err(ForwardError::RefusedTheGateway(status)) => {
            alert_operator(
                &state,
                tenant_id,
                "integration_forward_refused",
                format!(
                    "The Control Plane's internal route refused the gateway's forward of a partner \
                     finding with {status}: BRUTOR_GATEWAY_SERVICE_API_KEY is not the key the \
                     Control Plane holds and registered, or BRUTOR_CONTROL_PLANE_INTERNAL_URL \
                     does not lead to the Control Plane."
                ),
            );
            with_retry_after(
                unavailable(
                    "The finding could not be delivered now; it was not accepted. Try again.",
                ),
                UNAVAILABLE_RETRY_AFTER_SECS,
            )
        }
    }
}
