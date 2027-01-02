// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Internal identity routes the control plane calls with the platform
//! service key: `POST /v1/internal/identity/verify-token` runs the workload
//! verifier on a token an administrator pastes, without side effects;
//! `GET /v1/internal/identity/network-classification` says what the audit
//! writer classifies client addresses with (which cloud range files and IP
//! intelligence databases are loaded, how old the ranges are), never a path.
//!
//! `GET /v1/internal/identity/trust-bundles/{idp_server_id}` answers how
//! this instance serves a `spiffe` identity provider's trust bundles (the
//! provider's state and each source's, the merged authorities, the
//! revocation caches, the tenant's denial count, this instance's id).
//!
//! The token is verified against the named identity provider as
//! authentication verifies it (purpose: a governed route; the token exchange
//! for an exchange-only kind), and every check is reported in a fixed order.
//! For an `aws_iam` provider the token is a signed STS request: it is checked
//! as the token exchange checks it, and sent to STS (`GetCallerIdentity`
//! reads the caller and changes nothing).
//! Nothing is written: no proxy log row, no refused-credential record, no
//! verified-token cache entry, and an unknown key id is reported, never
//! fetched (the forced-refetch slot is not taken). The token itself is never
//! logged and never returned; of its claims, only the registered ones are.

use std::sync::Arc;

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{get, post};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::middleware::tenant::TenantContext;
use crate::models::auth::{AuthContext, AuthType, Credential, CredentialDetail};
use crate::services::SharedState;
use crate::services::token_service::aws_sts::{self, HttpSts, Sts};
use crate::services::token_service::{arn, exchange};
use crate::services::url_params::Path;
use crate::services::workload_identity::{
    Check, CheckStatus, Outcome, Purpose, Run, Verification, WorkloadKind,
};

/// The route's path. [`router`] declares it whole: it is merged, not nested.
pub const VERIFY_TOKEN_PATH: &str = "/v1/internal/identity/verify-token";

/// The classification status route's path.
pub const NETWORK_CLASSIFICATION_PATH: &str = "/v1/internal/identity/network-classification";

/// The longest token accepted, in bytes.
pub const MAX_TOKEN_BYTES: usize = 16 * 1024;

/// Every check, in the order the response lists them.
pub const CHECKS: [&str; 22] = [
    "format",
    "idp",
    "issuer",
    "key",
    "algorithm",
    "signature",
    "audience",
    "expiry",
    "not_before",
    "issued_at",
    "lifetime",
    "subject",
    "spiffe_id",
    "trust_domain",
    "aws_request",
    "aws_sts",
    "aws_principal",
    "agent",
    "required_claims",
    "credential_binding",
    "acting_group",
    "policy",
];

const SPIFFE_CHECKS: [&str; 2] = ["spiffe_id", "trust_domain"];
const AWS_CHECKS: [&str; 3] = ["aws_request", "aws_sts", "aws_principal"];

/// The internal identity routes (merged into the application as they are).
pub fn router() -> Router<SharedState> {
    router_with_sts(Arc::new(HttpSts::aws()))
}

/// The routes, asking `sts` for an `aws_iam` provider's signed request: AWS
/// STS in the gateway ([`router`]), a stand-in in tests.
pub fn router_with_sts(sts: Arc<dyn Sts>) -> Router<SharedState> {
    Router::new()
        // Each path whole, as written (the route scans read them so); the
        // constants name the same paths for callers and tests.
        .route(
            "/v1/internal/identity/pop-capabilities",
            axum::routing::get(pop_capabilities),
        )
        .route(
            "/v1/internal/identity/verify-certificate",
            post(verify_certificate),
        )
        .route(
            "/.well-known/brutor-session-keys.json",
            axum::routing::get(session_keys),
        )
        .route(
            "/v1/internal/identity/verify-token",
            post(move |state, headers, caller, tenant, body| {
                let sts = Arc::clone(&sts);
                async move { verify_token(state, headers, caller, tenant, body, sts.as_ref()).await }
            }),
        )
        .route(
            "/v1/internal/identity/network-classification",
            get(network_classification),
        )
        .route(
            "/v1/internal/identity/trust-bundles/{idp_server_id}",
            get(trust_bundle_status),
        )
}

/// What the network classification has loaded: the cloud range files
/// (provider, fetch time, hash, prefixes, whether loaded and why not,
/// whether stale) and the IP intelligence databases (type, build time,
/// whether loaded). The platform service key only.
async fn network_classification(
    State(state): State<SharedState>,
    headers: HeaderMap,
    caller: crate::routes::request::UnaddressedCaller,
    tenant: Option<axum::Extension<TenantContext>>,
) -> Response {
    let Some(axum::Extension(tenant)) = tenant else {
        return refusal(StatusCode::UNAUTHORIZED, "tenant context required");
    };
    if let Err(denied) = crate::services::service_auth::require_platform_key(
        &state,
        &headers,
        &tenant.tenant_id,
        &caller.0,
    )
    .await
    {
        return denied.into();
    }
    let status = state
        .network_classification
        .snapshot()
        .status_json(brutor_time::UtcDateTime::now());
    (StatusCode::OK, Json(status)).into_response()
}

/// How this instance serves the trust bundles of the tenant's provider
/// `idp_server_id`: the status shape of `mtls::bundles::TrustBundles::status`.
/// A provider of another tenant, one that is not OpenID Connect (a stored
/// SAML provider holds no trust bundle), or none is `404`; one of this tenant that
/// this instance holds no bundle of yet (not loaded, no source, not an
/// enabled `spiffe` provider) answers `not_loaded`.
async fn trust_bundle_status(
    State(state): State<SharedState>,
    headers: HeaderMap,
    caller: crate::routes::request::UnaddressedCaller,
    tenant: Option<axum::Extension<TenantContext>>,
    Path(idp_server_id): Path<String>,
) -> Response {
    let Some(axum::Extension(tenant)) = tenant else {
        return refusal(StatusCode::UNAUTHORIZED, "tenant context required");
    };
    let tenant_id = tenant.tenant_id;
    if let Err(denied) =
        crate::services::service_auth::require_platform_key(&state, &headers, &tenant_id, &caller.0)
            .await
    {
        return denied.into();
    }
    let bundles = state.pop.bundles();
    let now = brutor_time::UtcDateTime::now();
    match bundles.tenant_of(&idp_server_id) {
        Some(owner) if owner == tenant_id => match bundles.status(&idp_server_id, now) {
            Some(status) => (StatusCode::OK, Json(status)).into_response(),
            None => refusal(
                StatusCode::NOT_FOUND,
                "no such identity provider in this tenant",
            ),
        },
        // Another tenant's provider: the same answer as none (no oracle);
        // so is a provider of another protocol (below).
        Some(_) => refusal(
            StatusCode::NOT_FOUND,
            "no such identity provider in this tenant",
        ),
        None => {
            let exists: Result<Option<i32>, sqlx::Error> = sqlx::query_scalar(
                "SELECT 1 FROM idp_servers WHERE tenant_id = $1 AND id = $2 AND protocol = 'oidc'",
            )
            .bind(&tenant_id)
            .bind(&idp_server_id)
            .fetch_optional(&state.db)
            .await;
            match exists {
                Ok(Some(_)) => (
                    StatusCode::OK,
                    Json(json!({
                        "state": "not_loaded",
                        "instance_id": bundles.instance_id(),
                        "sources": [],
                        "authorities": [],
                        "jwt_authorities": [],
                        "jwt_kid_conflicts": [],
                        "denials": bundles.denials().count(&tenant_id),
                    })),
                )
                    .into_response(),
                Ok(None) => refusal(
                    StatusCode::NOT_FOUND,
                    "no such identity provider in this tenant",
                ),
                Err(e) => {
                    tracing::error!(error = %e, "trust bundle status: the identity provider could not be read");
                    refusal(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "the identity provider could not be read",
                    )
                }
            }
        }
    }
}

/// What this replica offers for proof of possession: the control plane's
/// credential form registry asks it whether the certificate forms are
/// offered (platform service key and `X-Tenant-ID`, as `verify-token`).
pub const POP_CAPABILITIES_PATH: &str = "/v1/internal/identity/pop-capabilities";

/// The public JWK Set of the session issuers' keys (staged keys included,
/// each with its status): for verifiers outside the gateway; the gateway
/// reads the keys from the database and never fetches this.
pub const SESSION_KEYS_PATH: &str = "/.well-known/brutor-session-keys.json";

async fn pop_capabilities(
    State(state): State<SharedState>,
    headers: HeaderMap,
    caller: crate::routes::request::UnaddressedCaller,
    tenant: Option<axum::Extension<TenantContext>>,
) -> Response {
    let Some(axum::Extension(tenant)) = tenant else {
        return refusal(StatusCode::UNAUTHORIZED, "tenant context required");
    };
    if let Err(denied) = crate::services::service_auth::require_platform_key(
        &state,
        &headers,
        &tenant.tenant_id,
        &caller.0,
    )
    .await
    {
        return denied.into();
    }
    (
        StatusCode::OK,
        Json(pop_capabilities_answer(&state, &tenant.tenant_id)),
    )
        .into_response()
}

/// The capability answer of the instance `state` is: its proof-of-possession
/// capabilities ([`pop_capabilities_of`]), with the name an extension gives
/// the instance when it gives one (`AppState::instance_name`).
pub fn pop_capabilities_answer(state: &crate::services::AppState, tenant_id: &str) -> Value {
    let mut answer = pop_capabilities_of(&state.pop, tenant_id);
    if let (Some((member, name)), Some(object)) =
        (state.instance_name.get(), answer.as_object_mut())
    {
        object.insert(member.to_string(), Value::String(name.to_string()));
    }
    answer
}

/// The capability answer of an instance whose proof-of-possession services
/// are `pop`.
pub fn pop_capabilities_of(pop: &crate::services::dpop::PopServices, tenant_id: &str) -> Value {
    use crate::config::tls::ForwardedClientCert;
    let test = pop.forwarded_self_test();
    let mode = test.mode();
    let state = test.state();
    let mtls_listener = pop.mtls_public_url().is_some();
    // DPoP is offered while the tenant's token-endpoint nonce can be issued
    // (the keyring derives its key).
    let dpop = pop
        .current_nonce(tenant_id, crate::services::dpop_nonce::NonceAudience::Token)
        .is_ok();
    json!({
        "dpop": dpop,
        "mtls_listener": mtls_listener,
        "mtls_public_url": crate::services::address::mtls_url(pop.mtls_public_url()),
        "proxy_listener": pop.proxy_listener(),
        "forwarded_client_cert": mode.as_str(),
        "forwarded_self_test": state.as_str(),
        "certificate_forms_available": mtls_listener
            || (mode != ForwardedClientCert::Off && test.honours_any(brutor_time::UtcDateTime::now())),
    })
}

#[utoipa::path(
    get,
    path = "/.well-known/brutor-session-keys.json",
    tag = "OAuth",
    summary = "The public keys that verify administrator and Portal sessions",
    description = "Unauthenticated. An RFC 7517 JWK Set of the session issuers' keys the \
                   gateway holds: staged ones (not yet signing), the active one and retiring ones \
                   before their end, each with `brutor_status` and `brutor_issuer` \
                   (`admin-session` or `portal-session`). Select the key by the session token's \
                   `kid`. The gateway itself reads the keys from the database.",
    responses(
        (status = 200, description = "The JWK Set", body = crate::services::token_service::jwks::JwkSet),
    ),
)]
pub async fn session_keys(State(state): State<SharedState>) -> Response {
    let mut response = (
        StatusCode::OK,
        Json(state.credential_verifiers.session_keys().jwks()),
    )
        .into_response();
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("public, max-age=60"),
    );
    response
}

/// Runs the certificate verification on a chain an administrator pastes,
/// without side effects (no proxy log row, no refused-credential record;
/// a fetched revocation status is cached as on any request).
pub const VERIFY_CERTIFICATE_PATH: &str = "/v1/internal/identity/verify-certificate";

/// The longest PEM chain accepted, in bytes.
pub const MAX_CERTIFICATE_PEM_BYTES: usize = 64 * 1024;

/// Every check of the verify-certificate route, in the order it lists them
/// (the order the certificate path checks them in).
pub const CERTIFICATE_CHECKS: [&str; 17] = [
    "format",
    "chain_size",
    "leaf_profile",
    "spiffe_id",
    "lifetime",
    "trust_domain",
    "distrust",
    "bundle",
    "chain",
    "validity",
    "denied",
    "revocation_published",
    "revocation",
    "agent",
    "credential_binding",
    "acting_group",
    "policy",
];

/// What the route says of every answer: a certificate proves nothing of
/// possession by itself.
pub const CERTIFICATE_NOTE: &str =
    "A certificate is public: this checks the chain and the mapping, not possession of the key.";

/// The check a certificate refusal is reported under.
pub fn certificate_check_of(refusal: crate::mtls::CertRefusal) -> &'static str {
    use crate::mtls::CertRefusal as R;
    match refusal {
        R::Malformed => "format",
        R::ChainTooLong => "chain_size",
        R::Profile => "leaf_profile",
        R::San | R::SpiffeId => "spiffe_id",
        R::Lifetime => "lifetime",
        R::TrustDomainUnknown => "trust_domain",
        R::TrustDomainDistrusted => "distrust",
        R::TrustBundleUnavailable => "bundle",
        R::ChainUntrusted => "chain",
        R::Validity => "validity",
        R::Denied => "denied",
        R::RevocationUnsupported | R::RevocationUnpublished => "revocation_published",
        R::Revoked | R::CertificateStatusUnavailable => "revocation",
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyCertificateRequest {
    idp_server_id: String,
    certificate_pem: String,
    #[serde(default)]
    resource_group_id: Option<String>,
}

async fn verify_certificate(
    State(state): State<SharedState>,
    headers: HeaderMap,
    caller: crate::routes::request::UnaddressedCaller,
    tenant: Option<axum::Extension<TenantContext>>,
    body: axum::body::Bytes,
) -> Response {
    let Some(axum::Extension(tenant)) = tenant else {
        return refusal(StatusCode::UNAUTHORIZED, "tenant context required");
    };
    let tenant_id = tenant.tenant_id;
    if let Err(denied) =
        crate::services::service_auth::require_platform_key(&state, &headers, &tenant_id, &caller.0)
            .await
    {
        return denied.into();
    }
    // The body is never echoed, and a parse error says nothing of it.
    let Ok(request) = serde_json::from_slice::<VerifyCertificateRequest>(&body) else {
        return refusal(
            StatusCode::UNPROCESSABLE_ENTITY,
            "the body must be {\"idp_server_id\", \"certificate_pem\", \"resource_group_id\"}",
        );
    };
    if request.certificate_pem.is_empty()
        || request.certificate_pem.len() > MAX_CERTIFICATE_PEM_BYTES
    {
        return refusal(
            StatusCode::UNPROCESSABLE_ENTITY,
            "the certificate_pem must be 1 to 65536 bytes",
        );
    }
    match certificate_report(&state, &tenant_id, &request).await {
        Ok(report) => (StatusCode::OK, Json(report)).into_response(),
        Err(unavailable) => refusal(StatusCode::SERVICE_UNAVAILABLE, unavailable),
    }
}

/// The `acting_group` check of a group the agent is a member of: failed while
/// nothing may act in it (`TenantGate::holds_group`), as its calls are.
async fn acts_in(
    state: &crate::services::AppState,
    tenant_id: &str,
    group: &str,
    name: Option<&str>,
) -> Result<Check, &'static str> {
    let held = state
        .tenant_gate
        .holds_group(&state.db, tenant_id, group)
        .await
        .map_err(|_| "the acting group could not be read")?;
    let acts = format!("acts in {}", name.unwrap_or(group));
    Ok(match held {
        None => entry("acting_group", CheckStatus::Pass, acts),
        Some(block) => entry(
            "acting_group",
            CheckStatus::Fail,
            format!("{}: {acts}. {}", block.code, block.message),
        ),
    })
}

/// One check's entry.
fn entry(check: &'static str, status: CheckStatus, detail: impl Into<String>) -> Check {
    Check {
        check,
        status,
        detail: detail.into(),
    }
}

/// The report of the certificate path on `request.certificate_pem` for
/// `tenant_id`: every check in [`CERTIFICATE_CHECKS`] order, those before
/// the first failure passed, those after it skipped.
async fn certificate_report(
    state: &crate::services::AppState,
    tenant_id: &str,
    request: &VerifyCertificateRequest,
) -> Result<Value, &'static str> {
    use crate::models::auth::PresentedForm;
    use crate::mtls::{CertificateSource, PeerChain, PresentedCertificate};

    let mut checks: Vec<Check> = Vec::new();
    let mut report = json!({
        "verified": false,
        "certificate": Value::Null,
        "agent": Value::Null,
        "credential_binding": Value::Null,
        "acting_group": Value::Null,
        "level": Value::Null,
        "verdict": Value::Null,
        "note": CERTIFICATE_NOTE,
    });
    let finish = |checks: Vec<Check>, mut report: Value| -> Value {
        let failed_at = checks
            .iter()
            .find(|c| c.status == CheckStatus::Fail)
            .and_then(|c| CERTIFICATE_CHECKS.iter().position(|n| *n == c.check));
        let listed: Vec<Value> = CERTIFICATE_CHECKS
            .iter()
            .enumerate()
            .map(
                |(at, name)| match checks.iter().find(|c| c.check == *name) {
                    Some(c) => {
                        json!({"check": c.check, "status": c.status.as_str(), "detail": c.detail})
                    }
                    None => {
                        // A certificate check before the failing one passed (the
                        // verification stops at its first refusal).
                        let passed = failed_at.is_some_and(|f| at < f)
                            && CERTIFICATE_CHECKS[..13].contains(name);
                        let status = if passed {
                            CheckStatus::Pass
                        } else {
                            CheckStatus::Skipped
                        };
                        json!({"check": name, "status": status.as_str(), "detail": ""})
                    }
                },
            )
            .collect();
        report["checks"] = Value::Array(listed);
        report
    };

    // format: PEM of certificates only (a private key pasted by mistake
    // is refused, and never echoed).
    let Some(ders) = crate::services::trusted_proxies::pem_certificates(&request.certificate_pem)
    else {
        checks.push(entry(
            "format",
            CheckStatus::Fail,
            "certificate_malformed: the text is not PEM of CERTIFICATE blocks only",
        ));
        return Ok(finish(checks, report));
    };
    let chain = PeerChain::new(
        ders.into_iter()
            .map(rustls::pki_types::CertificateDer::from)
            .collect(),
    );
    let Some(chain) = chain else {
        checks.push(entry(
            "format",
            CheckStatus::Fail,
            "certificate_malformed: the text holds no certificate",
        ));
        return Ok(finish(checks, report));
    };
    let presented =
        PresentedCertificate::new(CertificateSource::Direct, chain, &state.config.tls.limits);
    let now = brutor_time::UtcDateTime::now();
    let verified = match presented {
        Ok(presented) => {
            crate::mtls::svid::verify_for_tenant(state.pop.trust(), tenant_id, &presented, now)
                .await
        }
        Err(refused) => Err(refused),
    };
    let identity = match verified {
        Ok(identity) => identity,
        Err(refused) => {
            let reason = crate::services::auth::CertificateReason::Svid(refused);
            checks.push(entry(
                certificate_check_of(refused),
                CheckStatus::Fail,
                format!("{}: {}", refused.code(), reason.sentence()),
            ));
            return Ok(finish(checks, report));
        }
    };
    report["certificate"] = json!({
        "spiffe_id": identity.spiffe_id,
        "sha256_prefix": &identity.leaf_sha256[..16],
        "x5t_s256": identity.x5t_s256,
        "not_before": identity.not_before.to_rfc3339(),
        "not_after": identity.not_after.to_rfc3339(),
        "lifetime_s": identity.lifetime_s,
    });
    // The trust domain is the named provider's (the route reports on one
    // identity provider).
    if identity.idp_server_id != request.idp_server_id {
        checks.push(entry(
            "trust_domain",
            CheckStatus::Fail,
            "certificate_trust_domain_unknown: the certificate's trust domain is another identity \
             provider's",
        ));
        return Ok(finish(checks, report));
    }
    for name in &CERTIFICATE_CHECKS[..13] {
        checks.push(entry(name, CheckStatus::Pass, ""));
    }

    // agent
    let agent = crate::services::workload_identity::certificate_agent(
        &state.db,
        tenant_id,
        &identity.idp_server_id,
        &identity.spiffe_id,
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "verify-certificate: agent identities unreadable");
        "the agent identities could not be read"
    })?;
    let Some(agent) = agent else {
        checks.push(entry(
            "agent",
            CheckStatus::Fail,
            format!(
                "certificate_agent_unknown: no agent identity names {}",
                identity.spiffe_id
            ),
        ));
        return Ok(finish(checks, report));
    };
    report["agent"] = json!({"id": agent.agent_id, "name": agent.name, "stands": agent.stands});
    if !agent.stands {
        checks.push(entry(
            "agent",
            CheckStatus::Fail,
            format!("{} is disabled, revoked, expired or not active", agent.name),
        ));
        return Ok(finish(checks, report));
    }
    if agent.requires_claims {
        checks.push(entry(
            "agent",
            CheckStatus::Fail,
            "certificate_agent_requires_claims: the agent pins claims, which a certificate cannot \
             carry",
        ));
        return Ok(finish(checks, report));
    }
    checks.push(entry("agent", CheckStatus::Pass, agent.name.clone()));

    // credential_binding
    let Some(binding) = agent.credential_binding else {
        checks.push(entry(
            "credential_binding",
            CheckStatus::Fail,
            "the agent identity's credential binding cannot be read",
        ));
        return Ok(finish(checks, report));
    };
    report["credential_binding"] = json!(binding.as_str());
    if !binding.admits(PresentedForm::Certificate) {
        let refused = crate::models::auth::BindingRefusal {
            agent_id: agent.agent_id.clone(),
            agent_name: agent.name.clone(),
            required: binding,
            presented: PresentedForm::Certificate,
        };
        checks.push(entry(
            "credential_binding",
            CheckStatus::Fail,
            format!("CREDENTIAL_BINDING_REQUIRED: {}", refused.sentence()),
        ));
        return Ok(finish(checks, report));
    }
    checks.push(entry(
        "credential_binding",
        CheckStatus::Pass,
        format!("{}: a certificate is admitted", binding.as_str()),
    ));

    // acting_group
    let group = match crate::services::auth::agent_acting_group(
        &state.db,
        tenant_id,
        &agent.agent_id,
        request.resource_group_id.as_deref(),
    )
    .await
    {
        Ok(group) => group,
        Err(crate::services::auth::AuthError::Internal(_)) => {
            return Err("the agent's groups could not be read");
        }
        Err(refused) => {
            checks.push(entry(
                "acting_group",
                CheckStatus::Fail,
                refused.to_string(),
            ));
            return Ok(finish(checks, report));
        }
    };
    let name: Option<String> = sqlx::query_scalar(
        "SELECT COALESCE(NULLIF(display_name, ''), name) FROM resource_groups \
          WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(&group)
    .fetch_optional(&state.db)
    .await
    .map_err(|_| "the acting group could not be read")?;
    report["acting_group"] = json!({"id": group, "name": name});
    checks.push(acts_in(state, tenant_id, &group, name.as_deref()).await?);

    // policy
    let Some(credential) = Credential::x509_svid(&identity.spiffe_id, &identity.leaf_sha256) else {
        checks.push(entry(
            "spiffe_id",
            CheckStatus::Fail,
            "certificate_spiffe_id: the SPIFFE ID does not fit a credential reference",
        ));
        return Ok(finish(checks, report));
    };
    let auth = crate::services::auth::x509_auth_context(
        tenant_id,
        credential,
        (identity, CertificateSource::Direct),
        agent.agent_id.clone(),
        group,
        None,
    );
    let call = crate::services::identity_policy::policy_for_call(state, &auth)
        .await
        .map_err(|_| "the identity policy could not be read")?;
    let verdict = crate::services::identity_policy::judge(&auth, &call.resolved.effective);
    let met = !matches!(
        verdict.outcome,
        crate::services::identity_policy::Outcome::Refused
    );
    checks.push(entry(
        "policy",
        if met {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
        format!(
            "{} (requires {})",
            verdict.outcome.as_str(),
            verdict.required.as_str()
        ),
    ));
    report["verdict"] = json!({
        "outcome": verdict.outcome.as_str(),
        "reason": verdict.reason.map(|r| r.as_str()),
        "required": verdict.required.as_str(),
        "ai_system_id": call.ai_system.as_ref().map(|(id, _)| id),
    });
    report["level"] = json!("workload_pop");
    report["verified"] = json!(met);
    Ok(finish(checks, report))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyTokenRequest {
    idp_server_id: String,
    token: String,
    #[serde(default)]
    resource_group_id: Option<String>,
}

fn refusal(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({"error": {"message": message}}))).into_response()
}

async fn verify_token(
    State(state): State<SharedState>,
    headers: HeaderMap,
    caller: crate::routes::request::UnaddressedCaller,
    tenant: Option<axum::Extension<TenantContext>>,
    body: axum::body::Bytes,
    sts: &dyn Sts,
) -> Response {
    let Some(axum::Extension(tenant)) = tenant else {
        return refusal(StatusCode::UNAUTHORIZED, "tenant context required");
    };
    let tenant_id = tenant.tenant_id;
    if let Err(denied) =
        crate::services::service_auth::require_platform_key(&state, &headers, &tenant_id, &caller.0)
            .await
    {
        return denied.into();
    }
    // The body is never echoed, and a parse error says nothing of it.
    let Ok(request) = serde_json::from_slice::<VerifyTokenRequest>(&body) else {
        return refusal(
            StatusCode::UNPROCESSABLE_ENTITY,
            "the body must be {\"idp_server_id\", \"token\", \"resource_group_id\"}",
        );
    };
    if request.token.is_empty() || request.token.len() > MAX_TOKEN_BYTES {
        return refusal(
            StatusCode::UNPROCESSABLE_ENTITY,
            "the token must be 1 to 16384 bytes",
        );
    }
    match verify_report(&state, sts, &tenant_id, &request).await {
        Ok(report) => (StatusCode::OK, Json(report)).into_response(),
        Err(unavailable) => refusal(StatusCode::SERVICE_UNAVAILABLE, unavailable),
    }
}

/// What is read of `idp_server_id` in `tenant_id` before verifying: its
/// kind decides the purpose and which checks apply; an `aws_iam` provider's
/// server id and whether it is enabled are what its signed request is held
/// to.
struct IdpRead {
    kind: Option<WorkloadKind>,
    aws_server_id: Option<String>,
    enabled: bool,
}

async fn idp_read(
    state: &crate::services::AppState,
    tenant_id: &str,
    idp_server_id: &str,
) -> Result<Option<IdpRead>, sqlx::Error> {
    let row: Option<(Option<String>, Option<String>, bool)> = sqlx::query_as(
        "SELECT workload_kind, aws_server_id, enabled FROM idp_servers \
          WHERE tenant_id = $1 AND id = $2 AND (protocol = 'oidc' OR protocol = 'aws_iam')",
    )
    .bind(tenant_id)
    .bind(idp_server_id)
    .fetch_optional(&state.db)
    .await?;
    Ok(row.map(|(kind, aws_server_id, enabled)| IdpRead {
        kind: kind.as_deref().and_then(WorkloadKind::parse),
        aws_server_id,
        enabled,
    }))
}

async fn verify_report(
    state: &crate::services::AppState,
    sts: &dyn Sts,
    tenant_id: &str,
    request: &VerifyTokenRequest,
) -> Result<Value, &'static str> {
    let idp = idp_read(state, tenant_id, &request.idp_server_id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "verify-token: identity provider unreadable");
            "the identity provider could not be read"
        })?;
    let kind = idp.as_ref().and_then(|idp| idp.kind);
    let exchange_only = kind.is_some_and(WorkloadKind::exchange_only);
    let purpose = if exchange_only {
        Purpose::Exchange
    } else {
        Purpose::Governed
    };

    let mut checks: Vec<Check> = Vec::new();
    let verification = if kind == Some(WorkloadKind::AwsIam) {
        let aws_idp = idp
            .as_ref()
            .map(|idp| (idp.aws_server_id.clone(), idp.enabled));
        let found = aws_verification(
            state,
            sts,
            tenant_id,
            (&request.idp_server_id, aws_idp),
            &request.token,
        )
        .await?;
        checks.extend(found.checks.iter().cloned());
        found
    } else {
        let run = Run {
            purpose,
            idp_server_id: Some(&request.idp_server_id),
            report: true,
            may_refetch: false,
            bundles: state.pop.bundles(),
        };
        let found =
            crate::services::workload_identity::verify(&state.db, tenant_id, &request.token, run)
                .await;
        checks.extend(found.checks.iter().cloned());
        found
    };
    let verification = Some(verification);

    let mut agent_json = Value::Null;
    let mut acting_group_json = Value::Null;
    let mut verdict_json = Value::Null;
    let mut level = Value::Null;
    let mut verified = false;
    if let Some(found) = &verification {
        if let Some(agent) = &found.agent {
            agent_json = json!({"id": agent.id, "name": agent.name, "stands": agent.stands});
        }
        if let Outcome::Agent { agent, .. } = &found.outcome
            && binding_check(&mut checks, agent, exchange_only)
        {
            verified = true;
            level = json!("workload");
            // The acting group, read as authentication reads it.
            match crate::services::auth::agent_acting_group(
                &state.db,
                tenant_id,
                &agent.agent_id,
                request.resource_group_id.as_deref(),
            )
            .await
            {
                Ok(group) => {
                    let name: Option<String> = sqlx::query_scalar(
                        "SELECT COALESCE(NULLIF(display_name, ''), name) FROM resource_groups \
                          WHERE tenant_id = $1 AND id = $2",
                    )
                    .bind(tenant_id)
                    .bind(&group)
                    .fetch_optional(&state.db)
                    .await
                    .map_err(|_| "the acting group could not be read")?;
                    acting_group_json = json!({"id": group, "name": name});
                    checks.push(acts_in(state, tenant_id, &group, name.as_deref()).await?);
                    let auth = context_of(tenant_id, agent, &group);
                    match crate::services::identity_policy::policy_for_call(state, &auth).await {
                        Ok(call) => {
                            let verdict = crate::services::identity_policy::judge(
                                &auth,
                                &call.resolved.effective,
                            );
                            let met = !matches!(
                                verdict.outcome,
                                crate::services::identity_policy::Outcome::Refused
                            );
                            checks.push(Check {
                                check: "policy",
                                status: if met {
                                    CheckStatus::Pass
                                } else {
                                    CheckStatus::Fail
                                },
                                detail: format!(
                                    "{} (requires {})",
                                    verdict.outcome.as_str(),
                                    verdict.required.as_str()
                                ),
                            });
                            verdict_json = json!({
                                "outcome": verdict.outcome.as_str(),
                                "reason": verdict.reason.map(|r| r.as_str()),
                                "required": verdict.required.as_str(),
                                "ai_system_id": call.ai_system.as_ref().map(|(id, _)| id),
                            });
                        }
                        Err(_) => return Err("the identity policy could not be read"),
                    }
                }
                Err(crate::services::auth::AuthError::Internal(_)) => {
                    return Err("the agent's groups could not be read");
                }
                Err(refusal) => checks.push(Check {
                    check: "acting_group",
                    status: CheckStatus::Fail,
                    detail: refusal.to_string(),
                }),
            }
        }
        if matches!(found.outcome, Outcome::Unavailable) {
            return Err("the token could not be verified: a store was unreadable");
        }
    }

    let applies = |name: &str| {
        (!SPIFFE_CHECKS.contains(&name) || kind == Some(WorkloadKind::Spiffe))
            && (!AWS_CHECKS.contains(&name) || kind == Some(WorkloadKind::AwsIam))
    };
    let listed: Vec<Value> = CHECKS
        .iter()
        .filter(|name| applies(name))
        .map(|name| match checks.iter().find(|c| c.check == *name) {
            Some(c) => json!({"check": c.check, "status": c.status.as_str(), "detail": c.detail}),
            None => json!({"check": name, "status": CheckStatus::Skipped.as_str(), "detail": ""}),
        })
        .collect();

    Ok(json!({
        "verified": verified,
        "usable_on": match (verified, exchange_only) {
            (false, _) => Value::Null,
            (true, true) => json!("token_exchange_only"),
            (true, false) => json!("governed_routes"),
        },
        "checks": listed,
        "claims": verification.as_ref().and_then(|v| v.claims.clone()),
        "agent": agent_json,
        "acting_group": acting_group_json,
        "level": level,
        "verdict": verdict_json,
    }))
}

/// The `credential_binding` check of a verified token: whether the agent's
/// binding admits the token as it would be presented (a bearer token on a
/// governed route; at the token exchange, with or without a DPoP proof). A
/// binding that refuses it fails the check with the form it would need.
fn binding_check(
    checks: &mut Vec<Check>,
    agent: &crate::services::workload_identity::ResolvedAgent,
    exchange_only: bool,
) -> bool {
    use crate::models::auth::{PresentedForm, exchange_admits};
    let binding = agent.credential_binding;
    let (status, detail) = if exchange_only {
        match (
            exchange_admits(binding, false),
            exchange_admits(binding, true),
        ) {
            (Ok(()), _) => (
                CheckStatus::Pass,
                format!("{}: the exchange issues a token", binding.as_str()),
            ),
            (Err(_), Ok(())) => (
                CheckStatus::Pass,
                format!(
                    "{}: the exchange issues a token only with a DPoP proof",
                    binding.as_str()
                ),
            ),
            (Err(code), Err(_)) => (
                CheckStatus::Fail,
                format!(
                    "{code}: Agent '{}' must authenticate with {}; the exchange issues it nothing",
                    agent.name,
                    binding.requirement()
                ),
            ),
        }
    } else if binding.admits(PresentedForm::Bearer) {
        (
            CheckStatus::Pass,
            format!("{}: a bearer token is admitted", binding.as_str()),
        )
    } else {
        let refused = crate::models::auth::BindingRefusal {
            agent_id: agent.agent_id.clone(),
            agent_name: agent.name.clone(),
            required: binding,
            presented: PresentedForm::Bearer,
        };
        (
            CheckStatus::Fail,
            format!("CREDENTIAL_BINDING_REQUIRED: {}", refused.sentence()),
        )
    };
    let pass = status == CheckStatus::Pass;
    checks.push(Check {
        check: "credential_binding",
        status,
        detail,
    });
    pass
}

/// Verify a signed AWS STS request (`token`) against the `aws_iam` provider
/// `idp_server_id`, as the token exchange verifies it: the request (its
/// shape, the provider's server id signed into it, its date), STS's answer,
/// the principal, the agent it names and that agent's pinned claims. The
/// JWT checks do not apply and are listed as skipped.
async fn aws_verification(
    state: &crate::services::AppState,
    sts: &dyn Sts,
    tenant_id: &str,
    (idp_server_id, idp): (&str, Option<(Option<String>, bool)>),
    token: &str,
) -> Result<Verification, &'static str> {
    let mut found = Verification {
        outcome: Outcome::NotVerifiable,
        checks: Vec::new(),
        claims: None,
        idp: None,
        agent: None,
    };
    let fail = |found: &mut Verification, check: &'static str, detail: String| {
        found.checks.push(Check {
            check,
            status: CheckStatus::Fail,
            detail,
        });
    };
    let pass = |found: &mut Verification, check: &'static str, detail: String| {
        found.checks.push(Check {
            check,
            status: CheckStatus::Pass,
            detail,
        });
    };

    let server_id = match idp {
        Some((Some(server_id), true))
            if !crate::services::workload_audience::own_server_id(&server_id) =>
        {
            fail(
                &mut found,
                "idp",
                format!("the server id {server_id} is not the host of your own gateway"),
            );
            return Ok(found);
        }
        Some((Some(server_id), true)) => {
            pass(&mut found, "idp", format!("AWS IAM, server id {server_id}"));
            server_id
        }
        Some((_, false)) => {
            fail(
                &mut found,
                "idp",
                "the identity provider is disabled".into(),
            );
            return Ok(found);
        }
        _ => {
            fail(
                &mut found,
                "idp",
                "the identity provider has no server id".into(),
            );
            return Ok(found);
        }
    };

    let request = match aws_sts::parse(token) {
        Ok(request) => request,
        Err(refused) => {
            fail(&mut found, "aws_request", refused.code().into());
            return Ok(found);
        }
    };
    if request.server_id() != server_id {
        fail(
            &mut found,
            "aws_request",
            format!(
                "{}: the request is signed for another server id",
                exchange::Refusal::AwsServerIdUnknown.code()
            ),
        );
        return Ok(found);
    }
    if let Err(refused) = request.check_fresh(brutor_time::UtcDateTime::now().unix_seconds()) {
        fail(&mut found, "aws_request", refused.code().into());
        return Ok(found);
    }
    pass(
        &mut found,
        "aws_request",
        format!("a signed GetCallerIdentity for {}", request.sts_url()),
    );

    let identity = match sts.get_caller_identity(&request).await {
        Ok(identity) => identity,
        Err(refused) => {
            fail(&mut found, "aws_sts", refused.code().into());
            return Ok(found);
        }
    };
    pass(&mut found, "aws_sts", "STS named the caller".into());

    let caller = match arn::normalise(&identity.arn, &identity.account, &identity.user_id) {
        Ok(caller) => caller,
        Err(refused) => {
            fail(&mut found, "aws_principal", refused.code().into());
            return Ok(found);
        }
    };
    pass(&mut found, "aws_principal", caller.subject.clone());

    let agent = exchange::aws_agent_row(&state.db, tenant_id, idp_server_id, &caller.subject)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "verify-token: agent identities unreadable");
            "the agent identities could not be read"
        })?;
    let Some(agent) = agent else {
        fail(
            &mut found,
            "agent",
            format!("no agent identity names {}", caller.subject),
        );
        return Ok(found);
    };
    found.agent = Some(crate::services::workload_identity::AgentFacts {
        id: agent.id.clone(),
        name: agent.name.clone(),
        stands: agent.stands,
    });
    if !agent.stands {
        fail(
            &mut found,
            "agent",
            format!("{} is disabled, revoked, expired or not active", agent.name),
        );
        found.outcome = Outcome::FallenAgent { agent_id: agent.id };
        return Ok(found);
    }
    pass(&mut found, "agent", agent.name.clone());

    if !agent.required_claims.is_null() {
        if let Err(misfit) =
            crate::services::workload_identity::claims_fit(&agent.required_claims, &caller.claims)
        {
            fail(&mut found, "required_claims", misfit);
            found.outcome = Outcome::ClaimsMismatch { agent_id: agent.id };
            return Ok(found);
        }
        pass(
            &mut found,
            "required_claims",
            "the pinned claims fit".into(),
        );
    }
    let Some(credential_binding) = agent.credential_binding else {
        fail(
            &mut found,
            "agent",
            "the agent identity's credential binding cannot be read".into(),
        );
        return Ok(found);
    };
    found.outcome = Outcome::Agent {
        agent: Box::new(crate::services::workload_identity::ResolvedAgent {
            name: agent.name.clone(),
            credential_binding,
            agent_id: agent.id,
            idp_server_id: idp_server_id.to_string(),
            idp_subject: caller.subject,
            software: None,
            // A signed request has no lifetime; the issued token's is the
            // exchange's to bound.
            token_lifetime_s: 0,
            identity_expires_at: None,
        }),
        exp: 0,
    };
    Ok(found)
}

/// The context authentication would make of this agent's token in `group`:
/// what the identity judge reads.
fn context_of(
    tenant_id: &str,
    agent: &crate::services::workload_identity::ResolvedAgent,
    group: &str,
) -> AuthContext {
    let credential = Credential::workload_token(&agent.idp_server_id, &agent.idp_subject)
        .unwrap_or(Credential {
            kind: crate::models::auth::CredentialKind::WorkloadToken,
            assurance: Some(crate::models::auth::CredentialAssurance::Workload),
            reference: None,
        });
    AuthContext {
        credential_kind: credential.kind,
        credential_assurance: credential.assurance,
        credential_ref: credential.reference,
        credential_detail: CredentialDetail {
            idp_server_id: Some(agent.idp_server_id.clone()),
            token_lifetime_s: Some(agent.token_lifetime_s),
            key_binding: None,
            possession: Default::default(),
            mcp_access: None,
        },
        identity_verdict: None,
        auth_type: AuthType::IdpOauth,
        tenant_id: tenant_id.to_string(),
        gateway_user_id: None,
        gateway_username: None,
        gateway_tenant_id: Some(tenant_id.to_string()),
        idp_user_id: Some(agent.idp_subject.clone()),
        idp_username: Some(agent.idp_subject.clone()),
        idp_email: None,
        api_key_id: None,
        api_key_name: None,
        api_key_scope: None,
        api_key_group_id: None,
        api_key_is_platform: false,
        api_key_user_id: None,
        allowed_skill_ids: None,
        client_ip: None,
        session_key: None,
        session_token_type: None,
        resolved_group_id: Some(group.to_string()),
        actor_agent_id: Some(agent.agent_id.clone()),
        agent_impl: crate::services::agent_impl::request_carriers(),
        admission_hold: None,
        fallback_admission: None,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_constants_name_the_declared_paths() {
        let source = include_str!("identity_internal.rs");
        for path in [
            super::POP_CAPABILITIES_PATH,
            super::VERIFY_CERTIFICATE_PATH,
            super::SESSION_KEYS_PATH,
            super::VERIFY_TOKEN_PATH,
        ] {
            assert!(source.contains(&format!("\"{path}\",\n")), "{path}");
        }
    }

    #[test]
    fn the_checks_are_listed_once_in_order() {
        let mut names = super::CHECKS.to_vec();
        names.dedup();
        assert_eq!(names.len(), super::CHECKS.len());
        assert_eq!(super::CHECKS[0], "format");
        assert_eq!(super::CHECKS[super::CHECKS.len() - 1], "policy");
    }
}
