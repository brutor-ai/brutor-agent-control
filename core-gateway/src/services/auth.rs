// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # Brutor Agent Control Core Gateway — Authentication Service
//!
//! This module implements the multi-strategy authentication "waterfall" for the gateway.
//! It resolves raw credentials into a unified `AuthContext` used for downstream
//! rate-limiting, guardrails, and provider routing.
//!
//! ### Authentication Strategies (in priority order):
//! 1. **API Keys**: Validates `sk_brutor_api_` keys against the database using SHA-256 hashing.
//! 2. **Gateway JWT**: Decodes internal `X-Gateway-Authorization` tokens for inter-service or dashboard access.
//!    Whether a token is a credential, and whether its session stands, is asked of the token-type
//!    registry (`services::credential_verifier`): a `typ` nobody registered is refused.
//! 3. **Brutor tokens**: a bearer whose JOSE header says `typ: brutor-at+jwt` is verified only as
//!    the token the token exchange issued (`services::token_service`), and never falls through.
//! 4. **Workload identity**: any other bearer is verified as an agent's own token against an
//!    identity provider of the tenant (`services::workload_identity`); anything else is refused.
//! 5. **Anonymous**: Optional fallback for public-facing health or version endpoints.
//!
//! An API key with allowed networks (`api_keys.allowed_cidrs`) is refused (403
//! `API_KEY_NETWORK_NOT_ALLOWED`, one refused row) when the client IP is in none of them or is
//! unknown; used from inside them with an expiry it reaches `bound_key`, which the identity judge
//! may still lower once the call's policy is known (`identity_policy::finalize_level`).
//!
//! Each strategy states the credential facts (`credential_kind`, `credential_assurance`,
//! `credential_ref`) of the context it makes, once, with a `models::auth::Credential` constructor.
//!
//! ### Performance & Security:
//! - **Background Updates**: API key usage counts and timestamps are updated via non-blocking `tokio::spawn`.
//! - **Hashed Verification**: Plaintext API keys are never compared; only SHA-256 hashes are used for DB lookups.
//! - **Context Injection**: The resulting `AuthContext` is passed through the request extensions to all handlers.

use std::time::{SystemTime, UNIX_EPOCH};

use axum::http::HeaderMap;
use sha2::{Digest, Sha256};
use sqlx::PgPool;

use crate::models::auth::{AuthContext, AuthType, Credential, GatewayJwtClaims};
use crate::models::db::ApiKey;
use crate::services::credential_verifier::{CredentialVerifiers, VerifiedCredential};
use crate::services::session_cookie::{CookieKind, Presented, SessionCookie};

/// Authenticate a proxy request using the multi-strategy priority:
///   1. API Key (X-API-Key or Authorization: Bearer sk_brutor_api_...)
///   2. Gateway JWT (X-Gateway-Authorization)
///   3. Workload identity (Authorization header, verified against the tenant's IdP)
///   4. Anonymous
///      Extract the caller's active resource group from the
///      `x-resource-group` request header. The portal stamps this on every
///      request to identify the workspace the user is currently in.
///
/// Returns `None` for a missing, empty, or whitespace-only header.
/// The value is **client-supplied** — callers MUST validate it against
/// the user's real group memberships before trusting it for access
/// scoping (see `system_server::filter_tools_by_group_access`).
pub(crate) fn active_group_from_headers(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-resource-group")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(String::from)
}

/// The resource group a workload-token agent acts in for this request:
/// ONE group, the binding an API key carries for a
/// key-authenticated caller.
///
/// * The agent's memberships are its rows in `resource_group_agent_members`
///   whose group is an active group of the request's tenant. A membership
///   of an inactive group, or of another tenant's group, is no membership
///   (a key of an inactive group is refused the same way).
/// * An agent with no membership is refused ([`AuthError::AgentNotBound`]),
///   whatever it names: no group's limits and policies would govern it.
/// * `requested` is the `x-resource-group` header. When the agent names a
///   group it is a member of, that group is the acting group. When it names
///   any other group — one it is not in, one that does not exist, another
///   tenant's — the request is refused ([`AuthError::GroupNotMember`]): the
///   agent is never served in the group it named and never moved to another
///   one.
/// * With no group named: the agent's group when it has exactly one. An
///   agent in several is refused ([`AuthError::GroupRequired`]): which group
///   governs a call is never guessed (an implicit choice is the kind of
///   scoping that later surprises an auditor).
///
/// A lookup that fails is an error, never "no group".
pub async fn agent_acting_group(
    db: &PgPool,
    tenant_id: &str,
    agent_id: &str,
    requested: Option<&str>,
) -> Result<String, AuthError> {
    let memberships: Vec<String> = sqlx::query_scalar(
        "SELECT m.group_id FROM resource_group_agent_members m \
           JOIN resource_groups rg ON rg.id = m.group_id \
          WHERE m.tenant_id = $1 AND m.agent_id = $2 \
            AND rg.tenant_id = $1 AND rg.is_active = true \
          ORDER BY m.joined_at, m.id",
    )
    .bind(tenant_id)
    .bind(agent_id)
    .fetch_all(db)
    .await
    .map_err(|e| AuthError::Internal(format!("agent group lookup failed: {e}")))?;
    acting_group_of(&memberships, requested).inspect_err(|refusal| {
        tracing::warn!(
            %tenant_id, %agent_id, requested_group = ?requested, %refusal,
            "workload agent refused: no acting group"
        );
    })
}

/// [`agent_acting_group`]'s rule, given the memberships.
fn acting_group_of(memberships: &[String], requested: Option<&str>) -> Result<String, AuthError> {
    match (memberships, requested) {
        ([], _) => Err(AuthError::AgentNotBound),
        (_, Some(named)) => memberships
            .iter()
            .find(|g| *g == named)
            .cloned()
            .ok_or(AuthError::GroupNotMember),
        ([only], None) => Ok(only.clone()),
        (_, None) => Err(AuthError::GroupRequired),
    }
}

/// Whether the agent identity an API key is bound to stands, as a column of
/// the statement that reads the key: enabled,
/// `active`, not revoked and not past `expires_at`, judged on the
/// database's clock exactly as the workload-token path judges it
/// (`workload_identity::resolve_agent_from_token`). NULL for a key bound to
/// no agent. Read with the key, with the agent's `credential_binding` (which
/// the key must satisfy) and name, on every request, so ending the agent ends
/// its key on the next call and no request pays a second round trip.
macro_rules! agent_stands_sql {
    () => {
        "CASE WHEN ak.agent_id IS NULL THEN NULL ELSE EXISTS ( \
           SELECT 1 FROM agent_identities ai \
            WHERE ai.id = ak.agent_id AND ai.tenant_id = ak.tenant_id \
              AND ai.enabled = true AND ai.status = 'active' \
              AND ai.revoked_at IS NULL \
              AND (ai.expires_at IS NULL OR ai.expires_at > now())) END AS agent_stands, \
         (SELECT ai.credential_binding FROM agent_identities ai \
           WHERE ai.id = ak.agent_id AND ai.tenant_id = ak.tenant_id) AS agent_credential_binding, \
         (SELECT ai.name FROM agent_identities ai \
           WHERE ai.id = ak.agent_id AND ai.tenant_id = ak.tenant_id) AS agent_name"
    };
}

/// The key row authentication reads: the key, and its allowed networks.
#[derive(sqlx::FromRow)]
struct KeyRow {
    #[sqlx(flatten)]
    key: ApiKey,
    allowed_cidrs: Option<sqlx::types::Json<serde_json::Value>>,
    /// The `credential_binding` of the agent identity the key is bound to,
    /// read with the key (NULL for a key bound to no agent).
    agent_credential_binding: Option<String>,
    /// That agent's name, for a binding refusal's sentence.
    agent_name: Option<String>,
}

/// The networks a key may be used from, read fail closed: `Ok(None)` for a
/// key with none; `Err` for a stored value the core cannot read (the key is
/// then refused from everywhere, and the operator told once per key).
fn key_networks(
    key_id: &str,
    stored: Option<&serde_json::Value>,
) -> Result<Option<Vec<crate::services::trusted_proxies::Cidr>>, ()> {
    let Some(stored) = stored.filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let parsed: Option<Vec<_>> = stored
        .as_array()
        .filter(|a| !a.is_empty())
        .and_then(|items| {
            items
                .iter()
                .map(|v| {
                    v.as_str()
                        .and_then(crate::services::trusted_proxies::Cidr::parse)
                })
                .collect()
        });
    match parsed {
        Some(cidrs) => Ok(Some(cidrs)),
        None => {
            static REPORTED: std::sync::OnceLock<dashmap::DashSet<String>> =
                std::sync::OnceLock::new();
            if REPORTED
                .get_or_init(dashmap::DashSet::new)
                .insert(key_id.to_string())
            {
                tracing::error!(
                    api_key_id = %key_id,
                    "API key refused: its allowed networks cannot be read; it is refused from \
                     every network until they are corrected"
                );
            }
            Err(())
        }
    }
}

/// The refusal of a network-bound key used from outside its networks: the
/// 403, and its one refused row on the route's surface (written at the next
/// flush of the refused-credential table).
fn key_network_refusal(key: &ApiKey, client_ip: Option<&str>) -> AuthError {
    let refusal = AuthError::KeyNetworkNotAllowed(key.name.clone());
    let credential = Credential::api_key(&key.id, false);
    let auth = AuthContext {
        credential_kind: credential.kind,
        credential_assurance: credential.assurance,
        credential_ref: credential.reference,
        credential_detail: Default::default(),
        identity_verdict: None,
        auth_type: AuthType::ApiKey,
        tenant_id: key.tenant_id.clone(),
        gateway_user_id: None,
        gateway_username: None,
        gateway_tenant_id: Some(key.tenant_id.clone()),
        idp_user_id: None,
        idp_username: None,
        idp_email: None,
        api_key_id: Some(key.id.clone()),
        api_key_name: Some(key.name.clone()),
        api_key_scope: Some(key.scope.clone()),
        api_key_group_id: key.group_id.clone(),
        api_key_is_platform: false,
        api_key_user_id: key.user_id,
        allowed_skill_ids: None,
        client_ip: client_ip.map(str::to_owned),
        session_key: None,
        session_token_type: None,
        resolved_group_id: key.group_id.clone(),
        actor_agent_id: key.agent_id.clone(),
        agent_impl: crate::services::agent_impl::request_carriers(),
        admission_hold: None,
        fallback_admission: None,
    };
    let (route, label, method) = crate::services::refused_agent_credential::current_request()
        .unwrap_or_else(|| {
            (
                None,
                crate::services::refused_agent_credential::ENDPOINT.to_string(),
                None,
            )
        });
    let (proxy_type, endpoint) = match route {
        Some(route) => (route.proxy_type, route.label),
        None => (crate::constants::proxy::OAUTH, label),
    };
    let sentence = refusal.to_string();
    let mut log = crate::services::proxy_logger::build_proxy_log(
        proxy_type,
        &auth,
        method.as_deref().unwrap_or("AUTH"),
        &endpoint,
        None,
        None,
        refusal.status_code().as_u16(),
        0.0,
        false,
        Some(&sentence),
        &ulid::Ulid::new().to_string(),
    );
    log.proxy_subtype = Some(crate::constants::proxy_subtype::ACCESS_DENIED.to_string());
    log.error_type = Some(KEY_NETWORK_ERROR_TYPE.to_string());
    log.credential_policy_outcome = Some(
        crate::services::identity_policy::Outcome::Refused
            .as_str()
            .to_string(),
    );
    log.resource_group_id = key.group_id.clone();
    crate::services::refused_agent_credential::record_network_refusal(log);
    tracing::warn!(
        api_key_id = %key.id,
        api_key_name = %key.name,
        client_ip = ?client_ip,
        "API key refused: used from outside its allowed networks"
    );
    refusal
}

/// `proxy_logs.error_type` of a network-bound key's refusal.
pub const KEY_NETWORK_ERROR_TYPE: &str = "credential_network";

/// The code of a network-bound key's refusal.
pub const KEY_NETWORK_CODE: &str = "API_KEY_NETWORK_NOT_ALLOWED";

pub async fn authenticate_request(
    headers: &HeaderMap,
    tenant_id: &str,
    db: &PgPool,
    verifiers: &CredentialVerifiers,
    caller: &crate::routes::request::Caller,
    require_auth: bool,
) -> Result<AuthContext, AuthError> {
    crate::services::dpop::note_tenant(tenant_id);
    let result = match carried_certificate(headers, tenant_id, db, caller).await {
        Ok(Some(carried)) => {
            let caller = caller.with_carried_certificate(carried);
            authenticate(headers, tenant_id, db, verifiers, &caller, require_auth).await
        }
        Ok(None) => authenticate(headers, tenant_id, db, verifiers, caller, require_auth).await,
        Err(refusal) => Err(refusal),
    };
    let result = standing(db, tenant_id, of_this_address(result)).await;
    if let Err(refusal) = &result {
        note_answer(refusal);
    }
    result
}

/// What authentication made of the credential, held to the address the
/// request came to (`services::address`): one that belongs to another tenant,
/// or to none, is answered as one that nobody has, so that an address says
/// nothing about the credentials of another.
fn of_this_address(result: Result<AuthContext, AuthError>) -> Result<AuthContext, AuthError> {
    match result {
        Ok(caller)
            if !crate::services::address::admits(
                caller.api_key_is_platform,
                caller.gateway_tenant_id.as_deref(),
            ) =>
        {
            tracing::warn!(
                credential = ?caller.credential_kind,
                tenant_id = ?caller.gateway_tenant_id,
                "credential refused: it does not belong to the address it was sent to"
            );
            Err(match caller.session_token_type {
                Some(_) => nobodys_session(),
                None => AuthError::Unauthenticated,
            })
        }
        other => other,
    }
}

/// The administrator of the installation itself whose live session the request
/// presents, for an address that lets such an administrator in for a tenant
/// (`address::Callers::Installation`): asked by who decides that, before the
/// request is served. A session of a tenant is refused as one nobody signed.
pub async fn installation_administrator(
    headers: &HeaderMap,
    db: &PgPool,
    verifiers: &CredentialVerifiers,
) -> Result<GatewayJwtClaims, AuthError> {
    let bearer = |name: &str| {
        let value = headers.get(name)?.to_str().ok()?;
        Some(value.strip_prefix("Bearer ")?.trim())
    };
    let token = bearer("x-gateway-authorization")
        .or_else(|| bearer("authorization"))
        .ok_or(AuthError::Unauthenticated)?;
    let claims = match decode_gateway_jwt_reloading(token, verifiers).await {
        Ok(claims) => claims,
        Err(GatewayJwtError::NotACredentialHere(e) | GatewayJwtError::NotAGatewayJwt(e)) => {
            return Err(e);
        }
    };
    if claims.tenant_id.is_some()
        || claims.typ.as_deref() != Some(crate::services::credential_verifier::TOKEN_TYPE_ADMIN)
    {
        return Err(nobodys_session());
    }
    verifiers.verify(db, &claims).await?;
    Ok(claims)
}

/// The refusal of a session token nobody signed.
fn nobodys_session() -> AuthError {
    let refusal = crate::services::session_issuer_keys::SessionTokenRefusal::Signature;
    AuthError::InvalidToken(format!("{}: {}", refusal.code(), refusal.sentence()))
}

/// What authentication made of the credential, once the standing of the
/// caller's tenant allows the request (`tenant_gate::judge_caller`): the last
/// check of every credential, so that nobody without one learns of it.
async fn standing(
    db: &PgPool,
    tenant_id: &str,
    result: Result<AuthContext, AuthError>,
) -> Result<AuthContext, AuthError> {
    let caller = result?;
    // Nobody has proved anything: at a tenant's own address nobody is told.
    if caller.auth_type == AuthType::Anonymous && crate::services::address::is_public() {
        return Ok(caller);
    }
    // The credential's own tenant: a route of our own services asks for the
    // installation's, whoever calls it.
    crate::services::tenant_gate::judge_caller(
        db,
        caller.gateway_tenant_id.as_deref().unwrap_or(tenant_id),
        crate::services::tenant_gate::Caller::of(&caller),
    )
    .await?;
    Ok(caller)
}

/// The certificate a virtual MCP server verified and carried to this
/// member route with the request (`services::carried_possession`, method
/// `mtls`), once every check of it held: `Ok(None)` when the request
/// carries no such record, or is on the `DPoP` scheme (whose rules read
/// any record as a DPoP one). Checked once per request, before any
/// credential: the record alone (no certificate of the request's own, no
/// proof), its MAC, route, method and bearer (or none), the certificate it
/// names judged again for the tenant, the agent its SPIFFE ID names now,
/// the virtual server's membership and, last, a first use.
async fn carried_certificate(
    headers: &HeaderMap,
    tenant_id: &str,
    db: &PgPool,
    caller: &crate::routes::request::Caller,
) -> Result<Option<crate::mtls::svid::SvidIdentity>, AuthError> {
    use crate::services::carried_possession::{self as carried, Refusal};
    use crate::services::dpop::{CarriedCertificateFailure, Spent};
    let records = headers.get_all(carried::HEADER);
    let is_certificate = records
        .iter()
        .any(|v| v.to_str().is_ok_and(carried::is_certificate_record));
    if !is_certificate || crate::services::dpop::dpop_scheme_token(headers).is_some() {
        return Ok(None);
    }
    let refused =
        |why: Refusal| AuthError::InvalidClientCertificate(CertificateReason::Carried(why));
    // A certificate of the request's own beside a record is ambiguous: a
    // handshake's, or one a pinned proxy forwarded (judged as it would be
    // read, so a forwarded header that does not parse refuses as it does).
    let presents_certificate = caller.certificate().is_some()
        || forwarded_certificate(caller, headers, tenant_id)?.is_some();
    let access_token = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(credential_of)
        .filter(|token| !token.is_empty());
    let pop = caller.pop();
    let (record, identity) = pop
        .check_carried_certificate(
            headers,
            &crate::services::dpop::CarriedCertificateRequest {
                path: caller.path(),
                method: caller.method().as_str(),
                tenant_id,
                access_token,
                presents_certificate,
            },
        )
        .map_err(|failure| match failure {
            CarriedCertificateFailure::Refused(why) => refused(why),
            CarriedCertificateFailure::Certificate(why) => AuthError::from_certificate_refusal(why),
        })?;
    // The agent the certificate's SPIFFE ID names now, judged as on the
    // certificate path, and the one the virtual route verified.
    let (agent, _) = certificate_agent(db, tenant_id, &identity, caller.ip().as_deref()).await?;
    if agent.agent_id != record.agent_id {
        tracing::warn!(
            %tenant_id,
            check = Refusal::Agent.check(),
            "carried certificate refused"
        );
        return Err(refused(Refusal::Agent));
    }
    let member = carried::member_of(caller.path()).unwrap_or_default();
    match pop
        .spend_carried(
            db,
            tenant_id,
            member,
            &record.virtual_server_id,
            &record.rid,
        )
        .await
    {
        Ok(()) => {
            tracing::debug!(
                %tenant_id,
                member_server_id = %member,
                virtual_server_id = %record.virtual_server_id,
                "certificate possession carried by a virtual server"
            );
            Ok(Some(identity))
        }
        Err(Spent::Refused(why)) => {
            // A replay of a record that verified: someone holds a captured
            // request of the gateway's own loopback.
            if why == Refusal::Replayed {
                crate::services::refused_agent_credential::record(
                    crate::services::refused_agent_credential::Refused {
                        credential: crate::services::refused_agent_credential::Credential::X509Svid,
                        why: crate::services::refused_agent_credential::Why::CarriedPossessionReplayed,
                        tenant_id: tenant_id.to_string(),
                        agent_id: record.agent_id.clone(),
                        api_key_id: None,
                        api_key_name: None,
                        group_id: None,
                        client_ip: caller.ip(),
                    },
                );
            }
            Err(refused(why))
        }
        Err(Spent::MembershipUnavailable) => Err(AuthError::Unavailable(
            "the members of the virtual server a carried possession names cannot be read".into(),
        )),
        Err(Spent::ReplayCacheUnavailable) => Err(AuthError::DpopReplayCacheUnavailable),
    }
}

/// What a refusal adds to the answer of the surface that refused, for the
/// application's possession layer (`dpop::pop_answers`): the RFC 9449
/// challenge of a DPoP refusal, `Retry-After` of the possession outages, the
/// `credential_binding` member of a binding refusal.
fn note_answer(refusal: &AuthError) {
    use crate::services::dpop::{Challenge, note_refusal};
    let challenge = match refusal {
        AuthError::InvalidDpopProof(why) => Some(Challenge::InvalidProof(why.code())),
        AuthError::UseDpopNonce(why) => Some(Challenge::UseNonce(why.code())),
        _ => None,
    };
    let retry_after = match refusal {
        AuthError::DpopReplayCacheUnavailable | AuthError::DpopNonceKeyUnavailable => Some(1),
        AuthError::TrustBundleUnavailable
        | AuthError::CertificateStatusUnavailable
        | AuthError::ForwardedCertificateUnavailable => Some(30),
        _ => None,
    };
    let binding = match refusal {
        AuthError::CredentialBindingRequired(refused) => Some(refused.to_json()),
        _ => None,
    };
    note_refusal(challenge, retry_after, binding);
    if matches!(refusal, AuthError::InvalidClientCertificate(_)) {
        crate::services::dpop::note_certificate_refused();
    }
}

/// How the request presented its token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scheme {
    Bearer,
    Dpop,
}

/// `401 invalid_token`, `<reason>: <sentence>`.
fn invalid_token(reason: &str, sentence: &str) -> AuthError {
    AuthError::InvalidToken(format!("{reason}: {sentence}"))
}

fn token_not_dpop_bound() -> AuthError {
    invalid_token(
        "token_not_dpop_bound",
        "the DPoP scheme is for a Brutor token bound to a DPoP key; present this credential \
         as a Bearer token",
    )
}

fn dpop_bound_token_as_bearer() -> AuthError {
    invalid_token(
        "dpop_bound_token_as_bearer",
        "the Brutor token is bound to a DPoP key; present it with the DPoP scheme and a proof",
    )
}

fn token_subject_not_certificate() -> AuthError {
    invalid_token(
        "token_subject_not_certificate",
        "the token names another agent than the request's client certificate",
    )
}

/// The client certificate the request presents, verified for `tenant_id`
/// (the X.509-SVID profile, the tenant's identity provider for its trust
/// domain, that provider's bundle, the chain, the times, the deny list and
/// revocation): the one of this gateway's own mTLS handshake, or the one a
/// pinned, trusted proxy forwarded on the proxy listener
/// ([`trusted_proxies::forwarded_certificate`]). `Ok(None)` when it presents
/// none. A certificate that does not verify refuses the request, whatever
/// else it carries.
///
/// [`trusted_proxies::forwarded_certificate`]: crate::services::trusted_proxies::forwarded_certificate
async fn verified_certificate(
    caller: &crate::routes::request::Caller,
    headers: &HeaderMap,
    tenant_id: &str,
) -> Result<
    Option<(
        crate::mtls::svid::SvidIdentity,
        crate::mtls::CertificateSource,
    )>,
    AuthError,
> {
    // A certificate a virtual MCP server verified and carried to this
    // member, accepted for this request ([`carried_certificate`]): it
    // stands in for a presented one.
    if let Some(identity) = caller.carried_certificate() {
        return Ok(Some((identity.clone(), identity.source)));
    }
    let forwarded;
    let presented = match caller.certificate() {
        Some(direct) => direct,
        None => match forwarded_certificate(caller, headers, tenant_id)? {
            Some(chain) => {
                forwarded = chain;
                &forwarded
            }
            None => return Ok(None),
        },
    };
    match crate::mtls::svid::verify_for_tenant(
        caller.pop().trust(),
        tenant_id,
        presented,
        brutor_time::UtcDateTime::now(),
    )
    .await
    {
        Ok(identity) => Ok(Some((identity, presented.source()))),
        Err(refusal) => {
            tracing::info!(
                %tenant_id,
                source = presented.source().as_str(),
                reason = refusal.code(),
                "client certificate refused"
            );
            Err(AuthError::from_certificate_refusal(refusal))
        }
    }
}

/// The certificate a pinned proxy forwarded for this request, as presented
/// (rules 1 to 8 judged): `Ok(None)` when none is believed (no header, or
/// a header ignored where it is not read: the mode, the listener, the hop).
/// A forwarded header that is read and does not parse refuses the request;
/// one that would be read while the self-test has not passed answers 503
/// `FORWARDED_CERTIFICATE_UNAVAILABLE`.
fn forwarded_certificate(
    caller: &crate::routes::request::Caller,
    headers: &HeaderMap,
    tenant_id: &str,
) -> Result<Option<crate::mtls::PresentedCertificate>, AuthError> {
    use crate::services::trusted_proxies::{self, Forwarded};
    let pop = caller.pop();
    let test = pop.forwarded_self_test();
    let now = brutor_time::UtcDateTime::now();
    // The self-test proves each pinned proxy on its own: only a pass that
    // this hop's proxy carried vouches for its forwarded certificates.
    let proxy = caller
        .proxy_hop()
        .map(crate::services::forwarded_self_test::ProxyIdentity::of);
    let proven = proxy.as_ref().is_some_and(|p| test.honours(p, now));
    match trusted_proxies::forwarded_certificate(
        headers,
        caller.forwarding_hop(),
        pop.trusted_proxies(),
        test.mode(),
        proven,
        &trusted_proxies::leaf_uri_sans,
    ) {
        Forwarded::Absent | Forwarded::Ignored(_) => Ok(None),
        Forwarded::Unproven => {
            tracing::warn!(
                %tenant_id,
                "forwarded client certificate refused: the self-test has not proven this proxy"
            );
            if let Some(proxy) = proxy {
                test.note_unproven(proxy, now);
            }
            Err(AuthError::ForwardedCertificateUnavailable)
        }
        Forwarded::Refused(why) => {
            tracing::info!(%tenant_id, reason = why.code(), "forwarded client certificate refused");
            Err(AuthError::InvalidClientCertificate(
                CertificateReason::Forwarded(why),
            ))
        }
        Forwarded::Chain(chain) => {
            let chain = crate::mtls::PeerChain::new(
                chain
                    .into_iter()
                    .map(rustls::pki_types::CertificateDer::from)
                    .collect(),
            )
            .ok_or(AuthError::InvalidClientCertificate(
                CertificateReason::Svid(crate::mtls::CertRefusal::Malformed),
            ))?;
            crate::mtls::PresentedCertificate::new(
                crate::mtls::CertificateSource::Envoy,
                chain,
                pop.limits(),
            )
            .map(Some)
            .map_err(AuthError::from_certificate_refusal)
        }
    }
}

/// The agent identity a verified certificate names, judged as on the
/// certificate path: it stands and pins no claims. Its refusals are
/// `invalid_client_certificate`; a fallen agent's is recorded.
async fn certificate_agent(
    db: &PgPool,
    tenant_id: &str,
    identity: &crate::mtls::svid::SvidIdentity,
    client_ip: Option<&str>,
) -> Result<
    (
        crate::services::workload_identity::CertificateAgent,
        crate::models::auth::CredentialBinding,
    ),
    AuthError,
> {
    let agent = crate::services::workload_identity::certificate_agent(
        db,
        tenant_id,
        &identity.idp_server_id,
        &identity.spiffe_id,
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "certificate: agent identity unreadable; refusing");
        AuthError::Unavailable("the certificate's agent could not be read".into())
    })?;
    let Some(agent) = agent else {
        return Err(AuthError::InvalidClientCertificate(
            CertificateReason::AgentUnknown,
        ));
    };
    if !agent.stands {
        crate::services::refused_agent_credential::record(
            crate::services::refused_agent_credential::Refused {
                credential: crate::services::refused_agent_credential::Credential::X509Svid,
                why: crate::services::refused_agent_credential::Why::AgentDoesNotStand,
                tenant_id: tenant_id.to_string(),
                agent_id: agent.agent_id.clone(),
                api_key_id: None,
                api_key_name: None,
                group_id: None,
                client_ip: client_ip.map(str::to_owned),
            },
        );
        return Err(AuthError::InvalidClientCertificate(
            CertificateReason::AgentUnknown,
        ));
    }
    if agent.requires_claims {
        return Err(AuthError::InvalidClientCertificate(
            CertificateReason::AgentRequiresClaims,
        ));
    }
    let Some(binding) = agent.credential_binding else {
        tracing::error!(
            agent_id = %agent.agent_id,
            "certificate refused: the agent identity's credential_binding cannot be read"
        );
        return Err(AuthError::InvalidClientCertificate(
            CertificateReason::AgentUnknown,
        ));
    };
    Ok((agent, binding))
}

/// Refuse `form` when the agent's credential binding does not admit it:
/// 403 `CREDENTIAL_BINDING_REQUIRED`, and one refused row on the route's
/// surface.
fn require_binding(
    auth: &AuthContext,
    agent_name: &str,
    binding: crate::models::auth::CredentialBinding,
    form: crate::models::auth::PresentedForm,
) -> Result<(), AuthError> {
    if binding.admits(form) {
        return Ok(());
    }
    let refused = crate::models::auth::BindingRefusal {
        agent_id: auth.actor_agent_id.clone().unwrap_or_default(),
        agent_name: agent_name.to_string(),
        required: binding,
        presented: form,
    };
    let refusal = AuthError::CredentialBindingRequired(Box::new(refused));
    crate::services::proxy_logger::record_binding_refusal(auth, &refusal.to_string());
    tracing::warn!(
        agent_id = ?auth.actor_agent_id,
        required = binding.as_str(),
        presented = form.as_str(),
        "agent refused: its credential binding does not admit the presented form"
    );
    Err(refusal)
}

async fn authenticate(
    headers: &HeaderMap,
    tenant_id: &str,
    db: &PgPool,
    verifiers: &CredentialVerifiers,
    caller: &crate::routes::request::Caller,
    require_auth: bool,
) -> Result<AuthContext, AuthError> {
    let client_ip = caller.ip();
    // The caller's active workspace, stamped by the portal on every
    // request. Carried onto AuthContext.resolved_group_id so group-
    // scoped surfaces (the Agent Skills MCP server's tools/list) can
    // scope to the workspace the caller is in, not the union of every
    // group they belong to.
    let resolved_group_id = active_group_from_headers(headers);

    // 1. Check API key
    let api_key_value = headers
        .get(crate::constants::headers::X_API_KEY)
        .and_then(|v| v.to_str().ok())
        .map(String::from)
        .or_else(|| {
            headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| {
                    v.strip_prefix("Bearer ")
                        .or_else(|| v.strip_prefix("Bearer: "))
                })
                .map(|v| v.trim())
                .filter(|v| v.starts_with(crate::constants::headers::BEARER_API_KEY_PREFIX))
                .map(String::from)
        });

    if let Some(ref key_value) = api_key_value {
        let key_hash = hex::encode(Sha256::digest(key_value.as_bytes()));

        // A key stands while it is enabled and not revoked AND, when it is
        // bound to an end user, while that user is active:
        // the key acts as the user, so deactivating the user ends it
        // exactly as revoking the key does — the row is not found, and the
        // request goes on as one that carries no key (and is refused 401 if
        // nothing else it carries is a credential). Read on every request
        // (no cache holds this decision), so a deactivation takes effect on
        // the next call. A user row that is gone or whose flag is NULL is
        // not active.

        // Match Python: only filter by tenant_id if we have a real one (not from the key itself)
        let key_row: Option<KeyRow> = if tenant_id == "n/a" || tenant_id.is_empty() {
            sqlx::query_as(concat!(
                "SELECT ak.*, rg.name as group_name, rg.is_active as group_active, ",
                agent_stands_sql!(),
                r#"
                   FROM api_keys ak
                   LEFT JOIN resource_groups rg ON ak.group_id = rg.id
                   WHERE ak.key_hash = $1 AND ak.enabled = true AND ak.revoked = false
                     AND (ak.user_id IS NULL OR EXISTS (
                           SELECT 1 FROM end_users eu
                            WHERE eu.id = ak.user_id AND eu.is_active = true))
                   LIMIT 1"#
            ))
            .bind(&key_hash)
            .fetch_optional(db)
            .await
        } else {
            // Look up by tenant_id first, fall back to global scope (system health check key)
            sqlx::query_as(concat!(
                "SELECT ak.*, rg.name as group_name, rg.is_active as group_active, ",
                agent_stands_sql!(),
                r#"
                   FROM api_keys ak
                   LEFT JOIN resource_groups rg ON ak.group_id = rg.id
                   WHERE ak.key_hash = $1
                     AND (ak.tenant_id = $2 OR ak.scope = 'global')
                     AND ak.enabled = true AND ak.revoked = false
                     AND (ak.user_id IS NULL OR EXISTS (
                           SELECT 1 FROM end_users eu
                            WHERE eu.id = ak.user_id AND eu.is_active = true))
                   LIMIT 1"#
            ))
            .bind(&key_hash)
            .bind(tenant_id)
            .fetch_optional(db)
            .await
        }
        .map_err(|e| AuthError::Internal(format!("DB error: {e}")))?;
        // The key, and the networks it may be used from.
        let (api_key, allowed_cidrs, agent_binding, agent_name) = match key_row {
            Some(row) => (
                Some(row.key),
                row.allowed_cidrs,
                row.agent_credential_binding,
                row.agent_name,
            ),
            None => (None, None, None, None),
        };

        // The tenant the key acts for. A shared
        // (`global`-scope) key is its own tenant's and acts for no other.
        // The platform service key, which no tenant can mint, serves every
        // tenant, unless the installation's list bounds it
        // (`configure_global_key_targets`). A key that may not act for the tenant the request names is no
        // credential of this request: the request goes on as one that
        // carries no key, exactly as with a revoked one (401 wherever a
        // credential is required). It is never quietly moved to its own
        // tenant: the route would then act on the tenant the request named
        // with another tenant's principal.
        //
        // Where it does act for another tenant, logs, costs and quotas are
        // the target tenant's, and the `api_key_*` fields still name the
        // key, so an audit sees "key X acting for Y".
        'key: {
            if let Some(key) = api_key {
                // The platform service key is a credential at the address of
                // our own services only (`services::address`); a tenant's
                // key only at its tenant's.
                if !crate::services::address::admits(key.is_platform_service, Some(&key.tenant_id))
                {
                    tracing::warn!(
                        api_key_id = %key.id,
                        "API key refused: it does not belong to the address it was sent to"
                    );
                    break 'key;
                }
                // Asked only for the platform service key naming another
                // tenant: the only case the list decides.
                let names_another_tenant = key.is_platform_service
                    && key.scope == "global"
                    && !tenant_id.is_empty()
                    && tenant_id != "n/a"
                    && tenant_id != key.tenant_id;
                let targets = if names_another_tenant {
                    global_key_allowed_targets(db).await
                } else {
                    None
                };
                let Some(resolved_tenant) = resolve_effective_tenant(
                    &key.scope,
                    &key.tenant_id,
                    tenant_id,
                    targets.as_deref(),
                    key.is_platform_service,
                ) else {
                    tracing::warn!(
                        api_key_id = %key.id,
                        api_key_name = %key.name,
                        owner_tenant = %key.tenant_id,
                        requested_tenant = %tenant_id,
                        "global API key refused: it may not act for the tenant the request names \
                         (only the platform service key acts for another tenant, one on the \
                         installation's list where there is one)"
                    );
                    break 'key;
                };
                if !key.is_valid() {
                    return Err(AuthError::InvalidApiKey(
                        "API key is expired or revoked".into(),
                    ));
                }
                // The key of an agent identity that does not stand is no
                // credential of this request: the
                // request goes on as one that carries no key, as with a
                // revoked key and as a workload token of such an agent does.
                // Anything but a read `true` refuses.
                if key.agent_id.is_some() && key.agent_stands != Some(true) {
                    tracing::warn!(
                        api_key_id = %key.id,
                        api_key_name = %key.name,
                        agent_id = ?key.agent_id,
                        "API key refused: the agent identity it is bound to is disabled, \
                         revoked, expired or not active"
                    );
                    // The caller learns 401 and nothing else; the operator
                    // gets an audit record, attributed to the agent and to
                    // the key's own tenant, bounded per key.
                    if let Some(agent_id) = key.agent_id.clone() {
                        crate::services::refused_agent_credential::record(
                            crate::services::refused_agent_credential::Refused {
                                credential:
                                    crate::services::refused_agent_credential::Credential::ApiKey,
                                why: crate::services::refused_agent_credential::Why::AgentDoesNotStand,
                                tenant_id: key.tenant_id.clone(),
                                agent_id,
                                api_key_id: Some(key.id.clone()),
                                api_key_name: Some(key.name.clone()),
                                group_id: key.group_id.clone(),
                                client_ip: client_ip.clone(),
                            },
                        );
                    }
                    break 'key;
                }
                // Every call is bound to a resource group: that group's
                // limits and policies are what governs it. The one exception is
                // the platform service key (health checks, the assurance judge,
                // knowledge-base embeddings, the KB uploader), billed to the
                // tenant's Unbound group. Any other key with no group, or whose
                // group is inactive or gone, is refused here, before any route
                // runs, so no surface can treat "no group" as "no rules".
                unbound_key_refusal(&key)?;

                // A key bound to networks is used from inside them or not at
                // all, in every lifecycle stage; inside them, with an expiry,
                // it reaches `bound_key`. Only the client IP the trusted-proxy
                // rule decided is read.
                let client_addr = client_ip
                    .as_deref()
                    .and_then(|ip| ip.parse::<std::net::IpAddr>().ok())
                    .map(crate::services::trusted_proxies::canonical);
                let key_binding = if key.is_platform_service {
                    None
                } else {
                    match key_networks(&key.id, allowed_cidrs.as_ref().map(|j| &j.0)) {
                        Ok(None) => None,
                        Ok(Some(cidrs)) => Some(crate::models::auth::KeyBinding {
                            allowed_cidrs: cidrs,
                            expires_at: key.expires_at.map(|at| at.unix_seconds()),
                        }),
                        Err(()) => return Err(key_network_refusal(&key, client_ip.as_deref())),
                    }
                };
                let Ok(provisional) = crate::services::identity_policy::provisional_key_level(
                    key_binding.as_ref(),
                    client_addr,
                ) else {
                    return Err(key_network_refusal(&key, client_ip.as_deref()));
                };

                // Update usage count in background (fire-and-forget)
                // Batched: one bulk UPDATE every few seconds instead of a
                // spawned hot-row write per request (see api_key_usage.rs).
                crate::services::api_key_usage::record_from(&key.id, client_addr);

                // Audit every cross-tenant attribution: this is the capability a
                // leaked global key would abuse, so it is never silent.
                if resolved_tenant != key.tenant_id {
                    tracing::warn!(
                        api_key_id = %key.id,
                        api_key_name = %key.name,
                        owner_tenant = %key.tenant_id,
                        acting_for_tenant = %resolved_tenant,
                        "global API key acting for a different tenant"
                    );
                }
                let (gateway_user_id, gateway_username) = if let Some(ref uid) = key.user_id {
                    (Some(uid.to_string()), key.user_email.clone())
                } else if let Some(ref gid) = key.group_id {
                    // Group-scoped key: use group_id as user identity
                    (Some(gid.clone()), key.group_name.clone())
                } else {
                    // Global key: use key identity
                    (
                        Some(format!("api_key_{}", key.id)),
                        Some(format!("api_key:{}", key.name)),
                    )
                };

                // The key's skill list: none stored (NULL) allows what its
                // group allows; a stored value that is not a list of skill
                // ids allows no skill (fail closed), never every skill.
                let allowed_skill_ids: Option<Vec<String>> = key
                    .allowed_skill_ids
                    .as_ref()
                    .filter(|v| !v.is_null())
                    .map(|v| {
                        serde_json::from_value::<Vec<String>>(v.clone()).unwrap_or_else(|_| {
                            tracing::error!(
                                api_key_id = %key.id,
                                "API key's allowed_skill_ids cannot be read: it allows no skill"
                            );
                            Vec::new()
                        })
                    });

                // The agent's credential binding, which the key must satisfy
                // like every other credential of the agent: an API key is a
                // bearer secret, so `mtls` and `pop` refuse it. A binding the
                // core cannot read refuses it as the most restrictive one.
                let agent_binding = match (&key.agent_id, agent_binding.as_deref()) {
                    (None, _) => None,
                    (Some(_), stored) => Some(
                        stored
                            .and_then(crate::models::auth::CredentialBinding::parse)
                            .unwrap_or_else(|| {
                                tracing::error!(
                                    api_key_id = %key.id,
                                    agent_id = ?key.agent_id,
                                    "API key refused: the agent identity's credential_binding \
                                     cannot be read"
                                );
                                crate::models::auth::CredentialBinding::Mtls
                            }),
                    ),
                };

                let credential = Credential::api_key(&key.id, key.is_platform_service);
                let auth = AuthContext {
                    credential_kind: credential.kind,
                    // The platform service key stays outside the ladder.
                    credential_assurance: credential.assurance.map(|_| provisional),
                    credential_ref: credential.reference,
                    credential_detail: crate::models::auth::CredentialDetail {
                        key_binding: key_binding.filter(|_| {
                            provisional == crate::models::auth::CredentialAssurance::BoundKey
                        }),
                        ..Default::default()
                    },
                    identity_verdict: None,
                    auth_type: AuthType::ApiKey,
                    tenant_id: resolved_tenant.clone(),
                    gateway_user_id,
                    gateway_username,
                    gateway_tenant_id: Some(resolved_tenant),
                    idp_user_id: None,
                    idp_username: None,
                    idp_email: None,
                    api_key_id: Some(key.id),
                    api_key_name: Some(key.name),
                    api_key_scope: Some(key.scope),
                    api_key_group_id: key.group_id,
                    api_key_is_platform: key.is_platform_service,
                    api_key_user_id: key.user_id,
                    allowed_skill_ids,
                    client_ip,
                    session_key: None,
                    session_token_type: None,
                    resolved_group_id: resolved_group_id.clone(),
                    actor_agent_id: key.agent_id,
                    agent_impl: crate::services::agent_impl::request_carriers(),
                    admission_hold: None,
                    fallback_admission: None,
                };
                if let Some(binding) = agent_binding {
                    require_binding(
                        &auth,
                        agent_name.as_deref().unwrap_or_default(),
                        binding,
                        crate::models::auth::PresentedForm::Bearer,
                    )?;
                }
                return Ok(auth);
            }
        }
    }

    // 2. Gateway JWT (X-Gateway-Authorization)
    if let Some(gateway_token) = headers
        .get("x-gateway-authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    {
        match decode_gateway_jwt_reloading(gateway_token, verifiers).await {
            Ok(claims) => {
                return gateway_session(
                    claims,
                    tenant_id,
                    db,
                    verifiers,
                    client_ip,
                    resolved_group_id,
                )
                .await;
            }
            // A session token of this installation that does not verify, or
            // of a type it has no verifier for: a refusal, on every surface. Falling through would make the
            // request anonymous where anonymous is let in.
            Err(GatewayJwtError::NotACredentialHere(e)) => return Err(e),
            Err(GatewayJwtError::NotAGatewayJwt(e)) => {
                tracing::debug!("Gateway JWT decode failed: {e}");
            }
        }
    }

    // 2b. The browser session cookie an extension registered, on a request
    // that carries no credential header (`services::session_cookie`). On
    // the MCP routes `Authorization` is the MCP server's own token, so there
    // only `X-Gateway-Authorization` is a gateway credential header. A
    // gateway that registered no cookie reads none.
    if let Some(cookie) = verifiers.session_cookie()
        && api_key_value.is_none()
        && !headers.contains_key("x-gateway-authorization")
        && (!headers.contains_key(axum::http::header::AUTHORIZATION)
            || authorization_is_the_upstreams(caller.path()))
    {
        let found = cookie.presented(headers);
        let kind = found.kind;
        match found.cookie {
            Presented::None => {}
            Presented::Several => {
                return Err(cookie_ended(
                    cookie,
                    kind,
                    "the request carries more than one session cookie".into(),
                ));
            }
            Presented::One(token) => {
                // A client certificate is a credential the request presents:
                // the certificate decides, never the cookie beside it.
                if verified_certificate(caller, headers, tenant_id)
                    .await?
                    .is_none()
                {
                    return cookie_session(
                        (cookie, kind),
                        token,
                        (tenant_id, db, verifiers),
                        caller,
                        headers,
                        (client_ip, resolved_group_id),
                    )
                    .await;
                }
            }
        }
    }

    // 3. A `DPoP`-scheme token: only a Brutor token bound to a DPoP key is
    // presented this way; anything else is refused, never retried as a
    // bearer.
    if let Some(token) = crate::services::dpop::dpop_scheme_token(headers) {
        if !crate::services::token_service::is_brutor_token(token) {
            return Err(token_not_dpop_bound());
        }
        let certificate = verified_certificate(caller, headers, tenant_id).await?;
        return brutor_token_context(
            db,
            tenant_id,
            (Scheme::Dpop, token),
            headers,
            caller,
            certificate,
            resolved_group_id.as_deref(),
        )
        .await;
    }

    // 3/4. Authorization header — non-API-key bearer.
    //
    // SECURITY: a non-API-key bearer is never accepted unverified (a
    // garbage string like `Bearer eyJ...garbage.garbage` is a 401, not an
    // anonymous caller that reaches the model-access check).
    //
    // The bearer must verify as a Gateway JWT or a workload token. Some
    // clients ship the gateway token via the plain `Authorization`
    // header instead of `X-Gateway-Authorization`; accept that here.
    // Anything else is rejected as InvalidJwt → 401 + WWW-Authenticate.
    if let Some(auth_header) = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            v.strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("Bearer: "))
        })
        .map(|v| v.trim())
        && !auth_header.starts_with(crate::constants::headers::BEARER_API_KEY_PREFIX)
    {
        // An access or refresh token of the gateway's OAuth facade is a
        // credential on the one MCP route it was issued for
        // ([`authenticate_mcp_request`]) and on no route that asks here.
        if crate::services::mcp_access_token::says_mcp_token(auth_header) {
            return Err(AuthError::InvalidJwt(MCP_TOKEN_ELSEWHERE.into()));
        }
        match decode_gateway_jwt_reloading(auth_header, verifiers).await {
            Ok(claims) => {
                return gateway_session(
                    claims,
                    tenant_id,
                    db,
                    verifiers,
                    client_ip,
                    resolved_group_id,
                )
                .await;
            }
            Err(GatewayJwtError::NotACredentialHere(e)) => return Err(e),
            Err(GatewayJwtError::NotAGatewayJwt(AuthError::ExpiredJwt)) => {
                // A well-formed but expired gateway JWT — report expiry
                // distinctly (still 401) so clients know to refresh.
                return Err(AuthError::ExpiredJwt);
            }
            Err(GatewayJwtError::NotAGatewayJwt(_)) => {
                // A workload credential on a request that presents a
                // client certificate: the certificate is verified first,
                // and one that does not verify refuses the request even
                // with a bearer.
                let certificate = verified_certificate(caller, headers, tenant_id).await?;
                // A Brutor token is verified as one and nothing else.
                if crate::services::token_service::is_brutor_token(auth_header) {
                    return brutor_token_context(
                        db,
                        tenant_id,
                        (Scheme::Bearer, auth_header),
                        headers,
                        caller,
                        certificate,
                        resolved_group_id.as_deref(),
                    )
                    .await;
                }
                return workload_token_context(
                    db,
                    tenant_id,
                    auth_header,
                    caller,
                    certificate,
                    resolved_group_id.as_deref(),
                )
                .await;
            }
        }
    }

    // 4. A client certificate and no other credential: the certificate
    // authenticates its agent.
    if api_key_value.is_none()
        && let Some(certificate) = verified_certificate(caller, headers, tenant_id).await?
    {
        return certificate_context(
            db,
            tenant_id,
            caller,
            certificate,
            resolved_group_id.as_deref(),
        )
        .await;
    }
    // 5. Anonymous: a request that carries no credential, on a route that
    // lets one in. A request that presented an API key which is not a
    // credential of it (unknown, revoked, or the key of an agent identity
    // that does not stand) is not that request: the credential is invalid,
    // and the answer is the 401 a route that requires a credential gives,
    // byte for byte. Going on as anonymous answered
    // the MCP route's access rule instead (403, and a served call where the
    // server is open to anonymous callers) while the sealed record of the
    // same refusal said 401. The MCP authorization specification says the
    // same: "Invalid or expired tokens MUST receive a HTTP 401 response".
    if require_auth || api_key_value.is_some() {
        return Err(AuthError::Unauthenticated);
    }

    let credential = Credential::anonymous();
    Ok(AuthContext {
        credential_kind: credential.kind,
        credential_assurance: credential.assurance,
        credential_ref: credential.reference,
        credential_detail: Default::default(),
        identity_verdict: None,
        auth_type: AuthType::Anonymous,
        tenant_id: tenant_id.to_string(),
        gateway_user_id: None,
        gateway_username: Some("anonymous".into()),
        gateway_tenant_id: Some(tenant_id.to_string()),
        idp_user_id: None,
        idp_username: None,
        idp_email: None,
        api_key_id: None,
        api_key_name: None,
        api_key_scope: None,
        api_key_group_id: None,
        api_key_is_platform: false,
        api_key_user_id: None,
        allowed_skill_ids: None,
        client_ip,
        session_key: None,
        session_token_type: None,
        resolved_group_id: None,
        actor_agent_id: None,
        agent_impl: crate::services::agent_impl::request_carriers(),
        admission_hold: None,
        fallback_admission: None,
    })
}

/// The request carries a workload token (an agent's own token, verified
/// against an identity provider of the tenant), maybe on a request with a
/// verified client certificate.
async fn workload_token_context(
    db: &PgPool,
    tenant_id: &str,
    token: &str,
    caller: &crate::routes::request::Caller,
    certificate: Option<(
        crate::mtls::svid::SvidIdentity,
        crate::mtls::CertificateSource,
    )>,
    requested_group: Option<&str>,
) -> Result<AuthContext, AuthError> {
    use crate::models::auth::PresentedForm;
    use crate::services::workload_identity::{Outcome, Purpose};
    let client_ip = caller.ip();
    let workload = crate::services::workload_identity::verify_for_use(
        db,
        caller.pop().bundles(),
        tenant_id,
        token,
        Purpose::Governed,
        client_ip.as_deref(),
    )
    .await;
    // A verified token of an agent that does not stand: no credential (the
    // 401 below, as for a token of no agent), and a record of the refusal.
    if let Outcome::FallenAgent { agent_id } = &workload {
        crate::services::refused_agent_credential::record(
            crate::services::refused_agent_credential::Refused {
                credential: crate::services::refused_agent_credential::Credential::WorkloadToken,
                why: crate::services::refused_agent_credential::Why::AgentDoesNotStand,
                tenant_id: tenant_id.to_string(),
                agent_id: agent_id.clone(),
                api_key_id: None,
                api_key_name: None,
                group_id: None,
                client_ip: client_ip.clone(),
            },
        );
    }
    let resolved = match workload {
        Outcome::Agent { agent, .. } => agent,
        Outcome::ExchangeOnly => {
            return Err(AuthError::InvalidJwt(
                crate::services::workload_identity::EXCHANGE_ONLY_DESCRIPTION.into(),
            ));
        }
        Outcome::BoundToOtherIssuer => {
            return Err(invalid_token(
                "bound_token_from_other_issuer",
                "the token is bound by its issuer to a key or a certificate (cnf); only a \
                 Brutor token is accepted bound",
            ));
        }
        Outcome::Unavailable => {
            return Err(AuthError::Unavailable(
                "the workload token could not be verified".into(),
            ));
        }
        // A JWT-SVID of a provider with trust bundle sources: refused for a
        // reason the answer names, or the bundles' outage (fail closed,
        // `Retry-After`).
        Outcome::Refused(reason) => {
            return Err(invalid_token(reason, "the workload token is refused"));
        }
        Outcome::TrustBundleUnavailable => return Err(AuthError::TrustBundleUnavailable),
        // Bearer was supplied but verifies against nothing we recognise.
        // Per RFC 6750 §3.1 this is `invalid_token`.
        Outcome::FallenAgent { .. } | Outcome::ClaimsMismatch { .. } | Outcome::NotVerifiable => {
            return Err(AuthError::InvalidJwt(
                "Bearer token is not a recognised credential (not an API key, not a valid gateway JWT)"
                    .into(),
            ));
        }
    };
    // Bearer on mTLS: the token's agent must be the certificate's.
    let (certificate_source, certificate_identity) = match certificate {
        Some((identity, source)) => {
            let (cert_agent, _) =
                certificate_agent(db, tenant_id, &identity, client_ip.as_deref()).await?;
            if cert_agent.agent_id != resolved.agent_id {
                return Err(token_subject_not_certificate());
            }
            (Some(source), Some(std::sync::Arc::new(identity)))
        }
        None => (None, None),
    };
    // The ONE resource group the agent acts in (`agent_acting_group`): the
    // member group it names, else its only one. A failed lookup, an agent in
    // no group or in several that named none, and a named group it is not a
    // member of refuse the request: none may re-scope the agent.
    let agent_group =
        match agent_acting_group(db, tenant_id, &resolved.agent_id, requested_group).await {
            Ok(group) => group,
            Err(AuthError::AgentNotBound) => {
                // Refusals are evidence: recorded as a fallen agent's token is,
                // bounded per agent.
                crate::services::refused_agent_credential::record(
                    crate::services::refused_agent_credential::Refused {
                        credential:
                            crate::services::refused_agent_credential::Credential::WorkloadToken,
                        why: crate::services::refused_agent_credential::Why::AgentNotBound,
                        tenant_id: tenant_id.to_string(),
                        agent_id: resolved.agent_id.clone(),
                        api_key_id: None,
                        api_key_name: None,
                        group_id: None,
                        client_ip: client_ip.clone(),
                    },
                );
                return Err(AuthError::AgentNotBound);
            }
            Err(refusal) => return Err(refusal),
        };
    // A subject too long to be named in the evidence is no credential.
    let Some(credential) =
        Credential::workload_token(&resolved.idp_server_id, &resolved.idp_subject)
    else {
        return Err(AuthError::InvalidJwt(
            "the workload token's subject is too long".into(),
        ));
    };
    let (credential, form) = match certificate_source {
        Some(_) => (credential.with_possession(), PresentedForm::BearerOnMtls),
        None => (credential, PresentedForm::Bearer),
    };
    let credential_detail = crate::models::auth::CredentialDetail {
        idp_server_id: Some(resolved.idp_server_id.clone()),
        token_lifetime_s: Some(resolved.token_lifetime_s),
        key_binding: None,
        possession: crate::models::auth::Possession {
            certificate: certificate_source,
            dpop_jkt: None,
            certificate_identity,
        },
        mcp_access: None,
    };
    let auth = AuthContext {
        credential_kind: credential.kind,
        credential_assurance: credential.assurance,
        credential_ref: credential.reference,
        credential_detail,
        identity_verdict: None,
        auth_type: AuthType::IdpOauth,
        tenant_id: tenant_id.to_string(),
        gateway_user_id: None,
        gateway_username: None,
        gateway_tenant_id: Some(tenant_id.to_string()),
        idp_user_id: Some(resolved.idp_subject.clone()),
        idp_username: Some(resolved.idp_subject),
        idp_email: None,
        api_key_id: None,
        api_key_name: None,
        api_key_scope: None,
        api_key_group_id: None,
        api_key_is_platform: false,
        api_key_user_id: None,
        allowed_skill_ids: None,
        client_ip,
        session_key: None,
        session_token_type: None,
        // Never the header's value as sent: the acting group.
        resolved_group_id: Some(agent_group),
        actor_agent_id: Some(resolved.agent_id),
        // The ONLY place a `verified` release can enter: the token's software
        // claims, after its signature, issuer and expiry verified above.
        agent_impl: crate::services::agent_impl::request_carriers()
            .with_verified_token(resolved.software),
        admission_hold: None,
        fallback_admission: None,
    };
    require_binding(&auth, &resolved.name, resolved.credential_binding, form)?;
    Ok(auth)
}

/// The request presents a verified client certificate and no other
/// credential: the certificate authenticates its agent (an X.509-SVID,
/// `workload_pop`).
async fn certificate_context(
    db: &PgPool,
    tenant_id: &str,
    caller: &crate::routes::request::Caller,
    certificate: (
        crate::mtls::svid::SvidIdentity,
        crate::mtls::CertificateSource,
    ),
    requested_group: Option<&str>,
) -> Result<AuthContext, AuthError> {
    let client_ip = caller.ip();
    let (identity, source) = certificate;
    let (agent, binding) =
        certificate_agent(db, tenant_id, &identity, client_ip.as_deref()).await?;
    let Some(credential) = Credential::x509_svid(&identity.spiffe_id, &identity.leaf_sha256) else {
        return Err(AuthError::InvalidClientCertificate(
            CertificateReason::Svid(crate::mtls::CertRefusal::SpiffeId),
        ));
    };
    let agent_group =
        match agent_acting_group(db, tenant_id, &agent.agent_id, requested_group).await {
            Ok(group) => group,
            Err(AuthError::AgentNotBound) => {
                crate::services::refused_agent_credential::record(
                    crate::services::refused_agent_credential::Refused {
                        credential: crate::services::refused_agent_credential::Credential::X509Svid,
                        why: crate::services::refused_agent_credential::Why::AgentNotBound,
                        tenant_id: tenant_id.to_string(),
                        agent_id: agent.agent_id.clone(),
                        api_key_id: None,
                        api_key_name: None,
                        group_id: None,
                        client_ip: client_ip.clone(),
                    },
                );
                return Err(AuthError::AgentNotBound);
            }
            Err(refusal) => return Err(refusal),
        };
    let auth = x509_auth_context(
        tenant_id,
        credential,
        (identity, source),
        agent.agent_id,
        agent_group,
        client_ip,
    );
    require_binding(
        &auth,
        &agent.name,
        binding,
        crate::models::auth::PresentedForm::Certificate,
    )?;
    Ok(auth)
}

/// The context of a request authenticated by the verified certificate
/// `identity` (from `source`) of `agent_id`, acting in `group`: what the
/// certificate path makes, and what the verify-certificate route judges.
pub(crate) fn x509_auth_context(
    tenant_id: &str,
    credential: Credential,
    (identity, source): (
        crate::mtls::svid::SvidIdentity,
        crate::mtls::CertificateSource,
    ),
    agent_id: String,
    group: String,
    client_ip: Option<String>,
) -> AuthContext {
    let lifetime_s = (identity.not_after - identity.not_before).as_secs();
    AuthContext {
        credential_kind: credential.kind,
        credential_assurance: credential.assurance,
        credential_ref: credential.reference,
        credential_detail: crate::models::auth::CredentialDetail {
            idp_server_id: Some(identity.idp_server_id.clone()),
            token_lifetime_s: Some(lifetime_s),
            key_binding: None,
            possession: crate::models::auth::Possession {
                certificate: Some(source),
                dpop_jkt: None,
                certificate_identity: Some(std::sync::Arc::new(identity.clone())),
            },
            mcp_access: None,
        },
        identity_verdict: None,
        auth_type: AuthType::X509Svid,
        tenant_id: tenant_id.to_string(),
        gateway_user_id: None,
        gateway_username: None,
        gateway_tenant_id: Some(tenant_id.to_string()),
        idp_user_id: Some(identity.spiffe_id.clone()),
        idp_username: Some(identity.spiffe_id),
        idp_email: None,
        api_key_id: None,
        api_key_name: None,
        api_key_scope: None,
        api_key_group_id: None,
        api_key_is_platform: false,
        api_key_user_id: None,
        allowed_skill_ids: None,
        client_ip,
        session_key: None,
        session_token_type: None,
        resolved_group_id: Some(group),
        actor_agent_id: Some(agent_id),
        agent_impl: crate::services::agent_impl::request_carriers(),
        admission_hold: None,
        fallback_admission: None,
    }
}

/// Why an MCP access token is refused on a route other than its own.
pub const MCP_TOKEN_ELSEWHERE: &str = "an MCP access token of the gateway's OAuth facade is a \
     credential only on the MCP or virtual MCP route it was issued for";

/// The governed MCP route a call is on, for [`authenticate_mcp_request`].
#[derive(Debug, Clone, Copy)]
pub struct McpRoute<'a> {
    /// The route, and the virtual server whose delegation the call proved.
    pub binding: crate::services::mcp_access_token::RouteBinding<'a>,
    pub keys: &'a crate::services::mcp_access_token::McpTokenKeys,
    /// The gateway's public URL: the issuer and audience of its tokens.
    pub public_url: &'a str,
}

/// Authenticate a call of a governed MCP or virtual MCP route.
///
/// The request's credential is judged as on every route
/// ([`authenticate_request`], a credential required), with one addition: an
/// access token of the gateway's OAuth facade presented as the only
/// credential (`Authorization: Bearer`, and nothing else a credential can
/// be carried in: [`mcp_token_alone`]) is a credential here when, and only
/// when, all of this holds:
///
/// - it verifies: ES256 by the token signing key of its tenant that its
///   `kid` names (the active key, or a retiring one before its end) and
///   nothing else, its header exactly the facade's, its `typ` an access
///   token's, its issuer the facade of the server and identity provider it
///   names, unexpired (`services::mcp_access_token::verify`);
/// - it was issued for this tenant and for this route: its audience is this
///   MCP route (and its server this server), or this virtual MCP route, or
///   the call is a virtual server's proved delegation to its member and the
///   audience is that virtual server;
/// - the stored credential it stands for has not been revoked since it was
///   issued;
/// - its subject is federated as exactly one active end user of the tenant
///   (a federation link, `end_user_idp_links`), and was not issued before
///   that person's session cutoff where one is registered (the portal's). A
///   subject linked to nobody is refused (403, `mcp_subject_not_linked`,
///   telling the person how a link is made: by an administrator, or by
///   connecting the server once in the Portal).
///
/// The context is then that end user's, with credential kind
/// `mcp_oauth_token`: every grant, default deny, run control and policy of
/// the route applies to it as to any credential of that person.
///
/// A facade token beside any other credential is refused outright, before
/// either is judged (400 `mcp_token_not_alone`): which of the two the call
/// is made as, and whose upstream credential it is served with, is never
/// decided between them.
pub async fn authenticate_mcp_request(
    headers: &HeaderMap,
    tenant_id: &str,
    db: &PgPool,
    verifiers: &CredentialVerifiers,
    caller: &crate::routes::request::Caller,
    route: &McpRoute<'_>,
) -> Result<AuthContext, AuthError> {
    match mcp_token_alone(headers, verifiers, caller, tenant_id)? {
        Some(token) => {
            let result =
                mcp_access_token_context(headers, tenant_id, db, verifiers, caller, route, token)
                    .await;
            standing(db, tenant_id, of_this_address(result)).await
        }
        None => authenticate_request(headers, tenant_id, db, verifiers, caller, true).await,
    }
}

/// What a request carries beside an access (or refresh) token of the OAuth
/// facade, refused with it ([`AuthError::McpTokenNotAlone`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BesideMcpToken {
    /// `Authorization` (where the facade token is in another header).
    Authorization,
    /// A second `Authorization` header (another token, an API key, or the
    /// same token again).
    SecondAuthorization,
    /// `X-API-Key`, whatever it holds.
    ApiKey,
    /// `X-Gateway-Authorization`, whatever it holds.
    GatewaySession,
    /// The session cookie the gateway reads (where one is registered).
    SessionCookie,
    /// A client certificate: of this gateway's mTLS handshake, or one a
    /// pinned, trusted proxy forwarded.
    ClientCertificate,
    /// A `DPoP` proof.
    DpopProof,
}

impl BesideMcpToken {
    fn phrase(self) -> &'static str {
        match self {
            Self::Authorization => "an Authorization header",
            Self::SecondAuthorization => "a second Authorization header",
            Self::ApiKey => "an API key (X-API-Key)",
            Self::GatewaySession => "a gateway session (X-Gateway-Authorization)",
            Self::SessionCookie => "the gateway's session cookie",
            Self::ClientCertificate => "a client certificate",
            Self::DpopProof => "a DPoP proof (DPoP)",
        }
    }

    /// The sentence of the refusal.
    pub fn sentence(self) -> String {
        format!(
            "an MCP access token of the gateway's OAuth facade is a credential only as the \
             request's one credential, and this request also carries {}; send the MCP token \
             alone, or the other credential without it",
            self.phrase()
        )
    }
}

/// The token in a credential header's value: what follows its scheme
/// (`Bearer`, `Bearer:` or `DPoP`, in any case), or the whole value.
pub(crate) fn credential_of(value: &str) -> &str {
    let value = value.trim();
    match value.split_once(' ') {
        Some((scheme, token))
            if ["bearer", "bearer:", "dpop"]
                .iter()
                .any(|s| scheme.eq_ignore_ascii_case(s)) =>
        {
            token.trim()
        }
        _ => value,
    }
}

/// The facade token a request presents as its only credential.
///
/// `Ok(Some(token))`: an access or refresh token of the OAuth facade
/// (`mcp_access_token::says_mcp_token`, the header alone, nothing verified
/// yet) in the one `Authorization: Bearer` header, and nothing else a
/// credential is carried in: no other `Authorization` header, no
/// `X-API-Key`, no `X-Gateway-Authorization`, no session cookie the gateway
/// reads, no client certificate (direct, or forwarded by a pinned, trusted
/// proxy, whether or not it would verify), no `DPoP` proof.
/// `Ok(None)`: the request presents no facade token in any of those places,
/// or presents one alone in another form than `Authorization: Bearer`
/// (judged as every route judges it: refused).
/// `Err(McpTokenNotAlone)`: a facade token anywhere among them beside
/// anything else among them, whatever either is worth: refused outright.
pub fn mcp_token_alone<'h>(
    headers: &'h HeaderMap,
    verifiers: &CredentialVerifiers,
    caller: &crate::routes::request::Caller,
    tenant_id: &str,
) -> Result<Option<&'h str>, AuthError> {
    use crate::services::mcp_access_token::says_mcp_token;
    // Every header a credential is carried in, as (what it is, its token).
    // A value that is not text is still a credential presented.
    let mut carried: Vec<(BesideMcpToken, Option<&str>)> = Vec::new();
    for (i, value) in headers
        .get_all(axum::http::header::AUTHORIZATION)
        .iter()
        .enumerate()
    {
        let what = if i == 0 {
            BesideMcpToken::Authorization
        } else {
            BesideMcpToken::SecondAuthorization
        };
        carried.push((what, value.to_str().ok().map(credential_of)));
    }
    for (name, what) in [
        (crate::constants::headers::X_API_KEY, BesideMcpToken::ApiKey),
        ("x-gateway-authorization", BesideMcpToken::GatewaySession),
    ] {
        for value in headers.get_all(name) {
            carried.push((what, value.to_str().ok().map(credential_of)));
        }
    }
    let Some(facade) = carried
        .iter()
        .position(|(_, token)| token.is_some_and(says_mcp_token))
    else {
        return Ok(None);
    };
    if let Some((beside, _)) = carried
        .iter()
        .enumerate()
        .find_map(|(i, c)| (i != facade).then_some(c))
    {
        return Err(AuthError::McpTokenNotAlone(*beside));
    }
    // The credentials that are not headers of their own.
    if headers.contains_key(crate::services::dpop::DPOP_HEADER) {
        return Err(AuthError::McpTokenNotAlone(BesideMcpToken::DpopProof));
    }
    if verifiers
        .session_cookie()
        .is_some_and(|cookie| !matches!(cookie.presented(headers).cookie, Presented::None))
    {
        return Err(AuthError::McpTokenNotAlone(BesideMcpToken::SessionCookie));
    }
    // A certificate the request presents, believed or refused: either way
    // it is a credential the request carries. A forwarded header that is not
    // read here (the mode, the listener, the hop) is none.
    if caller.certificate().is_some()
        || !matches!(forwarded_certificate(caller, headers, tenant_id), Ok(None))
    {
        return Err(AuthError::McpTokenNotAlone(
            BesideMcpToken::ClientCertificate,
        ));
    }
    // The facade token alone: as the route's credential only in the
    // `Bearer` scheme of `Authorization`.
    Ok(headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|t| says_mcp_token(t)))
}

/// The person a verified MCP access (or refresh) token of the OAuth facade
/// speaks for, asked on every use of the token, whatever other credential
/// the request carries: exactly one active end user linked to the token's
/// subject at its identity provider (a deleted person has no link), and the
/// token issued at or after the person's session cutoff where one is
/// registered (the portal's). Refused otherwise: 403
/// `mcp_subject_not_linked` (no person, or an inactive one), the cutoff's
/// refusal (403 `account_inactive`, 401 `session_ended`), 503 when it
/// cannot be read.
pub async fn facade_token_person(
    db: &PgPool,
    verifiers: &CredentialVerifiers,
    tenant_id: &str,
    claims: &crate::services::mcp_access_token::McpTokenClaims,
) -> Result<crate::services::mcp_access_token::FederatedUser, AuthError> {
    use crate::services::mcp_access_token::{self as mat, Federation};
    let user = match mat::federated_user(db, tenant_id, &claims.idp_id, &claims.sub).await {
        Ok(Federation::User(user)) => user,
        Ok(Federation::Unmapped) => {
            return Err(AuthError::McpSubjectNotLinked(
                "this sign-in of the identity provider is not linked to an account of this \
                 gateway. An administrator links it to your account in the Admin Console (End \
                 Users, MCP client sign-ins); where the gateway has a Portal, you can instead \
                 sign in there once and connect this MCP server (Data Access, Connect & \
                 Authorize) with the same identity provider account. This client's token is \
                 accepted from then on"
                    .into(),
            ));
        }
        Ok(Federation::Ambiguous) => {
            return Err(AuthError::McpSubjectNotLinked(
                "this sign-in of the identity provider is linked to more than one account; \
                 an administrator removes the wrong link"
                    .into(),
            ));
        }
        Err(e) => {
            return Err(AuthError::Unavailable(format!(
                "the federated end user: {e}"
            )));
        }
    };
    // The person's session cutoff, where something ends a person's sessions
    // (the portal): a token issued before it is ended with them.
    verifiers
        .person_credential_stands(db, user.id, claims.iat)
        .await?;
    Ok(user)
}

async fn mcp_access_token_context(
    headers: &HeaderMap,
    tenant_id: &str,
    db: &PgPool,
    verifiers: &CredentialVerifiers,
    caller: &crate::routes::request::Caller,
    route: &McpRoute<'_>,
    token: &str,
) -> Result<AuthContext, AuthError> {
    use crate::services::mcp_access_token::{self as mat, Invalid, Use};
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| AuthError::Internal("system clock is before the UNIX epoch".into()))?
        .as_secs() as i64;
    let claims = mat::verify(
        route.keys,
        &crate::services::address::issuer_of(token, route.public_url),
        tenant_id,
        token,
        Use::Access,
        now,
    )
    .await
    .map_err(|e| match e {
        Invalid::Expired => AuthError::ExpiredJwt,
        Invalid::Unavailable => AuthError::Unavailable(format!("MCP access token: {e}")),
        other => AuthError::InvalidJwt(format!("MCP access token: {other}")),
    })?;
    let resource_at = crate::services::address::own_in(&claims.aud, route.public_url);
    if !route.binding.admits(&resource_at, &claims) {
        return Err(AuthError::InvalidJwt(
            "the MCP access token was not issued for this route".into(),
        ));
    }
    match mat::credential_stands(db, &claims).await {
        Ok(true) => {}
        Ok(false) => {
            return Err(AuthError::InvalidJwt(
                "the MCP access token's credential was revoked".into(),
            ));
        }
        Err(e) => {
            return Err(AuthError::Unavailable(format!(
                "the stored credential: {e}"
            )));
        }
    }
    let user = Box::pin(facade_token_person(db, verifiers, tenant_id, &claims)).await?;
    let Some(credential) = Credential::mcp_oauth_token(&claims.idp_id, &claims.sub) else {
        return Err(AuthError::InvalidJwt(
            "the MCP access token's subject is too long".into(),
        ));
    };
    let credential_detail = crate::models::auth::CredentialDetail {
        idp_server_id: Some(claims.idp_id.clone()),
        token_lifetime_s: claims.exp.map(|exp| exp - claims.iat),
        key_binding: None,
        possession: Default::default(),
        mcp_access: Some(claims.clone()),
    };
    Ok(AuthContext {
        credential_kind: credential.kind,
        credential_assurance: credential.assurance,
        credential_ref: credential.reference,
        credential_detail,
        identity_verdict: None,
        auth_type: AuthType::McpOAuth,
        tenant_id: tenant_id.to_string(),
        gateway_user_id: Some(user.id.to_string()),
        gateway_username: Some(user.username),
        gateway_tenant_id: Some(tenant_id.to_string()),
        idp_user_id: Some(claims.sub.clone()),
        idp_username: claims.username.clone(),
        idp_email: claims.email.clone().or(user.email),
        api_key_id: None,
        api_key_name: None,
        api_key_scope: None,
        api_key_group_id: None,
        api_key_is_platform: false,
        api_key_user_id: None,
        allowed_skill_ids: None,
        client_ip: caller.ip(),
        session_key: None,
        session_token_type: None,
        resolved_group_id: active_group_from_headers(headers),
        actor_agent_id: None,
        agent_impl: crate::services::agent_impl::request_carriers(),
        admission_hold: None,
        fallback_admission: None,
    })
}

/// The request carries a Brutor token: verify it as one (never as anything
/// else) and make the context of it. Any failure is 401 `invalid_token`,
/// except `X-Resource-Group` naming a group other than the token's (403
/// `resource_group_not_member`: the token's group is authoritative), a proof
/// refused (`invalid_dpop_proof` / `use_dpop_nonce`) and a store that cannot
/// be read (503).
///
/// Verified: the signature by a current key of the request's tenant, the
/// issuer and audience (the gateway's public URL for this request), the
/// times, the tenant (`services::token_service::verify_brutor_token`); then
/// here, on every use: the scheme against the token's binding (a bound
/// token only with the `DPoP` scheme, an unbound one never with it), the
/// DPoP proof of a bound token (never cached), that the agent still stands
/// (through the verified-token cache, so a disabled agent is refused at the
/// next invalidation), that it is still a member of the token's group, an
/// active group of the tenant, and that its credential binding admits the
/// form.
async fn brutor_token_context(
    db: &PgPool,
    tenant_id: &str,
    (scheme, token): (Scheme, &str),
    headers: &HeaderMap,
    caller: &crate::routes::request::Caller,
    certificate: Option<(
        crate::mtls::svid::SvidIdentity,
        crate::mtls::CertificateSource,
    )>,
    requested_group: Option<&str>,
) -> Result<AuthContext, AuthError> {
    use crate::models::auth::PresentedForm;
    use crate::services::verified_token_cache::{self as cache, AgentStanding, Principal};
    use crate::services::workload_identity::Purpose;
    let client_ip = caller.ip();
    let invalid =
        |why: &str| AuthError::InvalidJwt(format!("the Brutor token is not valid: {why}"));
    // Asked of every use, a cached one too: an address that was taken from the
    // tenant ends the tokens that name it.
    if !crate::services::address::issued_here(token) {
        return Err(invalid("it did not verify"));
    }
    let (verified, standing) = match cache::get(tenant_id, token, Purpose::Governed) {
        Some(Principal::Brutor { token, agent }) => (token, agent),
        _ => {
            let ticket = cache::ticket(tenant_id);
            let Some(public_url) = crate::services::refused_agent_credential::request_public_url()
            else {
                return Err(invalid("no public URL is known for this request"));
            };
            let verified = match crate::services::token_service::verify_brutor_token(
                db,
                tenant_id,
                &crate::services::address::issuer_of(token, &public_url),
                token,
            )
            .await
            {
                Ok(Some(verified)) => verified,
                Ok(None) => return Err(invalid("it did not verify")),
                Err(e) => {
                    tracing::error!(error = %e, "Brutor token: signing keys unreadable; refusing");
                    return Err(AuthError::Unavailable(
                        "the Brutor token could not be verified".into(),
                    ));
                }
            };
            if verified.tenant_id != tenant_id {
                return Err(invalid("it is another tenant's"));
            }
            // The agent still stands, judged as on the workload path.
            type Row = (Option<bool>, Option<i64>, String, String);
            let stands: Option<Row> = sqlx::query_as(BRUTOR_TOKEN_AGENT_SQL)
                .bind(tenant_id)
                .bind(&verified.agent_id)
                .fetch_optional(db)
                .await
                .map_err(|e| {
                    tracing::error!(error = %e, "Brutor token: agent identity unreadable; refusing");
                    AuthError::Unavailable("the Brutor token's agent could not be read".into())
                })?;
            let (identity_expires_at, name, binding) = match stands {
                Some((Some(true), identity_expires_at, name, binding)) => {
                    (identity_expires_at, name, binding)
                }
                Some(_) => {
                    crate::services::refused_agent_credential::record(
                        crate::services::refused_agent_credential::Refused {
                            credential:
                                crate::services::refused_agent_credential::Credential::BrutorToken,
                            why: crate::services::refused_agent_credential::Why::AgentDoesNotStand,
                            tenant_id: tenant_id.to_string(),
                            agent_id: verified.agent_id.clone(),
                            api_key_id: None,
                            api_key_name: None,
                            group_id: Some(verified.acting_group_id.clone()),
                            client_ip: client_ip.clone(),
                        },
                    );
                    return Err(invalid("its agent does not stand"));
                }
                None => return Err(invalid("it names no agent of this tenant")),
            };
            let Some(credential_binding) = crate::models::auth::CredentialBinding::parse(&binding)
            else {
                tracing::error!(
                    agent_id = %verified.agent_id,
                    "Brutor token refused: the agent identity's credential_binding cannot be read"
                );
                return Err(invalid("its agent's credential binding cannot be read"));
            };
            let standing = AgentStanding {
                name,
                credential_binding,
            };
            cache::insert(
                &ticket,
                token,
                Purpose::Governed,
                // Kept no longer than the token, nor than the agent identity.
                identity_expires_at
                    .map_or(verified.expires_at, |until| verified.expires_at.min(until)),
                Principal::Brutor {
                    token: verified.clone(),
                    agent: standing.clone(),
                },
            );
            (verified, standing)
        }
    };
    // The scheme against the token's binding: never a downgrade.
    let proof = match (scheme, verified.cnf_jkt.as_deref()) {
        (Scheme::Bearer, Some(_)) => return Err(dpop_bound_token_as_bearer()),
        (Scheme::Dpop, None) => return Err(token_not_dpop_bound()),
        (Scheme::Bearer, None) => None,
        (Scheme::Dpop, Some(cnf_jkt)) => {
            let bound = crate::services::dpop::BoundToken {
                access_token: token,
                cnf_jkt,
            };
            // The proof, on every request (never cached); or, on a member
            // server's route behind a virtual MCP server, the virtual
            // route's record of the proof it verified, in its place
            // (`services::carried_possession`). The client's own proof is
            // bound to the virtual route and never forwarded.
            let checked = if headers.contains_key(crate::services::carried_possession::HEADER) {
                caller
                    .pop()
                    .verify_carried_possession(
                        headers,
                        &crate::services::dpop::CarriedRequest {
                            path: caller.path(),
                            method: caller.method().as_str(),
                            tenant_id,
                            bound,
                            agent_id: &verified.agent_id,
                        },
                        db,
                    )
                    .await
                    .map_err(|failure| match failure {
                        crate::services::dpop::CarriedFailure::Proof(failure) => {
                            AuthError::from_proof_failure(failure)
                        }
                        crate::services::dpop::CarriedFailure::MembershipUnavailable => {
                            AuthError::Unavailable(
                                "the members of the virtual server a carried possession names \
                                 cannot be read"
                                    .into(),
                            )
                        }
                    })
            } else {
                let htu_base = caller.pop().htu_base(caller.listener());
                let request = crate::services::dpop::ProofRequest {
                    tenant_id,
                    method: caller.method().as_str(),
                    path: caller.path(),
                    htu_base: htu_base.as_deref(),
                    audience: crate::services::dpop_nonce::NonceAudience::Resource,
                    bound: Some(bound),
                };
                caller
                    .pop()
                    .verify_proof(headers, &request)
                    .await
                    .map(|proof| proof.jkt)
                    .map_err(AuthError::from_proof_failure)
            };
            match checked {
                Ok(jkt) => Some(jkt),
                Err(refusal) => {
                    // A replay of a token that verified: someone holds a
                    // captured request (a proof, or a record of the
                    // gateway's own loopback).
                    if matches!(
                        refusal,
                        AuthError::InvalidDpopProof(
                            crate::services::dpop::ProofRefusal::Replayed
                                | crate::services::dpop::ProofRefusal::Carried(
                                    crate::services::carried_possession::Refusal::Replayed
                                )
                        )
                    ) {
                        crate::services::refused_agent_credential::record(
                            crate::services::refused_agent_credential::Refused {
                                credential: crate::services::refused_agent_credential::Credential::BrutorToken,
                                why: crate::services::refused_agent_credential::Why::DpopReplayed,
                                tenant_id: tenant_id.to_string(),
                                agent_id: verified.agent_id.clone(),
                                api_key_id: None,
                                api_key_name: None,
                                group_id: Some(verified.acting_group_id.clone()),
                                client_ip: client_ip.clone(),
                            },
                        );
                    }
                    return Err(refusal);
                }
            }
        }
    };
    // Bearer on mTLS: the token's agent must be the certificate's.
    let (certificate_source, certificate_identity) = match certificate {
        Some((identity, source)) => {
            let (cert_agent, _) =
                certificate_agent(db, tenant_id, &identity, client_ip.as_deref()).await?;
            if cert_agent.agent_id != verified.agent_id {
                return Err(token_subject_not_certificate());
            }
            (Some(source), Some(std::sync::Arc::new(identity)))
        }
        None => (None, None),
    };
    // The token's group is the acting group; a header naming another one is
    // refused, never followed.
    if requested_group.is_some_and(|named| named != verified.acting_group_id) {
        return Err(AuthError::GroupNotMember);
    }
    // Still a member of it, in an active group of the tenant: re-checked on
    // every use.
    let acting_group = match agent_acting_group(
        db,
        tenant_id,
        &verified.agent_id,
        Some(&verified.acting_group_id),
    )
    .await
    {
        Ok(group) => group,
        Err(AuthError::Internal(e)) => return Err(AuthError::Unavailable(e)),
        Err(_) => return Err(invalid("its agent is no longer a member of its group")),
    };
    let Some(credential) = Credential::brutor_token(verified.credential_ref()) else {
        return Err(invalid("its reference is too long"));
    };
    let dpop_jkt = proof;
    let (credential, form) = match (&certificate_source, &dpop_jkt) {
        (Some(_), _) => (credential.with_possession(), PresentedForm::BearerOnMtls),
        (None, Some(_)) => (credential.with_possession(), PresentedForm::Dpop),
        (None, None) => (credential, PresentedForm::Bearer),
    };
    let auth = AuthContext {
        credential_kind: credential.kind,
        credential_assurance: credential.assurance,
        credential_ref: credential.reference,
        credential_detail: crate::models::auth::CredentialDetail {
            idp_server_id: Some(verified.idp_server_id.clone()),
            token_lifetime_s: Some(verified.lifetime_s()),
            key_binding: None,
            possession: crate::models::auth::Possession {
                certificate: certificate_source,
                dpop_jkt,
                certificate_identity,
            },
            mcp_access: None,
        },
        identity_verdict: None,
        auth_type: AuthType::BrutorToken,
        tenant_id: tenant_id.to_string(),
        gateway_user_id: None,
        gateway_username: None,
        gateway_tenant_id: Some(tenant_id.to_string()),
        idp_user_id: None,
        idp_username: None,
        idp_email: None,
        api_key_id: None,
        api_key_name: None,
        api_key_scope: None,
        api_key_group_id: None,
        api_key_is_platform: false,
        api_key_user_id: None,
        allowed_skill_ids: None,
        client_ip,
        session_key: None,
        session_token_type: None,
        resolved_group_id: Some(acting_group),
        actor_agent_id: Some(verified.agent_id),
        agent_impl: crate::services::agent_impl::request_carriers(),
        admission_hold: None,
        fallback_admission: None,
    };
    require_binding(&auth, &standing.name, standing.credential_binding, form)?;
    Ok(auth)
}

/// The agent of a Brutor token: whether it stands, its `expires_at` (epoch
/// s), its name and its credential binding.
pub const BRUTOR_TOKEN_AGENT_SQL: &str = "SELECT (enabled = true AND status = 'active' AND revoked_at IS NULL \
             AND (expires_at IS NULL OR expires_at > now())), \
            CAST(FLOOR(EXTRACT(EPOCH FROM expires_at)) AS bigint), \
            name, credential_binding \
       FROM agent_identities WHERE tenant_id = $1 AND id = $2";
/// The request carries a gateway session token of a registered type: hold
/// it to the request's tenant and to its type's verifier, and make the
/// context of it. Every refusal here is final: a token that is ours and
/// does not stand is not retried as some other kind of credential.
/// Whether `path` is a route whose `Authorization` header is the upstream
/// MCP server's own token, not a credential of the gateway.
fn authorization_is_the_upstreams(path: &str) -> bool {
    use crate::constants::proxy;
    crate::services::refused_agent_credential::route_of(path)
        .is_some_and(|route| matches!(route.proxy_type, proxy::MCP | proxy::VIRTUAL_MCP))
}

/// The refusal of a session cookie whose session does not verify: `401
/// session_ended`, and the answer drops the cookie the request presented
/// (its form, `kind`).
fn cookie_ended(cookie: &SessionCookie, kind: CookieKind, why: String) -> AuthError {
    crate::services::dpop::note_cookie_refusal(crate::services::dpop::CookieRefusal::Ended(
        cookie.clearing(kind),
    ));
    AuthError::SessionCookieEnded(why)
}

/// `e`, the refusal of the cookie's session: a 401 ends the cookie
/// ([`cookie_ended`]); anything else (an outage, a tenant mismatch) is
/// answered as it is and keeps the cookie.
fn cookie_refusal(cookie: &SessionCookie, kind: CookieKind, e: AuthError) -> AuthError {
    if e.status_code() == axum::http::StatusCode::UNAUTHORIZED {
        cookie_ended(cookie, kind, e.to_string())
    } else {
        e
    }
}

/// The request authenticated by the session in its cookie: a session
/// token of the cookie's type only, its write held to the Origin and CSRF
/// rule, then the session checks every bearer session gets.
async fn cookie_session(
    (cookie, kind): (&SessionCookie, CookieKind),
    token: &str,
    (tenant_id, db, verifiers): (&str, &PgPool, &CredentialVerifiers),
    caller: &crate::routes::request::Caller,
    headers: &HeaderMap,
    (client_ip, resolved_group_id): (Option<String>, Option<String>),
) -> Result<AuthContext, AuthError> {
    let claims = match decode_gateway_jwt_reloading(token, verifiers).await {
        Ok(claims) => claims,
        Err(GatewayJwtError::NotACredentialHere(e) | GatewayJwtError::NotAGatewayJwt(e)) => {
            return Err(cookie_refusal(cookie, kind, e));
        }
    };
    if claims.typ.as_deref() != Some(cookie.token_type()) {
        return Err(cookie_ended(
            cookie,
            kind,
            "the session cookie carries a token that is not a session of its type".into(),
        ));
    }
    // Before the Origin and CSRF rule, which would tell it from a cookie that
    // nobody has.
    if !crate::services::address::admits(false, claims.tenant_id.as_deref()) {
        return Err(cookie_refusal(cookie, kind, nobodys_session()));
    }
    if !cookie.write_allowed(caller.method(), headers, claims.jti.as_deref()) {
        crate::services::dpop::note_cookie_refusal(crate::services::dpop::CookieRefusal::Csrf);
        return Err(AuthError::CsrfFailed);
    }
    gateway_session(
        claims,
        tenant_id,
        db,
        verifiers,
        client_ip,
        resolved_group_id,
    )
    .await
    .map_err(|e| cookie_refusal(cookie, kind, e))
}

async fn gateway_session(
    claims: GatewayJwtClaims,
    tenant_id: &str,
    db: &PgPool,
    verifiers: &CredentialVerifiers,
    client_ip: Option<String>,
    resolved_group_id: Option<String>,
) -> Result<AuthContext, AuthError> {
    // A session is nobody's at an address it does not belong to: before
    // anything is asked or recorded of it.
    if !crate::services::address::admits(false, claims.tenant_id.as_deref()) {
        return Err(nobodys_session());
    }
    // Reject a valid token replayed against another tenant.
    check_jwt_tenant_matches(claims.tenant_id.as_deref(), tenant_id)?;
    // The registry. An error is the refusal: there is no
    // path from here to a context except through `Ok`.
    let VerifiedCredential { token_type } = verifiers.verify(db, &claims).await?;
    // A session whose token names no tenant (an Enterprise system
    // administrator's) acting on the tenant the request names: only where
    // its kind may act across tenants, and recorded. Any other session is
    // bound to the tenant its token names.
    if claims.tenant_id.is_none() && !tenant_id.is_empty() && tenant_id != "n/a" {
        verifiers
            .act_for_tenant(db, &claims, tenant_id, client_ip.as_deref())
            .await?;
    }
    // A session type with no credential kind is no credential.
    let credential =
        session_credential(token_type, claims.user_id.as_deref()).ok_or_else(|| {
            AuthError::InvalidJwt(format!("token type '{token_type}' has no credential kind"))
        })?;
    Ok(AuthContext {
        credential_kind: credential.kind,
        credential_assurance: credential.assurance,
        credential_ref: credential.reference,
        credential_detail: Default::default(),
        identity_verdict: None,
        auth_type: AuthType::GatewayJwt,
        tenant_id: claims
            .tenant_id
            .clone()
            .unwrap_or_else(|| tenant_id.to_string()),
        gateway_user_id: claims.user_id.clone(),
        gateway_username: claims.username.clone(),
        gateway_tenant_id: claims.tenant_id,
        idp_user_id: None,
        idp_username: None,
        idp_email: None,
        api_key_id: None,
        api_key_name: None,
        api_key_scope: None,
        api_key_group_id: None,
        api_key_is_platform: false,
        api_key_user_id: None,
        allowed_skill_ids: None,
        client_ip,
        session_key: None,
        session_token_type: Some(token_type),
        resolved_group_id,
        actor_agent_id: None,
        agent_impl: crate::services::agent_impl::request_carriers(),
        admission_hold: None,
        fallback_admission: None,
    })
}

/// The credential a verified gateway session token of `token_type` is: an
/// administrator's or a portal user's session is a person's. `None` for a
/// type with no mapping: such a token is no credential. No catch-all: a
/// newly registered type is refused until it is mapped here (the class-level
/// test lists every registered type), and no session token is ever the
/// platform's own service credential (that is the platform service key).
pub fn session_credential(token_type: &str, user_id: Option<&str>) -> Option<Credential> {
    use crate::services::credential_verifier::{TOKEN_TYPE_ADMIN, TOKEN_TYPE_PORTAL};
    match token_type {
        TOKEN_TYPE_ADMIN | TOKEN_TYPE_PORTAL => {
            Some(Credential::human_session(Some(token_type), user_id))
        }
        _ => None,
    }
}

/// The tenant an API key acts for in a request that names `header_tenant`,
/// or `None` when the key may not act for that tenant.
/// The one place this is decided.
///
/// - A key that is not `global`-scope acts for its own tenant. (The lookup
///   finds such a key only for its own tenant, or for a request that names
///   none.)
/// - A `global`-scope key in a request that names no tenant (empty, or the
///   `n/a` of a route that is not tenant-scoped) or names its own acts for
///   its own tenant.
/// - A `global`-scope key in a request that names ANOTHER tenant is refused,
///   unless it is the platform service key (`is_platform`: seeded by the
///   control plane, never minted by a tenant). That key serves every tenant,
///   or with a list configured (`allowed_targets`) the tenants on it.
///
/// The list used to admit every shared key: "shared" is a scope each tenant
/// gives its own keys, so listing tenant B for the platform's sake let any
/// other tenant's key act in B.
///
/// Pure function — extracted for unit testing without DB dependencies.
fn resolve_effective_tenant(
    key_scope: &str,
    key_tenant_id: &str,
    header_tenant: &str,
    allowed_targets: Option<&[String]>,
    is_platform: bool,
) -> Option<String> {
    let names_another_tenant =
        !header_tenant.is_empty() && header_tenant != "n/a" && header_tenant != key_tenant_id;
    if key_scope != "global" || !names_another_tenant {
        return Some(key_tenant_id.to_string());
    }
    let listed = allowed_targets.is_none_or(|list| list.iter().any(|t| t == header_tenant));
    (is_platform && listed).then(|| header_tenant.to_string())
}

/// Where the tenants the platform service key may act for besides its own
/// come from. The gateway itself has no such setting: an installation with one
/// tenant has no other tenant to name. A distribution that serves several
/// tenants states where its list is ([`configure_global_key_targets`]).
#[async_trait::async_trait]
pub trait GlobalKeyTargets: Send + Sync {
    /// `Ok(None)`: no list (the platform service key acts for every tenant).
    /// `Ok(Some(list))`: it acts for a listed tenant only. `Err`: the list
    /// cannot be known; the caller refuses. No other key acts for another
    /// tenant, whatever this answers.
    async fn allowed_targets(&self, db: &PgPool) -> Result<Option<Vec<String>>, String>;
}

/// A list fixed for the life of the process: for a test of the rule.
pub struct FixedGlobalKeyTargets(pub Option<Vec<String>>);

#[async_trait::async_trait]
impl GlobalKeyTargets for FixedGlobalKeyTargets {
    async fn allowed_targets(&self, _db: &PgPool) -> Result<Option<Vec<String>>, String> {
        Ok(self.0.clone().filter(|l| !l.is_empty()))
    }
}

static GLOBAL_KEY_TARGETS: std::sync::OnceLock<std::sync::Arc<dyn GlobalKeyTargets>> =
    std::sync::OnceLock::new();

/// State where the list comes from. Once per process; `false` when it was
/// already stated (the call changed nothing). For an extension, at start,
/// before a request is served.
pub fn configure_global_key_targets(source: std::sync::Arc<dyn GlobalKeyTargets>) -> bool {
    GLOBAL_KEY_TARGETS.set(source).is_ok()
}

/// [`configure_global_key_targets`] with a fixed list. For a test of the
/// rule.
pub fn configure_global_key_allowed_targets(list: Option<Vec<String>>) -> bool {
    configure_global_key_targets(std::sync::Arc::new(FixedGlobalKeyTargets(list)))
}

/// The list in force for this request. Nothing stated: no list. A source
/// that cannot answer: an empty list, so the platform service key acts for
/// no other tenant (fail closed: never "no list", which would let it act for
/// every tenant).
pub async fn global_key_allowed_targets(db: &PgPool) -> Option<Vec<String>> {
    let source = GLOBAL_KEY_TARGETS.get()?;
    match source.allowed_targets(db).await {
        Ok(list) => list,
        Err(why) => {
            tracing::error!(
                error = %why,
                "the tenants the platform service key may act for cannot be read: it is refused \
                 for any tenant but its own until they can"
            );
            Some(Vec::new())
        }
    }
}

/// Clock-skew tolerance (seconds) applied when validating JWT `exp`.
///
/// The control plane (issuer) and proxy (verifier) are separate processes,
/// often on separate hosts, so a small drift must not spuriously reject a
/// freshly-minted token. Matches the leeway used elsewhere
/// (`skill_runner_client`).
const JWT_EXP_LEEWAY_SECS: u64 = 60;

/// Honour control-plane session revocation at the proxy.
///
/// Admin tokens (`admin_type` claim) are backed by a session row keyed by
/// `jti` in the session table of that kind of administrator; logout,
/// revocation and expiry deactivate that row. The control plane checks it
/// on every request — the proxy did not, so a logged-out or revoked admin
/// token kept working here until `exp`. Both planes share the database, so
/// the proxy can ask the same question.
///
/// The session stands only for a live ADMINISTRATOR: the row of the
/// administrator in `admins` must be active, and must be the one the token
/// names (`user_id`). Deactivating an administrator used to leave its
/// sessions live and was never read here, so its token kept working until
/// the session expired (up to 8 hours).
///
/// Which tables these are, is the caller's: the verifier registered for the
/// token's `admin_type` (`credential_verifier::CredentialVerifiers`).
/// This module names none. `sessions` and `admins` are constants of the
/// verifier's, never values from a request.
///
/// The answer is not cached here: the registry keeps each answer for at most
/// `credential_verifier::ADMIN_SESSION_ANSWER_TTL` and drops an
/// administrator's answers when the control plane says it changed.
///
/// Fails CLOSED: an admin token without a `jti` or a `user_id`, whose
/// session is missing/inactive/expired, whose administrator is missing,
/// inactive or another, or whose lookup errors, is refused.
pub async fn verify_admin_session_in(
    db: &PgPool,
    sessions: &'static str,
    admins: &'static str,
    claims: &GatewayJwtClaims,
) -> Result<(), AuthError> {
    let sql = format!(
        "SELECT s.is_active AND s.expires_at > NOW() AND a.is_active \
         FROM {sessions} s JOIN {admins} a ON a.id = s.admin_id \
         WHERE s.id = $1 AND s.admin_id = $2"
    );
    verify_admin_session_by(db, &sql, claims, None).await
}

/// [`verify_admin_session_in`] for a tenant administrator: the session must
/// be live, be a session OF THE TENANT THE TOKEN NAMES, of an ACTIVE
/// administrator that is the one the token names, AND its
/// administrator must not owe a password change. An
/// administrator whose password was generated for it
/// (`tenant_admins.password_change_required`) may only change it, on the
/// control plane; the gateway admits nothing until then, or it would be the
/// way around that rule. A tenant administrator's token that names no
/// tenant, or another tenant than its session's, is refused: the token's
/// tenant is the one the gateway binds the request to.
pub async fn verify_tenant_admin_session(
    db: &PgPool,
    claims: &GatewayJwtClaims,
) -> Result<(), AuthError> {
    const SQL: &str = "SELECT s.is_active AND s.expires_at > NOW() \
                       AND a.is_active AND NOT a.password_change_required \
                       FROM tenant_admin_sessions s \
                       JOIN tenant_admins a ON a.id = s.admin_id AND a.tenant_id = s.tenant_id \
                       WHERE s.id = $1 AND s.admin_id = $2 AND s.tenant_id = $3";
    let Some(tenant) = claims.tenant_id.as_deref().filter(|t| !t.is_empty()) else {
        return Err(AuthError::InvalidJwt(
            "a tenant administrator's token names no tenant".into(),
        ));
    };
    verify_admin_session_by(db, SQL, claims, Some(tenant)).await
}

/// The session answer for `claims`' `jti` and `user_id`, from `sql` (one
/// boolean column; `$1` the session id, `$2` the administrator id, `$3` the
/// tenant when `tenant` is given). Missing row = not active.
async fn verify_admin_session_by(
    db: &PgPool,
    sql: &str,
    claims: &GatewayJwtClaims,
    tenant: Option<&str>,
) -> Result<(), AuthError> {
    let Some(jti) = claims.jti.as_deref().filter(|j| !j.is_empty()) else {
        return Err(AuthError::InvalidJwt(
            "admin token has no session id (jti)".into(),
        ));
    };
    let Some(admin) = claims.user_id.as_deref().filter(|u| !u.is_empty()) else {
        return Err(AuthError::InvalidJwt(
            "admin token names no administrator (user_id)".into(),
        ));
    };

    // `sql` is built from constants only; every value is bound.
    let mut query = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(jti)
        .bind(admin);
    if let Some(tenant) = tenant {
        query = query.bind(tenant);
    }
    let row: Option<(bool,)> = query
        .fetch_optional(db)
        .await
        .map_err(|e| AuthError::Internal(format!("admin session lookup failed: {e}")))?;
    if row.map(|(a,)| a).unwrap_or(false) {
        Ok(())
    } else {
        Err(AuthError::InvalidJwt(ADMIN_SESSION_NOT_ACTIVE.into()))
    }
}

/// The refusal of an administrator's session that does not stand.
pub const ADMIN_SESSION_NOT_ACTIVE: &str = "admin session is not active (logged out, revoked or \
     expired, or its administrator deactivated or deleted)";

/// Refuse a request that was not authenticated with a session token of
/// `token_type`.
///
/// Tokens of every registered type pass [`authenticate_request`] as
/// [`AuthType::GatewayJwt`]. A route
/// that acts for one kind of principal must ask for that kind: the portal
/// identifies the end user by the token's `user_id`, so an admin token
/// whose id happens to be numeric would act as that end user, and a
/// system-admin token (no tenant) in any tenant. Every route that
/// gates on [`AuthType::GatewayJwt`] calls this right after
/// (`tests/portal_token_guard.rs` enforces it).
///
/// It reads the type the registry verified the request's own token as
/// ([`AuthContext::session_token_type`]), not a second decoding of the headers.
pub fn require_token_type(ctx: &AuthContext, token_type: &str) -> Result<(), AuthError> {
    match ctx.session_token_type {
        Some(verified) if verified == token_type => Ok(()),
        _ => Err(AuthError::NotASessionOfType(token_type.to_string())),
    }
}

/// Decode the gateway JWT a request carries, if any, without
/// authenticating the request. Lets a route read claims that
/// [`AuthContext`] does not carry (notably `admin_type`) after
/// [`authenticate_request`] has already accepted the token.
pub fn gateway_claims_from_headers(
    headers: &HeaderMap,
    verifiers: &CredentialVerifiers,
) -> Option<GatewayJwtClaims> {
    let from_gateway_header = headers
        .get("x-gateway-authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    let from_authorization = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            v.strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("Bearer: "))
        })
        .map(str::trim)
        .filter(|v| !v.starts_with(crate::constants::headers::BEARER_API_KEY_PREFIX));
    from_gateway_header
        .or(from_authorization)
        .and_then(|token| decode_gateway_jwt(token, verifiers).ok())
}

/// Why a token is not a gateway session token.
#[derive(Debug)]
pub(crate) enum GatewayJwtError {
    /// Not ours, or not a session: the signature does not verify, it is a
    /// pre-session token, it has expired or has no expiry. The request may
    /// still carry some other credential.
    NotAGatewayJwt(AuthError),
    /// Signed with our secret, and of a type this installation has no
    /// verifier for (or of no type). Never a credential, and never
    /// something else.
    NotACredentialHere(AuthError),
}

/// Decode and verify a session token (an administrator's or a Portal
/// user's) with the session issuer keys (`services::session_issuer_keys`:
/// the asymmetric key its header names, its issuer, audience, times, type)
/// and the token-type registry. A token that is no session token at all
/// (another kind of JWT) is [`GatewayJwtError::NotAGatewayJwt`]: the request
/// may carry another credential. A session token of this installation that
/// does not verify is final ([`GatewayJwtError::NotACredentialHere`]),
/// except an expired one, answered [`AuthError::ExpiredJwt`] so a client
/// knows to sign in again.
pub(crate) fn decode_gateway_jwt(
    token: &str,
    verifiers: &CredentialVerifiers,
) -> Result<GatewayJwtClaims, GatewayJwtError> {
    let now = brutor_time::UtcDateTime::now().unix_seconds();
    let claims = match verifiers.session_keys().verify(token, now) {
        Ok(claims) => claims,
        Err(crate::services::session_issuer_keys::SessionTokenRefusal::Expired) => {
            return Err(GatewayJwtError::NotAGatewayJwt(AuthError::ExpiredJwt));
        }
        Err(refusal) => {
            let error =
                AuthError::InvalidToken(format!("{}: {}", refusal.code(), refusal.sentence()));
            return Err(if refusal.is_session_token() {
                GatewayJwtError::NotACredentialHere(error)
            } else {
                GatewayJwtError::NotAGatewayJwt(error)
            });
        }
    };
    let claims: GatewayJwtClaims = serde_json::from_value(serde_json::Value::Object(claims))
        .map_err(|_| {
            GatewayJwtError::NotACredentialHere(AuthError::InvalidJwt(
                "session_token_malformed: the session token's claims cannot be read".into(),
            ))
        })?;
    // The token-type registry: a type this installation has no verifier
    // for is not a credential here.
    verifiers
        .token_type_of(&claims)
        .map_err(GatewayJwtError::NotACredentialHere)?;
    check_not_expired(&claims).map_err(GatewayJwtError::NotAGatewayJwt)?;
    Ok(claims)
}

/// [`decode_gateway_jwt`], with one forced reload of the issuer keys when
/// the token names a key the gateway does not know yet (a rotation another
/// replica saw first), single flight and rate-limited
/// (`SessionIssuerKeys::reload_for_unknown_kid`).
pub(crate) async fn decode_gateway_jwt_reloading(
    token: &str,
    verifiers: &CredentialVerifiers,
) -> Result<GatewayJwtClaims, GatewayJwtError> {
    let first = decode_gateway_jwt(token, verifiers);
    let unknown_kid = matches!(
        &first,
        Err(GatewayJwtError::NotACredentialHere(AuthError::InvalidToken(why)))
            if why.starts_with(crate::services::session_issuer_keys::SessionTokenRefusal::KidUnknown.code())
    );
    if unknown_kid && verifiers.session_keys().reload_for_unknown_kid().await {
        return decode_gateway_jwt(token, verifiers);
    }
    first
}

fn check_not_expired(claims: &GatewayJwtClaims) -> Result<(), AuthError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| AuthError::Internal("system clock is before the UNIX epoch".into()))?
        .as_secs();
    match claims.exp {
        Some(exp) if exp.saturating_add(JWT_EXP_LEEWAY_SECS) < now => {
            return Err(AuthError::ExpiredJwt);
        }
        Some(_) => {}
        None => {
            return Err(AuthError::InvalidJwt(
                "gateway JWT is missing the required exp claim".into(),
            ));
        }
    }
    Ok(())
}

/// Reject a Gateway JWT whose `tenant_id` claim disagrees with the tenant
/// the request is acting for (resolved by the tenant middleware, normally
/// from `X-Tenant-ID`, and passed to [`authenticate_request`]).
///
/// SECURITY: a portal/end-user or tenant-admin token is scoped to exactly
/// one tenant. Without this check a caller could present a valid tenant-A
/// token together with `X-Tenant-ID: B` — access/quota would be evaluated
/// against B (the middleware tenant) while audit/billing attribute to A
/// (the claim), splitting one request across two tenants. We require the
/// two to agree whenever both are known.
///
/// A claim of `None` passes here: a system administrator's token carries no
/// `tenant_id`. Whether such a session may act on the requested tenant is
/// its verifier's decision ([`CredentialVerifiers::act_for_tenant`], asked
/// in `gateway_session`): only an Enterprise system administrator may, and
/// each act is recorded; every other kind of session is refused.
/// A non-real request tenant (`""`/`"n/a"` — e.g. no header and nothing else
/// resolved) leaves the claim authoritative; there is nothing to contradict.
fn check_jwt_tenant_matches(
    claim_tenant: Option<&str>,
    request_tenant: &str,
) -> Result<(), AuthError> {
    let request_known = !request_tenant.is_empty() && request_tenant != "n/a";
    match claim_tenant {
        Some(claim) if request_known && claim != request_tenant => Err(AuthError::TenantMismatch),
        _ => Ok(()),
    }
}

/// The single rule for keys without a governing group.
///
/// * A key bound to a group is accepted only while that group exists and is
///   active: a deactivated group's keys stop working, rather than falling
///   back to some other group's access (this used to land on Default).
/// * A key bound to no group is accepted only if it is the platform service
///   key; its calls are billed to the tenant's Unbound group.
pub(crate) fn unbound_key_refusal(key: &ApiKey) -> Result<(), AuthError> {
    match (&key.group_id, key.is_platform_service) {
        (Some(_), _) if key.group_active != Some(true) => Err(AuthError::UnboundKey(
            "API key's resource group is inactive or no longer exists".into(),
        )),
        (None, false) => Err(AuthError::UnboundKey(
            "API key is not bound to a resource group: every call must be governed by a group's limits and policies".into(),
        )),
        _ => Ok(()),
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("Authentication required")]
    Unauthenticated,
    #[error("Invalid API key: {0}")]
    InvalidApiKey(String),
    #[error("Invalid JWT: {0}")]
    InvalidJwt(String),
    #[error("Authentication token has expired")]
    ExpiredJwt,
    /// A token refused for a coded reason (`<reason>: <sentence>`, the
    /// reason first, as RFC 6750's `error_description` states it): 401
    /// `invalid_token`.
    #[error("{0}")]
    InvalidToken(String),
    /// A session token of a type other than the one the route serves
    /// ([`require_token_type`]). Carries the type that was required.
    #[error("Invalid JWT: a {0} session token is required")]
    NotASessionOfType(String),
    /// A session that was signed out: its token is on the revocation list.
    #[error("Invalid JWT: {0}")]
    SessionRevoked(String),
    /// A session issued before its user's session cutoff (a password change,
    /// an administrator's cutoff).
    #[error("Invalid JWT: {0}")]
    SessionEnded(String),
    /// The session in the request's session cookie does not verify
    /// (expired, revoked, ended, not a session of the cookie's type,
    /// garbage): 401 `session_ended`, and the answer drops the cookie.
    #[error("session_ended: {0}")]
    SessionCookieEnded(String),
    /// A write authenticated by the session cookie without the session's
    /// CSRF token, or from an origin that is not listed: 403.
    #[error(
        "csrf_failed: {}",
        crate::services::session_cookie::CSRF_FAILED_SENTENCE
    )]
    CsrfFailed,
    #[error("Token is not valid for the requested tenant")]
    TenantMismatch,
    /// A session (or a person's credential) whose person is deactivated:
    /// 403 `account_inactive`, on every surface the credential reaches.
    #[error("User account is inactive")]
    AccountInactive,
    /// A valid MCP access token whose subject is linked to no single end
    /// user of the tenant (`services::federation_link`): no person's grants
    /// could govern the call. The person links it by connecting the server
    /// once in the Portal.
    #[error("mcp_subject_not_linked: {0}")]
    McpSubjectNotLinked(String),
    /// An access or refresh token of the OAuth facade presented beside
    /// another credential ([`mcp_token_alone`]): 400 `invalid_request` (RFC
    /// 6750 §3.1, a request that uses more than one method to present its
    /// credential), refused before either is judged.
    #[error("mcp_token_not_alone: {}", .0.sentence())]
    McpTokenNotAlone(BesideMcpToken),
    /// A valid key that no resource group governs.
    #[error("{0}")]
    UnboundKey(String),
    /// A network-bound key used from outside its allowed networks (or by a
    /// client whose address is unknown). Carries the key's name.
    #[error(
        "API_KEY_NETWORK_NOT_ALLOWED: API key '{0}' may be used only from its allowed networks"
    )]
    KeyNetworkNotAllowed(String),
    /// A workload agent named, in `X-Resource-Group`, a resource group it
    /// is not a member of.
    #[error(
        "resource_group_not_member: X-Resource-Group names a resource group the agent is not a member of"
    )]
    GroupNotMember,
    /// A workload agent that is a member of no active group of the tenant:
    /// no group's limits and policies would govern it.
    #[error("AGENT_NOT_BOUND: the agent is a member of no active resource group of this tenant")]
    AgentNotBound,
    /// A workload agent in several groups that named none in
    /// `X-Resource-Group`: which one governs the call is never guessed.
    #[error(
        "resource_group_required: the agent is a member of several resource groups; name one in X-Resource-Group"
    )]
    GroupRequired,
    /// The identity judge refused the credential under the call's policy
    /// (`services::identity_policy`): what it needed and why, as every
    /// surface's envelope states it. The message starts with the code.
    #[error("{0}")]
    CredentialAssuranceInsufficient(Box<crate::services::identity_policy::CredentialRequirement>),
    /// The identity policy refuses API keys used from the call's network
    /// (its refused network classes, in enforce mode): the refusal every
    /// surface's envelope states, its `network_requirement` member with it.
    /// The message starts with the code.
    #[error("{}", .0.message())]
    NetworkPolicyRefused(Box<crate::services::refusal_envelope::Refusal<'static>>),
    /// The credential is right, and the standing of its tenant does not allow
    /// this request (`tenant_gate`). The tenant layer answers it, in the
    /// shape of the surface.
    #[error("{}", .0.message)]
    TenantStanding(Box<crate::services::tenant_gate::TenantBlock>),
    #[error("Internal auth error: {0}")]
    Internal(String),

    /// The answer could not be read: fails closed, and says "try again", not
    /// "your credential is bad".
    #[error("Authentication is temporarily unavailable: {0}")]
    Unavailable(String),

    /// The client certificate the request presents is refused (directly, or
    /// forwarded by a pinned proxy): 401, with the reason.
    #[error("invalid_client_certificate: {}: {}", .0.code(), .0.sentence())]
    InvalidClientCertificate(CertificateReason),
    /// The DPoP proof is refused (RFC 9449 `invalid_dpop_proof`): 401.
    #[error("invalid_dpop_proof: {}: {}", .0.code(), .0.sentence())]
    InvalidDpopProof(crate::services::dpop::ProofRefusal),
    /// The DPoP proof carries no valid server nonce (RFC 9449 §9
    /// `use_dpop_nonce`): 401, with a fresh nonce. Part of the protocol, not
    /// a refusal of the caller: never recorded as a refused credential.
    #[error("use_dpop_nonce: {}: {}", .0.code(), .0.sentence())]
    UseDpopNonce(crate::services::dpop_nonce::NonceRefusal),
    /// The agent's credential binding does not admit the form presented.
    #[error("CREDENTIAL_BINDING_REQUIRED: {}", .0.sentence())]
    CredentialBindingRequired(Box<crate::models::auth::BindingRefusal>),
    /// The DPoP replay cache cannot answer (fail closed).
    #[error(
        "DPOP_REPLAY_CACHE_UNAVAILABLE: the DPoP replay cache cannot be asked whether the proof \
         was used before; try again"
    )]
    DpopReplayCacheUnavailable,
    /// No DPoP nonce key can be derived (fail closed).
    #[error("DPOP_NONCE_KEY_UNAVAILABLE: no DPoP nonce key is available; try again")]
    DpopNonceKeyUnavailable,
    /// The trust bundle of the certificate's trust domain is not loaded, or
    /// is stale past its grace (fail closed).
    #[error(
        "TRUST_BUNDLE_UNAVAILABLE: the trust bundle of the certificate's trust domain is not \
         available; try again"
    )]
    TrustBundleUnavailable,
    /// A certificate's revocation status that must be known is not (fail
    /// closed).
    #[error(
        "CERTIFICATE_STATUS_UNAVAILABLE: the revocation status of the client certificate cannot \
         be established; try again"
    )]
    CertificateStatusUnavailable,
    /// A forwarded client certificate arrived while the forwarded-certificate
    /// self-test has not proven the proxy hop (fail closed).
    #[error(
        "FORWARDED_CERTIFICATE_UNAVAILABLE: forwarded client certificates are not honoured until \
         the terminating proxy is proven to remove a client's forwarded header; try again"
    )]
    ForwardedCertificateUnavailable,
}

/// Why a client certificate is refused (`invalid_client_certificate`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificateReason {
    /// The X.509-SVID profile, the trust domain, the chain or the times.
    Svid(crate::mtls::CertRefusal),
    /// The forwarded header could not be read as one certificate chain.
    Forwarded(crate::services::trusted_proxies::ForwardedRefusal),
    /// The certificate names no agent identity of the tenant that stands.
    AgentUnknown,
    /// The agent pins claims, which a certificate cannot carry.
    AgentRequiresClaims,
    /// A virtual MCP server's carried possession of a certificate (method
    /// `mtls`) is refused, for the check named.
    Carried(crate::services::carried_possession::Refusal),
}

impl CertificateReason {
    pub fn code(self) -> &'static str {
        match self {
            Self::Svid(refusal) => refusal.code(),
            Self::Forwarded(refusal) => refusal.code(),
            Self::AgentUnknown => "certificate_agent_unknown",
            Self::AgentRequiresClaims => "certificate_agent_requires_claims",
            Self::Carried(_) => "certificate_carried_possession",
        }
    }

    pub fn sentence(self) -> &'static str {
        if let Self::Carried(refusal) = self {
            return refusal.check();
        }
        match self.code() {
            "certificate_chain_too_long" => {
                "the client certificate chain is longer or larger than the gateway accepts"
            }
            "certificate_malformed" => "the client certificate is not an X.509 v3 certificate",
            "certificate_profile" => {
                "the client certificate is not an X.509-SVID leaf (a CA, or without digitalSignature)"
            }
            "certificate_san" => "the client certificate must carry exactly one URI SAN",
            "certificate_spiffe_id" => {
                "the client certificate's URI SAN is not a SPIFFE ID of a workload"
            }
            "certificate_lifetime" => {
                "the client certificate lives longer than the identity provider allows"
            }
            "certificate_trust_domain_unknown" => {
                "no identity provider of this tenant trusts the certificate's trust domain"
            }
            "certificate_trust_domain_distrusted" => {
                "an administrator distrusted the certificate's trust domain; its certificates are refused"
            }
            "certificate_chain_untrusted" => {
                "the client certificate does not chain to an authority of its trust domain's bundle"
            }
            "certificate_validity" => "the client certificate is expired or not yet valid",
            "certificate_denied" => "an administrator denied this client certificate",
            "certificate_revoked" => "the client certificate or its issuer is revoked",
            "certificate_revocation_unpublished" => {
                "the trust domain requires a revocation source and the certificate names none"
            }
            "certificate_revocation_unsupported" => {
                "the certificate names only revocation sources the gateway does not support"
            }
            "certificate_agent_unknown" => {
                "the certificate names no agent identity of this tenant that stands"
            }
            "certificate_agent_requires_claims" => {
                "the agent identity pins claims, which a certificate cannot carry"
            }
            "forwarded_certificate_malformed" => {
                "the forwarded client certificate header cannot be read as a certificate chain"
            }
            "forwarded_certificate_ambiguous" => {
                "the forwarded client certificate header names more than one certificate or key"
            }
            "forwarded_certificate_inconsistent" => {
                "the forwarded client certificate header contradicts itself"
            }
            _ => "the client certificate is refused",
        }
    }
}

impl AuthError {
    /// The answer to a certificate refused by the per-tenant verification.
    pub fn from_certificate_refusal(refusal: crate::mtls::CertRefusal) -> Self {
        match refusal {
            crate::mtls::CertRefusal::TrustBundleUnavailable => Self::TrustBundleUnavailable,
            crate::mtls::CertRefusal::CertificateStatusUnavailable => {
                Self::CertificateStatusUnavailable
            }
            other => Self::InvalidClientCertificate(CertificateReason::Svid(other)),
        }
    }

    /// The answer to a DPoP proof that did not pass.
    pub fn from_proof_failure(failure: crate::services::dpop::ProofFailure) -> Self {
        use crate::services::dpop::ProofFailure;
        match failure {
            ProofFailure::Refused(why) => Self::InvalidDpopProof(why),
            ProofFailure::Nonce(why) => Self::UseDpopNonce(why),
            ProofFailure::ReplayCacheUnavailable => Self::DpopReplayCacheUnavailable,
            ProofFailure::NonceKeyUnavailable => Self::DpopNonceKeyUnavailable,
        }
    }
}

impl AuthError {
    pub fn status_code(&self) -> axum::http::StatusCode {
        match self {
            AuthError::Unauthenticated => axum::http::StatusCode::UNAUTHORIZED,
            AuthError::InvalidApiKey(_) => axum::http::StatusCode::UNAUTHORIZED,
            AuthError::InvalidJwt(_) | AuthError::InvalidToken(_) => {
                axum::http::StatusCode::UNAUTHORIZED
            }
            AuthError::ExpiredJwt => axum::http::StatusCode::UNAUTHORIZED,
            AuthError::NotASessionOfType(_)
            | AuthError::SessionRevoked(_)
            | AuthError::SessionEnded(_)
            | AuthError::SessionCookieEnded(_) => axum::http::StatusCode::UNAUTHORIZED,
            // A valid session, used by a page that is not the Portal's.
            AuthError::CsrfFailed => axum::http::StatusCode::FORBIDDEN,
            // Valid credential, but presented against the wrong tenant — an
            // authorization (isolation) failure, not an authentication one.
            AuthError::TenantMismatch => axum::http::StatusCode::FORBIDDEN,
            // A genuine session of a person who was deactivated.
            AuthError::AccountInactive => axum::http::StatusCode::FORBIDDEN,
            // A valid token that names no person of the tenant: refused as
            // an authorization failure, so a client does not authorize again
            // in a loop for a token that would map to nobody again.
            AuthError::McpSubjectNotLinked(_) => axum::http::StatusCode::FORBIDDEN,
            // A request that presents its credential more than one way.
            AuthError::McpTokenNotAlone(_) => axum::http::StatusCode::BAD_REQUEST,
            // A valid credential that no group governs: an authorization
            // refusal, not an authentication one.
            AuthError::UnboundKey(_) => axum::http::StatusCode::FORBIDDEN,
            // A valid key, used from a network it is not allowed on.
            AuthError::KeyNetworkNotAllowed(_) => axum::http::StatusCode::FORBIDDEN,
            // A valid agent, acting where it has no membership.
            AuthError::GroupNotMember => axum::http::StatusCode::FORBIDDEN,
            // A valid agent that no group governs, or that did not say which
            // of its groups governs the call.
            AuthError::AgentNotBound | AuthError::GroupRequired => {
                axum::http::StatusCode::FORBIDDEN
            }
            // A valid credential below what the call's policy requires.
            AuthError::CredentialAssuranceInsufficient(_) => axum::http::StatusCode::FORBIDDEN,
            // A valid key, used from a network its policy refuses.
            AuthError::NetworkPolicyRefused(_) => axum::http::StatusCode::FORBIDDEN,
            // A valid credential of a tenant whose standing refuses the call.
            AuthError::TenantStanding(_) => axum::http::StatusCode::FORBIDDEN,
            AuthError::Internal(_) => axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            AuthError::Unavailable(_) => axum::http::StatusCode::SERVICE_UNAVAILABLE,
            AuthError::InvalidClientCertificate(_)
            | AuthError::InvalidDpopProof(_)
            | AuthError::UseDpopNonce(_) => axum::http::StatusCode::UNAUTHORIZED,
            // A valid credential of an agent whose binding requires another
            // form: an authorization refusal.
            AuthError::CredentialBindingRequired(_) => axum::http::StatusCode::FORBIDDEN,
            AuthError::DpopReplayCacheUnavailable
            | AuthError::DpopNonceKeyUnavailable
            | AuthError::TrustBundleUnavailable
            | AuthError::CertificateStatusUnavailable
            | AuthError::ForwardedCertificateUnavailable => {
                axum::http::StatusCode::SERVICE_UNAVAILABLE
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;
    use jsonwebtoken::{EncodingKey, Header, encode};

    use crate::services::credential_verifier::{
        CredentialVerifier, RefuseUnregistered, TOKEN_TYPE_PORTAL,
    };

    struct Accepts;
    #[async_trait::async_trait]
    impl CredentialVerifier for Accepts {
        async fn verify(&self, _: &PgPool, _: &GatewayJwtClaims) -> Result<(), AuthError> {
            Ok(())
        }
    }

    /// The Community registry.
    fn community() -> CredentialVerifiers {
        CredentialVerifiers::community(RefuseUnregistered)
    }

    /// A registry with every type the platform issues: Community's, and
    /// `portal` (verifier irrelevant: decoding asks only whether the type
    /// is registered).
    fn types_of_every_session() -> Vec<&'static str> {
        every_type().token_types()
    }

    fn every_type() -> CredentialVerifiers {
        let mut registry = community();
        registry
            .register(TOKEN_TYPE_PORTAL, std::sync::Arc::new(Accepts))
            .expect("register");
        registry
    }

    /// `decode_gateway_jwt` against [`every_type`], as the error a caller
    /// sees.
    fn decode(token: &str, secret: &str) -> Result<GatewayJwtClaims, AuthError> {
        decode_with(token, secret, every_type())
    }

    /// [`every_type`], verifying sessions with `secret`.
    fn keyed(secret: &str) -> CredentialVerifiers {
        every_type().with_session_keys(session_keys_of(secret))
    }

    /// `decode_gateway_jwt` with `verifiers` verifying sessions with
    /// `secret`.
    fn decode_with(
        token: &str,
        secret: &str,
        verifiers: CredentialVerifiers,
    ) -> Result<GatewayJwtClaims, AuthError> {
        let verifiers = verifiers.with_session_keys(session_keys_of(secret));
        decode_gateway_jwt(token, &verifiers).map_err(|e| match e {
            GatewayJwtError::NotAGatewayJwt(e) | GatewayJwtError::NotACredentialHere(e) => e,
        })
    }

    /// The session issuer keys a test names `label`: one key of each issuer,
    /// generated for the run (no private key is committed). Another label is
    /// another key: a token of one label does not verify under another.
    fn test_keys(
        label: &str,
    ) -> std::sync::Arc<(
        crate::services::session_issuer_keys::test_keys::TestIssuerKey,
        crate::services::session_issuer_keys::test_keys::TestIssuerKey,
    )> {
        use crate::services::session_issuer_keys::{KeyStatus, SessionIssuer, test_keys::es256};
        type Pair = std::sync::Arc<(
            crate::services::session_issuer_keys::test_keys::TestIssuerKey,
            crate::services::session_issuer_keys::test_keys::TestIssuerKey,
        )>;
        static KEYS: std::sync::OnceLock<
            std::sync::Mutex<std::collections::HashMap<String, Pair>>,
        > = std::sync::OnceLock::new();
        KEYS.get_or_init(Default::default)
            .lock()
            .unwrap()
            .entry(label.to_string())
            .or_insert_with(|| {
                std::sync::Arc::new((
                    es256(SessionIssuer::ControlPlane, KeyStatus::Active, None),
                    es256(SessionIssuer::Portal, KeyStatus::Active, None),
                ))
            })
            .clone()
    }

    /// The issuer keys of `label`, as a gateway holds them.
    fn session_keys_of(label: &str) -> crate::services::session_issuer_keys::SessionIssuerKeys {
        let pair = test_keys(label);
        crate::services::session_issuer_keys::SessionIssuerKeys::from_keys(vec![
            pair.0.public.clone(),
            pair.1.public.clone(),
        ])
    }

    /// Helper: a session token of `claims`, signed with the key of the
    /// issuer its `typ` names (the control plane's for any other) of
    /// `label`, with the issuer, the audience, and an `iat` and `jti` when
    /// the claims have none.
    fn make_jwt(claims: &GatewayJwtClaims, label: &str) -> String {
        use crate::services::session_issuer_keys::{CORE_GATEWAY_AUDIENCE, SessionIssuer};
        let pair = test_keys(label);
        let key = match claims.typ.as_deref() {
            Some("portal") => &pair.1,
            _ => &pair.0,
        };
        let issuer: SessionIssuer = key.public.issuer;
        let mut body = serde_json::to_value(claims).expect("claims");
        let object = body.as_object_mut().expect("an object");
        object.insert("iss".into(), issuer.iss().into());
        object.insert("aud".into(), serde_json::json!([CORE_GATEWAY_AUDIENCE]));
        if claims.iat.is_none() {
            object.insert(
                "iat".into(),
                brutor_time::UtcDateTime::now().unix_seconds().into(),
            );
        }
        if claims.jti.is_none() {
            object.insert("jti".into(), uuid::Uuid::new_v4().to_string().into());
        }
        let mut header = Header::new(jsonwebtoken::Algorithm::ES256);
        header.kid = Some(key.public.kid.clone());
        header.typ = Some(issuer.header_typ().to_owned());
        encode(&header, &body, &key.encoding).expect("failed to encode JWT")
    }

    fn full_claims() -> GatewayJwtClaims {
        GatewayJwtClaims {
            typ: Some("admin".into()),
            token_type: None,
            user_id: Some("user-123".into()),
            tenant_id: Some("tenant-abc".into()),
            email: Some("alice@example.com".into()),
            username: Some("alice".into()),
            user_type: Some("admin".into()),
            permissions: Some(vec!["read".into(), "write".into()]),
            admin_type: Some("super".into()),
            // A session as an issuer mints it: an hour from now (an
            // issuer's sessions live at most eight hours or a day).
            exp: Some(brutor_time::UtcDateTime::now().unix_seconds() as u64 + 3600),
            iat: None,
            jti: Some("jwt-id-1".into()),
        }
    }

    /// A Brutor token is verified against the gateway's public URL for the
    /// request, which only a request scope knows. Outside one, no Brutor
    /// token verifies (401), and it never falls through to another kind of
    /// credential.
    #[tokio::test]
    async fn a_brutor_token_outside_a_request_scope_is_refused() {
        use base64::Engine as _;
        let b64 = |s: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s);
        let token = format!(
            "{}.{}.c2ln",
            b64(r#"{"alg":"ES256","typ":"brutor-at+jwt","kid":"k"}"#),
            b64(r#"{"sub":"agent-1","tid":"t","rg":"rg-1"}"#)
        );
        assert!(crate::services::refused_agent_credential::request_public_url().is_none());
        let db = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://nobody@127.0.0.1:1/none")
            .expect("a lazy pool");
        let mut headers = HeaderMap::new();
        headers.insert("authorization", format!("Bearer {token}").parse().unwrap());
        let refused = authenticate_request(
            &headers,
            "t",
            &db,
            &community().with_session_keys(session_keys_of("secret")),
            &crate::routes::request::Caller::detached(
                None,
                axum::http::Method::POST,
                "/",
                std::sync::Arc::new(crate::services::dpop::PopServices::new(
                    "http://localhost:8100",
                )),
            ),
            false,
        )
        .await
        .expect_err("no Brutor token verifies outside a request scope");
        assert!(matches!(refused, AuthError::InvalidJwt(_)), "{refused:?}");
        assert_eq!(refused.status_code(), StatusCode::UNAUTHORIZED);
    }

    /// A token of the facade's shape (its header alone is read).
    fn facade_shaped() -> String {
        use base64::Engine as _;
        let header = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            serde_json::json!({
                "alg": "ES256",
                "typ": crate::services::mcp_access_token::ACCESS_TYP,
                "kid": "k1",
            })
            .to_string(),
        );
        format!("{header}.e30.c2ln")
    }

    fn detached() -> crate::routes::request::Caller {
        crate::routes::request::Caller::detached(
            None,
            axum::http::Method::POST,
            "/v1/proxy/mcp/s",
            std::sync::Arc::new(crate::services::dpop::PopServices::new(
                "http://localhost:8100",
            )),
        )
    }

    fn headers(pairs: &[(&'static str, String)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(*k, v.parse().unwrap());
        }
        h
    }

    /// The facade token alone, in `Authorization: Bearer`, is the request's
    /// credential; beside anything else a credential is carried in it is
    /// refused, 400 `mcp_token_not_alone`, naming the other; a request with
    /// no facade token is not this function's.
    #[test]
    fn a_facade_token_is_a_credential_only_alone() {
        use BesideMcpToken::*;
        let t = facade_shaped();
        let v = community();
        let c = detached();
        let alone = headers(&[("authorization", format!("Bearer {t}"))]);
        assert_eq!(
            mcp_token_alone(&alone, &v, &c, "t").unwrap(),
            Some(t.as_str())
        );
        for (what, h) in [
            ("no credential", headers(&[])),
            (
                "an API key",
                headers(&[("x-api-key", "sk_brutor_api_x".into())]),
            ),
            (
                "another bearer",
                headers(&[("authorization", "Bearer eyJ.e30.x".into())]),
            ),
            // Alone in another form: judged as every route judges it.
            (
                "the DPoP scheme",
                headers(&[("authorization", format!("DPoP {t}"))]),
            ),
            (
                "lower-case bearer",
                headers(&[("authorization", format!("bearer {t}"))]),
            ),
            (
                "as the session",
                headers(&[("x-gateway-authorization", format!("Bearer {t}"))]),
            ),
            ("as the API key", headers(&[("x-api-key", t.clone())])),
        ] {
            assert_eq!(mcp_token_alone(&h, &v, &c, "t").unwrap(), None, "{what}");
        }
        let bearer = || ("authorization", format!("Bearer {t}"));
        for (h, beside) in [
            (headers(&[bearer(), ("x-api-key", "k".into())]), ApiKey),
            (headers(&[bearer(), ("x-api-key", String::new())]), ApiKey),
            (
                headers(&[bearer(), ("authorization", "Bearer sk_brutor_api_k".into())]),
                SecondAuthorization,
            ),
            (headers(&[bearer(), bearer()]), SecondAuthorization),
            (
                headers(&[bearer(), ("x-gateway-authorization", "Bearer s".into())]),
                GatewaySession,
            ),
            (headers(&[bearer(), ("dpop", "p".into())]), DpopProof),
            (
                headers(&[("authorization", format!("DPoP {t}")), ("dpop", "p".into())]),
                DpopProof,
            ),
            (
                headers(&[
                    ("authorization", "Bearer sk_brutor_api_k".into()),
                    ("x-api-key", t.clone()),
                ]),
                Authorization,
            ),
            (
                headers(&[
                    ("x-api-key", "k".into()),
                    ("x-gateway-authorization", format!("Bearer {t}")),
                ]),
                ApiKey,
            ),
            (
                headers(&[
                    ("authorization", format!("Bearer: {t}")),
                    ("x-api-key", "k".into()),
                ]),
                ApiKey,
            ),
        ] {
            let refused = mcp_token_alone(&h, &v, &c, "t").expect_err("refused");
            assert!(
                matches!(refused, AuthError::McpTokenNotAlone(b) if b == beside),
                "{h:?}: {refused:?}"
            );
            assert_eq!(refused.status_code(), StatusCode::BAD_REQUEST);
            assert!(
                refused.to_string().starts_with("mcp_token_not_alone: "),
                "{refused}"
            );
        }
    }

    /// An `invalid_token` refusal with a reason states the reason first, as
    /// every other coded refusal does (`invalid_dpop_proof: …`): the RFC 6750
    /// `error_description` a client reads starts with the code.
    #[test]
    fn a_coded_invalid_token_refusal_starts_with_its_reason() {
        let refusal = token_not_dpop_bound();
        assert!(
            refusal.to_string().starts_with("token_not_dpop_bound: "),
            "{refusal}"
        );
        assert_eq!(refusal.status_code(), StatusCode::UNAUTHORIZED);
        let session =
            decode_with("a.b.c", "secret", every_type()).expect_err("not a session token");
        assert!(
            session.to_string().starts_with("session_token_"),
            "{session}"
        );
        let keyed = decode_with(
            &make_jwt(&full_claims(), "another-label"),
            "secret",
            every_type(),
        )
        .expect_err("signed with a key of another label");
        assert!(
            keyed.to_string().starts_with("session_token_kid_unknown: "),
            "{keyed}"
        );
    }

    // -----------------------------------------------------------------------
    // decode_gateway_jwt tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_decode_gateway_jwt_all_fields() {
        let secret = "test-secret-key";
        let claims = full_claims();
        let token = make_jwt(&claims, secret);

        let decoded = decode(&token, secret).expect("should decode");
        assert_eq!(decoded.user_id.as_deref(), Some("user-123"));
        assert_eq!(decoded.tenant_id.as_deref(), Some("tenant-abc"));
        assert_eq!(decoded.email.as_deref(), Some("alice@example.com"));
        assert_eq!(decoded.username.as_deref(), Some("alice"));
        assert_eq!(decoded.user_type.as_deref(), Some("admin"));
        assert_eq!(
            decoded.permissions,
            Some(vec!["read".into(), "write".into()])
        );
        assert_eq!(decoded.admin_type.as_deref(), Some("super"));
        assert_eq!(decoded.exp, claims.exp);
        assert!(decoded.iat.is_some());
        assert_eq!(decoded.jti.as_deref(), Some("jwt-id-1"));
    }

    #[test]
    fn test_decode_gateway_jwt_minimal_fields() {
        let secret = "minimal-secret";
        let claims = GatewayJwtClaims {
            typ: Some("admin".into()),
            token_type: None,
            user_id: None,
            tenant_id: Some("tenant-only".into()),
            email: None,
            username: None,
            user_type: None,
            permissions: None,
            admin_type: None,
            // exp is required (enforced); everything else is optional.
            exp: Some(ts_from_now(3600)),
            iat: None,
            jti: None,
        };
        let token = make_jwt(&claims, secret);

        let decoded = decode(&token, secret).expect("should decode");
        assert_eq!(decoded.tenant_id.as_deref(), Some("tenant-only"));
        assert!(decoded.user_id.is_none());
        assert!(decoded.email.is_none());
        assert!(decoded.username.is_none());
    }

    #[test]
    fn test_decode_gateway_jwt_wrong_secret() {
        let claims = full_claims();
        let token = make_jwt(&claims, "correct-secret");

        let result = decode(&token, "wrong-secret");
        assert!(result.is_err());
        match result.unwrap_err() {
            AuthError::InvalidToken(msg) => {
                assert!(msg.starts_with("session_token_kid_unknown: "), "{msg}")
            }
            other => panic!("expected InvalidToken, got {other:?}"),
        }
    }

    #[test]
    fn test_decode_gateway_jwt_garbage_token() {
        let result = decode("not.a.jwt.at.all", "any-secret");
        assert!(result.is_err());
        match result.unwrap_err() {
            AuthError::InvalidToken(msg) => {
                assert!(msg.starts_with("session_token_malformed: "), "{msg}")
            }
            other => panic!("expected InvalidToken, got {other:?}"),
        }
    }

    // -----------------------------------------------------------------------
    // AuthError::status_code tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_auth_error_status_unauthenticated() {
        assert_eq!(
            AuthError::Unauthenticated.status_code(),
            StatusCode::UNAUTHORIZED
        );
    }

    #[test]
    fn test_auth_error_status_invalid_api_key() {
        assert_eq!(
            AuthError::InvalidApiKey("bad".into()).status_code(),
            StatusCode::UNAUTHORIZED
        );
    }

    #[test]
    fn test_auth_error_status_invalid_jwt() {
        assert_eq!(
            AuthError::InvalidJwt("bad".into()).status_code(),
            StatusCode::UNAUTHORIZED
        );
    }

    #[test]
    fn test_auth_error_status_expired_jwt() {
        assert_eq!(
            AuthError::ExpiredJwt.status_code(),
            StatusCode::UNAUTHORIZED
        );
    }

    #[test]
    fn test_auth_error_status_tenant_mismatch() {
        assert_eq!(
            AuthError::TenantMismatch.status_code(),
            StatusCode::FORBIDDEN
        );
    }

    // -----------------------------------------------------------------------
    // check_jwt_tenant_matches tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_jwt_tenant_matches_same_tenant_ok() {
        assert!(check_jwt_tenant_matches(Some("tenant-a"), "tenant-a").is_ok());
    }

    #[test]
    fn test_jwt_tenant_matches_different_tenant_rejected() {
        // Valid tenant-A token + X-Tenant-ID: tenant-b → isolation violation.
        match check_jwt_tenant_matches(Some("tenant-a"), "tenant-b") {
            Err(AuthError::TenantMismatch) => {}
            other => panic!("expected TenantMismatch, got {other:?}"),
        }
    }

    #[test]
    fn test_jwt_tenant_matches_no_claim_acts_for_request_tenant() {
        // System-admin tokens carry no tenant_id — allowed to act for any.
        assert!(check_jwt_tenant_matches(None, "tenant-b").is_ok());
    }

    #[test]
    fn test_jwt_tenant_matches_unknown_request_tenant_allows_claim() {
        // No header / nothing resolved: the claim is authoritative.
        assert!(check_jwt_tenant_matches(Some("tenant-a"), "").is_ok());
        assert!(check_jwt_tenant_matches(Some("tenant-a"), "n/a").is_ok());
    }

    #[test]
    fn test_auth_error_status_internal() {
        assert_eq!(
            AuthError::Internal("oops".into()).status_code(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    // -----------------------------------------------------------------------
    // Additional JWT validation tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_decode_gateway_jwt_only_exp_present() {
        // All optional claims absent is tolerated, as long as the required
        // exp is present and unexpired.
        let secret = "empty-claims-secret";
        let claims = GatewayJwtClaims {
            typ: Some("admin".into()),
            token_type: None,
            user_id: None,
            tenant_id: None,
            email: None,
            username: None,
            user_type: None,
            permissions: None,
            admin_type: None,
            exp: Some(ts_from_now(3600)),
            iat: None,
            jti: None,
        };
        let token = make_jwt(&claims, secret);
        let decoded = decode(&token, secret).expect("should decode");
        assert!(decoded.user_id.is_none());
        assert!(decoded.tenant_id.is_none());
        assert!(decoded.email.is_none());
        assert!(decoded.permissions.is_none());
    }

    /// Returns a unix timestamp `offset_secs` away from now (negative = past).
    fn ts_from_now(offset_secs: i64) -> u64 {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        (now + offset_secs).max(0) as u64
    }

    fn claims_with_exp(exp: Option<u64>) -> GatewayJwtClaims {
        GatewayJwtClaims {
            typ: Some("admin".into()),
            token_type: None,
            user_id: Some("user-exp".into()),
            tenant_id: Some("tenant-1".into()),
            email: None,
            username: None,
            user_type: None,
            permissions: None,
            admin_type: None,
            exp,
            iat: None,
            jti: None,
        }
    }

    #[test]
    fn test_decode_gateway_jwt_expired_token_is_rejected() {
        // SECURITY: an expired token must NOT authenticate. (Previously this
        // path accepted expired tokens forever — see ExpiredJwt enforcement.)
        let secret = "exp-test-secret";
        let token = make_jwt(&claims_with_exp(Some(1)), secret); // 1970 — long expired
        match decode(&token, secret) {
            Err(AuthError::ExpiredJwt) => {}
            other => panic!("expected ExpiredJwt, got {other:?}"),
        }
    }

    #[test]
    fn test_decode_gateway_jwt_just_expired_outside_leeway_is_rejected() {
        let secret = "exp-test-secret";
        // Expired well beyond the clock-skew leeway.
        let token = make_jwt(
            &claims_with_exp(Some(ts_from_now(-(JWT_EXP_LEEWAY_SECS as i64) - 30))),
            secret,
        );
        assert!(matches!(decode(&token, secret), Err(AuthError::ExpiredJwt)));
    }

    #[test]
    fn test_decode_gateway_jwt_recently_expired_within_leeway_is_accepted() {
        let secret = "exp-test-secret";
        // Expired a few seconds ago — inside the clock-skew leeway window.
        let token = make_jwt(&claims_with_exp(Some(ts_from_now(-5))), secret);
        let decoded = decode(&token, secret).expect("token within leeway should decode");
        assert_eq!(decoded.user_id.as_deref(), Some("user-exp"));
    }

    #[test]
    fn test_decode_gateway_jwt_future_exp_is_accepted() {
        let secret = "exp-test-secret";
        let token = make_jwt(&claims_with_exp(Some(ts_from_now(3600))), secret);
        let decoded = decode(&token, secret).expect("unexpired token should decode");
        assert_eq!(decoded.tenant_id.as_deref(), Some("tenant-1"));
    }

    #[test]
    fn test_decode_gateway_jwt_missing_exp_is_rejected() {
        // Every gateway JWT the control plane issues carries exp; a token
        // without one is not a credential we mint and must be rejected.
        let secret = "exp-test-secret";
        let token = make_jwt(&claims_with_exp(None), secret);
        match decode(&token, secret) {
            Err(AuthError::InvalidToken(msg)) => {
                assert!(msg.starts_with("session_token_malformed: "), "{msg}");
                assert!(msg.contains("exp"), "{msg}")
            }
            other => panic!("expected InvalidToken about exp, got {other:?}"),
        }
    }

    #[test]
    fn a_2fa_challenge_token_is_never_a_gateway_credential() {
        // The control plane's admin challenge (`type: 2fa_challenge`) and the
        // portal's (`type: portal_2fa_challenge`) are signed with the same
        // secret. Both carry a `type` claim; a session token never does.
        let secret = "shared-secret";
        for kind in [
            "2fa_challenge",
            "portal_2fa_challenge",
            // Issued to a user who must enrol before signing in.
            "portal_2fa_enrollment",
            "2fa_enrollment",
            "anything",
        ] {
            let token = make_jwt(
                &GatewayJwtClaims {
                    typ: None,
                    token_type: Some(kind.into()),
                    tenant_id: Some("tenant-1".into()),
                    exp: Some(ts_from_now(300)),
                    ..Default::default()
                },
                secret,
            );
            match decode(&token, secret) {
                Err(AuthError::InvalidToken(msg)) => {
                    assert!(
                        msg.starts_with("session_token_pre_session"),
                        "{kind}: {msg}"
                    )
                }
                other => panic!("challenge token '{kind}' must be refused, got {other:?}"),
            }
            // And it is refused for being a pre-session token, whatever
            // session type it also claims: a `typ` does not make it one.
            for typ in ["portal", "admin"] {
                let token = make_jwt(
                    &GatewayJwtClaims {
                        typ: Some(typ.into()),
                        token_type: Some(kind.into()),
                        tenant_id: Some("tenant-1".into()),
                        jti: Some("j".into()),
                        exp: Some(ts_from_now(300)),
                        ..Default::default()
                    },
                    secret,
                );
                assert!(
                    matches!(
                        decode_gateway_jwt(
                            &token,
                            &every_type().with_session_keys(session_keys_of(secret))
                        ),
                        Err(GatewayJwtError::NotAGatewayJwt(AuthError::InvalidToken(_)))
                    ),
                    "a '{kind}' token that says typ={typ} must be refused"
                );
            }
        }
    }

    fn typed(typ: Option<&str>) -> GatewayJwtClaims {
        GatewayJwtClaims {
            typ: typ.map(String::from),
            exp: Some(ts_from_now(300)),
            ..Default::default()
        }
    }

    #[test]
    fn a_registered_type_decodes_and_the_rest_are_refused() {
        let secret = "shared-secret";
        let registry = keyed(secret);
        assert_eq!(registry.token_types(), vec!["admin", "portal"]);
        for typ in registry.token_types() {
            let token = make_jwt(&typed(Some(typ)), secret);
            assert!(decode(&token, secret).is_ok(), "typ={typ}");
        }
        // `gateway` named a service token nobody issued: no credential.
        for typ in ["gateway", "registry", "service", "refresh", ""] {
            let token = make_jwt(&typed(Some(typ)), secret);
            assert!(
                matches!(
                    decode_gateway_jwt(&token, &registry),
                    Err(GatewayJwtError::NotACredentialHere(
                        AuthError::InvalidToken(_)
                    ))
                ),
                "typ={typ:?} must be refused"
            );
        }
    }

    #[test]
    fn a_portal_token_is_not_a_credential_of_the_community_registry() {
        // Community has no verifier for `portal`.
        let secret = "shared-secret";
        let token = make_jwt(&typed(Some("portal")), secret);
        assert!(decode(&token, secret).is_ok(), "with the portal registered");
        match decode_gateway_jwt(
            &token,
            &community().with_session_keys(session_keys_of(secret)),
        ) {
            Err(GatewayJwtError::NotACredentialHere(AuthError::InvalidJwt(msg))) => {
                assert!(msg.contains("portal"), "{msg}")
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
        let token = make_jwt(&typed(Some("admin")), secret);
        assert!(decode_with(&token, secret, community()).is_ok());
    }

    #[test]
    fn a_token_without_a_type_is_refused() {
        // Every issuer mints `typ`, and accepting a token
        // with none also accepted what other services sign with the same
        // secret: the service tokens the control plane and the MCP registry
        // sign for each other, and the skill runner's execution token where
        // the runner is given the gateway's secret.
        let secret = "s";
        let token = make_jwt(&typed(None), secret);
        for registry in [community(), every_type()] {
            assert!(matches!(
                decode_gateway_jwt(&token, &registry.with_session_keys(session_keys_of(secret))),
                Err(GatewayJwtError::NotACredentialHere(
                    AuthError::InvalidToken(_)
                ))
            ));
        }
        // Typeless and unknown-type shapes, signed with the gateway's secret.
        for claims in [
            serde_json::json!({"exec": "e", "tnt": "t", "skl": "s", "exp": ts_from_now(300)}),
            serde_json::json!({"sub": "admin:a", "iss": "brutor-control-plane",
                               "iat": ts_from_now(0), "exp": ts_from_now(60)}),
        ] {
            let token = encode(
                &Header::default(),
                &claims,
                &EncodingKey::from_secret(secret.as_bytes()),
            )
            .expect("encode");
            assert!(decode(&token, secret).is_err(), "{claims}");
        }
    }

    #[test]
    fn an_expired_token_is_answered_expired_before_its_type_is_asked() {
        // The order of the session checks: the expiry (with the leeway)
        // before the registered type. An expired session is told to sign in
        // again, whether or not this assembly registers its type; it never
        // verifies either way.
        let secret = "s";
        let expired = GatewayJwtClaims {
            exp: Some(1),
            ..typed(Some("portal"))
        };
        let token = make_jwt(&expired, secret);
        assert!(matches!(
            decode_gateway_jwt(
                &token,
                &community().with_session_keys(session_keys_of(secret))
            ),
            Err(GatewayJwtError::NotAGatewayJwt(AuthError::ExpiredJwt))
        ));
        assert!(matches!(
            decode_gateway_jwt(
                &token,
                &every_type().with_session_keys(session_keys_of(secret))
            ),
            Err(GatewayJwtError::NotAGatewayJwt(AuthError::ExpiredJwt))
        ));
    }

    fn ctx_with(session_token_type: Option<&'static str>) -> AuthContext {
        AuthContext {
            credential_kind: crate::models::auth::CredentialKind::HumanSession,
            credential_assurance: None,
            credential_ref: None,
            credential_detail: Default::default(),
            identity_verdict: None,
            auth_type: AuthType::GatewayJwt,
            tenant_id: "t1".into(),
            gateway_user_id: Some("7".into()),
            gateway_username: None,
            gateway_tenant_id: Some("t1".into()),
            idp_user_id: None,
            idp_username: None,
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
            session_token_type,
            resolved_group_id: None,
            actor_agent_id: None,
            agent_impl: crate::services::agent_impl::request_carriers(),
            admission_hold: None,
            fallback_admission: None,
        }
    }

    #[test]
    fn require_token_type_asks_for_the_type_that_was_verified() {
        assert!(require_token_type(&ctx_with(Some("portal")), "portal").is_ok());
        for other in [Some("admin"), Some("gateway"), None] {
            match require_token_type(&ctx_with(other), "portal") {
                Err(e @ AuthError::NotASessionOfType(_)) => {
                    assert_eq!(
                        e.to_string(),
                        "Invalid JWT: a portal session token is required"
                    );
                    assert_eq!(e.status_code(), StatusCode::UNAUTHORIZED);
                }
                got => panic!("{other:?} must not pass as a portal session, got {got:?}"),
            }
        }
    }

    #[test]
    fn gateway_claims_from_headers_reads_either_header_and_skips_api_keys() {
        let secret = "hdr-secret";
        let token = make_jwt(&claims_with_exp(Some(ts_from_now(300))), secret);
        let mut h = HeaderMap::new();
        h.insert("authorization", format!("Bearer {token}").parse().unwrap());
        assert_eq!(
            gateway_claims_from_headers(&h, &keyed(secret)).and_then(|c| c.user_id),
            Some("user-exp".to_string())
        );
        let mut h = HeaderMap::new();
        h.insert(
            "x-gateway-authorization",
            format!("Bearer {token}").parse().unwrap(),
        );
        assert!(gateway_claims_from_headers(&h, &keyed(secret)).is_some());
        let mut h = HeaderMap::new();
        h.insert(
            "authorization",
            "Bearer sk_brutor_api_not_a_jwt".parse().unwrap(),
        );
        assert!(gateway_claims_from_headers(&h, &keyed(secret)).is_none());
        assert!(gateway_claims_from_headers(&h, &keyed("other")).is_none());
    }

    #[test]
    fn test_decode_gateway_jwt_empty_string_token() {
        let result = decode("", "any-secret");
        assert!(result.is_err());
        match result.unwrap_err() {
            AuthError::InvalidToken(msg) => {
                assert!(msg.starts_with("session_token_malformed: "), "{msg}")
            }
            other => panic!("expected InvalidToken, got {other:?}"),
        }
    }

    #[test]
    fn test_decode_gateway_jwt_with_permissions_list() {
        let secret = "perm-test";
        let claims = GatewayJwtClaims {
            typ: Some("admin".into()),
            token_type: None,
            user_id: Some("u1".into()),
            tenant_id: Some("t1".into()),
            email: None,
            username: None,
            user_type: None,
            permissions: Some(vec![
                "admin:read".into(),
                "admin:write".into(),
                "models:manage".into(),
            ]),
            admin_type: None,
            exp: Some(ts_from_now(3600)),
            iat: None,
            jti: None,
        };
        let token = make_jwt(&claims, secret);
        let decoded = decode(&token, secret).unwrap();
        let perms = decoded.permissions.unwrap();
        assert_eq!(perms.len(), 3);
        assert!(perms.contains(&"admin:read".to_string()));
        assert!(perms.contains(&"models:manage".to_string()));
    }

    // -----------------------------------------------------------------------
    // active_group_from_headers — x-resource-group propagation
    // -----------------------------------------------------------------------

    #[test]
    fn test_active_group_from_headers_reads_x_resource_group() {
        let mut h = HeaderMap::new();
        h.insert("x-resource-group", "group-engineering".parse().unwrap());
        assert_eq!(
            active_group_from_headers(&h),
            Some("group-engineering".to_string()),
        );
    }

    /// Class-level: every session token type a registry can verify maps to
    /// a credential kind (the Community registry's, and the portal's, which
    /// the Enterprise portal registers). A newly registered type with no
    /// mapping is refused at authentication, and fails here first.
    #[test]
    fn every_registered_session_token_type_has_a_credential_kind() {
        use crate::models::auth::CredentialKind;
        let mut types = every_type().token_types();
        types.sort_unstable();
        assert_eq!(types, vec!["admin", "portal"]);
        for typ in types {
            let credential = session_credential(typ, Some("7"))
                .unwrap_or_else(|| panic!("session token type {typ:?} has no credential kind"));
            assert!(
                AuthType::GatewayJwt
                    .credential_kinds()
                    .contains(&credential.kind),
                "{typ}"
            );
        }
        // No session token is the platform's own credential.
        assert!(session_credential("gateway", Some("7")).is_none());
        for typ in types_of_every_session() {
            assert_ne!(
                session_credential(typ, Some("7")).map(|c| c.kind),
                Some(CredentialKind::PlatformService),
                "{typ}"
            );
        }
        assert_eq!(
            session_credential("admin", Some("12"))
                .unwrap()
                .reference
                .as_deref(),
            Some("session:admin:12")
        );
        assert!(session_credential("refresh", Some("7")).is_none());
    }

    #[test]
    fn the_acting_group_rule() {
        let one = vec!["rg-a".to_string()];
        let two = vec!["rg-a".to_string(), "rg-b".to_string()];
        assert!(matches!(
            acting_group_of(&[], None),
            Err(AuthError::AgentNotBound)
        ));
        assert!(matches!(
            acting_group_of(&[], Some("rg-a")),
            Err(AuthError::AgentNotBound)
        ));
        assert_eq!(acting_group_of(&one, None).unwrap(), "rg-a");
        assert_eq!(acting_group_of(&one, Some("rg-a")).unwrap(), "rg-a");
        assert!(matches!(
            acting_group_of(&one, Some("rg-b")),
            Err(AuthError::GroupNotMember)
        ));
        assert!(matches!(
            acting_group_of(&two, None),
            Err(AuthError::GroupRequired)
        ));
        assert_eq!(acting_group_of(&two, Some("rg-b")).unwrap(), "rg-b");
        assert!(matches!(
            acting_group_of(&two, Some("rg-c")),
            Err(AuthError::GroupNotMember)
        ));
    }

    #[test]
    fn test_active_group_from_headers_none_when_absent_or_blank() {
        // Absent header → None.
        assert_eq!(active_group_from_headers(&HeaderMap::new()), None);
        // Whitespace-only → None (treated as not supplied).
        let mut h = HeaderMap::new();
        h.insert("x-resource-group", "   ".parse().unwrap());
        assert_eq!(active_group_from_headers(&h), None);
    }

    // -----------------------------------------------------------------------
    // AuthContext helper method tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_auth_context_guardrail_user_id_from_api_key_user() {
        let ctx = AuthContext {
            credential_kind: crate::models::auth::CredentialKind::ApiKey,
            credential_assurance: Some(crate::models::auth::CredentialAssurance::Key),
            credential_ref: None,
            credential_detail: Default::default(),
            identity_verdict: None,
            auth_type: AuthType::ApiKey,
            tenant_id: "t1".into(),
            gateway_user_id: Some("group-uuid".into()),
            gateway_username: None,
            gateway_tenant_id: Some("t1".into()),
            idp_user_id: None,
            idp_username: None,
            idp_email: None,
            api_key_id: Some("key-1".into()),
            api_key_name: Some("test-key".into()),
            api_key_scope: Some("user".into()),
            api_key_group_id: None,
            api_key_is_platform: false,
            api_key_user_id: Some(42),
            allowed_skill_ids: None,
            client_ip: None,
            session_key: None,
            resolved_group_id: None,
            actor_agent_id: None,
            session_token_type: None,
            agent_impl: crate::services::agent_impl::request_carriers(),
            admission_hold: None,
            fallback_admission: None,
        };
        // api_key_user_id takes priority
        assert_eq!(ctx.guardrail_user_id(), Some("42".to_string()));
    }

    #[test]
    fn test_auth_context_guardrail_user_id_from_gateway_jwt() {
        let ctx = AuthContext {
            credential_kind: crate::models::auth::CredentialKind::HumanSession,
            credential_assurance: None,
            credential_ref: None,
            credential_detail: Default::default(),
            identity_verdict: None,
            auth_type: AuthType::GatewayJwt,
            tenant_id: "t1".into(),
            gateway_user_id: Some("user-789".into()),
            gateway_username: Some("alice".into()),
            gateway_tenant_id: Some("t1".into()),
            idp_user_id: None,
            idp_username: None,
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
            resolved_group_id: None,
            actor_agent_id: None,
            session_token_type: None,
            agent_impl: crate::services::agent_impl::request_carriers(),
            admission_hold: None,
            fallback_admission: None,
        };
        // No api_key_user_id, no group_id → returns gateway_user_id
        assert_eq!(ctx.guardrail_user_id(), Some("user-789".to_string()));
    }

    #[test]
    fn test_auth_context_guardrail_group_scoped_key_returns_none() {
        let ctx = AuthContext {
            credential_kind: crate::models::auth::CredentialKind::ApiKey,
            credential_assurance: Some(crate::models::auth::CredentialAssurance::Key),
            credential_ref: None,
            credential_detail: Default::default(),
            identity_verdict: None,
            auth_type: AuthType::ApiKey,
            tenant_id: "t1".into(),
            gateway_user_id: Some("group-uuid-123".into()),
            gateway_username: Some("engineering".into()),
            gateway_tenant_id: Some("t1".into()),
            idp_user_id: None,
            idp_username: None,
            idp_email: None,
            api_key_id: Some("key-2".into()),
            api_key_name: Some("group-key".into()),
            api_key_scope: Some("group".into()),
            api_key_group_id: Some("group-uuid-123".into()),
            api_key_is_platform: false,
            api_key_user_id: None,
            allowed_skill_ids: None,
            client_ip: None,
            session_key: None,
            resolved_group_id: None,
            actor_agent_id: None,
            session_token_type: None,
            agent_impl: crate::services::agent_impl::request_carriers(),
            admission_hold: None,
            fallback_admission: None,
        };
        // Group-scoped key with no api_key_user_id → returns None
        assert!(ctx.guardrail_user_id().is_none());
        // guardrail_group_id returns the group
        assert_eq!(ctx.guardrail_group_id(), Some("group-uuid-123"));
    }

    // -----------------------------------------------------------------------
    // AuthType display tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_auth_type_display() {
        assert_eq!(AuthType::ApiKey.to_string(), "api_key");
        assert_eq!(AuthType::GatewayJwt.to_string(), "gateway_jwt");
        assert_eq!(AuthType::IdpOauth.to_string(), "idp_oauth");
        assert_eq!(AuthType::Anonymous.to_string(), "anonymous");
    }

    #[test]
    fn test_auth_error_display_messages() {
        let e1 = AuthError::Unauthenticated;
        assert_eq!(e1.to_string(), "Authentication required");

        let e2 = AuthError::InvalidApiKey("expired".into());
        assert!(e2.to_string().contains("expired"));

        let e3 = AuthError::InvalidJwt("bad signature".into());
        assert!(e3.to_string().contains("bad signature"));

        let e4 = AuthError::Internal("db down".into());
        assert!(e4.to_string().contains("db down"));
    }

    // ── resolve_effective_tenant: the tenant a key acts for ─────

    const SHARED: bool = false;
    const PLATFORM: bool = true;

    /// With no list, a shared key acts
    /// for its own tenant only.
    #[test]
    fn effective_tenant_shared_key_naming_another_tenant_is_refused_with_no_list() {
        assert_eq!(
            resolve_effective_tenant("global", "default", "ten-abc", None, SHARED),
            None,
            "a tenant's shared key is no credential of another tenant"
        );
    }

    /// The platform service key (the control plane's, the KB uploader's)
    /// serves every tenant with no list, as before.
    #[test]
    fn effective_tenant_platform_key_with_explicit_header_redirects() {
        assert_eq!(
            resolve_effective_tenant("global", "default", "ten-abc", None, PLATFORM).as_deref(),
            Some("ten-abc"),
            "the platform key attributes to the header tenant, not the key owner"
        );
    }

    #[test]
    fn effective_tenant_global_key_without_header_stays_with_owner() {
        for platform in [SHARED, PLATFORM] {
            let resolved = resolve_effective_tenant("global", "default", "", None, platform);
            assert_eq!(resolved.as_deref(), Some("default"));
        }
    }

    #[test]
    fn effective_tenant_global_key_with_na_header_stays_with_owner() {
        // "n/a" is the sentinel the middleware uses when no tenant
        // could be resolved — treat as "not provided".
        for platform in [SHARED, PLATFORM] {
            let resolved = resolve_effective_tenant("global", "default", "n/a", None, platform);
            assert_eq!(resolved.as_deref(), Some("default"));
        }
    }

    #[test]
    fn effective_tenant_global_key_header_matches_owner() {
        // Its own tenant needs no list, and no list can take it away.
        let other = vec!["ten-other".to_string()];
        for allowed in [None, Some(other.as_slice())] {
            for platform in [SHARED, PLATFORM] {
                assert_eq!(
                    resolve_effective_tenant("global", "ten-abc", "ten-abc", allowed, platform)
                        .as_deref(),
                    Some("ten-abc"),
                    "a key acts for its own tenant"
                );
            }
        }
    }

    #[test]
    fn effective_tenant_tenant_scoped_key_ignores_header() {
        // Tenant-scoped key cannot be redirected to another tenant even if
        // the request carries a different X-Tenant-ID, and no list widens
        // it. Prevents leakage.
        let listed = vec!["ten-xyz".to_string()];
        for allowed in [None, Some(listed.as_slice())] {
            let resolved =
                resolve_effective_tenant("tenant", "ten-abc", "ten-xyz", allowed, SHARED);
            assert_eq!(
                resolved.as_deref(),
                Some("ten-abc"),
                "tenant-scoped keys are pinned to their owning tenant"
            );
        }
    }

    #[test]
    fn effective_tenant_user_scoped_key_ignores_header() {
        let resolved = resolve_effective_tenant("user", "ten-abc", "ten-xyz", None, SHARED);
        assert_eq!(resolved.as_deref(), Some("ten-abc"));
    }

    #[test]
    fn effective_tenant_group_scoped_key_ignores_header() {
        let resolved = resolve_effective_tenant("group", "ten-abc", "ten-xyz", None, SHARED);
        assert_eq!(resolved.as_deref(), Some("ten-abc"));
    }

    /// The list bounds where the platform service key acts, and lets nobody
    /// else in. (A shared key of any tenant used to act for every listed
    /// tenant: "shared" is a scope each tenant gives its own keys.)
    #[test]
    fn effective_tenant_allowlist_permits_the_platform_key_alone() {
        let allow = vec!["ten-abc".to_string(), "ten-def".to_string()];
        let resolve = |platform| {
            resolve_effective_tenant("global", "default", "ten-abc", Some(&allow), platform)
        };
        assert_eq!(
            resolve(PLATFORM).as_deref(),
            Some("ten-abc"),
            "target on the allowlist is honoured"
        );
        assert_eq!(
            resolve(SHARED),
            None,
            "a tenant's shared key is no credential of a listed tenant"
        );
    }

    /// A target off the list is refused. (Before: the key fell back to its
    /// own tenant and the request went on naming the other one.) The list
    /// bounds the platform key too.
    #[test]
    fn effective_tenant_allowlist_refuses_unlisted_target() {
        let allow = vec!["ten-abc".to_string()];
        for platform in [SHARED, PLATFORM] {
            assert_eq!(
                resolve_effective_tenant("global", "default", "ten-evil", Some(&allow), platform),
                None,
                "target off the allowlist is refused"
            );
        }
    }
}
