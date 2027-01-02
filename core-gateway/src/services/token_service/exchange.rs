// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The token exchange (RFC 8693) at `POST /v1/auth/token`: the form, the
//! refusals, and the flow from a verified subject to an issued Brutor token.
//!
//! **Its own evidence.** Minting a credential is a security event, so every
//! exchange writes one audit row of its own (`proxy_logs`, type `oauth`,
//! subtype [`PROXY_SUBTYPE`], an authentication event), which the audit
//! writer chains and signs like every other row:
//!
//! * an issued token: decision `allow`, the agent, its acting group, the
//!   parent credential (kind, assurance, reference), the subject, the issuer,
//!   the lifetime, the token's `jti` and expiry, the caller's address;
//! * a refused exchange (the form included): decision `deny`, the refusal's
//!   `brutor_code` and status, the caller's address, and what of the
//!   subject was established before the refusal.
//!
//! No token enters a row: neither the subject token nor the issued one.
//!
//! **Bounded.** A caller can be refused at any rate, and a row per refusal
//! would let it grow the audit chain without limit. At most
//! [`REFUSAL_ROWS_PER_WINDOW`] refusal rows are written for one caller (its
//! tenant and address) and [`TENANT_REFUSAL_ROWS_PER_WINDOW`] for one tenant
//! in one [`REFUSAL_WINDOW`]; past that, refusals are counted
//! (`brutor_token_exchange_refusals_unrecorded_total`) and the next row
//! written for that caller states how many went unrecorded. Every exchange
//! is counted in `brutor_token_exchanges_total`. Issued tokens are not
//! bounded: each stands for a verified subject of a standing agent.

use std::sync::OnceLock;
use std::time::{Duration, Instant};

use axum::http::StatusCode;

use crate::models::auth::CredentialBinding;
use crate::services::AppState;
use crate::services::auth::{AuthError, agent_acting_group};
use crate::services::refused_agent_credential as refused;
use crate::services::row_bound::{Admit, Limits, RowBound};
use crate::services::tenant_gate;
use crate::services::workload_identity::{self, Purpose, SubjectVerdict};

use super::aws_sts::{self, Sts};
use super::{arn, brutor_token, signing_keys};

/// Every refusal of the exchange: its `brutor_code`, status and OAuth error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Refusal {
    RequestInvalid,
    GrantTypeUnsupported,
    SubjectTokenTypeUnsupported,
    RequestedTokenTypeUnsupported,
    ActorTokenUnsupported,
    AudienceUnsupported,
    ScopeUnsupported,
    SubjectTokenInvalid,
    SubjectTokenExpiring,
    CredentialRefTooLong,
    AwsStsRequestInvalid,
    AwsStsEndpointNotAllowed,
    AwsServerIdMissing,
    AwsServerIdNotSigned,
    AwsServerIdUnknown,
    AwsRequestStale,
    AwsStsRefused,
    AwsPrincipalNotRole,
    AwsPartitionNotSupported,
    AwsArnInvalid,
    AgentNotBound,
    ResourceGroupRequired,
    ResourceGroupNotMember,
    /// The standing of the agent's tenant does not allow it a token. The
    /// tenant layer answers it (`tenant_gate`).
    TenantStanding,
    DpopProofRequired,
    CredentialBindingMtls,
    Unavailable,
}

impl Refusal {
    /// Every refusal a caller is answered, once. `TenantStanding` is not one:
    /// it is in the audit row, and the tenant layer's answer takes its place.
    pub const ALL: [Refusal; 26] = [
        Refusal::RequestInvalid,
        Refusal::GrantTypeUnsupported,
        Refusal::SubjectTokenTypeUnsupported,
        Refusal::RequestedTokenTypeUnsupported,
        Refusal::ActorTokenUnsupported,
        Refusal::AudienceUnsupported,
        Refusal::ScopeUnsupported,
        Refusal::SubjectTokenInvalid,
        Refusal::SubjectTokenExpiring,
        Refusal::CredentialRefTooLong,
        Refusal::AwsStsRequestInvalid,
        Refusal::AwsStsEndpointNotAllowed,
        Refusal::AwsServerIdMissing,
        Refusal::AwsServerIdNotSigned,
        Refusal::AwsServerIdUnknown,
        Refusal::AwsRequestStale,
        Refusal::AwsStsRefused,
        Refusal::AwsPrincipalNotRole,
        Refusal::AwsPartitionNotSupported,
        Refusal::AwsArnInvalid,
        Refusal::AgentNotBound,
        Refusal::ResourceGroupRequired,
        Refusal::ResourceGroupNotMember,
        Refusal::DpopProofRequired,
        Refusal::CredentialBindingMtls,
        Refusal::Unavailable,
    ];

    /// The `brutor_code`.
    pub fn code(self) -> &'static str {
        match self {
            Refusal::RequestInvalid => "request_invalid",
            Refusal::GrantTypeUnsupported => "grant_type_unsupported",
            Refusal::SubjectTokenTypeUnsupported => "subject_token_type_unsupported",
            Refusal::RequestedTokenTypeUnsupported => "requested_token_type_unsupported",
            Refusal::ActorTokenUnsupported => "actor_token_unsupported",
            Refusal::AudienceUnsupported => "audience_unsupported",
            Refusal::ScopeUnsupported => "scope_unsupported",
            Refusal::SubjectTokenInvalid => "subject_token_invalid",
            Refusal::SubjectTokenExpiring => "subject_token_expiring",
            Refusal::CredentialRefTooLong => "credential_ref_too_long",
            Refusal::AwsStsRequestInvalid => "aws_sts_request_invalid",
            Refusal::AwsStsEndpointNotAllowed => "aws_sts_endpoint_not_allowed",
            Refusal::AwsServerIdMissing => "aws_server_id_missing",
            Refusal::AwsServerIdNotSigned => "aws_server_id_not_signed",
            Refusal::AwsServerIdUnknown => "aws_server_id_unknown",
            Refusal::AwsRequestStale => "aws_request_stale",
            Refusal::AwsStsRefused => "aws_sts_refused",
            Refusal::AwsPrincipalNotRole => "aws_principal_not_role",
            Refusal::AwsPartitionNotSupported => "aws_partition_not_supported",
            Refusal::AwsArnInvalid => "aws_arn_invalid",
            Refusal::AgentNotBound => "agent_not_bound",
            Refusal::ResourceGroupRequired => "resource_group_required",
            Refusal::ResourceGroupNotMember => "resource_group_not_member",
            Refusal::TenantStanding => "tenant_standing",
            Refusal::DpopProofRequired => "dpop_proof_required",
            Refusal::CredentialBindingMtls => "credential_binding_mtls",
            Refusal::Unavailable => "token_service_unavailable",
        }
    }

    /// The refusal a `brutor_code` names.
    pub fn parse(code: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.code() == code)
    }

    pub fn status(self) -> StatusCode {
        match self {
            Refusal::AgentNotBound
            | Refusal::ResourceGroupRequired
            | Refusal::ResourceGroupNotMember
            | Refusal::TenantStanding => StatusCode::FORBIDDEN,
            Refusal::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::BAD_REQUEST,
        }
    }

    /// The OAuth `error` (RFC 6749 §5.2, RFC 8693 §2.2.2).
    pub fn error(self) -> &'static str {
        match self {
            Refusal::GrantTypeUnsupported => "unsupported_grant_type",
            Refusal::AudienceUnsupported => "invalid_target",
            Refusal::ScopeUnsupported => "invalid_scope",
            Refusal::AgentNotBound
            | Refusal::ResourceGroupRequired
            | Refusal::ResourceGroupNotMember
            | Refusal::TenantStanding => "access_denied",
            Refusal::Unavailable => "temporarily_unavailable",
            _ => "invalid_request",
        }
    }

    /// The sentence after the code in `error_description`.
    pub fn sentence(self) -> &'static str {
        match self {
            Refusal::RequestInvalid => {
                "the request is not a token exchange form (application/x-www-form-urlencoded, at most 32 KiB, \
                 each parameter once, grant_type, subject_token and subject_token_type present, no Authorization header)"
            }
            Refusal::GrantTypeUnsupported => {
                "grant_type must be urn:ietf:params:oauth:grant-type:token-exchange"
            }
            Refusal::SubjectTokenTypeUnsupported => {
                "subject_token_type must be a JWT, ID token or access token type, or urn:brutor:aws-sts-signed-request"
            }
            Refusal::RequestedTokenTypeUnsupported => {
                "requested_token_type may only be urn:ietf:params:oauth:token-type:access_token"
            }
            Refusal::ActorTokenUnsupported => "actor tokens are not accepted",
            Refusal::AudienceUnsupported => {
                "audience and resource are not accepted: the issued token is for this gateway"
            }
            Refusal::ScopeUnsupported => "scope is not accepted",
            Refusal::SubjectTokenInvalid => "the subject token was not accepted",
            Refusal::SubjectTokenExpiring => {
                "the subject token expires in less than 30 seconds; present a fresh one"
            }
            Refusal::CredentialRefTooLong => {
                "the subject is too long to be named in the evidence of each use"
            }
            Refusal::AwsStsRequestInvalid => {
                "the subject token is not a signed POST of Action=GetCallerIdentity&Version=2011-06-15 with only the allowed headers"
            }
            Refusal::AwsStsEndpointNotAllowed => {
                "the request must be for an AWS STS endpoint this gateway accepts, https://<host>/ \
                 with nothing else: an endpoint of the AWS partitions it is configured for, and a \
                 FIPS endpoint when it requires one"
            }
            Refusal::AwsServerIdMissing => "the request carries no X-Brutor-Server-Id header",
            Refusal::AwsServerIdNotSigned => {
                "X-Brutor-Server-Id and Host must be among the signed headers"
            }
            Refusal::AwsServerIdUnknown => {
                "X-Brutor-Server-Id names no enabled AWS IAM identity provider of this tenant"
            }
            Refusal::AwsRequestStale => "X-Amz-Date is more than 300 seconds from now",
            Refusal::AwsStsRefused => "AWS STS refused the signed request",
            Refusal::AwsPrincipalNotRole => {
                "only an assumed IAM role authenticates; IAM users, the root user and federated users do not"
            }
            Refusal::AwsPartitionNotSupported => {
                "the caller's AWS partition is not the partition of the STS endpoint the request was signed for"
            }
            Refusal::AwsArnInvalid => {
                "AWS STS answered with a caller ARN that is not an assumed role"
            }
            Refusal::AgentNotBound => {
                "the agent is a member of no active resource group of this tenant"
            }
            Refusal::ResourceGroupRequired => {
                "the agent is a member of several resource groups; name one in X-Resource-Group"
            }
            Refusal::ResourceGroupNotMember => {
                "X-Resource-Group names a resource group the agent is not a member of"
            }
            Refusal::TenantStanding => {
                "the standing of the agent's tenant does not allow it a token"
            }
            Refusal::DpopProofRequired => {
                "the agent's credential binding requires proof of possession: send a DPoP proof \
                 with the exchange"
            }
            Refusal::CredentialBindingMtls => {
                "the agent's credential binding requires its certificate on every request: it \
                 authenticates over mutual TLS and is issued no token"
            }
            Refusal::Unavailable => "the token service is temporarily unavailable; try again",
        }
    }

    /// `"<brutor_code>: <sentence>"`.
    pub fn description(self) -> String {
        format!("{}: {}", self.code(), self.sentence())
    }
}

/// How the subject token is verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubjectKind {
    /// A JWT (`…:jwt`, `…:id_token`, `…:access_token`): verified as a
    /// workload token for the exchange.
    Jwt,
    /// A signed AWS STS `GetCallerIdentity` request.
    AwsSignedRequest,
}

/// A form that passed every check of the exchange's request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExchangeForm {
    pub subject_token: String,
    pub subject_kind: SubjectKind,
}

/// Read the exchange's form. `content_type` is the request's
/// `Content-Type`; `authorization` whether it carried an `Authorization`
/// header; `body` the raw body, which the caller read up to one byte more
/// than [`MAX_BODY_BYTES`].
pub fn parse_form(
    content_type: Option<&str>,
    authorization: bool,
    body: &[u8],
) -> Result<ExchangeForm, Refusal> {
    // The media type, without its parameters (a charset is accepted).
    let is_form = content_type
        .and_then(|ct| ct.split(';').next())
        .is_some_and(|media| media.trim().eq_ignore_ascii_case(FORM_MEDIA_TYPE));
    if !is_form || body.len() > MAX_BODY_BYTES || authorization {
        return Err(Refusal::RequestInvalid);
    }
    // Every parameter once (RFC 6749 §3.2); one we do not know is ignored.
    let mut params: Vec<(String, String)> = Vec::new();
    for (key, value) in url::form_urlencoded::parse(body) {
        if params.iter().any(|(k, _)| *k == key) {
            return Err(Refusal::RequestInvalid);
        }
        params.push((key.into_owned(), value.into_owned()));
    }
    let get = |name: &str| {
        params
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    };
    let grant_type = get("grant_type").ok_or(Refusal::RequestInvalid)?;
    let subject_token = get("subject_token")
        .filter(|t| !t.is_empty() && t.len() <= MAX_SUBJECT_TOKEN_BYTES)
        .ok_or(Refusal::RequestInvalid)?;
    let subject_token_type = get("subject_token_type").ok_or(Refusal::RequestInvalid)?;
    if grant_type != GRANT_TYPE {
        return Err(Refusal::GrantTypeUnsupported);
    }
    let subject_kind = match subject_token_type {
        TOKEN_TYPE_JWT | TOKEN_TYPE_ID_TOKEN | TOKEN_TYPE_ACCESS_TOKEN => SubjectKind::Jwt,
        TOKEN_TYPE_AWS_SIGNED_REQUEST => SubjectKind::AwsSignedRequest,
        _ => return Err(Refusal::SubjectTokenTypeUnsupported),
    };
    if get("requested_token_type").is_some_and(|t| t != TOKEN_TYPE_ACCESS_TOKEN) {
        return Err(Refusal::RequestedTokenTypeUnsupported);
    }
    if get("actor_token").is_some() || get("actor_token_type").is_some() {
        return Err(Refusal::ActorTokenUnsupported);
    }
    if get("audience").is_some() || get("resource").is_some() {
        return Err(Refusal::AudienceUnsupported);
    }
    if get("scope").is_some() {
        return Err(Refusal::ScopeUnsupported);
    }
    Ok(ExchangeForm {
        subject_token: subject_token.to_owned(),
        subject_kind,
    })
}

const FORM_MEDIA_TYPE: &str = "application/x-www-form-urlencoded";

/// The one grant type served.
pub const GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
pub const TOKEN_TYPE_JWT: &str = "urn:ietf:params:oauth:token-type:jwt";
pub const TOKEN_TYPE_ID_TOKEN: &str = "urn:ietf:params:oauth:token-type:id_token";
/// Also the one `issued_token_type`.
pub const TOKEN_TYPE_ACCESS_TOKEN: &str = "urn:ietf:params:oauth:token-type:access_token";
pub const TOKEN_TYPE_AWS_SIGNED_REQUEST: &str = "urn:brutor:aws-sts-signed-request";

/// The most refusal rows written for one caller (tenant and address) in one
/// [`REFUSAL_WINDOW`].
pub const REFUSAL_ROWS_PER_WINDOW: usize = 20;

/// The longest subject token.
pub const MAX_SUBJECT_TOKEN_BYTES: usize = 16 * 1024;

/// The largest body the exchange reads.
pub const MAX_BODY_BYTES: usize = 32 * 1024;

// ---------------------------------------------------------------------------
// The flow
// ---------------------------------------------------------------------------

/// An issued Brutor token.
#[derive(Debug, Clone)]
pub struct Issued {
    pub access_token: String,
    /// Seconds until it expires.
    pub expires_in: i64,
    /// Bound to a DPoP key (`cnf.jkt`): `token_type` is `DPoP`.
    pub dpop_bound: bool,
}

/// Who the exchange is for.
#[derive(Debug, Clone)]
pub struct Caller<'a> {
    pub tenant_id: &'a str,
    /// `X-Resource-Group`, when the caller sent one.
    pub requested_group: Option<&'a str>,
    pub client_ip: Option<String>,
}

/// A verified subject naming an agent that stands.
struct Subject {
    agent_id: String,
    idp_server_id: String,
    subject: String,
    /// The parent credential's own expiry (a JWT's `exp`; an AWS signed
    /// request has none).
    parent_exp: Option<i64>,
    /// The agent's credential binding.
    credential_binding: CredentialBinding,
}

/// What the exchange established about its subject, as far as it got: the
/// facts its row states.
#[derive(Debug, Clone, Default)]
struct Established {
    subject_kind: Option<SubjectKind>,
    /// The verified JWT's `iss`, or the STS endpoint that verified the
    /// signed request.
    issuer: Option<String>,
    aws_partition: Option<&'static str>,
    idp_server_id: Option<String>,
    subject: Option<String>,
    agent_id: Option<String>,
    acting_group: Option<String>,
}

/// What the row of an issued token adds.
struct Minted {
    jti: String,
    issued_at: i64,
    expires_at: i64,
}

/// Exchange a checked form for a Brutor token: verify the subject, resolve
/// the agent and its acting group, bound the lifetime by the group's
/// effective policy, sign with the tenant's active key. The exchange, issued
/// or refused, is written as its own audit row (the module's rule).
/// `proof`: the DPoP proof the request carried, verified completely (its
/// replay write included) before the subject is looked at; the issued token
/// is then bound to the proof's key (`cnf.jkt`) and is a `DPoP` token.
pub async fn exchange(
    state: &AppState,
    sts: &dyn Sts,
    caller: &Caller<'_>,
    form: &ExchangeForm,
    proof: Option<&crate::services::dpop::VerifiedProof>,
) -> Result<Issued, Refusal> {
    let mut established = Established {
        subject_kind: Some(form.subject_kind),
        ..Established::default()
    };
    match issue(state, sts, caller, form, proof, &mut established).await {
        Ok((issued, minted)) => {
            record_issued(state, caller, &established, &minted);
            Ok(issued)
        }
        Err(refusal) => {
            record_refused(state, caller, &established, refusal, Instant::now());
            Err(refusal)
        }
    }
}

/// Write the row of an exchange refused before it had a form (the request is
/// not a token exchange form): the module's rule, bounded the same way.
pub fn record_form_refusal(state: &AppState, caller: &Caller<'_>, refusal: Refusal) {
    record_refused(
        state,
        caller,
        &Established::default(),
        refusal,
        Instant::now(),
    );
}

async fn issue(
    state: &AppState,
    sts: &dyn Sts,
    caller: &Caller<'_>,
    form: &ExchangeForm,
    proof: Option<&crate::services::dpop::VerifiedProof>,
    established: &mut Established,
) -> Result<(Issued, Minted), Refusal> {
    let subject = match form.subject_kind {
        SubjectKind::Jwt => jwt_subject(state, caller, &form.subject_token, established).await?,
        SubjectKind::AwsSignedRequest => {
            aws_subject(state, sts, caller, &form.subject_token, established).await?
        }
    };
    established.agent_id = Some(subject.agent_id.clone());
    established.idp_server_id = Some(subject.idp_server_id.clone());
    established.subject = Some(subject.subject.clone());
    // The agent's credential binding, after the subject: an agent bound to
    // mTLS is issued no token, one bound to proof of possession only a
    // DPoP-bound one.
    if let Err(code) =
        crate::models::auth::exchange_admits(subject.credential_binding, proof.is_some())
    {
        return Err(match code {
            "dpop_proof_required" => Refusal::DpopProofRequired,
            _ => Refusal::CredentialBindingMtls,
        });
    }
    let acting_group = acting_group(state, caller, &subject.agent_id).await?;
    established.acting_group = Some(acting_group.clone());
    let policy_max = policy_max_token_lifetime_s(state, caller.tenant_id, &acting_group).await?;
    let now = brutor_time::UtcDateTime::now().unix_seconds();
    let grant = brutor_token::Grant {
        tenant_id: caller.tenant_id,
        agent_id: &subject.agent_id,
        acting_group_id: &acting_group,
        idp_server_id: &subject.idp_server_id,
        parent_subject: &subject.subject,
        parent_exp: subject.parent_exp,
        policy_max_token_lifetime_s: policy_max,
    };
    let jti = brutor_token::new_jti();
    let (mut claims, _reference) = brutor_token::claims(
        &crate::services::address::gateway_url(&state.config.public_url),
        &grant,
        now,
        &jti,
    )?;
    claims.cnf = proof.map(|p| brutor_token::Confirmation { jkt: p.jkt.clone() });
    let key = signing_keys::signing_key(&state.db, &state.encryption, caller.tenant_id)
        .await
        .map_err(|e| {
            tracing::error!(tenant_id = %caller.tenant_id, error = %e, "token exchange refused: no usable signing key");
            Refusal::Unavailable
        })?;
    let access_token = brutor_token::sign(&key.kid, &key.key, &claims)?;
    tracing::info!(
        tenant_id = %caller.tenant_id,
        agent_id = %subject.agent_id,
        acting_group = %acting_group,
        idp_server_id = %subject.idp_server_id,
        jti = %claims.jti,
        "Brutor token issued"
    );
    Ok((
        Issued {
            access_token,
            expires_in: claims.exp - claims.iat,
            dpop_bound: claims.cnf.is_some(),
        },
        Minted {
            jti: claims.jti,
            issued_at: claims.iat,
            expires_at: claims.exp,
        },
    ))
}

// ---------------------------------------------------------------------------
// The exchange's own row
// ---------------------------------------------------------------------------

/// The `proxy_subtype` of an exchange's audit row: a credential exchange
/// (`constants::proxy_subtype::CREDENTIAL_EXCHANGES`).
pub const PROXY_SUBTYPE: &str = GRANT.subtype();

/// The grant an exchange's audit row is typed by.
pub const GRANT: crate::services::proxy_logger::CredentialGrant =
    crate::services::proxy_logger::CredentialGrant::TokenExchange;

/// The window of the refusal-row bound.
pub const REFUSAL_WINDOW: Duration = Duration::from_secs(60);

/// The most refusal rows written for one tenant in one [`REFUSAL_WINDOW`],
/// whatever the callers' addresses.
pub const TENANT_REFUSAL_ROWS_PER_WINDOW: usize = 600;

/// The most callers whose refusals are tracked at once; a refusal of a
/// caller that does not fit is counted and not written.
pub const MAX_TRACKED_CALLERS: usize = 10_000;

/// The label of a subject token type in a row.
fn subject_token_type_label(kind: SubjectKind) -> &'static str {
    match kind {
        SubjectKind::Jwt => "jwt",
        SubjectKind::AwsSignedRequest => "aws_sts_signed_request",
    }
}

fn count_exchange(outcome: &'static str, code: &'static str) {
    metrics::counter!("brutor_token_exchanges_total", "outcome" => outcome, "code" => code)
        .increment(1);
}

fn record_issued(
    state: &AppState,
    caller: &Caller<'_>,
    established: &Established,
    minted: &Minted,
) {
    count_exchange("issued", "issued");
    let mut meta = facts(established);
    meta.insert("outcome".into(), "issued".into());
    meta.insert("jti".into(), minted.jti.clone().into());
    meta.insert("assurance".into(), "workload".into());
    meta.insert(
        "lifetime_s".into(),
        (minted.expires_at - minted.issued_at).into(),
    );
    meta.insert("issued_at".into(), minted.issued_at.into());
    meta.insert("expires_at".into(), minted.expires_at.into());
    let log = row(caller, established, StatusCode::OK, None, meta);
    state
        .background_writer
        .write_proxy_log(state.db.clone(), log);
}

fn record_refused(
    state: &AppState,
    caller: &Caller<'_>,
    established: &Established,
    refusal: Refusal,
    now: Instant,
) {
    record_refusal_row(
        state,
        caller,
        established,
        refusal.code(),
        refusal.status(),
        &refusal.description(),
        now,
    );
}

/// Write the row of an exchange whose DPoP proof was refused before its
/// subject was looked at (the proof is judged first), bounded as every
/// refusal row. `code` is the proof's reason, `description` the answer's.
/// A `use_dpop_nonce` answer is part of the protocol and writes no row.
pub fn record_proof_refusal(
    state: &AppState,
    caller: &Caller<'_>,
    code: &'static str,
    status: StatusCode,
    description: &str,
) {
    record_refusal_row(
        state,
        caller,
        &Established::default(),
        code,
        status,
        description,
        Instant::now(),
    );
}

fn record_refusal_row(
    state: &AppState,
    caller: &Caller<'_>,
    established: &Established,
    code: &'static str,
    status: StatusCode,
    description: &str,
    now: Instant,
) {
    count_exchange("refused", code);
    let unrecorded_before =
        match refusal_bound().admit(caller.tenant_id, caller.client_ip.as_deref(), now) {
            Admit::Write { unrecorded_before } => unrecorded_before,
            Admit::Count => {
                metrics::counter!("brutor_token_exchange_refusals_unrecorded_total").increment(1);
                return;
            }
        };
    let mut meta = facts(established);
    meta.insert("outcome".into(), "refused".into());
    meta.insert("brutor_code".into(), code.into());
    if unrecorded_before > 0 {
        meta.insert(
            "refusals_unrecorded_before".into(),
            unrecorded_before.into(),
        );
    }
    let log = row(caller, established, status, Some(description), meta);
    state
        .background_writer
        .write_proxy_log(state.db.clone(), log);
}

/// What the row says of the subject, as far as it was established.
fn facts(established: &Established) -> serde_json::Map<String, serde_json::Value> {
    let mut meta = serde_json::Map::new();
    let mut put = |name: &str, value: Option<&str>| {
        if let Some(value) = value {
            meta.insert(name.into(), value.into());
        }
    };
    put(
        "subject_token_type",
        established.subject_kind.map(subject_token_type_label),
    );
    put("issuer", established.issuer.as_deref());
    put("aws_partition", established.aws_partition);
    put("idp_server_id", established.idp_server_id.as_deref());
    put("subject", established.subject.as_deref());
    meta
}

/// The exchange's row.
fn row(
    caller: &Caller<'_>,
    established: &Established,
    status: StatusCode,
    error: Option<&str>,
    meta: serde_json::Map<String, serde_json::Value>,
) -> crate::models::db::ProxyLogInsert {
    let auth = row_auth(caller, established);
    let correlation_id = ulid::Ulid::new().to_string();
    let mut log = crate::services::proxy_logger::build_proxy_log(
        crate::constants::proxy::OAUTH,
        &auth,
        "POST",
        ENDPOINT,
        None,
        None,
        status.as_u16(),
        0.0,
        status.is_success(),
        error,
        &correlation_id,
    );
    crate::services::proxy_logger::mark_credential_grant(&mut log, GRANT);
    log.agent_authz_decision = Some(
        if status.is_success() {
            crate::constants::agent_decision::ALLOW
        } else {
            crate::constants::agent_decision::DENY
        }
        .to_string(),
    );
    log.resource_group_id = established.acting_group.clone();
    log.custom_metadata = Some(serde_json::Value::Object(meta));
    crate::services::proxy_logger::apply_auth_event(&mut log);
    log
}

/// An exchange in flight, classified as a token exchange from the moment its
/// request is served (`proxy_logger::ExchangeInFlight`): dropped before it
/// wrote its row, it writes the row of an interrupted exchange, with this
/// module's subtype, for the caller as the request named it.
pub fn in_flight(
    state: &crate::services::SharedState,
    caller: &Caller<'_>,
) -> crate::services::proxy_logger::ExchangeInFlight {
    crate::services::proxy_logger::ExchangeInFlight::begin(
        state,
        GRANT,
        row_auth(caller, &Established::default()),
        ENDPOINT,
        ulid::Ulid::new().to_string(),
    )
}

/// Whom the exchange's row names, as far as the subject was established.
fn row_auth(caller: &Caller<'_>, established: &Established) -> crate::models::auth::AuthContext {
    use crate::models::auth::{AuthContext, AuthType, Credential, CredentialKind};
    // The parent credential, when its subject was verified.
    let parent = match (&established.idp_server_id, &established.subject) {
        (Some(idp), Some(subject)) => Credential::workload_token(idp, subject),
        _ => None,
    };
    AuthContext {
        credential_kind: parent
            .as_ref()
            .map_or(CredentialKind::Anonymous, |p| p.kind),
        credential_assurance: parent.as_ref().and_then(|p| p.assurance),
        credential_ref: parent.and_then(|p| p.reference),
        credential_detail: crate::models::auth::CredentialDetail {
            idp_server_id: established.idp_server_id.clone(),
            ..Default::default()
        },
        identity_verdict: None,
        auth_type: AuthType::IdpOauth,
        tenant_id: caller.tenant_id.to_owned(),
        gateway_user_id: None,
        gateway_username: None,
        gateway_tenant_id: Some(caller.tenant_id.to_owned()),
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
        client_ip: caller.client_ip.clone(),
        session_key: None,
        session_token_type: None,
        resolved_group_id: established.acting_group.clone(),
        actor_agent_id: established.agent_id.clone(),
        agent_impl: crate::services::agent_impl::request_carriers(),
        admission_hold: None,
        fallback_admission: None,
    }
}

/// The endpoint the rows name.
const ENDPOINT: &str = "/v1/auth/token";

/// The refusal-row bound of this process: per caller (tenant and address)
/// and per tenant (`services::row_bound`).
fn refusal_bound() -> &'static RowBound {
    static BOUND: OnceLock<RowBound> = OnceLock::new();
    BOUND.get_or_init(|| {
        RowBound::new(Limits {
            what: "token exchange refusals",
            window: REFUSAL_WINDOW,
            per_caller: REFUSAL_ROWS_PER_WINDOW,
            per_tenant: TENANT_REFUSAL_ROWS_PER_WINDOW,
            max_tracked: MAX_TRACKED_CALLERS,
        })
    })
}

/// Whether `token` has the shape of a JWT (three dot-separated parts). An
/// API key never does.
fn looks_like_jwt(token: &str) -> bool {
    token.split('.').count() == 3 && !token.contains(char::is_whitespace)
}

async fn jwt_subject(
    state: &AppState,
    caller: &Caller<'_>,
    token: &str,
    established: &mut Established,
) -> Result<Subject, Refusal> {
    // No chained exchange: a Brutor token or an API key is never a subject.
    if !looks_like_jwt(token) || super::is_brutor_token(token) {
        return Err(Refusal::SubjectTokenInvalid);
    }
    match workload_identity::verify_subject_token(
        &state.db,
        state.pop.bundles(),
        caller.tenant_id,
        token,
        Purpose::Exchange,
    )
    .await
    {
        SubjectVerdict::Agent { agent, exp } => {
            // Verified: its issuer is the one its identity provider names.
            established.issuer = workload_identity::peek_issuer(token);
            Ok(Subject {
                agent_id: agent.agent_id,
                idp_server_id: agent.idp_server_id,
                subject: agent.idp_subject,
                parent_exp: Some(exp),
                credential_binding: agent.credential_binding,
            })
        }
        SubjectVerdict::FallenAgent { agent_id } => {
            established.issuer = workload_identity::peek_issuer(token);
            established.agent_id = Some(agent_id.clone());
            record_fallen(caller, agent_id);
            Err(Refusal::SubjectTokenInvalid)
        }
        SubjectVerdict::NotVerifiable => Err(Refusal::SubjectTokenInvalid),
        SubjectVerdict::Unavailable => Err(Refusal::Unavailable),
    }
}

fn record_fallen(caller: &Caller<'_>, agent_id: String) {
    record_agent_refused(caller, agent_id, refused::Why::AgentDoesNotStand);
}

/// Record the refusal of a subject that names `agent_id`, for `why`, as a
/// refused agent credential.
fn record_agent_refused(caller: &Caller<'_>, agent_id: String, why: refused::Why) {
    refused::record(refused::Refused {
        credential: refused::Credential::WorkloadToken,
        why,
        tenant_id: caller.tenant_id.to_owned(),
        agent_id,
        api_key_id: None,
        api_key_name: None,
        group_id: None,
        client_ip: caller.client_ip.clone(),
    });
}

async fn aws_subject(
    state: &AppState,
    sts: &dyn Sts,
    caller: &Caller<'_>,
    token: &str,
    established: &mut Established,
) -> Result<Subject, Refusal> {
    let request = aws_sts::parse(token)?;
    let idp_server_id = aws_idp(&state.db, caller.tenant_id, request.server_id()).await?;
    established.idp_server_id = Some(idp_server_id.clone());
    request.check_fresh(brutor_time::UtcDateTime::now().unix_seconds())?;
    let place = aws_sts::place_of(state, caller.tenant_id).await?;
    let identity = sts.get_caller_identity(&request).await?;
    drop(place);
    // STS verified the signature: the endpoint is the issuer.
    established.issuer = Some(request.sts_url().to_owned());
    established.aws_partition = Some(request.partition().name());
    let aws_caller = arn::normalise_for(
        request.partition(),
        &identity.arn,
        &identity.account,
        &identity.user_id,
    )?;
    established.subject = Some(aws_caller.subject.clone());
    match aws_agent(&state.db, caller.tenant_id, &idp_server_id, &aws_caller).await? {
        AwsAgent::Stands(agent_id, credential_binding) => Ok(Subject {
            agent_id,
            idp_server_id,
            subject: aws_caller.subject,
            parent_exp: None,
            credential_binding,
        }),
        AwsAgent::Fallen(agent_id) => {
            established.agent_id = Some(agent_id.clone());
            record_fallen(caller, agent_id);
            Err(Refusal::SubjectTokenInvalid)
        }
        AwsAgent::ClaimsMismatch(agent_id) => {
            established.agent_id = Some(agent_id.clone());
            record_agent_refused(
                caller,
                agent_id.clone(),
                refused::Why::RequiredClaimsMismatch,
            );
            Err(Refusal::SubjectTokenInvalid)
        }
        AwsAgent::None => Err(Refusal::SubjectTokenInvalid),
    }
}

/// The enabled `aws_iam` identity provider of the tenant with this server id.
async fn aws_idp(db: &sqlx::PgPool, tenant_id: &str, server_id: &str) -> Result<String, Refusal> {
    if !crate::services::workload_audience::own_server_id(server_id) {
        return Err(Refusal::AwsServerIdUnknown);
    }
    let id: Option<String> = sqlx::query_scalar(
        "SELECT id FROM idp_servers \
          WHERE tenant_id = $1 AND aws_server_id = $2 AND enabled = true \
            AND protocol = 'aws_iam' AND workload_kind = 'aws_iam'",
    )
    .bind(tenant_id)
    .bind(server_id)
    .fetch_optional(db)
    .await
    .map_err(|e| {
        tracing::error!(%tenant_id, error = %e, "token exchange refused: identity providers unreadable");
        Refusal::Unavailable
    })?;
    id.ok_or(Refusal::AwsServerIdUnknown)
}

enum AwsAgent {
    Stands(String, CredentialBinding),
    Fallen(String),
    /// The agent stands, and the caller does not carry its pinned claims.
    ClaimsMismatch(String),
    None,
}

/// The agent identity an AWS caller's subject names under `idp_server_id`:
/// the standing one first.
#[derive(Debug, Clone)]
pub struct AwsAgentRow {
    pub id: String,
    pub name: String,
    /// Enabled, `active`, not revoked, not expired, on the database's clock.
    pub stands: bool,
    /// Its pinned claims (JSON null: none).
    pub required_claims: serde_json::Value,
    /// Its credential binding; `None` for a stored value the core does not
    /// know (the agent is then refused).
    pub credential_binding: Option<CredentialBinding>,
}

/// Read the agent identity `(idp_server_id, subject)` names: the token
/// exchange and the internal "verify a token" route both read it here.
pub async fn aws_agent_row(
    db: &sqlx::PgPool,
    tenant_id: &str,
    idp_server_id: &str,
    subject: &str,
) -> Result<Option<AwsAgentRow>, sqlx::Error> {
    type Row = (
        String,
        String,
        Option<bool>,
        Option<sqlx::types::Json<serde_json::Value>>,
        String,
    );
    let row: Option<Row> = sqlx::query_as(
        "SELECT id, name, \
                (enabled = true AND status = 'active' AND revoked_at IS NULL \
                 AND (expires_at IS NULL OR expires_at > now())) AS stands, \
                required_claims, credential_binding \
           FROM agent_identities \
          WHERE tenant_id = $1 AND idp_server_id = $2 AND idp_subject = $3 \
          ORDER BY stands DESC NULLS LAST LIMIT 1",
    )
    .bind(tenant_id)
    .bind(idp_server_id)
    .bind(subject)
    .fetch_optional(db)
    .await?;
    Ok(
        row.map(|(id, name, stands, required, binding)| AwsAgentRow {
            id,
            name,
            stands: stands == Some(true),
            required_claims: required.map_or(serde_json::Value::Null, |j| j.0),
            credential_binding: CredentialBinding::parse(&binding),
        }),
    )
}

/// The agent identity `(idp_server_id, subject)` names ([`aws_agent_row`]),
/// and whether the caller's claims meet its `required_claims`
/// (`workload_identity::claims_fit`). A standing agent whose pinned claims do
/// not match is refused and recorded as a pinned-claims mismatch.
async fn aws_agent(
    db: &sqlx::PgPool,
    tenant_id: &str,
    idp_server_id: &str,
    caller: &arn::AwsCaller,
) -> Result<AwsAgent, Refusal> {
    let row = aws_agent_row(db, tenant_id, idp_server_id, &caller.subject)
        .await
        .map_err(|e| {
            tracing::error!(%tenant_id, error = %e, "token exchange refused: agent identities unreadable");
            Refusal::Unavailable
        })?;
    Ok(match row {
        Some(agent) if agent.stands => {
            match crate::services::workload_identity::claims_fit(
                &agent.required_claims,
                &caller.claims,
            ) {
                Ok(()) => match agent.credential_binding {
                    Some(binding) => AwsAgent::Stands(agent.id, binding),
                    None => {
                        tracing::error!(
                            %tenant_id, agent_id = %agent.id,
                            "token exchange refused: the agent's credential_binding cannot be read"
                        );
                        AwsAgent::None
                    }
                },
                Err(misfit) => {
                    tracing::warn!(
                        %tenant_id, agent_id = %agent.id, %misfit,
                        "token exchange refused: the caller does not meet the agent's required claims"
                    );
                    AwsAgent::ClaimsMismatch(agent.id)
                }
            }
        }
        Some(agent) => AwsAgent::Fallen(agent.id),
        None => AwsAgent::None,
    })
}

/// The acting group, by the rules of a governed request.
async fn acting_group(
    state: &AppState,
    caller: &Caller<'_>,
    agent_id: &str,
) -> Result<String, Refusal> {
    match agent_acting_group(
        &state.db,
        caller.tenant_id,
        agent_id,
        caller.requested_group,
    )
    .await
    {
        // A token is the agent's as a call is: asked of the same gate.
        Ok(group) => match tenant_gate::judge_caller(
            &state.db,
            caller.tenant_id,
            tenant_gate::Caller::bound_to(&group),
        )
        .await
        {
            Ok(()) => Ok(group),
            Err(AuthError::TenantStanding(_)) => Err(Refusal::TenantStanding),
            Err(_) => Err(Refusal::Unavailable),
        },
        Err(AuthError::AgentNotBound) => {
            refused::record(refused::Refused {
                credential: refused::Credential::WorkloadToken,
                why: refused::Why::AgentNotBound,
                tenant_id: caller.tenant_id.to_owned(),
                agent_id: agent_id.to_owned(),
                api_key_id: None,
                api_key_name: None,
                group_id: None,
                client_ip: caller.client_ip.clone(),
            });
            Err(Refusal::AgentNotBound)
        }
        Err(AuthError::GroupRequired) => Err(Refusal::ResourceGroupRequired),
        Err(AuthError::GroupNotMember) => Err(Refusal::ResourceGroupNotMember),
        Err(e) => {
            tracing::error!(tenant_id = %caller.tenant_id, %agent_id, error = %e, "token exchange refused: acting group unreadable");
            Err(Refusal::Unavailable)
        }
    }
}

/// The acting group's effective `max_token_lifetime_s`, under the tenant's
/// default. Unreadable: refused, never a default.
async fn policy_max_token_lifetime_s(
    state: &AppState,
    tenant_id: &str,
    group_id: &str,
) -> Result<i64, Refusal> {
    let unavailable = |what: &str| {
        tracing::error!(%tenant_id, %group_id, "token exchange refused: {what} unreadable");
        Refusal::Unavailable
    };
    let group = state
        .group_cache
        .try_get_effective_group(tenant_id, group_id)
        .await
        .map_err(|_| unavailable("the acting group's policy"))?
        .ok_or_else(|| unavailable("the acting group"))?;
    let tenant_default = crate::services::tenant_features::status(state, tenant_id)
        .await
        .map_err(|_| unavailable("the tenant"))?
        .ok_or_else(|| unavailable("the tenant"))?
        .identity_policy_default;
    let setting = crate::services::tenant_cache::network_bound_setting(state, tenant_id)
        .await
        .map_err(|_| unavailable("the tenant's network-bound keys setting"))?;
    let policy = crate::services::identity_policy::CallPolicy::of(
        tenant_default,
        setting,
        &group.identity,
        crate::services::identity_policy::now_epoch_s(),
    );
    Ok(i64::from(policy.resolved.effective.max_token_lifetime_s))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every `brutor_code` of the exchange is one style: lower snake case,
    /// as the OAuth `error` codes beside it (RFC 6749 §5.2, RFC 8693
    /// §2.2.2). Each names one refusal, and `parse` reads it back.
    #[test]
    fn every_exchange_code_is_lower_snake_case_and_names_one_refusal() {
        let mut seen = std::collections::HashSet::new();
        for refusal in Refusal::ALL {
            let code = refusal.code();
            assert!(
                !code.is_empty()
                    && code.starts_with(|c: char| c.is_ascii_lowercase())
                    && code
                        .chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
                "{code} is not lower snake case"
            );
            assert!(seen.insert(code), "{code} twice");
            assert_eq!(Refusal::parse(code), Some(refusal));
            assert!(refusal.description().starts_with(&format!("{code}: ")));
        }
    }

    #[test]
    fn neither_an_api_key_nor_a_brutor_token_is_a_subject() {
        assert!(!looks_like_jwt("sk_brutor_api_0123456789abcdef"));
        assert!(!looks_like_jwt("a.b"));
        assert!(!looks_like_jwt("a.b c.d"));
        assert!(looks_like_jwt("a.b.c"));
    }
}
