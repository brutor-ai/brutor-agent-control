// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Workload identity — authenticate an agent by its own IdP-issued OIDC/SPIFFE
//! token instead of a shared API key.
//!
//! When a bearer token is neither a Brutor API key, a gateway session token
//! nor a Brutor token, this module verifies it as an *external-IdP* token:
//!
//!   1. Read the unverified `iss` claim to select the tenant's matching
//!      `idp_servers` row: enabled, `protocol = 'oidc'`, and a **workload
//!      issuer** (`workload_kind` set; an identity provider without one, an
//!      MCP OAuth issuer for instance, authenticates no workload whatever its
//!      audiences say). An issuer two such rows share verifies nothing.
//!   2. Fetch + cache that IdP's JWKS (`jwks_uri`), select the signing key by
//!      `kid`, and verify the signature (RS256/384/512, PS256/384/512,
//!      ES256/384, EdDSA; never HMAC). A key id the cached JWKS lacks forces
//!      at most one refetch per IdP per 30 s.
//!   3. Check the claims: `iss` is the IdP's; `aud` names one of the IdP's
//!      `workload_audiences` (an IdP with none authenticates no workloads);
//!      `exp`, `nbf` and `iat` with 60 s of clock skew; `iat` and `sub`
//!      present; `exp - iat` positive and at most the ceiling: 3600 s, or the
//!      IdP's own `max_token_lifetime_s` when lower (an `entra` token at the
//!      token exchange: 86400 s).
//!   4. Per kind: an `entra` token is accepted only by the token exchange
//!      ([`Purpose::Exchange`]); a `spiffe` token's `sub` is a SPIFFE ID with
//!      a path in the IdP's trust domain.
//!   5. Resolve the agent by `(idp_server_id, sub)` against
//!      `agent_identities`; when the agent pins claims (`required_claims`),
//!      each must be present at the top level of the token and equal to the
//!      pinned value, type included. A token that does not fit names no agent
//!      that stands, and the refusal is recorded (`required_claims_mismatch`).
//!
//! A verified principal is kept in the verified-token cache
//! (`services::verified_token_cache`) for its remaining life or 60 s; a hit
//! skips steps 2 to 5.
//!
//! Fail-closed: any verification, fetch, or lookup failure yields no agent.
//! The JWKS cache never caches a fetch error, so a transient IdP outage
//! doesn't pin a failure.
//!
//! A JWT-SVID of a `spiffe` identity provider **with trust bundle sources**
//! is verified only against the JWT authorities of its bundles
//! (`mtls::bundles::TrustBundles::jwt_authorities`), never a `jwks_uri`: it
//! is routed to the tenant's provider of its `sub`'s trust domain; the
//! header must name a `kid` (`token_kid_missing`); a `kid` the provider's
//! sources publish with different keys verifies nothing
//! (`token_kid_conflict`); a distrusted trust domain, or one re-trusted and
//! not loaded since, refuses (`trust_domain_distrusted`); one whose bundles
//! do not authenticate now answers 503 (`TRUST_BUNDLE_UNAVAILABLE`). The
//! token's `iss` must equal the provider's issuer when that is an https URL;
//! for a `spiffe://` issuer it is not judged (the JWT-SVID specification
//! does not define it; the signature by the trust domain's authority and
//! the `sub`'s trust domain authenticate).
//!
//! [`verify`] runs the same steps for the internal "verify a token" route
//! with every check reported and no side effect.

use std::sync::OnceLock;
use std::time::{Duration, Instant};

use base64::Engine as _;
use dashmap::DashMap;
use jsonwebtoken::jwk::{AlgorithmParameters, Jwk, JwkSet};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde_json::{Map, Value};
use sqlx::PgPool;

use crate::mtls::bundles::{BundleRefusal, KidRefusal, TrustBundles};
use crate::services::verified_token_cache::{self, Principal};

/// How long a fetched JWKS is trusted before re-fetch.
const JWKS_TTL: Duration = Duration::from_secs(300);

/// The shortest time between two forced refetches of one IdP's JWKS. A
/// token naming a key id the cached set does not have forces one refetch (a
/// key rotation); a burst of such tokens must not make the gateway fetch the
/// IdP's key set on every request. In between, an unknown key id fails
/// closed.
const JWKS_FORCED_REFETCH_INTERVAL: Duration = Duration::from_secs(30);

/// The longest a workload token may live (`exp - iat`), whatever any policy
/// says: a longer-lived token is a key with a signature.
pub const TOKEN_LIFETIME_CEILING_S: i64 = 3600;

/// The ceiling for an `entra` token presented to the token exchange (a
/// managed identity's token lives up to a day).
pub const EXCHANGE_ONLY_LIFETIME_CEILING_S: i64 = 86_400;

/// Clock skew allowed on `iat`, `nbf` and `exp`.
pub const CLOCK_LEEWAY_S: u64 = 60;

/// What a workload issuer is (`idp_servers.workload_kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkloadKind {
    Spiffe,
    Kubernetes,
    GithubActions,
    Gcp,
    Entra,
    AwsIam,
    GenericOidc,
}

impl WorkloadKind {
    pub const ALL: [WorkloadKind; 7] = [
        WorkloadKind::Spiffe,
        WorkloadKind::Kubernetes,
        WorkloadKind::GithubActions,
        WorkloadKind::Gcp,
        WorkloadKind::Entra,
        WorkloadKind::AwsIam,
        WorkloadKind::GenericOidc,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            WorkloadKind::Spiffe => "spiffe",
            WorkloadKind::Kubernetes => "kubernetes",
            WorkloadKind::GithubActions => "github_actions",
            WorkloadKind::Gcp => "gcp",
            WorkloadKind::Entra => "entra",
            WorkloadKind::AwsIam => "aws_iam",
            WorkloadKind::GenericOidc => "generic_oidc",
        }
    }

    /// The kind a stored name is; `None` for a name that is no kind (such a
    /// row is not a workload issuer).
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == name)
    }

    /// Credentials of this kind authenticate only at the token exchange.
    pub const fn exchange_only(self) -> bool {
        matches!(self, WorkloadKind::Entra | WorkloadKind::AwsIam)
    }

    /// The kind's lifetime ceiling for `purpose`.
    pub const fn lifetime_ceiling_s(self, purpose: Purpose) -> i64 {
        match (self, purpose) {
            (WorkloadKind::Entra, Purpose::Exchange) => EXCHANGE_ONLY_LIFETIME_CEILING_S,
            _ => TOKEN_LIFETIME_CEILING_S,
        }
    }
}

/// The `error_description` of an exchange-only issuer's token on a governed
/// route.
pub const EXCHANGE_ONLY_DESCRIPTION: &str =
    "tokens of this identity provider are accepted only by the token exchange";

/// The verified workload principal: which agent the token authenticates as,
/// plus the IdP coordinates for evidence.
#[derive(Debug, Clone)]
pub struct ResolvedAgent {
    pub agent_id: String,
    pub idp_server_id: String,
    pub idp_subject: String,
    /// The token's verified `software_id` /
    /// `software_version` / `software_build` claims, normalised. DESCRIBES
    /// the software; the agent is resolved by `(idp_server_id, sub)` alone
    /// and nothing here takes part in that.
    pub software: Option<crate::services::agent_impl::Release>,
    /// The verified token's lifetime, `exp - iat`, in seconds.
    pub token_lifetime_s: i64,
    /// The epoch second the agent identity's `expires_at` falls in (rounded
    /// down), when it has one: from then it stands no longer, and no change
    /// notification says so, so nothing kept of it may outlive it.
    pub identity_expires_at: Option<i64>,
    /// The agent identity's name (refusals name the agent).
    pub name: String,
    /// Which credential forms authenticate the agent.
    pub credential_binding: crate::models::auth::CredentialBinding,
}

/// What a verified workload token is for. A token of an exchange-only issuer
/// kind is verifiable only for [`Purpose::Exchange`], and the lifetime
/// ceiling may differ by purpose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Purpose {
    /// A bearer on a governed route.
    Governed,
    /// A subject token presented to the token exchange.
    Exchange,
}

/// The verdict on a subject token, for a given [`Purpose`].
#[derive(Debug, Clone)]
pub enum SubjectVerdict {
    /// Verified, and the agent it names stands. `exp` is the token's own
    /// expiry (epoch seconds): an exchange never outlives it.
    Agent { agent: ResolvedAgent, exp: i64 },
    /// Verified, and it names an agent identity of this tenant that does
    /// not stand. The caller records the refusal and answers as for
    /// [`SubjectVerdict::NotVerifiable`].
    FallenAgent { agent_id: String },
    /// Not verifiable here for this purpose, or it names no agent.
    NotVerifiable,
    /// The verdict could not be reached (database or key fetch failure).
    /// Never cached; the caller fails closed.
    Unavailable,
}

/// What verifying a workload token decided.
#[derive(Debug, Clone)]
pub enum Outcome {
    /// Verified, and the agent it names stands (and its pinned claims fit).
    Agent { agent: Box<ResolvedAgent>, exp: i64 },
    /// Verified, and it names an agent identity that does not stand.
    FallenAgent { agent_id: String },
    /// Verified, and it names a standing agent whose pinned claims the token
    /// does not carry: no agent that stands.
    ClaimsMismatch { agent_id: String },
    /// A token of an exchange-only issuer, presented for a governed route.
    ExchangeOnly,
    /// A token whose signature verified and that carries a confirmation
    /// (`cnf`) member: bound by its issuer to a key or a certificate this
    /// gateway cannot check, so it is never accepted as a bearer.
    BoundToOtherIssuer,
    /// Not verifiable here for this purpose, or it names no agent.
    NotVerifiable,
    /// Refused for a reason the answer names (`401 invalid_token`):
    /// `token_kid_missing`, `token_kid_conflict`, `trust_domain_distrusted`.
    Refused(&'static str),
    /// The trust bundles of the token's provider do not authenticate now
    /// (`503 TRUST_BUNDLE_UNAVAILABLE`, fail closed).
    TrustBundleUnavailable,
    /// The verdict could not be reached (database or key fetch failure).
    Unavailable,
}

/// The reason of a JWT-SVID without a `kid`, of a provider with sources.
pub const TOKEN_KID_MISSING: &str = "token_kid_missing";
/// The reason of a `kid` published with different keys.
pub const TOKEN_KID_CONFLICT: &str = "token_kid_conflict";
/// The reason of a distrusted (or re-trusted, not yet re-loaded) trust
/// domain.
pub const TRUST_DOMAIN_DISTRUSTED: &str = "trust_domain_distrusted";
/// The code of a provider whose bundles do not authenticate now.
pub const TRUST_BUNDLE_UNAVAILABLE: &str = "TRUST_BUNDLE_UNAVAILABLE";

/// How one check of [`verify`] came out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    Pass,
    Fail,
    Skipped,
}

impl CheckStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            CheckStatus::Pass => "pass",
            CheckStatus::Fail => "fail",
            CheckStatus::Skipped => "skipped",
        }
    }
}

/// One check of [`verify`], with what it found. A detail never holds a
/// claim value other than the registered claims and the pinned ones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    pub check: &'static str,
    pub status: CheckStatus,
    pub detail: String,
}

/// The identity provider a token was verified against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdpFacts {
    pub id: String,
    pub kind: Option<WorkloadKind>,
}

/// The agent identity a verified token names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentFacts {
    pub id: String,
    pub name: String,
    pub stands: bool,
}

/// Everything [`verify`] found.
#[derive(Debug, Clone)]
pub struct Verification {
    pub outcome: Outcome,
    /// Every check that ran, in order (only when asked for a report).
    pub checks: Vec<Check>,
    /// The registered claims of the token, when its payload could be read.
    pub claims: Option<Value>,
    pub idp: Option<IdpFacts>,
    pub agent: Option<AgentFacts>,
}

/// How [`verify`] runs.
#[derive(Debug, Clone, Copy)]
pub struct Run<'a> {
    pub purpose: Purpose,
    /// Verify against this identity provider (by id) instead of the one the
    /// token's issuer selects.
    pub idp_server_id: Option<&'a str>,
    /// Record every check.
    pub report: bool,
    /// An unknown key id may force a refetch of the IdP's key set (never
    /// for a token an administrator asked about).
    pub may_refetch: bool,
    /// The trust bundles: the JWT authorities of providers with sources.
    pub bundles: &'a TrustBundles,
}

struct Report {
    on: bool,
    checks: Vec<Check>,
}

impl Report {
    fn record(
        &mut self,
        check: &'static str,
        status: CheckStatus,
        detail: impl FnOnce() -> String,
    ) {
        if self.on {
            self.checks.push(Check {
                check,
                status,
                detail: detail(),
            });
        }
    }

    fn pass(&mut self, check: &'static str, detail: impl FnOnce() -> String) {
        self.record(check, CheckStatus::Pass, detail);
    }

    fn fail(&mut self, check: &'static str, detail: impl FnOnce() -> String) {
        self.record(check, CheckStatus::Fail, detail);
    }
}

/// The workload issuer row.
struct Idp {
    id: String,
    issuer: String,
    jwks_uri: Option<String>,
    audiences: Vec<String>,
    kind: Option<WorkloadKind>,
    enabled: bool,
    protocol: String,
    trust_domain: Option<String>,
    max_token_lifetime_s: Option<i64>,
}

type IdpRow = (
    String,
    String,
    Option<String>,
    Option<sqlx::types::Json<Value>>,
    Option<String>,
    bool,
    String,
    Option<String>,
    Option<i32>,
);

const IDP_COLUMNS: &str = "id, issuer, jwks_uri, workload_audiences, workload_kind, enabled, \
                           protocol, spiffe_trust_domain, max_token_lifetime_s";

impl Idp {
    /// A provider with trust bundle sources, as the bundles hold it (an
    /// enabled `spiffe` workload issuer: the bundles load no other).
    fn of_bundle(provider: crate::mtls::bundles::JwtProvider) -> Self {
        Self {
            id: provider.idp_server_id,
            issuer: provider.issuer,
            jwks_uri: None,
            audiences: provider.audiences,
            kind: Some(WorkloadKind::Spiffe),
            enabled: true,
            protocol: "oidc".to_string(),
            trust_domain: Some(provider.trust_domain),
            max_token_lifetime_s: provider.max_token_lifetime_s,
        }
    }

    fn of(row: IdpRow) -> Self {
        let (id, issuer, jwks_uri, audiences, kind, enabled, protocol, trust_domain, max) = row;
        Self {
            // A kind no build knows is no kind: the row authenticates nothing.
            kind: kind.as_deref().and_then(WorkloadKind::parse),
            audiences: workload_audiences(audiences.as_ref().map(|j| &j.0)),
            id,
            issuer,
            jwks_uri,
            enabled,
            protocol,
            trust_domain,
            max_token_lifetime_s: max.map(i64::from),
        }
    }

    /// The lifetime ceiling of this issuer's tokens for `purpose`.
    fn ceiling(&self, kind: WorkloadKind, purpose: Purpose) -> i64 {
        let ceiling = kind.lifetime_ceiling_s(purpose);
        self.max_token_lifetime_s
            .map_or(ceiling, |own| own.min(ceiling))
    }
}

/// Process-global JWKS cache, keyed by idp_server_id.
static JWKS_CACHE: OnceLock<DashMap<String, (Instant, JwkSet)>> = OnceLock::new();
fn jwks_cache() -> &'static DashMap<String, (Instant, JwkSet)> {
    JWKS_CACHE.get_or_init(DashMap::new)
}

/// Forget `idp_server_id`'s key set: the provider changed, and its next
/// token is verified against the keys it publishes now.
pub fn forget_jwks(idp_server_id: &str) {
    jwks_cache().remove(idp_server_id);
}

/// Forget every provider's key set (the invalidation listener reconnected:
/// a change may have been missed).
pub fn forget_every_jwks() {
    jwks_cache().clear();
}

/// When each IdP's JWKS was last refetched because of an unknown key id.
static JWKS_FORCED: OnceLock<DashMap<String, Instant>> = OnceLock::new();

/// Whether a forced refetch of `idp_server_id`'s JWKS may run now; taking
/// the slot and checking it are one step, so concurrent misses fetch once.
fn take_forced_refetch_slot(idp_server_id: &str) -> bool {
    let forced = JWKS_FORCED.get_or_init(DashMap::new);
    let mut slot = forced
        .entry(idp_server_id.to_string())
        .or_insert_with(|| Instant::now() - JWKS_FORCED_REFETCH_INTERVAL);
    if slot.elapsed() < JWKS_FORCED_REFETCH_INTERVAL {
        return false;
    }
    *slot = Instant::now();
    true
}

/// How long a JWKS fetch may take.
const JWKS_FETCH_TIMEOUT: Duration = Duration::from_secs(5);

/// The shared HTTP client for JWKS fetches: the outbound policy's (the
/// `jwks_uri` is tenant-configured), bounded in time.
static HTTP: OnceLock<reqwest::Client> = OnceLock::new();

/// Build the JWKS client. The gateway calls this at start, and a client that
/// cannot be built refuses the start; it is never replaced by a default
/// client, which has neither the destination checks nor the timeout.
pub fn init_jwks_client() -> Result<(), reqwest::Error> {
    http().map(drop)
}

/// The JWKS client, built on first use where the start did not build it (a
/// test state). `Err`: it cannot be built, and no JWKS is fetched.
fn http() -> Result<&'static reqwest::Client, reqwest::Error> {
    install(&HTTP, || {
        crate::services::outbound_policy::client_builder()
            .timeout(JWKS_FETCH_TIMEOUT)
            .build()
    })
}

/// `slot`'s client, building it with `build` the first time. A build that
/// fails leaves the slot empty and is the answer: nothing stands in for it.
fn install(
    slot: &'static OnceLock<reqwest::Client>,
    build: impl FnOnce() -> Result<reqwest::Client, reqwest::Error>,
) -> Result<&'static reqwest::Client, reqwest::Error> {
    if let Some(client) = slot.get() {
        return Ok(client);
    }
    let client = build()?;
    Ok(slot.get_or_init(|| client))
}

/// The unverified payload of a JWT, without validating the signature. Used
/// only to *select* which IdP to verify against; the verified decode
/// follows. `None` for a malformed token.
fn peek_payload(token: &str) -> Option<Map<String, Value>> {
    let payload_b64 = token.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload_b64)
        .ok()?;
    match serde_json::from_slice(&bytes).ok()? {
        Value::Object(map) => Some(map),
        _ => None,
    }
}

/// Read the unverified `iss` claim from a JWT without validating the signature.
/// Used only to *select* which IdP to verify against — the full verified decode
/// follows. Returns `None` for a malformed token.
pub fn peek_issuer(token: &str) -> Option<String> {
    peek_payload(token)?.get("iss")?.as_str().map(str::to_owned)
}

/// Verify `token` as an external-IdP workload token for a governed route of
/// `tenant_id` and resolve the agent it authenticates as. Returns `Ok(None)`
/// when the token is not a (verifiable) workload identity of an agent that
/// stands; `Err` when the database could not be read. No cache, no record.
pub async fn resolve_agent_from_token(
    db: &PgPool,
    bundles: &TrustBundles,
    tenant_id: &str,
    token: &str,
) -> Result<Option<ResolvedAgent>, sqlx::Error> {
    let run = Run {
        purpose: Purpose::Governed,
        idp_server_id: None,
        report: false,
        may_refetch: true,
        bundles,
    };
    match verify(db, tenant_id, token, run).await.outcome {
        Outcome::Agent { agent, .. } => Ok(Some(*agent)),
        Outcome::Unavailable => Err(sqlx::Error::Protocol(
            "the workload token could not be verified: a store was unreadable".into(),
        )),
        _ => Ok(None),
    }
}

/// Verify `token` for use (a governed bearer, or a subject at the exchange)
/// by a caller from `client_ip`: through the verified-token cache, and with
/// a pinned-claims mismatch recorded (`refused_agent_credential`, bounded
/// per agent). A fallen agent's token is the caller's to record.
pub async fn verify_for_use(
    db: &PgPool,
    bundles: &TrustBundles,
    tenant_id: &str,
    token: &str,
    purpose: Purpose,
    client_ip: Option<&str>,
) -> Outcome {
    if let Some(Principal::Workload { agent, exp }) =
        verified_token_cache::get(tenant_id, token, purpose)
    {
        // A token of a provider with sources is served from the cache only
        // while its bundles authenticate: a distrust or a stale bundle
        // refuses it from that instant, not at the entry's expiry.
        if bundles.jwt_provider_by_id(&agent.idp_server_id).is_some() {
            match bundles.jwt_authorities(&agent.idp_server_id, brutor_time::UtcDateTime::now()) {
                Ok(_) => {}
                Err(BundleRefusal::Distrusted) => return Outcome::Refused(TRUST_DOMAIN_DISTRUSTED),
                Err(BundleRefusal::Unavailable) => return Outcome::TrustBundleUnavailable,
            }
        }
        return Outcome::Agent {
            agent: Box::new(agent),
            exp,
        };
    }
    // Taken before verifying: a change that clears the tenant's entries
    // meanwhile makes this verification's entry a miss.
    let ticket = verified_token_cache::ticket(tenant_id);
    let run = Run {
        purpose,
        idp_server_id: None,
        report: false,
        may_refetch: true,
        bundles,
    };
    let outcome = verify(db, tenant_id, token, run).await.outcome;
    match &outcome {
        Outcome::Agent { agent, exp } => verified_token_cache::insert(
            &ticket,
            token,
            purpose,
            // Kept no longer than the token, nor than the agent identity.
            agent
                .identity_expires_at
                .map_or(*exp, |until| (*exp).min(until)),
            Principal::Workload {
                agent: (**agent).clone(),
                exp: *exp,
            },
        ),
        Outcome::ClaimsMismatch { agent_id } => {
            use crate::services::refused_agent_credential as refused;
            refused::record(refused::Refused {
                credential: refused::Credential::WorkloadToken,
                why: refused::Why::RequiredClaimsMismatch,
                tenant_id: tenant_id.to_string(),
                agent_id: agent_id.clone(),
                api_key_id: None,
                api_key_name: None,
                group_id: None,
                client_ip: client_ip.map(str::to_owned),
            });
        }
        _ => {}
    }
    outcome
}

/// Verify `token` as a workload subject of `tenant_id` for `purpose`: the
/// token exchange's entry point. Through the verified-token cache; a
/// pinned-claims mismatch is recorded here, a fallen agent is the caller's
/// to record.
pub async fn verify_subject_token(
    db: &PgPool,
    bundles: &TrustBundles,
    tenant_id: &str,
    token: &str,
    purpose: Purpose,
) -> SubjectVerdict {
    match verify_for_use(db, bundles, tenant_id, token, purpose, None).await {
        Outcome::Agent { agent, exp } => SubjectVerdict::Agent { agent: *agent, exp },
        Outcome::FallenAgent { agent_id } => SubjectVerdict::FallenAgent { agent_id },
        Outcome::Unavailable | Outcome::TrustBundleUnavailable => SubjectVerdict::Unavailable,
        Outcome::ClaimsMismatch { .. }
        | Outcome::ExchangeOnly
        | Outcome::BoundToOtherIssuer
        | Outcome::NotVerifiable
        | Outcome::Refused(_) => SubjectVerdict::NotVerifiable,
    }
}

/// The configured audiences: trimmed, non-empty strings. Anything else in
/// the column (not a list, non-string entries) is ignored, so a malformed
/// value yields none and the IdP authenticates no workloads.
fn workload_audiences(raw: Option<&Value>) -> Vec<String> {
    raw.and_then(|v| v.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Signature algorithms a workload token may use. Asymmetric only: an HMAC
/// key in a JWKS is public, so anyone could sign with it.
const WORKLOAD_ALGORITHMS: &[Algorithm] = &[
    Algorithm::RS256,
    Algorithm::RS384,
    Algorithm::RS512,
    Algorithm::PS256,
    Algorithm::PS384,
    Algorithm::PS512,
    Algorithm::ES256,
    Algorithm::ES384,
    Algorithm::EdDSA,
];

/// Whether `jwk` may verify a token signed with `alg`: the key is not
/// symmetric, and when the IdP states the key's algorithm, the token uses
/// exactly that one (no RS256→PS256 or ES256→ES384 substitution).
fn key_accepts(jwk: &Jwk, alg: Algorithm) -> bool {
    if matches!(jwk.algorithm, AlgorithmParameters::OctetKey(_)) {
        return false;
    }
    if !WORKLOAD_ALGORITHMS.contains(&alg) {
        return false;
    }
    match jwk.common.key_algorithm {
        Some(stated) => format!("{stated:?}") == format!("{alg:?}"),
        None => true,
    }
}

fn now_secs() -> Option<i64> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    i64::try_from(now.as_secs()).ok()
}

/// A numeric date claim (`exp`, `iat`, `nbf`): a JSON number, whole seconds.
fn numeric_date(claims: &Map<String, Value>, name: &str) -> Option<i64> {
    let value = claims.get(name)?;
    value
        .as_i64()
        .or_else(|| value.as_f64().filter(|f| f.is_finite()).map(|f| f as i64))
}

/// The registered claims the report may show.
fn registered_claims(claims: &Map<String, Value>, kid: Option<&str>, alg: Option<&str>) -> Value {
    let aud = match claims.get("aud") {
        Some(Value::String(s)) => Value::Array(vec![Value::String(s.clone())]),
        Some(Value::Array(items)) => {
            Value::Array(items.iter().filter(|v| v.is_string()).cloned().collect())
        }
        _ => Value::Null,
    };
    let string = |name: &str| claims.get(name).filter(|v| v.is_string()).cloned();
    let date = |name: &str| numeric_date(claims, name).map(Value::from);
    serde_json::json!({
        "iss": string("iss"),
        "sub": string("sub"),
        "aud": aud,
        "iat": date("iat"),
        "exp": date("exp"),
        "nbf": date("nbf"),
        "kid": kid,
        "alg": alg,
    })
}

/// A scalar claim value as the report shows it.
fn shown(value: Option<&Value>) -> String {
    match value {
        None => "absent".to_string(),
        Some(v) => v.to_string(),
    }
}

/// Whether every pinned claim is present at the top level of `claims` and
/// JSON-equal to the pinned value, type included; `Err` names the misfits.
/// No pin (JSON null) fits every caller. A pin that is not a JSON object (a
/// writer bug) fits no caller. The one matcher of pinned claims: the JWT
/// path here and the token exchange's AWS path both judge by it.
pub fn claims_fit(pinned: &Value, claims: &Map<String, Value>) -> Result<(), String> {
    if pinned.is_null() {
        return Ok(());
    }
    let Some(pinned) = pinned.as_object() else {
        return Err("the agent's pinned claims are not a JSON object".to_string());
    };
    let mut misfits = Vec::new();
    for (name, required) in pinned {
        let presented = claims.get(name);
        if presented != Some(required) {
            misfits.push(format!(
                "{name}: required {required}, presented {}",
                shown(presented)
            ));
        }
    }
    if misfits.is_empty() {
        Ok(())
    } else {
        Err(misfits.join("; "))
    }
}

/// Verify `token` as a workload token of `tenant_id`, as `run` says. The one
/// verifier: authentication, the token exchange and the internal "verify a
/// token" route all run it. It writes nothing; with `run.report` every check
/// is recorded.
pub async fn verify(db: &PgPool, tenant_id: &str, token: &str, run: Run<'_>) -> Verification {
    let mut report = Report {
        on: run.report,
        checks: Vec::new(),
    };
    let mut found = Verification {
        outcome: Outcome::NotVerifiable,
        checks: Vec::new(),
        claims: None,
        idp: None,
        agent: None,
    };
    let outcome = verify_into(db, tenant_id, token, run, &mut report, &mut found).await;
    found.outcome = outcome;
    found.checks = report.checks;
    found
}

async fn verify_into(
    db: &PgPool,
    tenant_id: &str,
    token: &str,
    run: Run<'_>,
    report: &mut Report,
    found: &mut Verification,
) -> Outcome {
    // format: three segments, a JOSE header with a key id, a JSON payload.
    let header = decode_header(token).ok();
    let payload = peek_payload(token);
    let (Some(header), Some(payload)) = (header, payload) else {
        report.fail("format", || "not a JWT (header.payload.signature)".into());
        return Outcome::NotVerifiable;
    };
    let alg_name = format!("{:?}", header.alg);
    if run.report {
        found.claims = Some(registered_claims(
            &payload,
            header.kid.as_deref(),
            Some(&alg_name),
        ));
    }
    report.pass("format", || "a JWT".into());

    // idp: by id when asked about one; else the tenant's provider with
    // trust bundle sources of the (unverified) `sub`'s trust domain; else
    // the workload issuer of the token's (unverified) issuer.
    let token_issuer = payload.get("iss").and_then(Value::as_str);
    let by_trust_domain = match run.idp_server_id {
        Some(_) => None,
        None => payload
            .get("sub")
            .and_then(Value::as_str)
            .and_then(|sub| crate::services::spiffe_id::parse(sub).ok())
            .and_then(|id| run.bundles.jwt_provider(tenant_id, &id.trust_domain)),
    };
    let idp = match (by_trust_domain, run.idp_server_id) {
        (Some(provider), _) => Idp::of_bundle(provider),
        (None, idp_server_id) => match idp_server_id {
            Some(id) => {
                // The text is built from constants only; every value is bound.
                let row: Result<Option<IdpRow>, sqlx::Error> =
                    sqlx::query_as(sqlx::AssertSqlSafe(format!(
                        "SELECT {IDP_COLUMNS} FROM idp_servers \
                  WHERE tenant_id = $1 AND id = $2 AND protocol = 'oidc'"
                    )))
                    .bind(tenant_id)
                    .bind(id)
                    .fetch_optional(db)
                    .await;
                match row {
                    Ok(Some(row)) => Idp::of(row),
                    Ok(None) => {
                        report.fail("idp", || "no such identity provider in this tenant".into());
                        return Outcome::NotVerifiable;
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "workload token: identity provider unreadable");
                        report.fail("idp", || "the identity provider could not be read".into());
                        return Outcome::Unavailable;
                    }
                }
            }
            None => {
                let Some(issuer) = token_issuer else {
                    return Outcome::NotVerifiable;
                };
                // Two enabled workload issuers of the tenant with this issuer:
                // which one verifies the token, and so which agents its subject
                // can name, would be the database's arbitrary choice. Refused,
                // never picked: the token is not verifiable here until the
                // operator removes the ambiguity.
                // The text is built from constants only; every value is bound.
                let rows: Result<Vec<IdpRow>, sqlx::Error> =
                    sqlx::query_as(sqlx::AssertSqlSafe(format!(
                        "SELECT {IDP_COLUMNS} FROM idp_servers \
                  WHERE tenant_id = $1 AND issuer = $2 AND enabled = true AND protocol = 'oidc' \
                    AND workload_kind IS NOT NULL \
                  ORDER BY id LIMIT 2"
                    )))
                    .bind(tenant_id)
                    .bind(issuer)
                    .fetch_all(db)
                    .await;
                let mut rows = match rows {
                    Ok(rows) => rows,
                    Err(e) => {
                        tracing::error!(error = %e, "workload token: identity provider unreadable");
                        return Outcome::Unavailable;
                    }
                };
                if rows.len() > 1 {
                    tracing::warn!(
                        %tenant_id,
                        %issuer,
                        "workload token refused: two enabled workload identity providers of the \
                         tenant share its issuer"
                    );
                    return Outcome::NotVerifiable;
                }
                match rows.pop() {
                    Some(row) => Idp::of(row),
                    None => return Outcome::NotVerifiable,
                }
            }
        },
    };
    // A provider with trust bundle sources (however it was selected): its
    // bundles' JWT authorities, and nothing else, verify its tokens.
    let bundle = run.bundles.jwt_provider_by_id(&idp.id);
    found.idp = Some(IdpFacts {
        id: idp.id.clone(),
        kind: idp.kind,
    });
    let kind = match (idp.enabled, idp.protocol.as_str(), idp.kind) {
        (false, _, _) => {
            report.fail("idp", || "the identity provider is disabled".into());
            return Outcome::NotVerifiable;
        }
        (_, _, None) => {
            report.fail("idp", || {
                "the identity provider is not a workload issuer (no workload kind)".into()
            });
            return Outcome::NotVerifiable;
        }
        (_, "oidc", Some(kind)) if kind != WorkloadKind::AwsIam => kind,
        (_, _, Some(_)) => {
            report.fail("idp", || {
                "the identity provider does not issue JWT workload tokens".into()
            });
            return Outcome::NotVerifiable;
        }
    };
    let jwks_uri = match (&bundle, idp.jwks_uri.clone()) {
        (Some(_), _) => None,
        (None, Some(uri)) => Some(uri),
        (None, None) => {
            report.fail("idp", || "the identity provider has no JWKS URI".into());
            return Outcome::NotVerifiable;
        }
    };
    if idp.audiences.is_empty() {
        tracing::warn!(
            idp_server_id = %idp.id,
            "workload token refused: the IdP has no workload audiences configured"
        );
        report.fail("idp", || {
            "the identity provider has no workload audiences".into()
        });
        return Outcome::NotVerifiable;
    }
    report.pass("idp", || {
        format!(
            "enabled, workload kind {}, audiences configured",
            kind.as_str()
        )
    });
    // issuer: a spiffe:// issuer of a provider with sources is not judged.
    let issuer_judged = bundle.is_none() || idp.issuer.starts_with("https://");
    if issuer_judged && token_issuer != Some(idp.issuer.as_str()) {
        report.fail("issuer", || {
            format!(
                "the token's issuer is {}, the identity provider's is {}",
                shown(payload.get("iss")),
                idp.issuer
            )
        });
        return Outcome::NotVerifiable;
    }
    report.pass("issuer", || {
        if issuer_judged {
            format!("{} is the identity provider's issuer", idp.issuer)
        } else {
            format!("not judged for the trust bundle issuer {}", idp.issuer)
        }
    });

    // key
    let Some(kid) = header.kid.clone() else {
        report.fail("key", || "the token names no key id (kid)".into());
        if bundle.is_some() {
            return Outcome::Refused(TOKEN_KID_MISSING);
        }
        return Outcome::NotVerifiable;
    };
    let key = match &jwks_uri {
        None => match bundle_key(run.bundles, &idp.id, &kid, header.alg, report) {
            Ok(key) => key,
            Err(outcome) => return outcome,
        },
        Some(jwks_uri) => {
            match jwks_key(&idp.id, jwks_uri, &kid, header.alg, &alg_name, run, report).await {
                Ok(key) => key,
                Err(outcome) => return outcome,
            }
        }
    };
    let mut validation = Validation::new(header.alg);
    validation.algorithms = vec![header.alg];
    validation.validate_exp = false;
    validation.validate_nbf = false;
    validation.validate_aud = false;
    validation.set_required_spec_claims::<&str>(&[]);
    let claims = match decode::<Map<String, Value>>(token, &key, &validation) {
        Ok(data) => data.claims,
        Err(_) => {
            report.fail("signature", || "the signature does not verify".into());
            return Outcome::NotVerifiable;
        }
    };
    report.pass("signature", || "verified".into());
    verify_claims(
        db,
        tenant_id,
        run,
        report,
        found,
        Signed { idp, kind, claims },
    )
    .await
}

/// The decoding key of `kid` from the provider's bundles' JWT authorities.
fn bundle_key(
    bundles: &TrustBundles,
    idp_server_id: &str,
    kid: &str,
    alg: Algorithm,
    report: &mut Report,
) -> Result<DecodingKey, Outcome> {
    let authorities = match bundles.jwt_authorities(idp_server_id, brutor_time::UtcDateTime::now())
    {
        Ok(authorities) => authorities,
        Err(BundleRefusal::Distrusted) => {
            report.fail("key", || "the trust domain is distrusted".into());
            return Err(Outcome::Refused(TRUST_DOMAIN_DISTRUSTED));
        }
        Err(BundleRefusal::Unavailable) => {
            report.fail("key", || {
                "the trust domain's bundles are not loaded, or are stale".into()
            });
            return Err(Outcome::TrustBundleUnavailable);
        }
    };
    let authority = match authorities.key(kid) {
        Ok(authority) => authority,
        Err(KidRefusal::Conflict) => {
            report.fail("key", || {
                format!("key id {kid} is published with different keys by the trust bundle sources")
            });
            return Err(Outcome::Refused(TOKEN_KID_CONFLICT));
        }
        Err(KidRefusal::Unknown) => {
            report.fail("key", || {
                format!("key id {kid} is no JWT authority of the trust bundles")
            });
            return Err(Outcome::NotVerifiable);
        }
    };
    report.pass("key", || {
        format!("key id {kid} is a JWT authority of the trust bundles")
    });
    if !WORKLOAD_ALGORITHMS.contains(&alg) || !authority.accepts(alg) {
        report.fail("algorithm", || {
            format!("{alg:?} is not allowed for this key")
        });
        return Err(Outcome::NotVerifiable);
    }
    report.pass("algorithm", || format!("{alg:?}"));
    DecodingKey::from_jwk(&authority.jwk).map_err(|_| {
        report.fail("signature", || "the key could not be read".into());
        Outcome::NotVerifiable
    })
}

/// The decoding key of `kid` from the provider's JWKS (`jwks_uri`).
async fn jwks_key(
    idp_server_id: &str,
    jwks_uri: &str,
    kid: &str,
    alg: Algorithm,
    alg_name: &str,
    run: Run<'_>,
    report: &mut Report,
) -> Result<DecodingKey, Outcome> {
    let mut jwks = match get_jwks(idp_server_id, jwks_uri, false).await {
        Ok(jwks) => jwks,
        Err(why) => {
            report.fail("key", || {
                format!("the identity provider's key set could not be fetched: {why}")
            });
            return Err(Outcome::NotVerifiable);
        }
    };
    if jwks.find(kid).is_none() {
        if !run.may_refetch {
            report.fail("key", || {
                format!("key id {kid} is not in the identity provider's cached key set")
            });
            return Err(Outcome::NotVerifiable);
        }
        if !take_forced_refetch_slot(idp_server_id) {
            tracing::debug!(
                idp_server_id = %idp_server_id,
                "workload token refused: unknown key id, and the key set was refetched moments ago"
            );
            return Err(Outcome::NotVerifiable);
        }
        match get_jwks(idp_server_id, jwks_uri, true).await {
            Ok(fresh) => jwks = fresh,
            Err(_) => return Err(Outcome::NotVerifiable),
        }
    }
    let Some(jwk) = jwks.find(kid) else {
        report.fail("key", || {
            format!("key id {kid} is not in the identity provider's key set")
        });
        return Err(Outcome::NotVerifiable);
    };
    report.pass("key", || format!("key id {kid} is in the key set"));

    // algorithm
    if !key_accepts(jwk, alg) {
        tracing::warn!(
            idp_server_id = %idp_server_id,
            alg = ?alg,
            "workload token refused: algorithm not allowed for this key"
        );
        report.fail("algorithm", || {
            format!("{alg_name} is not allowed for this key (asymmetric only, as the key states)")
        });
        return Err(Outcome::NotVerifiable);
    }
    report.pass("algorithm", || alg_name.to_string());

    // signature: the library checks the signature only; every claim is
    // checked below, with this module's rules.
    let Ok(key) = DecodingKey::from_jwk(jwk) else {
        report.fail("signature", || "the key could not be read".into());
        return Err(Outcome::NotVerifiable);
    };
    Ok(key)
}

/// A token whose signature verified, with the provider that verified it.
struct Signed {
    idp: Idp,
    kind: WorkloadKind,
    claims: Map<String, Value>,
}

/// The checks after the signature: the purpose, the registered claims, the
/// SPIFFE ID, the agent and its pinned claims.
async fn verify_claims(
    db: &PgPool,
    tenant_id: &str,
    run: Run<'_>,
    report: &mut Report,
    found: &mut Verification,
    signed: Signed,
) -> Outcome {
    let Signed { idp, kind, claims } = signed;
    // A token its issuer bound to a key or a certificate (RFC 7800 `cnf`,
    // RFC 8705 `x5t#S256`, RFC 9449 `jkt`; an empty one counts) is never
    // a bearer here: the gateway cannot check that possession, and accepting
    // it as a bearer would downgrade it.
    if claims.contains_key("cnf") {
        report.fail("confirmation", || {
            "the token carries a cnf member: it is bound by its issuer and is not accepted \
             as a bearer"
                .into()
        });
        return Outcome::BoundToOtherIssuer;
    }
    // An exchange-only issuer's token never authenticates a governed call
    // (said only of a token whose signature verified).
    if kind.exchange_only() && run.purpose == Purpose::Governed {
        return Outcome::ExchangeOnly;
    }

    let Some(now) = now_secs() else {
        return Outcome::Unavailable;
    };
    let leeway = CLOCK_LEEWAY_S as i64;

    // audience
    let audience_ok = match claims.get("aud") {
        Some(Value::String(aud)) => idp.audiences.iter().any(|a| a == aud),
        Some(Value::Array(auds)) => auds
            .iter()
            .filter_map(Value::as_str)
            .any(|aud| idp.audiences.iter().any(|a| a == aud)),
        _ => false,
    };
    if !audience_ok {
        report.fail("audience", || {
            format!(
                "the token's audience {} is none of the identity provider's workload audiences",
                shown(claims.get("aud"))
            )
        });
        return Outcome::NotVerifiable;
    }
    report.pass("audience", || "one of the workload audiences".into());

    // expiry
    let Some(exp) = numeric_date(&claims, "exp") else {
        report.fail("expiry", || "the token has no exp".into());
        return Outcome::NotVerifiable;
    };
    if exp.saturating_add(leeway) < now {
        report.fail("expiry", || format!("expired at {exp}"));
        return Outcome::NotVerifiable;
    }
    report.pass("expiry", || format!("expires at {exp}"));

    // not_before
    match numeric_date(&claims, "nbf") {
        Some(nbf) if nbf > now.saturating_add(leeway) => {
            report.fail("not_before", || format!("not valid before {nbf}"));
            return Outcome::NotVerifiable;
        }
        Some(nbf) => report.pass("not_before", || format!("valid from {nbf}")),
        None if claims.contains_key("nbf") => {
            report.fail("not_before", || "nbf is not a number".into());
            return Outcome::NotVerifiable;
        }
        None => report.pass("not_before", || "no nbf".into()),
    }

    // issued_at
    let Some(iat) = numeric_date(&claims, "iat") else {
        report.fail("issued_at", || "the token has no iat".into());
        return Outcome::NotVerifiable;
    };
    if iat > now.saturating_add(leeway) {
        report.fail("issued_at", || format!("issued in the future ({iat})"));
        return Outcome::NotVerifiable;
    }
    report.pass("issued_at", || format!("issued at {iat}"));

    // lifetime
    let ceiling = idp.ceiling(kind, run.purpose);
    let lifetime = exp.saturating_sub(iat);
    if lifetime <= 0 || lifetime > ceiling {
        report.fail("lifetime", || {
            format!("the token lives {lifetime} s; this identity provider's ceiling is {ceiling} s")
        });
        return Outcome::NotVerifiable;
    }
    report.pass("lifetime", || format!("{lifetime} s, ceiling {ceiling} s"));

    // subject
    let Some(subject) = claims.get("sub").and_then(Value::as_str).map(str::to_owned) else {
        report.fail("subject", || "the token has no sub".into());
        return Outcome::NotVerifiable;
    };
    report.pass("subject", || subject.clone());

    // spiffe_id, trust_domain
    if kind == WorkloadKind::Spiffe {
        match crate::services::spiffe_id::parse(&subject) {
            Err(reason) => {
                report.fail("spiffe_id", || {
                    format!("not a SPIFFE ID: {}", reason.as_str())
                });
                return Outcome::NotVerifiable;
            }
            Ok(parsed) if parsed.path.is_empty() => {
                report.fail("spiffe_id", || {
                    "names a trust domain, not a workload (no_path)".into()
                });
                return Outcome::NotVerifiable;
            }
            Ok(parsed) => {
                report.pass("spiffe_id", || "a SPIFFE ID with a path".into());
                if Some(parsed.trust_domain.as_str()) != idp.trust_domain.as_deref() {
                    report.fail("trust_domain", || {
                        format!(
                            "{} is not the identity provider's trust domain",
                            parsed.trust_domain
                        )
                    });
                    return Outcome::NotVerifiable;
                }
                report.pass("trust_domain", || parsed.trust_domain.clone());
            }
        }
    }

    // agent: by (idp_server_id, sub). An identity that stands is preferred,
    // so a fallen row never hides a standing one with the same subject. Its
    // `expires_at` is judged on the database's clock, in the statement that
    // reads the row. NULL (a NULL column) is not standing.
    type AgentRow = (
        String,
        String,
        Option<bool>,
        Option<Value>,
        Option<i64>,
        String,
    );
    let agent: Result<Option<AgentRow>, sqlx::Error> = sqlx::query_as(AGENT_BY_SUBJECT_SQL)
        .bind(tenant_id)
        .bind(&idp.id)
        .bind(&subject)
        .fetch_optional(db)
        .await;
    let (agent_id, agent_name, stands, pinned, identity_expires_at, binding) = match agent {
        Ok(Some(row)) => row,
        Ok(None) => {
            report.fail("agent", || {
                "no agent identity of this provider has this subject".into()
            });
            return Outcome::NotVerifiable;
        }
        Err(e) => {
            tracing::error!(error = %e, "workload token: agent identity unreadable");
            report.fail("agent", || "the agent identity could not be read".into());
            return Outcome::Unavailable;
        }
    };
    let stands = stands == Some(true);
    found.agent = Some(AgentFacts {
        id: agent_id.clone(),
        name: agent_name.clone(),
        stands,
    });
    if !stands {
        report.fail("agent", || {
            format!("{agent_name} is disabled, revoked, expired or not active")
        });
        return Outcome::FallenAgent { agent_id };
    }
    report.pass("agent", || agent_name.clone());

    // required_claims
    if let Some(pinned) = pinned.filter(|p| !p.is_null()) {
        if let Err(misfit) = claims_fit(&pinned, &claims) {
            report.fail("required_claims", || misfit);
            return Outcome::ClaimsMismatch { agent_id };
        }
        report.pass("required_claims", || {
            let names: Vec<String> = pinned
                .as_object()
                .map(|o| {
                    o.iter()
                        .map(|(name, value)| format!("{name}: required {value}, presented {value}"))
                        .collect()
                })
                .unwrap_or_default();
            names.join("; ")
        });
    } else {
        report.pass("required_claims", || "none pinned".into());
    }

    // credential_binding: a stored value the core does not know is the most
    // restrictive reading there is: no form authenticates the agent.
    let Some(credential_binding) = crate::models::auth::CredentialBinding::parse(&binding) else {
        tracing::error!(
            %agent_id,
            "workload token refused: the agent identity's credential_binding cannot be read"
        );
        report.fail("credential_binding", || {
            "the agent identity's credential binding cannot be read".into()
        });
        return Outcome::NotVerifiable;
    };

    let software = software_of(&claims);
    Outcome::Agent {
        agent: Box::new(ResolvedAgent {
            agent_id,
            idp_server_id: idp.id,
            idp_subject: subject,
            software,
            token_lifetime_s: lifetime,
            identity_expires_at,
            name: agent_name,
            credential_binding,
        }),
        exp,
    }
}

/// The agent identity of `(tenant, identity provider, subject)`: an identity
/// that stands is preferred, so a fallen row never hides a standing one with
/// the same subject. Its `expires_at` is judged on the database's clock.
/// Columns: id, name, stands, required_claims, expires (epoch s),
/// credential_binding.
pub const AGENT_BY_SUBJECT_SQL: &str = "SELECT id, name, \
        (enabled = true AND status = 'active' AND revoked_at IS NULL \
         AND (expires_at IS NULL OR expires_at > now())) AS stands, \
        required_claims, \
        CAST(FLOOR(EXTRACT(EPOCH FROM expires_at)) AS bigint) AS expires_s, \
        credential_binding \
   FROM agent_identities \
  WHERE tenant_id = $1 AND idp_server_id = $2 AND idp_subject = $3 \
  ORDER BY stands DESC NULLS LAST LIMIT 1";

/// The agent identity a verified certificate names, read by the same
/// statement as a workload token's ([`AGENT_BY_SUBJECT_SQL`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateAgent {
    pub agent_id: String,
    pub name: String,
    pub stands: bool,
    /// Whether the agent pins claims: a certificate carries none, so such an
    /// agent is never authenticated by one.
    pub requires_claims: bool,
    pub identity_expires_at: Option<i64>,
    /// `None`: a stored value the core does not know (refused).
    pub credential_binding: Option<crate::models::auth::CredentialBinding>,
}

/// The agent identity of `spiffe_id` under the `spiffe` identity provider
/// `idp_server_id` of `tenant_id`. `Ok(None)`: no agent has that subject.
pub async fn certificate_agent(
    db: &PgPool,
    tenant_id: &str,
    idp_server_id: &str,
    spiffe_id: &str,
) -> Result<Option<CertificateAgent>, sqlx::Error> {
    type Row = (
        String,
        String,
        Option<bool>,
        Option<Value>,
        Option<i64>,
        String,
    );
    let row: Option<Row> = sqlx::query_as(AGENT_BY_SUBJECT_SQL)
        .bind(tenant_id)
        .bind(idp_server_id)
        .bind(spiffe_id)
        .fetch_optional(db)
        .await?;
    Ok(row.map(
        |(agent_id, name, stands, pinned, expires, binding)| CertificateAgent {
            agent_id,
            name,
            stands: stands == Some(true),
            requires_claims: pinned
                .as_ref()
                .is_some_and(|p| !p.is_null() && p.as_object().is_none_or(|o| !o.is_empty())),
            identity_expires_at: expires,
            credential_binding: crate::models::auth::CredentialBinding::parse(&binding),
        },
    ))
}

/// The RFC 7591 software claims, normalised. A non-string claim is present
/// but illegal: carried as a marker the normaliser rejects (and counts),
/// never stored.
fn software_of(claims: &Map<String, Value>) -> Option<crate::services::agent_impl::Release> {
    fn text(v: Option<&Value>) -> Option<String> {
        v.map(|v| match v {
            Value::String(s) => s.clone(),
            other => format!("\u{fffd}{other}"),
        })
    }
    crate::services::agent_impl::release_from_claims(
        text(claims.get("software_id")).as_deref(),
        text(claims.get("software_version")).as_deref(),
        text(claims.get("software_build")).as_deref(),
    )
}

/// Get the IdP's JWKS, honoring the TTL cache. `force` bypasses the cache (used
/// once on a kid miss to pick up key rotation). A fetch error is never cached;
/// it is logged with its cause (an issuer's certificate that no trusted CA
/// signed reads "invalid peer certificate: UnknownIssuer") and returned for the
/// verification report.
async fn get_jwks(idp_server_id: &str, jwks_uri: &str, force: bool) -> Result<JwkSet, String> {
    if !force && let Some(entry) = jwks_cache().get(idp_server_id) {
        let (fetched_at, set) = entry.value();
        if fetched_at.elapsed() < JWKS_TTL {
            return Ok(set.clone());
        }
    }
    // `jwks_uri` is tenant-configured; an IP literal the outbound
    // policy denies is never fetched (the resolver never sees it).
    if let Err(denied) = crate::services::outbound_policy::check_url(jwks_uri) {
        tracing::warn!(idp_server_id, host = %denied.host, reason = denied.reason, "JWKS URI refused by outbound policy");
        return Err(format!(
            "{} is refused by the outbound destination policy",
            denied.host
        ));
    }
    let fetched = async {
        let client = http()
            .map_err(|e| format!("the key set client cannot be built ({})", fetch_error(&e)))?;
        let resp = client
            .get(jwks_uri)
            .send()
            .await
            .map_err(|e| fetch_error(&e))?;
        if !resp.status().is_success() {
            return Err(format!(
                "{jwks_uri} answered HTTP {}",
                resp.status().as_u16()
            ));
        }
        resp.json::<JwkSet>()
            .await
            .map_err(|e| format!("{jwks_uri} answered no key set ({})", fetch_error(&e)))
    }
    .await;
    match fetched {
        Ok(set) => {
            jwks_cache().insert(idp_server_id.to_string(), (Instant::now(), set.clone()));
            Ok(set)
        }
        Err(why) => {
            tracing::warn!(idp_server_id, jwks_uri, error = %why, "identity provider's key set not fetched");
            Err(why)
        }
    }
}

/// A failed fetch, with every cause in its chain: reqwest's own message
/// names the request, its sources say why (a TLS verification failure, a
/// refused connection).
fn fetch_error(err: &reqwest::Error) -> String {
    let mut out = err.to_string();
    let mut cause = std::error::Error::source(err);
    while let Some(e) = cause {
        out.push_str(": ");
        out.push_str(&e.to_string());
        cause = e.source();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A JWKS client that cannot be built is the answer, and the slot stays
    /// empty: no default client (no destination checks, no timeout) stands
    /// in for it.
    #[test]
    fn a_client_that_cannot_be_built_is_refused_not_replaced() {
        static SLOT: OnceLock<reqwest::Client> = OnceLock::new();
        let unbuildable = || {
            crate::services::outbound_policy::client_builder()
                .max_tls_version(reqwest::tls::Version::TLS_1_1)
                .build()
        };
        assert!(install(&SLOT, unbuildable).is_err());
        assert!(SLOT.get().is_none(), "nothing stands in for it");
        assert!(
            install(&SLOT, || crate::services::outbound_policy::client_builder()
                .build())
            .is_ok()
        );
        assert!(
            init_jwks_client().is_ok(),
            "the gateway's own client builds"
        );
    }

    /// A key set that cannot be fetched says why, cause included, and is
    /// not cached.
    #[tokio::test]
    async fn a_failed_key_set_fetch_names_its_cause() {
        let loopback =
            crate::services::outbound_policy::OutboundPolicy::with_allowed(&["127.0.0.0/8"])
                .unwrap();
        let client = crate::services::outbound_policy::client_builder_with(loopback)
            .build()
            .unwrap();
        // Port 1 on loopback: nothing listens.
        let err = client
            .get("http://127.0.0.1:1/keys")
            .send()
            .await
            .unwrap_err();
        let why = fetch_error(&err).to_lowercase();
        assert!(why.contains("127.0.0.1:1"), "{why}");
        assert!(why.contains("refused"), "the cause is kept: {why}");
        assert!(why.matches(": ").count() >= 1, "{why}");
    }

    #[tokio::test]
    async fn verify_subject_token_fails_closed_on_garbage() {
        let db = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://nobody@127.0.0.1:1/none")
            .expect("a lazy pool");
        for purpose in [Purpose::Governed, Purpose::Exchange] {
            assert!(matches!(
                verify_subject_token(&db, &TrustBundles::new(), "default", "a.b.c", purpose).await,
                SubjectVerdict::NotVerifiable
            ));
        }
    }

    #[test]
    fn peek_issuer_reads_unverified_iss() {
        // header.payload.sig — payload is base64url(JSON) with an iss claim.
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"iss":"https://idp.example/","sub":"spiffe://acme/agent/1"}"#);
        let token = format!("aaaa.{}.bbbb", payload);
        assert_eq!(peek_issuer(&token).as_deref(), Some("https://idp.example/"));
    }

    #[test]
    fn peek_issuer_none_for_garbage() {
        assert!(peek_issuer("not-a-jwt").is_none());
        assert!(peek_issuer("a.b").is_none());
    }

    #[test]
    fn kinds_parse_and_say_where_they_authenticate() {
        for kind in WorkloadKind::ALL {
            assert_eq!(WorkloadKind::parse(kind.as_str()), Some(kind));
        }
        assert_eq!(WorkloadKind::parse("oidc"), None);
        assert_eq!(WorkloadKind::parse(""), None);
        let exchange_only: Vec<_> = WorkloadKind::ALL
            .into_iter()
            .filter(|k| k.exchange_only())
            .collect();
        assert_eq!(exchange_only, [WorkloadKind::Entra, WorkloadKind::AwsIam]);
        assert_eq!(
            WorkloadKind::Entra.lifetime_ceiling_s(Purpose::Exchange),
            86_400
        );
        assert_eq!(
            WorkloadKind::Entra.lifetime_ceiling_s(Purpose::Governed),
            3600
        );
        assert_eq!(
            WorkloadKind::Spiffe.lifetime_ceiling_s(Purpose::Exchange),
            3600
        );
    }

    /// Pinned claims are equal including their type; absent is a misfit.
    #[test]
    fn pinned_claims_fit_exactly() {
        let claims: Map<String, Value> = serde_json::from_value(serde_json::json!({
            "repository": "acme/loans", "repository_id": 123, "ref_protected": true
        }))
        .unwrap();
        let fits = |pinned: Value| claims_fit(&pinned, &claims);
        assert!(fits(serde_json::json!({"repository": "acme/loans"})).is_ok());
        assert!(fits(serde_json::json!({"repository_id": 123, "ref_protected": true})).is_ok());
        assert!(fits(serde_json::json!({"repository_id": "123"})).is_err());
        assert!(fits(serde_json::json!({"repository": "ACME/loans"})).is_err());
        assert!(fits(serde_json::json!({"environment": "production"})).is_err());
        assert!(fits(serde_json::json!(["repository"])).is_err());
        assert!(fits(serde_json::json!("repository")).is_err());
        assert!(fits(Value::Null).is_ok());
        assert!(fits(serde_json::json!({})).is_ok());
        let detail = fits(serde_json::json!({"environment": "production"})).unwrap_err();
        assert_eq!(
            detail,
            r#"environment: required "production", presented absent"#
        );
    }

    /// A pinned decimal never fits a token's integer, nor the reverse: the
    /// comparison is by JSON value and type, which is why the Control Plane
    /// and the CLI refuse a pinned 1.0 and ask for the integer.
    #[test]
    fn a_pinned_decimal_never_fits_an_integer() {
        let claims: Map<String, Value> = serde_json::from_str(
            r#"{"run_attempt": 1, "ratio": 1.0, "big": 18446744073709551615}"#,
        )
        .unwrap();
        let fits = |pinned: &str| claims_fit(&serde_json::from_str(pinned).unwrap(), &claims);
        assert!(fits(r#"{"run_attempt": 1}"#).is_ok());
        assert!(fits(r#"{"run_attempt": 1.0}"#).is_err());
        assert!(fits(r#"{"run_attempt": 1e0}"#).is_err());
        assert!(fits(r#"{"ratio": 1}"#).is_err());
        // The largest integer the Control Plane takes is read as an integer.
        assert!(fits(r#"{"big": 18446744073709551615}"#).is_ok());
        assert!(fits(r#"{"big": 18446744073709551615.0}"#).is_err());
    }

    #[test]
    fn numeric_dates_are_numbers() {
        let claims: Map<String, Value> = serde_json::from_value(serde_json::json!({
            "exp": 100, "iat": 50.7, "nbf": "10"
        }))
        .unwrap();
        assert_eq!(numeric_date(&claims, "exp"), Some(100));
        assert_eq!(numeric_date(&claims, "iat"), Some(50));
        assert_eq!(numeric_date(&claims, "nbf"), None);
        assert_eq!(numeric_date(&claims, "missing"), None);
    }
}
