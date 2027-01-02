// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # Proof of possession: DPoP proofs, and the services every proof needs
//!
//! A Brutor token can be bound to a key the agent holds (RFC 9449 DPoP) or
//! to its client certificate (RFC 8705). This module validates DPoP proofs
//! and holds [`PopServices`], the state's one handle on what a possession
//! check reads: the trust bundles, the listeners' public URLs, the nonce
//! keys and the replay cache.
//!
//! ## A proof, in this order (the first failure is the reason)
//!
//! 1. exactly one `DPoP` header field;
//! 2. a compact JWS of three canonical base64url parts, at most 8 KiB, with a
//!    JSON object header and payload (no duplicate member);
//! 3. header `typ` exactly `dpop+jwt`;
//! 4. `alg` `ES256` or `EdDSA`;
//! 5. `jwk` a public key of the algorithm's type (a P-256 point, an Ed25519
//!    key) with no private member, and no `jku`, `x5u`, `x5c` or `crit`;
//! 6. the signature verifies with that key;
//! 7. `jti` (8 to 256 characters), `htm`, `htu`, `iat` (an integer);
//! 8. `htm` the request's method;
//! 9. `htu` the listener's public URL and the request's path, both normalised
//!    ([`normalise_htu`]); never the `Host` header or a forwarded header;
//! 10. `|now − iat| ≤ 60 s`; then (10a) the server nonce
//!     (`services::dpop_nonce`): refused with `use_dpop_nonce` and a fresh
//!     nonce, not `invalid_dpop_proof`;
//! 11. on a resource request, `ath` the hash of the access token;
//! 12. the key's RFC 7638 thumbprint the token's `cnf.jkt`;
//! 13. the replay cache (`services::dpop_replay`), **last**, so a proof that
//!     fails any other check writes nothing.
//!
//! ## The answers
//!
//! [`pop_answers`] is the application's layer for what a possession refusal
//! adds to the answer of whichever surface refused: `DPoP-Nonce` on every
//! answer to a request that carried a `DPoP` header or the `DPoP` scheme
//! (none to any other request), the RFC 9449 `WWW-Authenticate: DPoP`
//! challenge of a 401, `Retry-After` on the possession 503s, and the
//! `credential_binding` member of a `CREDENTIAL_BINDING_REQUIRED` refusal.
//! Authentication states the outcome ([`note_refusal`]); the layer writes it.
//!
//! Nothing here logs a proof, a token, a nonce in full or a key: logs name
//! the `jkt`, the epoch and the reason.

use std::sync::{Arc, Mutex};

use axum::extract::Request;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::Response;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::mtls::Listener;
use crate::mtls::bundles::TrustBundles;
use crate::services::dpop_nonce::{
    self, KeyringNonceKeys, NonceAudience, NonceCheckError, NonceKeys, NonceRefusal,
};
use crate::services::dpop_replay::{NoReplayCache, RedisReplayCache, ReplayCache};

/// The request header a proof travels in.
pub const DPOP_HEADER: &str = "dpop";

/// The response header a fresh nonce travels in (RFC 9449 §8.1).
pub const DPOP_NONCE_HEADER: &str = "dpop-nonce";

/// The authorization scheme of a DPoP-bound token.
pub const DPOP_SCHEME: &str = "DPoP";

/// The algorithms a proof may use, as the challenge states them.
pub const DPOP_ALGS: &str = "ES256 EdDSA";

/// The largest proof, in bytes (inclusive).
pub const MAX_PROOF_BYTES: usize = 8192;

/// How far a proof's `iat` may be from now, either way (inclusive).
pub const IAT_WINDOW_SECS: i64 = 60;

/// How long a proof's replay key lives: the window both ways and 10 s.
pub const REPLAY_TTL_SECS: u64 = 130;

/// The shortest and longest `jti`, in characters.
pub const JTI_CHARS: (usize, usize) = (8, 256);

/// The replay key's prefix (the only place it is named).
const REPLAY_PREFIX: &str = "brutor:dpop:jti:";

/// The private JWK members a proof's key must not carry, whatever its type.
const PRIVATE_MEMBERS: &[&str] = &["d", "p", "q", "dp", "dq", "qi", "k"];

/// The header members a proof must not carry (a key from elsewhere, or an
/// extension the gateway would have to understand).
const FORBIDDEN_HEADER_MEMBERS: &[&str] = &["jku", "x5u", "x5c", "crit"];

// ---------------------------------------------------------------------------
// The services
// ---------------------------------------------------------------------------

/// What a proof-of-possession check reads, shared by every request
/// (`AppState::pop`, handed to each `routes::request::Caller`).
pub struct PopServices {
    bundles: Arc<TrustBundles>,
    /// What every certificate path verifies against: the bundles, or a
    /// test's own trust.
    trust: Arc<dyn crate::mtls::CertificateTrust>,
    /// The peers a forwarded certificate may come from
    /// (`BRUTOR_TRUSTED_PROXIES`), with the proxy listener's pinned hop.
    trusted_proxies: crate::services::trusted_proxies::TrustedProxies,
    /// The bounds a forwarded chain is held to, as a presented one.
    limits: crate::mtls::HandshakeLimits,
    public_url: String,
    mtls_public_url: Option<String>,
    nonce_keys: Arc<dyn NonceKeys>,
    replay: Arc<dyn ReplayCache>,
    proxy_listener: bool,
    forwarded: Arc<crate::services::forwarded_self_test::ForwardedSelfTest>,
    /// The keyring a carried possession is checked with; `None`: every
    /// carried possession is refused (fail closed).
    carried_keys: Option<crate::services::encryption::EncryptionService>,
}

impl std::fmt::Debug for PopServices {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PopServices")
            .field("public_url", &self.public_url)
            .field("mtls_public_url", &self.mtls_public_url)
            .finish_non_exhaustive()
    }
}

/// A nonce source that has no key: every proof is refused 503.
struct NoNonceKeys;

impl NonceKeys for NoNonceKeys {
    fn issuing(
        &self,
        _: &str,
        _: NonceAudience,
        _: i64,
    ) -> Result<dpop_nonce::NonceKey, dpop_nonce::NonceKeyError> {
        Err(dpop_nonce::NonceKeyError(
            "no nonce key source is configured".into(),
        ))
    }
    fn verifying(
        &self,
        _: &str,
        _: NonceAudience,
        _: i64,
    ) -> Result<Vec<dpop_nonce::NonceKey>, dpop_nonce::NonceKeyError> {
        Err(dpop_nonce::NonceKeyError(
            "no nonce key source is configured".into(),
        ))
    }
}

impl PopServices {
    /// The services of a gateway reachable at `public_url` with nothing
    /// else: no trust bundle loaded, no nonce key, no replay cache. Every
    /// proof and every certificate is refused (fail closed).
    pub fn new(public_url: &str) -> Self {
        let bundles = Arc::new(TrustBundles::new());
        Self {
            trust: bundles.clone(),
            bundles,
            trusted_proxies: Default::default(),
            limits: crate::mtls::HandshakeLimits::DEFAULT,
            public_url: public_url.to_string(),
            mtls_public_url: None,
            nonce_keys: Arc::new(NoNonceKeys),
            replay: Arc::new(NoReplayCache),
            proxy_listener: false,
            forwarded: crate::services::forwarded_self_test::ForwardedSelfTest::new(
                crate::config::tls::ForwardedClientCert::Off,
                None,
            ),
            carried_keys: None,
        }
    }

    /// With the keyring a carried possession is checked with.
    pub fn with_carried_possession_keys(
        mut self,
        encryption: crate::services::encryption::EncryptionService,
    ) -> Self {
        self.carried_keys = Some(encryption);
        self
    }

    /// With the proxy listener configured or not.
    pub fn with_proxy_listener(mut self, configured: bool) -> Self {
        self.proxy_listener = configured;
        self
    }

    /// With the forwarded-certificate self-test of this replica.
    pub fn with_forwarded_self_test(
        mut self,
        test: Arc<crate::services::forwarded_self_test::ForwardedSelfTest>,
    ) -> Self {
        self.forwarded = test;
        self
    }

    /// Whether the proxy listener is configured.
    pub fn proxy_listener(&self) -> bool {
        self.proxy_listener
    }

    /// The forwarded-certificate self-test of this replica.
    pub fn forwarded_self_test(
        &self,
    ) -> &Arc<crate::services::forwarded_self_test::ForwardedSelfTest> {
        &self.forwarded
    }

    /// The services of a running gateway configured by `config`: nonce keys
    /// from the keyring of `encryption`, the replay cache on `redis` under
    /// the eviction readiness rule `policy`, the listeners, the forwarded
    /// mode and its self-test, the trusted proxies and the chain bounds.
    pub fn for_state(
        config: &crate::config::AppConfig,
        encryption: &crate::services::encryption::EncryptionService,
        redis: Option<crate::services::cache::usage_state::store::StoreConn>,
        policy: Arc<crate::services::redis_policy::RedisPolicy>,
    ) -> Self {
        let tls = &config.tls;
        Self::new(&config.public_url)
            .with_nonce_keys(Arc::new(KeyringNonceKeys::new(encryption.clone())))
            .with_carried_possession_keys(encryption.clone())
            .with_replay_cache(Arc::new(RedisReplayCache::new(redis, policy)))
            .with_mtls_public_url(tls.mtls.as_ref().map(|m| m.public_url.clone()))
            .with_proxy_listener(tls.proxy.is_some())
            .with_forwarded_self_test(
                crate::services::forwarded_self_test::ForwardedSelfTest::new(
                    tls.forwarded_client_cert,
                    Some(
                        tls.forwarded_self_test
                            .url
                            .as_deref()
                            .unwrap_or(&config.public_url),
                    ),
                ),
            )
            .with_forwarding(config.trusted_proxies.clone(), tls.limits)
    }

    /// With the peers a forwarded certificate may come from and the bounds
    /// a forwarded chain is held to.
    pub fn with_forwarding(
        mut self,
        trusted_proxies: crate::services::trusted_proxies::TrustedProxies,
        limits: crate::mtls::HandshakeLimits,
    ) -> Self {
        self.trusted_proxies = trusted_proxies;
        self.limits = limits;
        self
    }

    /// With another trust than the bundles (a test's).
    pub fn with_trust(mut self, trust: Arc<dyn crate::mtls::CertificateTrust>) -> Self {
        self.trust = trust;
        self
    }

    /// What every certificate path verifies against.
    pub fn trust(&self) -> &dyn crate::mtls::CertificateTrust {
        self.trust.as_ref()
    }

    /// The trusted proxies (`BRUTOR_TRUSTED_PROXIES`).
    pub fn trusted_proxies(&self) -> &crate::services::trusted_proxies::TrustedProxies {
        &self.trusted_proxies
    }

    /// The bounds a forwarded chain is held to.
    pub fn limits(&self) -> &crate::mtls::HandshakeLimits {
        &self.limits
    }

    /// With the mTLS listener's public URL (`BRUTOR_GATEWAY_MTLS_PUBLIC_URL`).
    pub fn with_mtls_public_url(mut self, url: Option<String>) -> Self {
        self.mtls_public_url = url;
        self
    }

    /// With another nonce key source.
    pub fn with_nonce_keys(mut self, keys: Arc<dyn NonceKeys>) -> Self {
        self.nonce_keys = keys;
        self
    }

    /// With another replay cache.
    pub fn with_replay_cache(mut self, replay: Arc<dyn ReplayCache>) -> Self {
        self.replay = replay;
        self
    }

    /// With other trust bundles.
    pub fn with_bundles(mut self, bundles: Arc<TrustBundles>) -> Self {
        self.trust = bundles.clone();
        self.bundles = bundles;
        self
    }

    /// The trust bundles of every `spiffe` identity provider.
    pub fn bundles(&self) -> &Arc<TrustBundles> {
        &self.bundles
    }

    /// The gateway's public URL (`BRUTOR_GATEWAY_PUBLIC_URL`).
    pub fn public_url(&self) -> &str {
        &self.public_url
    }

    /// The mTLS listener's public URL, when it is configured.
    pub fn mtls_public_url(&self) -> Option<&str> {
        self.mtls_public_url.as_deref()
    }

    /// The nonce keys.
    pub fn nonce_keys(&self) -> &Arc<dyn NonceKeys> {
        &self.nonce_keys
    }

    /// The replay cache.
    pub fn replay_cache(&self) -> &Arc<dyn ReplayCache> {
        &self.replay
    }

    /// The `htu` base of a request on `listener`: the public URL agents use
    /// to reach it. The plain and the proxy listener: the gateway's public
    /// URL (agents address the proxy's public URL); the mTLS listener: its
    /// own. `None`: no base is known (every proof there is refused). At a
    /// tenant's own address, the address the request was sent to
    /// (`services::address`).
    pub fn htu_base(&self, listener: Listener) -> Option<std::borrow::Cow<'_, str>> {
        if let Some(received) = crate::services::address::received() {
            return Some(received.into());
        }
        match listener {
            Listener::Plain | Listener::Proxy => Some(self.public_url.as_str().into()),
            Listener::Mtls => self.mtls_public_url.as_deref().map(Into::into),
        }
    }

    /// The current nonce of `(tenant_id, audience)`.
    pub fn current_nonce(
        &self,
        tenant_id: &str,
        audience: NonceAudience,
    ) -> Result<String, dpop_nonce::NonceKeyError> {
        dpop_nonce::issue(
            self.nonce_keys.as_ref(),
            tenant_id,
            audience,
            brutor_time::UtcDateTime::now().unix_seconds(),
        )
    }
}

// ---------------------------------------------------------------------------
// Proof refusals
// ---------------------------------------------------------------------------

/// Why a proof is refused: answered `invalid_dpop_proof` (401 on governed
/// routes, 400 at the exchange) with the reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProofRefusal {
    Missing,
    Multiple,
    Malformed,
    Typ,
    Alg,
    Jwk,
    Signature,
    Htm,
    /// The expected URL is named (it is public).
    Htu {
        expected: String,
    },
    Iat,
    Ath,
    KeyMismatch,
    Replayed,
    /// A member server behind a virtual MCP server refused the virtual
    /// route's record of the proof it verified
    /// (`services::carried_possession`), for the check named.
    Carried(crate::services::carried_possession::Refusal),
}

impl ProofRefusal {
    /// The machine-readable reason.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Missing => "dpop_proof_missing",
            Self::Multiple => "dpop_proof_multiple",
            Self::Malformed => "dpop_proof_malformed",
            Self::Typ => "dpop_typ",
            Self::Alg => "dpop_alg",
            Self::Jwk => "dpop_jwk",
            Self::Signature => "dpop_signature",
            Self::Htm => "dpop_htm",
            Self::Htu { .. } => "dpop_htu",
            Self::Iat => "dpop_iat",
            Self::Ath => "dpop_ath",
            Self::KeyMismatch => "dpop_key_mismatch",
            Self::Replayed => "dpop_replayed",
            Self::Carried(_) => "dpop_carried_possession",
        }
    }

    /// The sentence after the reason.
    pub fn sentence(&self) -> String {
        match self {
            Self::Missing => "the request uses the DPoP scheme and carries no DPoP proof".into(),
            Self::Multiple => "the request carries more than one DPoP header field".into(),
            Self::Malformed => format!(
                "the DPoP proof is not a compact JWS of at most {MAX_PROOF_BYTES} bytes with a \
                 JSON header and payload, a jti of {} to {} characters, htm, htu and an \
                 integer iat",
                JTI_CHARS.0, JTI_CHARS.1
            ),
            Self::Typ => "the proof's typ must be dpop+jwt".into(),
            Self::Alg => format!("the proof's alg must be one of {DPOP_ALGS}"),
            Self::Jwk => "the proof's jwk must be a public key of its alg (a P-256 point for \
                          ES256, an Ed25519 key for EdDSA) with no private member, and the \
                          header may not carry jku, x5u, x5c or crit"
                .into(),
            Self::Signature => "the proof's signature does not verify with its jwk".into(),
            Self::Htm => "the proof's htm must be the request's method".into(),
            Self::Htu { expected } => format!("the proof's htu must be {expected}"),
            Self::Iat => format!(
                "the proof's iat must be within {IAT_WINDOW_SECS} seconds of the gateway's clock"
            ),
            Self::Ath => "the proof's ath must be the base64url SHA-256 of the access token".into(),
            Self::KeyMismatch => "the proof is signed by another key than the one the token \
                                  is bound to"
                .into(),
            Self::Replayed => "this proof was already used".into(),
            Self::Carried(why) => why.check().into(),
        }
    }
}

/// Why a proof check did not accept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProofFailure {
    /// `invalid_dpop_proof`.
    Refused(ProofRefusal),
    /// `use_dpop_nonce`.
    Nonce(NonceRefusal),
    /// The replay cache cannot answer: 503.
    ReplayCacheUnavailable,
    /// No nonce key: 503.
    NonceKeyUnavailable,
}

/// Why a carried possession is not accepted
/// ([`PopServices::verify_carried_possession`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CarriedFailure {
    /// As a proof's.
    Proof(ProofFailure),
    /// The members of the virtual server the record names cannot be read:
    /// 503.
    MembershipUnavailable,
}

/// Why the last two checks of a carried possession refuse
/// ([`PopServices::spend_carried`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Spent {
    /// Not a member of the virtual server, or already used.
    Refused(crate::services::carried_possession::Refusal),
    /// The members of the virtual server cannot be read: 503.
    MembershipUnavailable,
    /// The replay cache cannot answer: 503.
    ReplayCacheUnavailable,
}

/// Why a carried possession of method `mtls` is not accepted
/// ([`PopServices::check_carried_certificate`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CarriedCertificateFailure {
    /// The record (`certificate_carried_possession`).
    Refused(crate::services::carried_possession::Refusal),
    /// The certificate it names, judged again.
    Certificate(crate::mtls::CertRefusal),
}

/// The request a carried possession of method `mtls` is presented on
/// ([`PopServices::check_carried_certificate`]).
#[derive(Debug, Clone, Copy)]
pub struct CarriedCertificateRequest<'a> {
    pub path: &'a str,
    /// The request's HTTP method.
    pub method: &'a str,
    pub tenant_id: &'a str,
    /// The credential of its `Authorization` header, if any.
    pub access_token: Option<&'a str>,
    /// Whether it presents a client certificate of its own (handshake or
    /// forwarded).
    pub presents_certificate: bool,
}

/// The request a carried possession is presented on
/// ([`PopServices::verify_carried_possession`]).
#[derive(Debug, Clone, Copy)]
pub struct CarriedRequest<'a> {
    pub path: &'a str,
    /// The request's HTTP method.
    pub method: &'a str,
    pub tenant_id: &'a str,
    /// The bound token presented with it.
    pub bound: BoundToken<'a>,
    /// That token's agent.
    pub agent_id: &'a str,
}

/// A proof that passed every check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedProof {
    /// The RFC 7638 thumbprint of the proof's key.
    pub jkt: String,
    pub jti: String,
    /// The replay key the proof was recorded under.
    pub replay_key: String,
    /// The nonce's epoch.
    pub nonce_epoch: u32,
}

/// What a proof is checked against.
#[derive(Debug, Clone)]
pub struct ProofRequest<'a> {
    pub tenant_id: &'a str,
    /// The request's method.
    pub method: &'a str,
    /// The request's path as received (before any router nesting), without
    /// its query.
    pub path: &'a str,
    /// The `htu` base of the listener the request arrived on.
    pub htu_base: Option<&'a str>,
    /// `token` at the exchange, `resource` on a governed route.
    pub audience: NonceAudience,
    /// On a resource request: the access token (`ath`) and the key it is
    /// bound to (`cnf.jkt`). `None` at the exchange.
    pub bound: Option<BoundToken<'a>>,
}

/// The token a resource request's proof must be bound to.
#[derive(Debug, Clone, Copy)]
pub struct BoundToken<'a> {
    pub access_token: &'a str,
    pub cnf_jkt: &'a str,
}

/// The proof fields of a request: every `DPoP` header field (the name is
/// case-insensitive).
pub fn proof_fields(headers: &HeaderMap) -> Vec<&HeaderValue> {
    headers.get_all(DPOP_HEADER).iter().collect()
}

/// Whether a request carries a `DPoP` header field.
pub fn carries_proof(headers: &HeaderMap) -> bool {
    headers.contains_key(DPOP_HEADER)
}

/// The credential of an `Authorization` header and its scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Presented<'a> {
    /// `Bearer <token>`.
    Bearer(&'a str),
    /// `DPoP <token>` (the scheme is case-insensitive).
    Dpop(&'a str),
}

/// The token of a `DPoP` authorization scheme, if the request uses it.
pub fn dpop_scheme_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case(DPOP_SCHEME)
        .then(|| token.trim())
        .filter(|t| !t.is_empty())
}

/// Whether a request uses the `DPoP` authorization scheme.
pub fn uses_dpop_scheme(headers: &HeaderMap) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
        .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case(DPOP_SCHEME))
}

/// The replay key of a proof: `brutor:dpop:jti:<tenant>:<hex SHA-256 of "<jkt>.<jti>">`.
pub fn replay_key(tenant_id: &str, jkt: &str, jti: &str) -> String {
    let digest = Sha256::digest(format!("{jkt}.{jti}").as_bytes());
    format!("{REPLAY_PREFIX}{tenant_id}:{}", hex::encode(digest))
}

/// `base64url(SHA-256(ASCII of the access token))`, the `ath` of a proof.
pub fn access_token_hash(access_token: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(access_token.as_bytes()))
}

/// The RFC 7638 thumbprint (SHA-256, base64url) of a public JWK of a type a
/// proof may use. `None` for a key without the required members.
pub fn jwk_thumbprint(jwk: &Map<String, Value>) -> Option<String> {
    let text = |name: &str| jwk.get(name).and_then(Value::as_str);
    let quoted = |s: &str| serde_json::to_string(s).ok();
    let canonical = match text("kty")? {
        "EC" => format!(
            r#"{{"crv":{},"kty":"EC","x":{},"y":{}}}"#,
            quoted(text("crv")?)?,
            quoted(text("x")?)?,
            quoted(text("y")?)?
        ),
        "OKP" => format!(
            r#"{{"crv":{},"kty":"OKP","x":{}}}"#,
            quoted(text("crv")?)?,
            quoted(text("x")?)?
        ),
        _ => return None,
    };
    Some(URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes())))
}

// ---------------------------------------------------------------------------
// Strict JSON (no duplicate member at any depth)
// ---------------------------------------------------------------------------

struct Strict(Value);

impl<'de> serde::Deserialize<'de> for Strict {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(StrictVisitor).map(Strict)
    }
}

struct StrictVisitor;

impl<'de> serde::de::Visitor<'de> for StrictVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JSON without duplicate member names")
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::from(v))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::from(v))
    }
    fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
        Ok(serde_json::Number::from_f64(v).map_or(Value::Null, Value::Number))
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }
    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        while let Some(Strict(v)) = seq.next_element()? {
            out.push(v);
        }
        Ok(Value::Array(out))
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut out = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if out.contains_key(&key) {
                return Err(serde::de::Error::custom("a duplicate member name"));
            }
            let Strict(value) = map.next_value()?;
            out.insert(key, value);
        }
        Ok(Value::Object(out))
    }
}

/// A JSON object from `bytes`, refusing duplicate member names at any depth.
fn strict_object(bytes: &[u8]) -> Option<Map<String, Value>> {
    match serde_json::from_slice::<Strict>(bytes).ok()?.0 {
        Value::Object(map) => Some(map),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// htu (RFC 3986 §6.2.2–6.2.3)
// ---------------------------------------------------------------------------

/// Why a URL is not a proof's `htu`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HtuError {
    Query,
    Fragment,
    Userinfo,
    Scheme,
    Unparseable,
}

impl HtuError {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Query => "query",
            Self::Fragment => "fragment",
            Self::Userinfo => "userinfo",
            Self::Scheme => "scheme",
            Self::Unparseable => "unparseable",
        }
    }
}

fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

fn is_sub_delim(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'='
    )
}

/// Percent-escapes of unreserved characters decoded, the others' hex
/// upper-cased; `allowed` says which other characters may stand as they are.
fn normalise_escapes(part: &str, allowed: impl Fn(u8) -> bool) -> Result<String, HtuError> {
    let bytes = part.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            let hex = bytes.get(i + 1..i + 3).ok_or(HtuError::Unparseable)?;
            let text = std::str::from_utf8(hex).map_err(|_| HtuError::Unparseable)?;
            if !text.bytes().all(|h| h.is_ascii_hexdigit()) {
                return Err(HtuError::Unparseable);
            }
            let value = u8::from_str_radix(text, 16).map_err(|_| HtuError::Unparseable)?;
            if is_unreserved(value) {
                out.push(value as char);
            } else {
                out.push('%');
                out.push_str(&text.to_ascii_uppercase());
            }
            i += 3;
        } else if allowed(b) {
            out.push(b as char);
            i += 1;
        } else {
            return Err(HtuError::Unparseable);
        }
    }
    Ok(out)
}

/// A URL normalised for the `htu` comparison (RFC 3986 §6.2.2–6.2.3): scheme
/// and host lower-cased, the default port (80, 443) removed and a port
/// compared as an integer, percent-escapes of unreserved characters decoded
/// and the others' hex upper-cased, an empty path `/`. No dot-segment
/// removal, no case folding of the path. A query (even an empty `?`), a
/// fragment, userinfo, a scheme other than `http`/`https` or anything that
/// is not such a URL is an error. Never panics; linear in the input.
pub fn normalise_htu(input: &str) -> Result<String, HtuError> {
    let (scheme, rest) = input.split_once("://").ok_or(HtuError::Unparseable)?;
    if scheme.is_empty()
        || !scheme.as_bytes()[0].is_ascii_alphabetic()
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return Err(HtuError::Unparseable);
    }
    let scheme = scheme.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "https" => 443,
        "http" => 80,
        _ => return Err(HtuError::Scheme),
    };
    // A query or fragment, whichever comes first, is refused.
    if let Some(at) = rest.find(['?', '#']) {
        return Err(if rest.as_bytes()[at] == b'?' {
            HtuError::Query
        } else {
            HtuError::Fragment
        });
    }
    let (authority, path) = match rest.find('/') {
        Some(at) => (&rest[..at], &rest[at..]),
        None => (rest, ""),
    };
    if authority.contains('@') {
        return Err(HtuError::Userinfo);
    }
    let (host, port) = if let Some(literal) = authority.strip_prefix('[') {
        let (inside, after) = literal.split_once(']').ok_or(HtuError::Unparseable)?;
        if inside.is_empty()
            || !inside
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || matches!(b, b':' | b'.'))
        {
            return Err(HtuError::Unparseable);
        }
        let port = match after {
            "" => None,
            p => Some(p.strip_prefix(':').ok_or(HtuError::Unparseable)?),
        };
        (format!("[{}]", inside.to_ascii_lowercase()), port)
    } else {
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        let host = normalise_escapes(host, |b| is_unreserved(b) || is_sub_delim(b))?;
        (host.to_ascii_lowercase(), port)
    };
    if host.is_empty() {
        return Err(HtuError::Unparseable);
    }
    let port = match port {
        None | Some("") => None,
        Some(digits) => {
            if digits.len() > 10 || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return Err(HtuError::Unparseable);
            }
            let n: u32 = digits.parse().map_err(|_| HtuError::Unparseable)?;
            if n > 65535 {
                return Err(HtuError::Unparseable);
            }
            (n != default_port).then_some(n)
        }
    };
    let path = if path.is_empty() {
        "/".to_string()
    } else {
        normalise_escapes(path, |b| {
            is_unreserved(b) || is_sub_delim(b) || matches!(b, b':' | b'@' | b'/')
        })?
    };
    Ok(match port {
        Some(p) => format!("{scheme}://{host}:{p}{path}"),
        None => format!("{scheme}://{host}{path}"),
    })
}

/// The URL a proof's `htu` must name on a request to `path` at `base`: the
/// base without its trailing `/`, then the path as received.
pub fn expected_htu(base: &str, path: &str) -> String {
    format!("{}{}", base.trim_end_matches('/'), path)
}

// ---------------------------------------------------------------------------
// The check
// ---------------------------------------------------------------------------

/// A proof that passed rules 1–12, before the replay write.
#[derive(Debug, Clone)]
struct CheckedProof {
    jkt: String,
    jti: String,
    nonce_epoch: u32,
}

/// The public key of a proof's `jwk`, for `alg`. `None`: `dpop_jwk`.
enum ProofKey {
    Es256(aws_lc_rs::signature::ParsedPublicKey),
    Ed25519(ed25519_dalek::VerifyingKey),
}

fn coordinate(jwk: &Map<String, Value>, name: &str) -> Option<[u8; 32]> {
    let text = jwk.get(name)?.as_str()?;
    URL_SAFE_NO_PAD.decode(text).ok()?.try_into().ok()
}

fn proof_key(alg: &str, jwk: &Map<String, Value>) -> Option<ProofKey> {
    if PRIVATE_MEMBERS.iter().any(|m| jwk.contains_key(*m)) {
        return None;
    }
    let text = |name: &str| jwk.get(name).and_then(Value::as_str);
    match alg {
        "ES256" => {
            if text("kty")? != "EC" || text("crv")? != "P-256" {
                return None;
            }
            let (x, y) = (coordinate(jwk, "x")?, coordinate(jwk, "y")?);
            let mut point = Vec::with_capacity(65);
            point.push(0x04);
            point.extend_from_slice(&x);
            point.extend_from_slice(&y);
            aws_lc_rs::signature::ParsedPublicKey::new(
                &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED,
                point,
            )
            .ok()
            .map(ProofKey::Es256)
        }
        "EdDSA" => {
            if text("kty")? != "OKP" || text("crv")? != "Ed25519" || jwk.contains_key("y") {
                return None;
            }
            let x = coordinate(jwk, "x")?;
            ed25519_dalek::VerifyingKey::from_bytes(&x)
                .ok()
                .map(ProofKey::Ed25519)
        }
        _ => None,
    }
}

fn verifies(key: &ProofKey, message: &[u8], signature: &[u8]) -> bool {
    match key {
        ProofKey::Es256(key) => signature.len() == 64 && key.verify_sig(message, signature).is_ok(),
        ProofKey::Ed25519(key) => {
            let Ok(bytes) = <[u8; 64]>::try_from(signature) else {
                return false;
            };
            key.verify_strict(message, &ed25519_dalek::Signature::from_bytes(&bytes))
                .is_ok()
        }
    }
}

/// Rules 1–12 on the request's proof fields, at `now` (epoch seconds).
fn check_proof(
    fields: &[&HeaderValue],
    request: &ProofRequest<'_>,
    nonce_keys: &dyn NonceKeys,
    now: i64,
) -> Result<CheckedProof, ProofFailure> {
    let refused = |why: ProofRefusal| Err(ProofFailure::Refused(why));
    // 1
    let proof = match fields {
        [] => return refused(ProofRefusal::Missing),
        [one] => *one,
        _ => return refused(ProofRefusal::Multiple),
    };
    // 2
    let proof = proof.as_bytes();
    if proof.len() > MAX_PROOF_BYTES {
        return refused(ProofRefusal::Malformed);
    }
    let Ok(proof) = std::str::from_utf8(proof) else {
        return refused(ProofRefusal::Malformed);
    };
    let parts: Vec<&str> = proof.split('.').collect();
    let [header_b64, payload_b64, signature_b64] = parts.as_slice() else {
        return refused(ProofRefusal::Malformed);
    };
    let decode = |part: &str| URL_SAFE_NO_PAD.decode(part).ok();
    let (Some(header_bytes), Some(payload_bytes), Some(signature)) = (
        decode(header_b64),
        decode(payload_b64),
        decode(signature_b64),
    ) else {
        return refused(ProofRefusal::Malformed);
    };
    let (Some(header), Some(payload)) =
        (strict_object(&header_bytes), strict_object(&payload_bytes))
    else {
        return refused(ProofRefusal::Malformed);
    };
    // 3
    if header.get("typ").and_then(Value::as_str) != Some("dpop+jwt") {
        return refused(ProofRefusal::Typ);
    }
    // 4
    let alg = match header.get("alg").and_then(Value::as_str) {
        Some(alg @ ("ES256" | "EdDSA")) => alg,
        _ => return refused(ProofRefusal::Alg),
    };
    // 5
    if FORBIDDEN_HEADER_MEMBERS
        .iter()
        .any(|m| header.contains_key(*m))
    {
        return refused(ProofRefusal::Jwk);
    }
    let Some(jwk) = header.get("jwk").and_then(Value::as_object) else {
        return refused(ProofRefusal::Jwk);
    };
    let Some(key) = proof_key(alg, jwk) else {
        return refused(ProofRefusal::Jwk);
    };
    let Some(jkt) = jwk_thumbprint(jwk) else {
        return refused(ProofRefusal::Jwk);
    };
    // 6
    let signing_input = &proof[..header_b64.len() + 1 + payload_b64.len()];
    if !verifies(&key, signing_input.as_bytes(), &signature) {
        return refused(ProofRefusal::Signature);
    }
    // 7
    let jti = payload.get("jti").and_then(Value::as_str);
    let htm = payload.get("htm").and_then(Value::as_str);
    let htu = payload.get("htu").and_then(Value::as_str);
    let iat = payload.get("iat").and_then(Value::as_i64);
    let (Some(jti), Some(htm), Some(htu), Some(iat)) = (jti, htm, htu, iat) else {
        return refused(ProofRefusal::Malformed);
    };
    let jti_chars = jti.chars().count();
    if jti_chars < JTI_CHARS.0 || jti_chars > JTI_CHARS.1 {
        return refused(ProofRefusal::Malformed);
    }
    // 8
    if htm != request.method {
        return refused(ProofRefusal::Htm);
    }
    // 9
    let expected = request
        .htu_base
        .map(|base| expected_htu(base, request.path));
    let htu_ok = match &expected {
        Some(expected) => match (normalise_htu(htu), normalise_htu(expected)) {
            (Ok(presented), Ok(wanted)) => presented == wanted,
            _ => false,
        },
        None => false,
    };
    if !htu_ok {
        return refused(ProofRefusal::Htu {
            expected: expected.unwrap_or_else(|| "a URL of a configured listener".into()),
        });
    }
    // 10
    if now.abs_diff(iat) > IAT_WINDOW_SECS as u64 {
        return refused(ProofRefusal::Iat);
    }
    // 10a
    let accepted = match dpop_nonce::check(
        nonce_keys,
        request.tenant_id,
        request.audience,
        payload.get("nonce"),
        now,
    ) {
        Ok(accepted) => accepted,
        Err(NonceCheckError::Refused(why)) => {
            // A use_dpop_nonce answer carries the nonce to use: without a
            // key to issue one, the answer is the 503, never a challenge
            // the client cannot meet.
            if let Err(e) = nonce_keys.issuing(request.tenant_id, request.audience, now) {
                tracing::error!(error = %e, "DPoP proof refused: no nonce key to issue one");
                return Err(ProofFailure::NonceKeyUnavailable);
            }
            dpop_nonce::count_challenge(request.audience);
            tracing::info!(
                tenant_id = %request.tenant_id,
                audience = request.audience.as_str(),
                epoch = dpop_nonce::epoch_of(now),
                reason = why.code(),
                %jkt,
                "DPoP proof answered use_dpop_nonce"
            );
            return Err(ProofFailure::Nonce(why));
        }
        Err(NonceCheckError::KeyUnavailable(e)) => {
            tracing::error!(error = %e, "DPoP proof refused: no nonce key");
            return Err(ProofFailure::NonceKeyUnavailable);
        }
    };
    dpop_nonce::count_accepted(request.audience, &accepted);
    if let Some(bound) = request.bound {
        // 11
        if payload.get("ath").and_then(Value::as_str)
            != Some(access_token_hash(bound.access_token).as_str())
        {
            return refused(ProofRefusal::Ath);
        }
        // 12
        if jkt != bound.cnf_jkt {
            return refused(ProofRefusal::KeyMismatch);
        }
    }
    Ok(CheckedProof {
        jkt,
        jti: jti.to_owned(),
        nonce_epoch: accepted.epoch,
    })
}

/// Every check of a proof, the replay write last (rule 13), at `now`.
pub async fn verify_proof_with(
    fields: &[&HeaderValue],
    request: &ProofRequest<'_>,
    nonce_keys: &dyn NonceKeys,
    replay: &dyn ReplayCache,
    now: i64,
) -> Result<VerifiedProof, ProofFailure> {
    let checked = check_proof(fields, request, nonce_keys, now)?;
    let key = replay_key(request.tenant_id, &checked.jkt, &checked.jti);
    match replay.first_use(&key, REPLAY_TTL_SECS).await {
        Ok(true) => Ok(VerifiedProof {
            jkt: checked.jkt,
            jti: checked.jti,
            replay_key: key,
            nonce_epoch: checked.nonce_epoch,
        }),
        Ok(false) => {
            metrics::counter!("brutor_dpop_replays_total").increment(1);
            tracing::warn!(
                tenant_id = %request.tenant_id,
                jkt = %checked.jkt,
                "DPoP proof refused: already used"
            );
            Err(ProofFailure::Refused(ProofRefusal::Replayed))
        }
        Err(e) => {
            tracing::error!(error = %e, "DPoP proof refused: the replay cache cannot answer");
            Err(ProofFailure::ReplayCacheUnavailable)
        }
    }
}

impl PopServices {
    /// The record of a virtual route's verified proof (`carried_possession`)
    /// that `headers` carry in place of a proof, on `request`: alone (one
    /// record, no proof), on a member server's route, verified for that
    /// route, method, token, key and agent, the member a member of the
    /// enabled virtual server the record names (read from `db`), and, last,
    /// a first use. Its key's thumbprint on success.
    pub async fn verify_carried_possession(
        &self,
        headers: &HeaderMap,
        request: &CarriedRequest<'_>,
        db: &sqlx::PgPool,
    ) -> Result<String, CarriedFailure> {
        use crate::services::carried_possession::{self as carried, Refusal};
        let CarriedRequest {
            path,
            method,
            tenant_id,
            bound,
            agent_id,
        } = *request;
        let refused = |why| {
            Err(CarriedFailure::Proof(ProofFailure::Refused(
                ProofRefusal::Carried(why),
            )))
        };
        let mut values = headers.get_all(carried::HEADER).iter();
        let (Some(value), None) = (values.next(), values.next()) else {
            return refused(Refusal::NotAlone);
        };
        if carries_proof(headers) {
            return refused(Refusal::NotAlone);
        }
        let Some(member) = carried::member_of(path) else {
            return refused(Refusal::Route);
        };
        let Some(encryption) = self.carried_keys.as_ref() else {
            return refused(Refusal::NoKey);
        };
        let keys = match carried::verifying_keys(encryption, tenant_id) {
            Ok(keys) => keys,
            Err(e) => {
                tracing::error!(error = %e, "no key to verify a carried possession; refusing");
                return refused(Refusal::NoKey);
            }
        };
        let Ok(value) = value.to_str() else {
            return refused(Refusal::Signature);
        };
        let expected = carried::Expected {
            tenant_id,
            member_server_id: member,
            method,
            access_token: bound.access_token,
            cnf_jkt: bound.cnf_jkt,
            agent_id,
        };
        let record = match carried::verify(
            &keys,
            value,
            &expected,
            brutor_time::UtcDateTime::now().unix_seconds(),
        ) {
            Ok(record) => record,
            Err(why) => {
                tracing::warn!(
                    tenant_id = %expected.tenant_id,
                    member_server_id = %member,
                    check = why.check(),
                    "carried possession refused"
                );
                return refused(why);
            }
        };
        match self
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
                    tenant_id = %expected.tenant_id,
                    member_server_id = %member,
                    virtual_server_id = %record.virtual_server_id,
                    jkt = %record.jkt,
                    "DPoP possession carried by a virtual server"
                );
                Ok(record.jkt)
            }
            Err(Spent::Refused(why)) => refused(why),
            Err(Spent::MembershipUnavailable) => Err(CarriedFailure::MembershipUnavailable),
            Err(Spent::ReplayCacheUnavailable) => {
                Err(CarriedFailure::Proof(ProofFailure::ReplayCacheUnavailable))
            }
        }
    }

    /// The last two checks of a carried possession of either method, once
    /// its record verified: `member` is a member of the enabled virtual
    /// server `virtual_server_id` of `tenant_id` (read from `db`), and,
    /// last, the record id `rid` is a first use (written to the replay
    /// cache). On success the virtual server is reported with the call.
    pub async fn spend_carried(
        &self,
        db: &sqlx::PgPool,
        tenant_id: &str,
        member: &str,
        virtual_server_id: &str,
        rid: &str,
    ) -> Result<(), Spent> {
        use crate::services::carried_possession::{self as carried, Refusal};
        match carried::is_member(db, tenant_id, virtual_server_id, member).await {
            Ok(true) => {}
            Ok(false) => {
                tracing::warn!(
                    %tenant_id,
                    member_server_id = %member,
                    %virtual_server_id,
                    check = Refusal::NotAMember.check(),
                    "carried possession refused"
                );
                return Err(Spent::Refused(Refusal::NotAMember));
            }
            Err(e) => {
                tracing::error!(
                    error = %e,
                    "carried possession refused: the virtual server's members cannot be read"
                );
                return Err(Spent::MembershipUnavailable);
            }
        }
        let key = carried::replay_key(tenant_id, rid);
        match self.replay.first_use(&key, carried::REPLAY_TTL_SECS).await {
            Ok(true) => {
                // Reported with the call: the member's row names the
                // virtual server the verified record names, so a record of
                // one virtual server's call is never read as another's.
                crate::services::evidence::request::record_virtual_server(virtual_server_id);
                Ok(())
            }
            Ok(false) => {
                metrics::counter!("brutor_dpop_replays_total").increment(1);
                tracing::warn!(
                    %tenant_id,
                    member_server_id = %member,
                    "carried possession refused: already used"
                );
                Err(Spent::Refused(Refusal::Replayed))
            }
            Err(e) => {
                tracing::error!(error = %e, "carried possession refused: the replay cache cannot answer");
                Err(Spent::ReplayCacheUnavailable)
            }
        }
    }

    /// The record of a virtual route's verified client certificate (a
    /// carried possession of method `mtls`) that `headers` carry, on
    /// `request`: alone (one record, no certificate of the request's own,
    /// no DPoP proof), on a member server's route, verified for that route,
    /// method and bearer (or none), and the certificate it names still
    /// standing for the tenant (its validity, the tenant's provider for its
    /// trust domain, that provider's bundle, the deny list). The
    /// certificate's agent, then [`Self::spend_carried`], are the caller's.
    pub fn check_carried_certificate(
        &self,
        headers: &HeaderMap,
        request: &CarriedCertificateRequest<'_>,
    ) -> Result<
        (
            crate::services::carried_possession::CarriedCertificate,
            crate::mtls::svid::SvidIdentity,
        ),
        CarriedCertificateFailure,
    > {
        use crate::services::carried_possession::{self as carried, Refusal};
        let CarriedCertificateRequest {
            path,
            method,
            tenant_id,
            access_token,
            presents_certificate,
        } = *request;
        let refused = |why: Refusal| {
            tracing::warn!(%tenant_id, %path, check = why.check(), "carried certificate refused");
            Err(CarriedCertificateFailure::Refused(why))
        };
        let mut values = headers.get_all(carried::HEADER).iter();
        let (Some(value), None) = (values.next(), values.next()) else {
            return refused(Refusal::NotAlone);
        };
        if presents_certificate || carries_proof(headers) {
            return refused(Refusal::NotAlone);
        }
        let Some(member) = carried::member_of(path) else {
            return refused(Refusal::Route);
        };
        let Some(encryption) = self.carried_keys.as_ref() else {
            return refused(Refusal::NoKey);
        };
        let keys = match carried::verifying_keys(encryption, tenant_id) {
            Ok(keys) => keys,
            Err(e) => {
                tracing::error!(error = %e, "no key to verify a carried certificate; refusing");
                return refused(Refusal::NoKey);
            }
        };
        let Ok(value) = value.to_str() else {
            return refused(Refusal::Signature);
        };
        let now = brutor_time::UtcDateTime::now();
        let record = match carried::verify_certificate(
            &keys,
            value,
            &carried::CertificateExpected {
                tenant_id,
                member_server_id: member,
                method,
                access_token,
            },
            now.unix_seconds(),
        ) {
            Ok(record) => record,
            Err(why) => return refused(why),
        };
        let leaf_sha256 = record.leaf_sha256_hex();
        let identity = crate::mtls::svid::judge_carried(
            self.trust.as_ref(),
            tenant_id,
            &crate::mtls::svid::CarriedIdentity {
                spiffe_id: &record.spiffe_id,
                trust_domain: &record.trust_domain,
                idp_server_id: &record.idp_server_id,
                x5t_s256: &record.x5t_s256,
                leaf_sha256: &leaf_sha256,
                not_before: record.not_before,
                not_after: record.not_after,
                source: record.source,
            },
            now,
        )
        .map_err(|why| {
            tracing::info!(
                %tenant_id,
                member_server_id = %member,
                reason = why.code(),
                "carried certificate refused"
            );
            CarriedCertificateFailure::Certificate(why)
        })?;
        Ok((record, identity))
    }

    /// Every check of the proof `headers` carry, against `request`, now.
    pub async fn verify_proof(
        &self,
        headers: &HeaderMap,
        request: &ProofRequest<'_>,
    ) -> Result<VerifiedProof, ProofFailure> {
        let fields = proof_fields(headers);
        verify_proof_with(
            &fields,
            request,
            self.nonce_keys.as_ref(),
            self.replay.as_ref(),
            brutor_time::UtcDateTime::now().unix_seconds(),
        )
        .await
    }
}

// ---------------------------------------------------------------------------
// The answers
// ---------------------------------------------------------------------------

/// What authentication said about a request, for [`pop_answers`].
#[derive(Debug, Clone, Default)]
struct Answer {
    /// The tenant the request authenticated in (a nonce is per tenant).
    tenant_id: Option<String>,
    /// The challenge of a 401.
    challenge: Option<Challenge>,
    /// `Retry-After` of a 503.
    retry_after: Option<u32>,
    /// The `credential_binding` member of a 403.
    binding: Option<Value>,
    /// The refusal of a request authenticated by a session cookie.
    cookie: Option<CookieRefusal>,
    /// The client certificate the request presented was refused.
    certificate_refused: bool,
}

/// On a response: answer it with no `Bearer` challenge. A refused client
/// certificate on a request that presented no bearer: asking for a bearer
/// would send the client to a credential it did not offer.
#[derive(Debug, Clone, Copy)]
pub struct NoBearerChallenge;

/// How a request authenticated by a session cookie was refused
/// (`services::session_cookie`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CookieRefusal {
    /// Its session does not verify: `401 session_ended`, with this
    /// `Set-Cookie` dropping the cookie.
    Ended(HeaderValue),
    /// A write without the session's CSRF token or from an unlisted origin:
    /// `403 csrf_failed`; the cookie is kept.
    Csrf,
}

/// The sentence of a session cookie's `401 session_ended`.
pub const COOKIE_SESSION_ENDED_SENTENCE: &str = "Your session has ended: sign in again.";

/// The `WWW-Authenticate: DPoP` challenge of a 401.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Challenge {
    /// `error="invalid_dpop_proof"`.
    InvalidProof(&'static str),
    /// `error="use_dpop_nonce"`.
    UseNonce(&'static str),
    /// `error="invalid_token"` on a request that used the `DPoP` scheme.
    InvalidToken,
}

impl Challenge {
    /// The header value (the parameters in the order RFC 9449's examples
    /// give them).
    pub fn header_value(&self) -> HeaderValue {
        let text = match self {
            Self::InvalidProof(reason) => format!(
                r#"DPoP algs="{DPOP_ALGS}", error="invalid_dpop_proof", error_description="{reason}""#
            ),
            Self::UseNonce(reason) => format!(
                r#"DPoP error="use_dpop_nonce", error_description="{reason}", algs="{DPOP_ALGS}""#
            ),
            Self::InvalidToken => format!(r#"DPoP algs="{DPOP_ALGS}", error="invalid_token""#),
        };
        // ASCII from constants only.
        HeaderValue::from_str(&text).unwrap_or_else(|_| HeaderValue::from_static("DPoP"))
    }
}

tokio::task_local! {
    static ANSWER: Arc<Mutex<Answer>>;
}

fn with_answer(f: impl FnOnce(&mut Answer)) {
    let _ = ANSWER.try_with(|cell| {
        let mut answer = cell.lock().unwrap_or_else(|p| p.into_inner());
        f(&mut answer);
    });
}

/// Authentication of the request ran in `tenant_id`.
pub fn note_tenant(tenant_id: &str) {
    with_answer(|a| a.tenant_id = Some(tenant_id.to_string()));
}

/// What a refusal adds to the answer: its challenge, `Retry-After`, or the
/// `credential_binding` member. `dpop_scheme`: the request used the `DPoP`
/// scheme (its 401s answer a `DPoP` challenge).
pub fn note_refusal(
    challenge: Option<Challenge>,
    retry_after: Option<u32>,
    binding: Option<Value>,
) {
    with_answer(|a| {
        if challenge.is_some() {
            a.challenge = challenge;
        }
        if retry_after.is_some() {
            a.retry_after = retry_after;
        }
        if binding.is_some() {
            a.binding = binding;
        }
    });
}

/// The client certificate the request presented was refused.
pub fn note_certificate_refused() {
    with_answer(|a| a.certificate_refused = true);
}

/// A request authenticated by a session cookie was refused: the answer
/// says so in the session's own terms ([`CookieRefusal`]).
pub fn note_cookie_refusal(refusal: CookieRefusal) {
    with_answer(|a| a.cookie = Some(refusal));
}

/// Put a fresh nonce of `(tenant_id, audience)` on `response`, when none is
/// there yet. A nonce key that cannot be had leaves the response without one
/// (the request itself was answered on its own merits).
pub fn attach_nonce(
    response: &mut Response,
    pop: &PopServices,
    tenant_id: &str,
    audience: NonceAudience,
) {
    if response.headers().contains_key(DPOP_NONCE_HEADER) {
        return;
    }
    match pop.current_nonce(tenant_id, audience) {
        Ok(nonce) => {
            if let Ok(value) = HeaderValue::from_str(&nonce) {
                response.headers_mut().insert(DPOP_NONCE_HEADER, value);
            }
        }
        Err(e) => tracing::error!(error = %e, "no DPoP nonce could be issued"),
    }
}

/// Put `members` into a refusal body where the surface's envelope has room
/// for it (beside `credential_requirement` in the same places).
fn attach_member(body: &mut Value, name: &str, members: Value) {
    let Some(object) = body.as_object_mut() else {
        return;
    };
    match object.get_mut("error") {
        Some(Value::Object(error)) if error.get("status").is_some_and(Value::is_string) => {
            let mut detail = Map::new();
            detail.insert(
                "@type".into(),
                Value::from("type.brutor.ai/brutor.v1.CredentialBinding"),
            );
            if let Value::Object(members) = members {
                detail.extend(members);
            }
            match error.get_mut("details") {
                Some(Value::Array(details)) => details.push(Value::Object(detail)),
                _ => {
                    error.insert("details".into(), Value::Array(vec![Value::Object(detail)]));
                }
            }
        }
        Some(Value::Object(error)) => {
            error.insert(name.into(), members);
        }
        _ => {
            object.insert(name.into(), members);
        }
    }
}

/// The application's layer for what a possession refusal adds to the answer
/// of whichever surface refused (module documentation). It reads the
/// request's `TenantContext`, so it sits inside the tenant layer.
pub async fn pop_answers(
    axum::extract::State(pop): axum::extract::State<Arc<PopServices>>,
    req: Request,
    next: Next,
) -> Response {
    let dpop = carries_proof(req.headers()) || uses_dpop_scheme(req.headers());
    let dpop_scheme = uses_dpop_scheme(req.headers());
    let bearer_presented = req.headers().contains_key(header::AUTHORIZATION)
        || req.headers().contains_key("x-gateway-authorization");
    let tenant = req
        .extensions()
        .get::<crate::middleware::tenant::TenantContext>()
        .map(|t| t.tenant_id.clone());
    let cell = Arc::new(Mutex::new(Answer::default()));
    let mut response = ANSWER.scope(cell.clone(), next.run(req)).await;
    let answer = cell.lock().unwrap_or_else(|p| p.into_inner()).clone();
    let status = response.status();
    if status == StatusCode::UNAUTHORIZED {
        let challenge = match &answer.challenge {
            Some(c) => Some(c.clone()),
            None if dpop_scheme => Some(Challenge::InvalidToken),
            None => None,
        };
        if let Some(challenge) = challenge {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, challenge.header_value());
        }
    }
    if status == StatusCode::UNAUTHORIZED && answer.certificate_refused && !bearer_presented {
        let headers = response.headers_mut();
        let bearer = headers
            .get(header::WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|c| c.trim_start().starts_with("Bearer"));
        if bearer {
            headers.remove(header::WWW_AUTHENTICATE);
        }
        response.extensions_mut().insert(NoBearerChallenge);
    }
    if status == StatusCode::SERVICE_UNAVAILABLE
        && let Some(seconds) = answer.retry_after
        && !response.headers().contains_key(header::RETRY_AFTER)
    {
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(seconds));
    }
    if status == StatusCode::FORBIDDEN
        && let Some(binding) = answer.binding
    {
        response = with_body_member(response, "credential_binding", binding).await;
    }
    match (&answer.cookie, status) {
        (Some(CookieRefusal::Ended(clearing)), StatusCode::UNAUTHORIZED) => {
            response = with_body(
                response,
                serde_json::json!({"error": COOKIE_SESSION_ENDED_SENTENCE, "code": "session_ended"}),
            );
            response
                .headers_mut()
                .append(header::SET_COOKIE, clearing.clone());
        }
        (Some(CookieRefusal::Csrf), StatusCode::FORBIDDEN) => {
            use crate::services::session_cookie::{CSRF_FAILED, CSRF_FAILED_SENTENCE};
            response = with_body(
                response,
                serde_json::json!({"error": {"code": CSRF_FAILED, "message": CSRF_FAILED_SENTENCE}}),
            );
        }
        _ => {}
    }
    if dpop && let Some(tenant) = answer.tenant_id.or(tenant) {
        attach_nonce(&mut response, &pop, &tenant, NonceAudience::Resource);
    }
    response
}

/// `response` with `body` (JSON) in place of its own, its status and other
/// headers kept.
fn with_body(response: Response, body: Value) -> Response {
    let (mut parts, _) = response.into_parts();
    parts.headers.remove(header::CONTENT_LENGTH);
    parts.headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    let bytes = serde_json::to_vec(&body).unwrap_or_default();
    Response::from_parts(parts, axum::body::Body::from(bytes))
}

/// `response` with `members` added to its JSON body (a short refusal body;
/// one that cannot be read is passed on as it is).
async fn with_body_member(response: Response, name: &str, members: Value) -> Response {
    let (mut parts, body) = response.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, 1 << 20).await else {
        return Response::from_parts(parts, axum::body::Body::empty());
    };
    match serde_json::from_slice::<Value>(&bytes) {
        Ok(mut value) => {
            attach_member(&mut value, name, members);
            parts.headers.remove(header::CONTENT_LENGTH);
            let out = serde_json::to_vec(&value).unwrap_or_else(|_| bytes.to_vec());
            Response::from_parts(parts, axum::body::Body::from(out))
        }
        Err(_) => Response::from_parts(parts, axum::body::Body::from(bytes)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn htu_vectors_of_the_rfc_rules() {
        let n = |s: &str| normalise_htu(s);
        assert_eq!(
            n("https://gw.example.com").unwrap(),
            "https://gw.example.com/"
        );
        assert_eq!(
            n("HTTPS://GW.Example.COM/v1/x").unwrap(),
            "https://gw.example.com/v1/x"
        );
        assert_eq!(
            n("https://gw.example.com:08443/v1/x").unwrap(),
            "https://gw.example.com:8443/v1/x"
        );
        assert_eq!(
            n("https://gw.example.com:/v1/x").unwrap(),
            "https://gw.example.com/v1/x"
        );
        assert_eq!(
            n("https://[2001:DB8::1]/v1/x").unwrap(),
            "https://[2001:db8::1]/v1/x"
        );
        assert_eq!(
            n("https://gw.example.com/v1/%7e%41%2f%2F%3a").unwrap(),
            "https://gw.example.com/v1/~A%2F%2F%3A"
        );
        assert_eq!(
            n("https://gw.example.com/v1/x?").unwrap_err(),
            HtuError::Query
        );
        assert_eq!(
            n("https://gw.example.com/v1/x#f").unwrap_err(),
            HtuError::Fragment
        );
        assert_eq!(
            n("https://u:p@gw.example.com/v1/x").unwrap_err(),
            HtuError::Userinfo
        );
        assert_eq!(
            n("ftp://gw.example.com/v1/x").unwrap_err(),
            HtuError::Scheme
        );
        assert_eq!(n("https:///v1/x").unwrap_err(), HtuError::Unparseable);
        assert_eq!(
            n("https://gw.example.com/v1/%4").unwrap_err(),
            HtuError::Unparseable
        );
        assert_eq!(
            n("https://gw.example.com:99999/").unwrap_err(),
            HtuError::Unparseable
        );
    }

    #[test]
    fn the_replay_key_names_no_secret() {
        assert_eq!(
            replay_key(
                "default",
                "rdH13-_udyjhyoIq9oH8LK5aXP_QWMMV-I4fstmmJ9U",
                "fixture-jti-0001"
            ),
            "brutor:dpop:jti:default:f2ac6f6e01005f6cd9fe296bbf61c0758651d171f4e395498f6f5f441ff71add"
        );
    }

    #[test]
    fn duplicate_members_are_refused_at_any_depth() {
        assert!(strict_object(br#"{"a":1,"a":2}"#).is_none());
        assert!(strict_object(br#"{"a":{"b":1,"b":1}}"#).is_none());
        assert!(strict_object(br#"[1]"#).is_none());
        assert!(strict_object(br#"{"a":[{"b":1}],"c":"d"}"#).is_some());
    }

    #[test]
    fn the_scheme_is_case_insensitive() {
        let mut h = HeaderMap::new();
        h.insert(header::AUTHORIZATION, HeaderValue::from_static("dpop abc"));
        assert_eq!(dpop_scheme_token(&h), Some("abc"));
        assert!(uses_dpop_scheme(&h));
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer abc"),
        );
        assert_eq!(dpop_scheme_token(&h), None);
        assert!(!uses_dpop_scheme(&h));
    }

    #[test]
    fn the_challenges_are_rfc_9449s() {
        assert_eq!(
            Challenge::UseNonce("dpop_nonce_stale").header_value(),
            r#"DPoP error="use_dpop_nonce", error_description="dpop_nonce_stale", algs="ES256 EdDSA""#
        );
        assert_eq!(
            Challenge::InvalidProof("dpop_htu").header_value(),
            r#"DPoP algs="ES256 EdDSA", error="invalid_dpop_proof", error_description="dpop_htu""#
        );
        assert_eq!(
            Challenge::InvalidToken.header_value(),
            r#"DPoP algs="ES256 EdDSA", error="invalid_token""#
        );
    }

    mod prop {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(1024))]
            /// The normaliser never panics, and what it produces is a fixed point.
            #[test]
            fn the_htu_normaliser_is_total_and_idempotent(s in "\\PC{0,300}") {
                if let Ok(once) = normalise_htu(&s) {
                    prop_assert_eq!(normalise_htu(&once), Ok(once.clone()));
                }
            }

            #[test]
            fn urls_of_the_shape_normalise(
                host in "[a-zA-Z0-9.-]{1,30}",
                port in proptest::option::of(0u32..70000),
                path in "(/[a-zA-Z0-9%._~-]{0,10}){0,5}",
            ) {
                let url = match port {
                    Some(p) => format!("https://{host}:{p}{path}"),
                    None => format!("https://{host}{path}"),
                };
                let _ = normalise_htu(&url);
            }

            /// The proof check never panics on any header value up to 64 KiB.
            #[test]
            fn the_proof_check_takes_any_input(s in "[ -~]{0,2000}") {
                if let Ok(value) = HeaderValue::from_str(&s) {
                    let request = ProofRequest {
                        tenant_id: "default",
                        method: "POST",
                        path: "/v1/x",
                        htu_base: Some("https://gw.example.com"),
                        audience: NonceAudience::Resource,
                        bound: None,
                    };
                    let _ = check_proof(&[&value], &request, &NoNonceKeys, 1_796_126_400);
                }
            }
        }
    }
}
