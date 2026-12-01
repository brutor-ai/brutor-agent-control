// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # The keys a session token is verified with
//!
//! An administrator's session (`brutor-admin+jwt`, issued by the control
//! plane) and a Portal user's session (`brutor-portal+jwt`, issued by the
//! Enterprise core with keys the control plane generates) are JWS tokens
//! signed with an asymmetric key of their issuer (ES256), named by
//! `kid`. Every reader of a session token (`auth::authenticate_request`,
//! `auth::decode_gateway_jwt`, the tenant layer) verifies with the keys this
//! module holds, taken from the token-type registry
//! (`CredentialVerifiers::session_keys`), and with nothing else: no shared
//! secret verifies a session anywhere in the gateway.
//!
//! ## Where the keys come from
//!
//! The public keys of the issuer key table (the shared database; never over
//! the network at verification time): read at start (a failure refuses the
//! start: no session could verify), on the `issuer_signing_key` change
//! notification, every [`POLL_EVERY`], and once more (single flight, at most
//! once per [`FORCED_RELOAD_MIN_INTERVAL`] per process) when a token names a
//! `kid` the gateway does not know, before it is refused. Swapped whole.
//! The gateway never reads a private key here.
//!
//! A key verifies while it is `staged`, `active`, or `retiring` up to its
//! `retire_after`; a `retired` key verifies nothing.
//!
//! ## The checks, in order (the first failure decides; `401 invalid_token`)
//!
//! 1. a compact JWS of at most 16 KiB with a JSON header → `session_token_malformed`;
//! 2. `alg` `ES256` → `session_token_alg`;
//! 3. a `kid` → `session_token_kid_missing`; no header member but `alg`,
//!    `kid` and `typ` → `session_token_header`;
//! 4. header `typ` `brutor-admin+jwt` or `brutor-portal+jwt` → `session_token_typ`;
//! 5. the key `(issuer of that typ, kid)` verifies now and its algorithm is
//!    `alg` → `session_token_kid_unknown`;
//! 6. the signature → `session_token_signature`;
//! 7. `iss` the typ's issuer → `session_token_issuer`;
//! 8. `aud`, an array, holds `urn:brutor:core-gateway` → `session_token_audience`;
//! 9. `exp` (an integer; expired with the leeway → expired), `iat` (an
//!    integer, not later than now with the leeway) → `session_token_iat`,
//!    `jti` → `session_token_malformed`;
//! 10. no `type` claim; the payload `typ` agrees with the header's (`admin`
//!     with `brutor-admin+jwt`, `portal` with `brutor-portal+jwt`) →
//!     `session_token_typ`.
//!
//! A token type is bound to its issuer: a Portal key never signs an accepted
//! administrator's session, nor the reverse.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde_json::{Map, Value};

/// The audience every session token the gateway accepts names.
pub const CORE_GATEWAY_AUDIENCE: &str = "urn:brutor:core-gateway";

/// The longest session token, in bytes.
pub const MAX_SESSION_TOKEN_BYTES: usize = 16 * 1024;

/// The clock skew `exp` and `iat` are accepted with.
pub const LEEWAY_SECS: i64 = 60;

/// The safety poll: a replica that missed a notification applies a key change
/// within this.
pub const POLL_EVERY: Duration = Duration::from_secs(30);

/// The shortest time between two forced reloads for an unknown `kid`.
pub const FORCED_RELOAD_MIN_INTERVAL: Duration = Duration::from_secs(5);

/// The statement every load runs (and the gate `PREPARE`s).
/// The issuer keys' table: its name is in this statement only.
pub const LOAD_SQL: &str = "SELECT id, issuer, kid, algorithm, public_jwk, status, activate_at, \
                            retire_after, jose_typ, max_token_lifetime_secs FROM issuer_signing_keys \
                            WHERE status <> 'retired' AND issuer IN ('admin-session', 'portal-session')";

/// The header members a session token may carry.
const ALLOWED_HEADER_MEMBERS: &[&str] = &["alg", "kid", "typ"];

/// An issuer of session tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionIssuer {
    /// The control plane: administrators' sessions.
    ControlPlane,
    /// The Enterprise Portal: end users' sessions.
    Portal,
}

impl SessionIssuer {
    pub const ALL: [SessionIssuer; 2] = [Self::ControlPlane, Self::Portal];

    /// The issuer's name in the key table (`issuer_signing_keys.issuer`).
    /// The control plane's sign-in issuer (`sign-in`: second-factor and
    /// enrolment challenges) is never one the gateway accepts.
    pub const fn name(self) -> &'static str {
        match self {
            Self::ControlPlane => "admin-session",
            Self::Portal => "portal-session",
        }
    }

    /// The `iss` of its tokens.
    pub const fn iss(self) -> &'static str {
        match self {
            Self::ControlPlane => "urn:brutor:control-plane:admin-session",
            Self::Portal => "urn:brutor:control-plane:portal-session",
        }
    }

    /// The JOSE `typ` of its sessions.
    pub const fn header_typ(self) -> &'static str {
        match self {
            Self::ControlPlane => "brutor-admin+jwt",
            Self::Portal => "brutor-portal+jwt",
        }
    }

    /// The longest its sessions live (`exp − iat`), in seconds: an
    /// administrator's eight hours, a Portal user's a day. A key row that
    /// says otherwise verifies nothing.
    pub const fn max_token_lifetime_secs(self) -> i64 {
        match self {
            Self::ControlPlane => 8 * 3600,
            Self::Portal => 24 * 3600,
        }
    }

    /// The payload `typ` (the token-type registry's key) of its sessions.
    pub const fn token_type(self) -> &'static str {
        match self {
            Self::ControlPlane => crate::services::credential_verifier::TOKEN_TYPE_ADMIN,
            Self::Portal => crate::services::credential_verifier::TOKEN_TYPE_PORTAL,
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|i| i.name() == name)
    }

    /// The issuer a header `typ` names.
    pub fn of_header_typ(typ: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|i| i.header_typ() == typ)
    }

    /// The issuer a registered token type is bound to (`None`: no issuer
    /// signs sessions of that type, and none verifies).
    pub fn of_token_type(token_type: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|i| i.token_type() == token_type)
    }
}

/// A key's algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAlgorithm {
    Es256,
}

impl KeyAlgorithm {
    /// The algorithms a session key may have: ES256 only (every key backend
    /// of the keyring can hold a P-256 key, so moving issuer signing into a
    /// hardware module changes no verifier).
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "ES256" => Some(Self::Es256),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Es256 => "ES256",
        }
    }

    fn jwt(self) -> Algorithm {
        match self {
            Self::Es256 => Algorithm::ES256,
        }
    }
}

/// A key's status, as stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyStatus {
    Staged,
    Active,
    Retiring,
}

impl KeyStatus {
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "staged" => Some(Self::Staged),
            "active" => Some(Self::Active),
            "retiring" => Some(Self::Retiring),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Staged => "staged",
            Self::Active => "active",
            Self::Retiring => "retiring",
        }
    }
}

/// An `issuer_signing_keys` row, as [`IssuerKey::from_row`] reads it.
#[derive(Debug, Clone, Copy)]
pub struct KeyRow<'a> {
    pub id: &'a str,
    pub issuer: SessionIssuer,
    pub kid: &'a str,
    pub algorithm: KeyAlgorithm,
    pub status: KeyStatus,
    pub public_jwk: &'a Value,
    pub activate_at: Option<i64>,
    pub retire_after: Option<i64>,
}

/// One public key of an issuer.
#[derive(Clone)]
pub struct IssuerKey {
    pub id: String,
    pub issuer: SessionIssuer,
    pub kid: String,
    pub algorithm: KeyAlgorithm,
    pub status: KeyStatus,
    /// The public key as stored (no private member), for the JWK Set.
    pub public_jwk: Map<String, Value>,
    pub activate_at: Option<i64>,
    /// A retiring key verifies no token after this (epoch seconds).
    pub retire_after: Option<i64>,
    key: DecodingKey,
}

impl std::fmt::Debug for IssuerKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuerKey")
            .field("issuer", &self.issuer)
            .field("kid", &self.kid)
            .field("algorithm", &self.algorithm)
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

impl IssuerKey {
    /// Whether the key verifies tokens at `now`.
    pub fn verifies_at(&self, now: i64) -> bool {
        match self.status {
            KeyStatus::Staged | KeyStatus::Active => true,
            KeyStatus::Retiring => self.retire_after.is_some_and(|until| now <= until),
        }
    }

    /// A key from its row: the public JWK must be a key of the row's
    /// algorithm with no private member, and `kid` its RFC 7638 thumbprint.
    pub fn from_row(row: KeyRow<'_>) -> Result<Self, String> {
        let KeyRow {
            id,
            issuer,
            kid,
            algorithm,
            status,
            public_jwk,
            activate_at,
            retire_after,
        } = row;
        let jwk = public_jwk
            .as_object()
            .ok_or_else(|| "public_jwk is not a JSON object".to_string())?;
        if ["d", "p", "q", "dp", "dq", "qi", "k"]
            .iter()
            .any(|m| jwk.contains_key(*m))
        {
            return Err("public_jwk holds a private member".into());
        }
        let text = |name: &str| jwk.get(name).and_then(Value::as_str);
        let kind_ok = match algorithm {
            KeyAlgorithm::Es256 => text("kty") == Some("EC") && text("crv") == Some("P-256"),
        };
        if !kind_ok {
            return Err(format!("public_jwk is not a key of {}", algorithm.as_str()));
        }
        let thumbprint = crate::services::dpop::jwk_thumbprint(jwk)
            .ok_or_else(|| "public_jwk lacks the members of its type".to_string())?;
        if thumbprint != kid {
            return Err("kid is not the key's thumbprint".into());
        }
        let key = match algorithm {
            KeyAlgorithm::Es256 => {
                DecodingKey::from_ec_components(text("x").unwrap_or(""), text("y").unwrap_or(""))
            }
        }
        .map_err(|_| "public_jwk does not decode".to_string())?;
        Ok(Self {
            id: id.to_owned(),
            issuer,
            kid: kid.to_owned(),
            algorithm,
            status,
            public_jwk: jwk.clone(),
            activate_at,
            retire_after,
            key,
        })
    }
}

/// Why a session token did not verify (`401 invalid_token`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionTokenRefusal {
    Malformed,
    Alg,
    KidMissing,
    Header,
    Typ,
    /// A session token whose payload `typ` is not its header's.
    TypMismatch,
    KidUnknown,
    Signature,
    Issuer,
    Audience,
    Iat,
    /// Expired (the existing `ExpiredJwt` answer).
    Expired,
    /// Issued for longer than its issuer's sessions live.
    Lifetime,
    /// A `type` claim: a pre-session or service token, never a session.
    PreSession,
}

impl SessionTokenRefusal {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Malformed => "session_token_malformed",
            Self::Alg => "session_token_alg",
            Self::KidMissing => "session_token_kid_missing",
            Self::Header => "session_token_header",
            Self::Typ | Self::TypMismatch => "session_token_typ",
            Self::KidUnknown => "session_token_kid_unknown",
            Self::Signature => "session_token_signature",
            Self::Issuer => "session_token_issuer",
            Self::Audience => "session_token_audience",
            Self::Iat => "session_token_iat",
            Self::Expired => "session_token_expired",
            Self::Lifetime => "session_token_lifetime",
            Self::PreSession => "session_token_pre_session",
        }
    }

    pub const fn sentence(self) -> &'static str {
        match self {
            Self::Malformed => {
                "the session token is not a compact JWS of at most 16 KiB with a JSON header and the claims exp, iat and jti"
            }
            Self::Alg => "a session token is signed ES256",
            Self::KidMissing => "the session token names no key (kid)",
            Self::Header => {
                "the session token's header carries a member other than alg, kid and typ"
            }
            Self::Typ => "the token's header type is not a session of this gateway",
            Self::TypMismatch => "the session token's header and payload types disagree",
            Self::KidUnknown => "the session token's key is not a key its issuer verifies with now",
            Self::Signature => "the session token's signature does not verify",
            Self::Issuer => "the session token's issuer is not its type's issuer",
            Self::Audience => "the session token is not issued for this gateway",
            Self::Iat => "the session token was issued in the future",
            Self::Expired => "the session token has expired",
            Self::Lifetime => "the session token lives longer than its issuer's sessions may",
            Self::PreSession => "the token is not a session",
        }
    }

    /// Whether the refusal says the token is a session token of this
    /// installation that does not verify (a final answer), as opposed to a
    /// token that is no session token at all (the request may carry another
    /// credential).
    pub const fn is_session_token(self) -> bool {
        !matches!(
            self,
            Self::Malformed
                | Self::Alg
                | Self::KidMissing
                | Self::Header
                | Self::Typ
                | Self::PreSession
        )
    }
}

/// The keys, swapped whole.
#[derive(Debug, Default)]
struct KeySet {
    keys: HashMap<(SessionIssuer, String), IssuerKey>,
}

#[derive(Debug)]
struct Inner {
    current: RwLock<Arc<KeySet>>,
    loaded: std::sync::atomic::AtomicBool,
    last_forced: Mutex<Option<Instant>>,
    reload: tokio::sync::Mutex<()>,
    db: RwLock<Option<sqlx::PgPool>>,
    changed: tokio::sync::Notify,
}

/// The keys session tokens are verified with. Clones share the keys.
#[derive(Debug, Clone)]
pub struct SessionIssuerKeys {
    inner: Arc<Inner>,
}

impl Default for SessionIssuerKeys {
    fn default() -> Self {
        Self::none()
    }
}

/// The issuer keys could not be read.
#[derive(Debug, thiserror::Error)]
#[error("the session issuer keys could not be read: {0}")]
pub struct LoadError(String);

impl SessionIssuerKeys {
    /// No key: every session token is refused until a load.
    pub fn none() -> Self {
        Self {
            inner: Arc::new(Inner {
                current: RwLock::new(Arc::new(KeySet::default())),
                loaded: std::sync::atomic::AtomicBool::new(false),
                last_forced: Mutex::new(None),
                reload: tokio::sync::Mutex::new(()),
                db: RwLock::new(None),
                changed: tokio::sync::Notify::new(),
            }),
        }
    }

    /// Keys given directly (a test, or a state built without a database).
    pub fn from_keys(keys: Vec<IssuerKey>) -> Self {
        let this = Self::none();
        this.install(keys);
        this
    }

    /// Use exactly `keys` from now on, as a load would (every clone sees
    /// them).
    pub fn install(&self, keys: Vec<IssuerKey>) {
        let set = KeySet {
            keys: keys
                .into_iter()
                .map(|k| ((k.issuer, k.kid.clone()), k))
                .collect(),
        };
        *self
            .inner
            .current
            .write()
            .unwrap_or_else(|p| p.into_inner()) = Arc::new(set);
        self.inner
            .loaded
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    fn snapshot(&self) -> Arc<KeySet> {
        self.inner
            .current
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Whether the keys were loaded at least once.
    pub fn is_loaded(&self) -> bool {
        self.inner.loaded.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Every key held, for the public JWK Set.
    pub fn keys(&self) -> Vec<IssuerKey> {
        let mut keys: Vec<IssuerKey> = self.snapshot().keys.values().cloned().collect();
        keys.sort_by(|a, b| (a.issuer.name(), &a.kid).cmp(&(b.issuer.name(), &b.kid)));
        keys
    }

    /// Read the keys from `db` and use them. A row that cannot be read (an
    /// unknown issuer, algorithm or status, a key that does not decode, a
    /// `kid` that is not its thumbprint) is left out and logged: it verifies
    /// nothing. A statement that fails is an error and changes nothing.
    pub async fn load(&self, db: &sqlx::PgPool) -> Result<usize, LoadError> {
        *self.inner.db.write().unwrap_or_else(|p| p.into_inner()) = Some(db.clone());
        type Row = (
            String,
            String,
            String,
            String,
            Value,
            String,
            Option<brutor_time::UtcDateTime>,
            Option<brutor_time::UtcDateTime>,
            String,
            i32,
        );
        let rows: Vec<Row> = sqlx::query_as(LOAD_SQL)
            .fetch_all(db)
            .await
            .map_err(|e| LoadError(e.to_string()))?;
        let mut keys = Vec::with_capacity(rows.len());
        for (
            id,
            issuer,
            kid,
            algorithm,
            jwk,
            status,
            activate_at,
            retire_after,
            jose_typ,
            max_life,
        ) in rows
        {
            let parsed = (|| {
                let issuer = SessionIssuer::parse(&issuer).ok_or("an unknown issuer")?;
                if jose_typ != issuer.header_typ()
                    || i64::from(max_life) != issuer.max_token_lifetime_secs()
                {
                    return Err("its token type or lifetime is not its issuer's".to_string());
                }
                let algorithm = KeyAlgorithm::parse(&algorithm).ok_or("an unknown algorithm")?;
                let status = KeyStatus::parse(&status).ok_or("an unknown status")?;
                if status == KeyStatus::Retiring && retire_after.is_none() {
                    return Err("a retiring key without retire_after".to_string());
                }
                IssuerKey::from_row(KeyRow {
                    id: &id,
                    issuer,
                    kid: &kid,
                    algorithm,
                    status,
                    public_jwk: &jwk,
                    activate_at: activate_at.map(|t| t.unix_seconds()),
                    retire_after: retire_after.map(|t| t.unix_seconds()),
                })
            })();
            match parsed {
                Ok(key) => keys.push(key),
                Err(why) => tracing::error!(
                    key_id = %id,
                    %why,
                    "a session issuer key cannot be used; it verifies no token"
                ),
            }
        }
        let count = keys.len();
        self.install(keys);
        Ok(count)
    }

    /// Read the keys again for a token naming a `kid` the gateway does not
    /// know: one reload at a time, at most once per
    /// [`FORCED_RELOAD_MIN_INTERVAL`]. `true` when the keys are as fresh as
    /// a reload makes them (this call's, or one that ran moments ago).
    pub async fn reload_for_unknown_kid(&self) -> bool {
        let Some(db) = self
            .inner
            .db
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
        else {
            return false;
        };
        let _one = self.inner.reload.lock().await;
        {
            let mut last = self
                .inner
                .last_forced
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            // A reload ran moments ago (another request's, which this one
            // waited for: single flight): its keys are the ones to use, and
            // no second read is made.
            if last.is_some_and(|at| at.elapsed() < FORCED_RELOAD_MIN_INTERVAL) {
                return true;
            }
            *last = Some(Instant::now());
        }
        metrics::counter!("brutor_session_issuer_keys_forced_reloads_total").increment(1);
        match self.load(&db).await {
            Ok(_) => true,
            Err(e) => {
                tracing::error!(error = %e, "session issuer keys: the forced reload failed");
                false
            }
        }
    }

    /// The `issuer_signing_key` change notification arrived: reload now (the
    /// invalidation registry calls this).
    pub fn notify_changed(&self) {
        self.inner.changed.notify_one();
    }

    /// Reload on every change notification ([`Self::notify_changed`]) and
    /// every [`POLL_EVERY`], until `shutdown` (the `session_issuer_keys_watch`
    /// background task runs it).
    pub async fn watch(self, db: sqlx::PgPool, shutdown: tokio_util::sync::CancellationToken) {
        let mut tick = tokio::time::interval(POLL_EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tick.tick().await;
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = tick.tick() => {}
                _ = self.inner.changed.notified() => {}
            }
            if let Err(e) = self.load(&db).await {
                tracing::error!(error = %e, "session issuer keys: reload failed; the keys in use are kept");
            }
        }
    }

    /// Verify `token` as a session token at `now` (epoch seconds): the checks
    /// of the module, in order. The claims as a JSON object.
    pub fn verify(&self, token: &str, now: i64) -> Result<Map<String, Value>, SessionTokenRefusal> {
        use SessionTokenRefusal::*;
        // 1
        if token.len() > MAX_SESSION_TOKEN_BYTES {
            return Err(Malformed);
        }
        let parts: Vec<&str> = token.split('.').collect();
        let [header_b64, payload_b64, _signature] = parts.as_slice() else {
            return Err(Malformed);
        };
        let header: Map<String, Value> = URL_SAFE_NO_PAD
            .decode(header_b64)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .ok_or(Malformed)?;
        // 2
        let alg = header
            .get("alg")
            .and_then(Value::as_str)
            .and_then(KeyAlgorithm::parse)
            .ok_or(Alg)?;
        // 3
        let kid = header
            .get("kid")
            .and_then(Value::as_str)
            .ok_or(KidMissing)?;
        if header
            .keys()
            .any(|k| !ALLOWED_HEADER_MEMBERS.contains(&k.as_str()))
        {
            return Err(Header);
        }
        // 4
        let issuer = header
            .get("typ")
            .and_then(Value::as_str)
            .and_then(SessionIssuer::of_header_typ)
            .ok_or(Typ)?;
        // 5
        let set = self.snapshot();
        let key = set
            .keys
            .get(&(issuer, kid.to_owned()))
            .filter(|k| k.verifies_at(now) && k.algorithm == alg)
            .ok_or(KidUnknown)?;
        // 6
        let mut validation = Validation::new(alg.jwt());
        validation.algorithms = vec![alg.jwt()];
        validation.validate_exp = false;
        validation.validate_nbf = false;
        validation.validate_aud = false;
        validation.set_required_spec_claims::<&str>(&[]);
        let claims = jsonwebtoken::decode::<Map<String, Value>>(token, &key.key, &validation)
            .map_err(|_| Signature)?
            .claims;
        // 7
        if claims.get("iss").and_then(Value::as_str) != Some(issuer.iss()) {
            return Err(Issuer);
        }
        // 8
        let audience_ok = claims
            .get("aud")
            .and_then(Value::as_array)
            .is_some_and(|auds| {
                auds.iter()
                    .any(|a| a.as_str() == Some(CORE_GATEWAY_AUDIENCE))
            });
        if !audience_ok {
            return Err(Audience);
        }
        // 9
        let exp = claims.get("exp").and_then(Value::as_i64).ok_or(Malformed)?;
        let iat = claims.get("iat").and_then(Value::as_i64).ok_or(Malformed)?;
        if exp.saturating_add(LEEWAY_SECS) < now {
            return Err(Expired);
        }
        if iat > now.saturating_add(LEEWAY_SECS) {
            return Err(Iat);
        }
        if exp.saturating_sub(iat) > issuer.max_token_lifetime_secs() {
            return Err(Lifetime);
        }
        if !claims
            .get("jti")
            .and_then(Value::as_str)
            .is_some_and(|j| !j.is_empty())
        {
            return Err(Malformed);
        }
        // 10
        if claims.contains_key("type") {
            return Err(PreSession);
        }
        if claims.get("typ").and_then(Value::as_str) != Some(issuer.token_type()) {
            return Err(TypMismatch);
        }
        let _ = payload_b64;
        Ok(claims)
    }

    /// The public JWK Set of every key held (staged keys included, so
    /// external verifiers can load them before they sign), each with `kid`,
    /// `alg`, `use: "sig"` and its status as `brutor_status`.
    pub fn jwks(&self) -> Value {
        let keys: Vec<Value> = self
            .keys()
            .into_iter()
            .map(|k| {
                let mut jwk = k.public_jwk.clone();
                jwk.insert("kid".into(), Value::from(k.kid.clone()));
                jwk.insert("alg".into(), Value::from(k.algorithm.as_str()));
                jwk.insert("use".into(), Value::from("sig"));
                jwk.insert("brutor_status".into(), Value::from(k.status.as_str()));
                jwk.insert("brutor_issuer".into(), Value::from(k.issuer.name()));
                Value::Object(jwk)
            })
            .collect();
        serde_json::json!({ "keys": keys })
    }
}

/// The statement that reads an issuer's active signing key (its private half
/// sealed with the keyring); only the Portal issuer signs in the gateway.
pub const SIGNING_KEY_SQL: &str = "SELECT id, kid, private_key_encrypted FROM issuer_signing_keys \
                                   WHERE issuer = $1 AND status = 'active'";

/// The context an issuer key's private half is sealed with: its row, as
/// `issuer_signing_keys/<length of the issuer name>:<issuer>/<kid>` (the
/// Control Plane seals it so).
pub fn private_key_context(issuer: SessionIssuer, kid: &str) -> Vec<u8> {
    format!(
        "issuer_signing_keys/{}:{}/{kid}",
        issuer.name().len(),
        issuer.name()
    )
    .into_bytes()
}

/// Why a session could not be signed.
#[derive(Debug, thiserror::Error)]
pub enum SignError {
    #[error("the issuer has no active signing key")]
    NoKey,
    #[error("the issuer's signing key cannot be used: {0}")]
    Unusable(String),
    #[error("the issuer's signing key could not be read: {0}")]
    Store(String),
}

/// The signing key of one issuer, cached while it is the active key.
struct SigningKey {
    kid: String,
    key: jsonwebtoken::EncodingKey,
}

/// Signs the sessions of one issuer with its active key (the Portal's, in
/// the Enterprise core): the private key is read from the key table,
/// unsealed through the keyring for its row, and kept while the issuer keys
/// the gateway verifies with say it is the active one.
pub struct SessionSigner {
    issuer: SessionIssuer,
    keys: SessionIssuerKeys,
    cached: tokio::sync::Mutex<Option<SigningKey>>,
}

impl std::fmt::Debug for SessionSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionSigner")
            .field("issuer", &self.issuer)
            .finish_non_exhaustive()
    }
}

impl SessionSigner {
    pub fn new(issuer: SessionIssuer, keys: SessionIssuerKeys) -> Self {
        Self {
            issuer,
            keys,
            cached: tokio::sync::Mutex::new(None),
        }
    }

    /// Whether `kid` is the issuer's active key in the verifying set.
    fn still_active(&self, kid: &str) -> bool {
        self.keys
            .snapshot()
            .keys
            .get(&(self.issuer, kid.to_owned()))
            .is_some_and(|k| k.status == KeyStatus::Active)
    }

    /// A session token of this issuer: `claims` with its `iss`, `aud`
    /// (`aud` names the gateway), signed ES256 with the active key, its
    /// header naming the key and the issuer's session type.
    pub async fn sign(
        &self,
        db: &sqlx::PgPool,
        encryption: &crate::services::encryption::EncryptionService,
        claims: &crate::models::auth::GatewayJwtClaims,
    ) -> Result<String, SignError> {
        let mut cached = self.cached.lock().await;
        if !cached.as_ref().is_some_and(|k| self.still_active(&k.kid)) {
            let row: Option<(String, String, Option<String>)> = sqlx::query_as(SIGNING_KEY_SQL)
                .bind(self.issuer.name())
                .fetch_optional(db)
                .await
                .map_err(|e| SignError::Store(e.to_string()))?;
            let (_id, kid, sealed) = row.ok_or(SignError::NoKey)?;
            let sealed = sealed.ok_or(SignError::NoKey)?;
            let pem = encryption
                .decrypt_for(
                    brutor_keyring::Purpose::IssuerSigningKey,
                    &private_key_context(self.issuer, &kid),
                    &sealed,
                )
                .map_err(|e| SignError::Unusable(e.to_string()))?;
            let key = jsonwebtoken::EncodingKey::from_ec_pem(pem.as_bytes())
                .map_err(|_| SignError::Unusable("not an ES256 PKCS#8 key".into()))?;
            *cached = Some(SigningKey { kid, key });
        }
        let signing = cached.as_ref().ok_or(SignError::NoKey)?;
        let mut body =
            serde_json::to_value(claims).map_err(|e| SignError::Unusable(e.to_string()))?;
        if let Some(object) = body.as_object_mut() {
            object.insert("iss".into(), Value::from(self.issuer.iss()));
            object.insert("aud".into(), serde_json::json!([CORE_GATEWAY_AUDIENCE]));
            object.insert("typ".into(), Value::from(self.issuer.token_type()));
        }
        let mut header = jsonwebtoken::Header::new(Algorithm::ES256);
        header.kid = Some(signing.kid.clone());
        header.typ = Some(self.issuer.header_typ().to_owned());
        jsonwebtoken::encode(&header, &body, &signing.key)
            .map_err(|e| SignError::Unusable(e.to_string()))
    }
}

/// The RFC 7638 thumbprint of a public JWK (the `kid` of an issuer key).
pub fn thumbprint(jwk: &Map<String, Value>) -> Option<String> {
    crate::services::dpop::jwk_thumbprint(jwk)
}

#[cfg(test)]
pub(crate) mod test_keys {
    //! Session tokens minted at test time with keys generated for the test
    //! (no private key is committed).

    use super::*;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};

    /// A key pair of `issuer`, its public `IssuerKey` and an encoding key.
    pub struct TestIssuerKey {
        pub public: IssuerKey,
        pub encoding: jsonwebtoken::EncodingKey,
    }

    pub fn es256(
        issuer: SessionIssuer,
        status: KeyStatus,
        retire_after: Option<i64>,
    ) -> TestIssuerKey {
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).unwrap();
        let point = pair.public_key().as_ref();
        let jwk = serde_json::json!({
            "kty": "EC",
            "crv": "P-256",
            "x": URL_SAFE_NO_PAD.encode(&point[1..33]),
            "y": URL_SAFE_NO_PAD.encode(&point[33..65]),
        });
        let kid = thumbprint(jwk.as_object().unwrap()).unwrap();
        let id = format!("tik-{kid}");
        let public = IssuerKey::from_row(KeyRow {
            id: &id,
            issuer,
            kid: &kid,
            algorithm: KeyAlgorithm::Es256,
            status,
            public_jwk: &jwk,
            activate_at: None,
            retire_after,
        })
        .unwrap();
        TestIssuerKey {
            public,
            encoding: jsonwebtoken::EncodingKey::from_ec_der(pkcs8.as_ref()),
        }
    }

    /// A session token of `issuer` signed with `key`, with `claims` merged
    /// over the defaults.
    pub fn mint(key: &TestIssuerKey, claims: Value) -> String {
        let issuer = key.public.issuer;
        let now = brutor_time::UtcDateTime::now().unix_seconds();
        let mut body = serde_json::json!({
            "iss": issuer.iss(),
            "aud": [CORE_GATEWAY_AUDIENCE],
            "typ": issuer.token_type(),
            "iat": now,
            "exp": now + 600,
            "jti": uuid::Uuid::new_v4().to_string(),
        });
        if let (Some(base), Value::Object(extra)) = (body.as_object_mut(), claims) {
            base.extend(extra);
        }
        let mut header = jsonwebtoken::Header::new(Algorithm::ES256);
        header.kid = Some(key.public.kid.clone());
        header.typ = Some(issuer.header_typ().to_owned());
        jsonwebtoken::encode(&header, &body, &key.encoding).unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::test_keys::*;
    use super::*;

    fn now() -> i64 {
        brutor_time::UtcDateTime::now().unix_seconds()
    }

    fn b64(v: &Value) -> String {
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).unwrap())
    }

    #[test]
    fn a_session_of_a_known_key_verifies() {
        let key = es256(SessionIssuer::ControlPlane, KeyStatus::Active, None);
        let keys = SessionIssuerKeys::from_keys(vec![key.public.clone()]);
        let token = mint(&key, serde_json::json!({"user_id": "1", "tenant_id": "t"}));
        let claims = keys.verify(&token, now()).expect("verifies");
        assert_eq!(claims["user_id"], "1");
    }

    #[test]
    fn every_refusal_in_its_order() {
        use SessionTokenRefusal::*;
        let admin = es256(SessionIssuer::ControlPlane, KeyStatus::Active, None);
        let portal = es256(SessionIssuer::Portal, KeyStatus::Active, None);
        let keys = SessionIssuerKeys::from_keys(vec![admin.public.clone(), portal.public.clone()]);
        let t = now();
        let refused = |token: &str| keys.verify(token, t).unwrap_err();
        // HS256 with a shared secret: refused by its algorithm.
        let hs = jsonwebtoken::encode(
            &jsonwebtoken::Header::default(),
            &serde_json::json!({"typ": "admin", "exp": t + 60}),
            &jsonwebtoken::EncodingKey::from_secret(b"a-shared-secret"),
        )
        .unwrap();
        assert_eq!(refused(&hs), Alg);
        // alg none.
        let none = format!(
            "{}.{}.",
            b64(
                &serde_json::json!({"alg": "none", "typ": "brutor-admin+jwt", "kid": admin.public.kid})
            ),
            b64(&serde_json::json!({"typ": "admin"}))
        );
        assert_eq!(refused(&none), Alg);
        assert_eq!(refused("not-a-token"), Malformed);
        // No kid, a forbidden member, an unknown typ.
        let with_header = |h: Value| format!("{}.{}.c2ln", b64(&h), b64(&serde_json::json!({})));
        assert_eq!(
            refused(&with_header(
                serde_json::json!({"alg": "ES256", "typ": "brutor-admin+jwt"})
            )),
            KidMissing
        );
        assert_eq!(
            refused(&with_header(
                serde_json::json!({"alg": "ES256", "kid": "k", "typ": "brutor-admin+jwt", "jku": "https://x"})
            )),
            Header
        );
        assert_eq!(
            refused(&with_header(
                serde_json::json!({"alg": "ES256", "kid": "k", "typ": "brutor-admin-challenge+jwt"})
            )),
            Typ
        );
        assert_eq!(
            refused(&with_header(
                serde_json::json!({"alg": "ES256", "kid": "k", "typ": "brutor-admin+jwt"})
            )),
            KidUnknown
        );
        // A Portal key signing an administrator's session: the key is not
        // the admin issuer's.
        let mut forged_header = jsonwebtoken::Header::new(Algorithm::ES256);
        forged_header.kid = Some(portal.public.kid.clone());
        forged_header.typ = Some("brutor-admin+jwt".into());
        let forged = jsonwebtoken::encode(
            &forged_header,
            &serde_json::json!({"iss": "urn:brutor:control-plane", "aud": [CORE_GATEWAY_AUDIENCE], "typ": "admin", "iat": t, "exp": t + 60, "jti": "j"}),
            &portal.encoding,
        )
        .unwrap();
        assert_eq!(refused(&forged), KidUnknown);
        // A bad signature: another key's, under this kid.
        let mut tampered = mint(&admin, serde_json::json!({}));
        tampered.truncate(tampered.len() - 4);
        tampered.push_str("AAAA");
        assert_eq!(refused(&tampered), Signature);
        assert_eq!(
            refused(&mint(
                &admin,
                serde_json::json!({"iss": "urn:brutor:portal"})
            )),
            Issuer
        );
        assert_eq!(
            refused(&mint(
                &admin,
                serde_json::json!({"aud": ["urn:brutor:control-plane"]})
            )),
            Audience
        );
        assert_eq!(
            refused(&mint(
                &admin,
                serde_json::json!({"aud": CORE_GATEWAY_AUDIENCE})
            )),
            Audience
        );
        assert_eq!(
            refused(&mint(&admin, serde_json::json!({"exp": t - 120}))),
            Expired
        );
        assert_eq!(
            refused(&mint(&admin, serde_json::json!({"iat": t + 3600}))),
            Iat
        );
        assert_eq!(
            refused(&mint(
                &admin,
                serde_json::json!({"iat": t, "exp": t + 8 * 3600 + 1})
            )),
            Lifetime
        );
        // A Portal session lives up to a day.
        assert!(
            keys.verify(
                &mint(
                    &portal,
                    serde_json::json!({"iat": t, "exp": t + 8 * 3600 + 1})
                ),
                t
            )
            .is_ok()
        );
        assert_eq!(
            refused(&mint(&admin, serde_json::json!({"jti": ""}))),
            Malformed
        );
        assert_eq!(
            refused(&mint(&admin, serde_json::json!({"type": "2fa_challenge"}))),
            PreSession
        );
        assert_eq!(
            refused(&mint(&admin, serde_json::json!({"typ": "portal"}))),
            TypMismatch
        );
    }

    #[test]
    fn retiring_and_staged_keys_and_their_windows() {
        let t = now();
        let staged = es256(SessionIssuer::ControlPlane, KeyStatus::Staged, None);
        let retiring = es256(
            SessionIssuer::ControlPlane,
            KeyStatus::Retiring,
            Some(t + 10),
        );
        let ended = es256(
            SessionIssuer::ControlPlane,
            KeyStatus::Retiring,
            Some(t - 1),
        );
        let keys = SessionIssuerKeys::from_keys(vec![
            staged.public.clone(),
            retiring.public.clone(),
            ended.public.clone(),
        ]);
        assert!(
            keys.verify(&mint(&staged, serde_json::json!({})), t)
                .is_ok()
        );
        assert!(
            keys.verify(&mint(&retiring, serde_json::json!({})), t)
                .is_ok()
        );
        assert_eq!(
            keys.verify(&mint(&retiring, serde_json::json!({})), t + 11)
                .unwrap_err(),
            SessionTokenRefusal::KidUnknown
        );
        assert_eq!(
            keys.verify(&mint(&ended, serde_json::json!({})), t)
                .unwrap_err(),
            SessionTokenRefusal::KidUnknown
        );
    }

    #[test]
    fn a_row_whose_kid_is_not_its_thumbprint_is_no_key() {
        let key = es256(SessionIssuer::ControlPlane, KeyStatus::Active, None);
        let jwk = Value::Object(key.public.public_jwk.clone());
        assert!(
            IssuerKey::from_row(KeyRow {
                id: "x",
                issuer: SessionIssuer::ControlPlane,
                kid: "another-kid",
                algorithm: KeyAlgorithm::Es256,
                status: KeyStatus::Active,
                public_jwk: &jwk,
                activate_at: None,
                retire_after: None
            })
            .is_err()
        );
        let mut private = key.public.public_jwk.clone();
        private.insert("d".into(), Value::from("AAAA"));
        assert!(
            IssuerKey::from_row(KeyRow {
                id: "x",
                issuer: SessionIssuer::ControlPlane,
                kid: &key.public.kid,
                algorithm: KeyAlgorithm::Es256,
                status: KeyStatus::Active,
                public_jwk: &Value::Object(private),
                activate_at: None,
                retire_after: None
            })
            .is_err()
        );
        // An algorithm other than ES256 is no session key algorithm.
        for other in ["EdDSA", "HS256", "RS256", "ES384", "none", ""] {
            assert_eq!(KeyAlgorithm::parse(other), None, "{other}");
        }
        // A key of another type under ES256.
        let okp = serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"});
        assert!(
            IssuerKey::from_row(KeyRow {
                id: "x",
                issuer: SessionIssuer::ControlPlane,
                kid: &key.public.kid,
                algorithm: KeyAlgorithm::Es256,
                status: KeyStatus::Active,
                public_jwk: &okp,
                activate_at: None,
                retire_after: None
            })
            .is_err()
        );
    }

    #[test]
    fn the_jwks_names_status_and_no_private_member() {
        let key = es256(SessionIssuer::Portal, KeyStatus::Staged, None);
        let keys = SessionIssuerKeys::from_keys(vec![key.public.clone()]);
        let set = keys.jwks();
        let first = &set["keys"][0];
        assert_eq!(first["kid"], key.public.kid);
        assert_eq!(first["use"], "sig");
        assert_eq!(first["brutor_status"], "staged");
        assert!(first.get("d").is_none());
    }
}
