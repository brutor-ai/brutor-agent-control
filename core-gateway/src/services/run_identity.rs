// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # Run identity
//!
//! One place decides which run a governed request belongs to, from what it
//! presents: a verified delegation chain, a run handle the gateway issued, an
//! asserted run id, or nothing (a new run). The run is keyed by the caller's
//! stable principal, never by the credential it presented, so a run survives
//! every refresh of a short-lived token.
//!
//! The run handle (`X-Brutor-Run-Id: brr_v1.<kid>.<sealed>`) is opaque: its
//! payload is sealed with XChaCha20-Poly1305 under the keyring's run-handle
//! key for the tenant. Sealing and opening a handle happen only in this
//! module.
//!
//! Every depth limit reads the effective depth this module's resolution
//! carries, which a caller can raise by what it presents but never lower.
//!
//! ## The handle
//!
//! ```text
//! handle  = "brr_" "v1" "." kid "." sealed
//! kid     = 1*16( a-z / 0-9 / "-" )      the keyring version that sealed it
//!                                        (16 is the keyring's MAX_KID_LEN)
//! sealed  = base64url, no padding, canonical, of
//!           nonce (24 random bytes) ‖ ciphertext ‖ Poly1305 tag (16 bytes)
//! ```
//!
//! The plaintext is compact JSON (`root`, `dep`, `prn`, `sys`, `by`, `iat`,
//! `exp`, in that order) padded with spaces to a multiple of 64 bytes, so
//! the handle's length tells principals of different lengths apart only
//! by bucket. The associated data is `"brr\0" ‖ "v1" ‖ "\0" ‖ kid ‖ "\0" ‖
//! tenant`: a handle of another tenant, or one whose header was edited to
//! name another key or version, does not open. The key is the keyring's
//! run-handle key of that version for the tenant; a rotation makes the old
//! version decrypt-only, and the keyring keeps it for at least a handle's
//! lifetime, so a handle issued before a rotation verifies until it
//! expires.

use std::sync::{Arc, LazyLock, Weak};

use axum::http::{HeaderMap, HeaderValue};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use brutor_keyring::zeroize::Zeroizing;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use ulid::Ulid;

use crate::models::auth::{AuthContext, CredentialKind};
use crate::services::AppState;
use crate::services::a2a_delegation::{self, CallChain, ChainKeys, TraceContinuity};
use crate::services::carried_continuity;
use crate::services::refusal_envelope;

// ---------------------------------------------------------------------------
// Constants and vocabulary
// ---------------------------------------------------------------------------

/// A run's sliding lifetime: a handle expires this long after the response
/// that issued it, as the run's counters expire this long after its last
/// step.
pub const RUN_TTL_SECS: i64 = crate::services::cache::usage_state::RUN_TTL_SECS as i64;

/// The lifetime of the handle a run opening returns, and of its open-run
/// entry, until the run takes its first step: an opened run that is never
/// used frees its slot after ten minutes.
pub const RUN_OPEN_UNUSED_TTL_SECS: i64 = 600;

/// What every handle starts with. A run id that starts with it is only ever
/// read as a handle, never as an asserted run id.
pub const HANDLE_PREFIX: &str = "brr_";

/// The one handle format.
pub const HANDLE_VERSION: &str = "v1";

/// The start of the associated data.
const AD_PREFIX: &[u8] = b"brr\0";

/// The start of the context the run-handle key is derived for (the tenant
/// id follows it).
pub const HANDLE_KEY_CONTEXT_PREFIX: &[u8] = b"brutor-run-handle-v1\0";

/// The plaintext is padded with spaces to a multiple of this.
pub const PAD_BLOCK: usize = 64;

/// The largest plaintext, after padding.
pub const MAX_HANDLE_PLAINTEXT: usize = 1024;

/// The longest value read as a handle; anything longer is refused before it
/// is decoded. A well-formed handle is at most 1443 bytes.
pub const MAX_HANDLE_LEN: usize = 2048;

const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;

/// The shortest and longest decoded sealed part: nonce, tag and one to
/// sixteen 64-byte blocks of plaintext.
pub const MIN_SEALED_LEN: usize = NONCE_LEN + TAG_LEN + PAD_BLOCK;
pub const MAX_SEALED_LEN: usize = NONCE_LEN + TAG_LEN + MAX_HANDLE_PLAINTEXT;

/// The longest key id a handle carries: the keyring's own limit, so every
/// key id the keyring makes is one a handle can carry.
pub use brutor_keyring::MAX_KID_LEN;

/// The deepest delegation a handle records.
pub const MAX_DEP: u32 = 64;

/// The clock skew a handle's issue time is accepted with.
pub const SKEW_SECS: i64 = 60;

/// The longest principal reference and AI System id a handle carries.
pub const MAX_PRINCIPAL_LEN: usize = 512;
pub const MAX_AI_SYSTEM_ID_LEN: usize = 255;

/// The longest asserted run id, in bytes after trimming.
pub const MAX_ASSERTED_RUN_ID_LEN: usize = a2a_delegation::MAX_RUN_ID_LEN;

/// The longest asserted session id, in bytes after trimming.
pub const MAX_ASSERTED_SESSION_ID_LEN: usize = a2a_delegation::MAX_SESSION_ID_LEN;

/// How a run was opened (the handle's `by`).
pub mod opened_by {
    /// `POST /v1/runs`.
    pub const API: &str = "api";
    /// The run's first governed step: minted, asserted or joined by chain.
    pub const FIRST_CALL: &str = "first_call";
}

/// Whether `value` is an `opened_by` name: `^[a-z][a-z_]{1,31}$`.
pub fn is_opened_by(value: &str) -> bool {
    let bytes = value.as_bytes();
    (2..=32).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || *b == b'_')
}

/// Whether an extension may open a run under `name`: a valid name that is
/// neither of the gateway's own (`api`, `first_call`).
pub fn extension_may_open_as(name: &str) -> bool {
    is_opened_by(name) && name != opened_by::API && name != opened_by::FIRST_CALL
}

/// How a step joined its run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Continuity {
    /// It presented a valid run handle.
    Handle,
    /// It presented a verified delegation chain.
    Chain,
    /// It asserted a run id of its own.
    Asserted,
    /// It presented nothing usable: a new run.
    Minted,
}

impl Continuity {
    /// The wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            Continuity::Handle => "handle",
            Continuity::Chain => "chain",
            Continuity::Asserted => "asserted",
            Continuity::Minted => "minted",
        }
    }

    /// The continuity a sealed `trace_continuity` value stands for.
    pub fn of(trace: TraceContinuity) -> Self {
        match trace {
            TraceContinuity::Handle => Continuity::Handle,
            TraceContinuity::Verified => Continuity::Chain,
            TraceContinuity::ClientAsserted => Continuity::Asserted,
            TraceContinuity::Minted
            | TraceContinuity::ClientDropped
            | TraceContinuity::SigFailed => Continuity::Minted,
        }
    }
}

/// Where a step's effective delegation depth came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DepthSource {
    /// The verified chain's depth.
    Chain,
    /// The depth sealed in the presented handle.
    Handle,
    /// The principal's delegated floor, larger than what it presented.
    Floor,
    /// A new root: depth 0.
    Root,
}

impl DepthSource {
    /// The wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            DepthSource::Chain => "chain",
            DepthSource::Handle => "handle",
            DepthSource::Floor => "floor",
            DepthSource::Root => "root",
        }
    }
}

// ---------------------------------------------------------------------------
// The principal
// ---------------------------------------------------------------------------

/// The caller's stable principal: what a run is keyed by, unchanged across
/// every refresh of a short-lived credential.
///
/// * `agent:<id>` for any credential that acts as an agent (a workload
///   token, a Brutor token, an X.509 workload certificate, an agent-bound
///   API key);
/// * `api_key:<id>` for a plain API key;
/// * `session:<token type>:<user id>` for a person's session;
/// * `mcp_oauth:<identity provider>:<subject>` for an access token of the
///   OAuth facade (the federated person's credential, as its reference);
/// * none for the platform's own credential, an anonymous caller, and a
///   workload credential that names no agent.
///
/// Never the credential reference: a Brutor token's or a certificate's
/// reference changes on every refresh. Every id is at most 255 characters
/// (the columns they come from), so a reference is at most 512.
pub fn principal_ref(auth: &AuthContext) -> Option<String> {
    // No catch-all arm: a new kind of credential does not compile until it
    // says what principal it is.
    match auth.credential_kind {
        CredentialKind::PlatformService | CredentialKind::Anonymous => None,
        CredentialKind::ApiKey
        | CredentialKind::WorkloadToken
        | CredentialKind::X509Svid
        | CredentialKind::BrutorToken
        | CredentialKind::HumanSession
        | CredentialKind::McpOAuthToken => {
            if let Some(agent) = auth.actor_agent_id.as_deref().filter(|a| !a.is_empty()) {
                return Some(format!("agent:{agent}"));
            }
            match auth.credential_kind {
                CredentialKind::ApiKey => auth
                    .api_key_id
                    .as_deref()
                    .filter(|k| !k.is_empty())
                    .map(|key| format!("api_key:{key}")),
                CredentialKind::HumanSession => {
                    match (auth.session_token_type, auth.gateway_user_id.as_deref()) {
                        (Some(kind), Some(user)) if !kind.is_empty() && !user.is_empty() => {
                            Some(format!("session:{kind}:{user}"))
                        }
                        _ => None,
                    }
                }
                // The facade's token names the federated subject; its
                // reference is the same on every token issued for it.
                CredentialKind::McpOAuthToken => auth
                    .credential_ref
                    .as_deref()
                    .filter(|r| !r.is_empty())
                    .map(str::to_owned),
                // A workload credential that names no agent has no stable
                // principal.
                CredentialKind::WorkloadToken
                | CredentialKind::X509Svid
                | CredentialKind::BrutorToken
                | CredentialKind::PlatformService
                | CredentialKind::Anonymous => None,
            }
        }
    }
}

/// The principal of a recorded step, from its sealed columns:
/// `agent:<actor_agent_id>` when an agent acted and the credential is
/// neither the platform's own nor anonymous; else the credential reference
/// of an API key (`api_key:<id>`) or a person's session; else none.
pub fn principal_of_row(
    actor_agent_id: Option<&str>,
    credential_kind: Option<&str>,
    credential_ref: Option<&str>,
) -> Option<String> {
    let kind = credential_kind.map(|k| (k, CredentialKind::parse(k)));
    let outside = matches!(
        kind,
        Some((
            _,
            Some(CredentialKind::PlatformService | CredentialKind::Anonymous)
        ))
    );
    if let Some(agent) = actor_agent_id.filter(|a| !a.is_empty())
        && !outside
    {
        return Some(format!("agent:{agent}"));
    }
    match kind {
        Some((
            _,
            Some(
                CredentialKind::ApiKey
                | CredentialKind::HumanSession
                | CredentialKind::McpOAuthToken,
            ),
        )) => credential_ref.filter(|r| !r.is_empty()).map(str::to_owned),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// The run-handle keys
// ---------------------------------------------------------------------------

/// A run-handle key: 32 bytes, wiped when dropped.
#[derive(Clone)]
pub struct HandleKey(Zeroizing<[u8; 32]>);

impl HandleKey {
    /// A key from its bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new(self.0.as_ref().into())
    }
}

impl std::fmt::Debug for HandleKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HandleKey(..)")
    }
}

/// What a key version may do for a handle at a given time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandleKeyState {
    /// It seals new handles and opens them.
    Active,
    /// It opens handles it sealed before a rotation; it seals none.
    DecryptOnly,
    /// It opens nothing: unknown, retired, or staged and not yet active.
    Unusable,
}

/// Why no handle key is available.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HandleKeyError {
    /// The keyring's encrypting version has an id a handle cannot carry.
    #[error(
        "the keyring's encrypting version {0:?} has a key id a run handle cannot carry \
         (1 to {MAX_KID_LEN} characters of a-z, 0-9 and '-')"
    )]
    KidNotCarriable(String),
    /// The keyring did not derive the key.
    #[error("the run-handle key is not available: {0}")]
    Unavailable(String),
}

/// Where run-handle keys come from: the installation keyring in the
/// gateway ([`KeyringHandleKeys`]), fixed test material in the shared
/// cases.
pub trait HandleKeys: Send + Sync {
    /// The version that seals at `now`.
    fn issuing_kid(&self, now: i64) -> Result<String, HandleKeyError>;
    /// What version `kid` may do at `now`.
    fn state(&self, kid: &str, now: i64) -> HandleKeyState;
    /// The key of version `kid` for `tenant_id`.
    fn key(&self, kid: &str, tenant_id: &str) -> Result<HandleKey, HandleKeyError>;
}

/// Whether `kid` is a key id a handle carries: 1 to [`MAX_KID_LEN`]
/// characters of `a-z`, `0-9` and `-`.
pub fn is_handle_kid(kid: &str) -> bool {
    (1..=MAX_KID_LEN).contains(&kid.len())
        && kid
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The context a version's run-handle key is derived for: the purpose's
/// prefix and the tenant id.
pub fn handle_key_context(tenant_id: &str) -> Vec<u8> {
    let mut context = Vec::with_capacity(HANDLE_KEY_CONTEXT_PREFIX.len() + tenant_id.len());
    context.extend_from_slice(HANDLE_KEY_CONTEXT_PREFIX);
    context.extend_from_slice(tenant_id.as_bytes());
    context
}

/// The derived keys, per keyring handle, key version and tenant. A
/// version's material never changes (the keyring refuses a change that
/// alters it), so an entry is never stale; whether the version may still be
/// used is asked of the keyring on every handle, so a rotation or a
/// retirement applies at once. Bounded: one entry per version and tenant
/// in use.
type KeyCacheKey = (usize, String, String);
type KeyCacheValue = (Weak<brutor_keyring::KeyringHandle>, HandleKey);
static KEY_CACHE: LazyLock<moka::sync::Cache<KeyCacheKey, KeyCacheValue>> =
    LazyLock::new(|| moka::sync::Cache::builder().max_capacity(10_000).build());

/// The run-handle keys of the installation keyring: the keyring's
/// `run-handle` purpose, the version's key for the tenant.
pub struct KeyringHandleKeys<'a> {
    encryption: &'a crate::services::encryption::EncryptionService,
}

impl<'a> KeyringHandleKeys<'a> {
    /// The keys of the keyring `encryption` uses.
    pub fn new(encryption: &'a crate::services::encryption::EncryptionService) -> Self {
        Self { encryption }
    }
}

impl HandleKeys for KeyringHandleKeys<'_> {
    fn issuing_kid(&self, now: i64) -> Result<String, HandleKeyError> {
        let kid = self
            .encryption
            .keyring()
            .current()
            .encrypting_kid(now)
            .to_owned();
        if !is_handle_kid(&kid) {
            return Err(HandleKeyError::KidNotCarriable(kid));
        }
        Ok(kid)
    }

    fn state(&self, kid: &str, now: i64) -> HandleKeyState {
        let ring = self.encryption.keyring().current();
        let Ok(version) = ring.decrypting(kid) else {
            return HandleKeyState::Unusable;
        };
        if ring.encrypting_kid(now) == kid {
            return HandleKeyState::Active;
        }
        match version.state() {
            // An active version a staged one has replaced by time, and a
            // decrypt-only one, open what they sealed.
            brutor_keyring::VersionState::Active | brutor_keyring::VersionState::DecryptOnly => {
                HandleKeyState::DecryptOnly
            }
            // A staged version becomes the encrypting one at its activation
            // time. Another replica whose clock is ahead may have sealed
            // under it already: accepted within the issue-time skew.
            brutor_keyring::VersionState::Staged
                if ring.encrypting_kid(now.saturating_add(SKEW_SECS)) == kid =>
            {
                HandleKeyState::Active
            }
            brutor_keyring::VersionState::Staged | brutor_keyring::VersionState::Retired => {
                HandleKeyState::Unusable
            }
        }
    }

    fn key(&self, kid: &str, tenant_id: &str) -> Result<HandleKey, HandleKeyError> {
        let handle = self.encryption.keyring();
        let id = (
            Arc::as_ptr(handle) as usize,
            kid.to_owned(),
            tenant_id.to_owned(),
        );
        if let Some((owner, key)) = KEY_CACHE.get(&id)
            && owner.upgrade().is_some_and(|o| Arc::ptr_eq(&o, handle))
        {
            return Ok(key);
        }
        let derived = self
            .encryption
            .derive_with(
                kid,
                brutor_keyring::Purpose::RunHandle,
                &handle_key_context(tenant_id),
            )
            .map_err(|e| HandleKeyError::Unavailable(e.to_string()))?;
        let key = HandleKey::from_bytes(*derived.key.expose());
        KEY_CACHE.insert(id, (Arc::downgrade(handle), key.clone()));
        Ok(key)
    }
}

/// The run-handle keys of the gateway's keyring.
pub fn handle_keys(state: &AppState) -> KeyringHandleKeys<'_> {
    KeyringHandleKeys::new(&state.encryption)
}

/// Whether the keyring can issue handles at all: its encrypting version has
/// an id a handle carries. A start check and a readiness answer.
pub fn check_keyring(keys: &dyn HandleKeys, now: i64) -> Result<(), HandleKeyError> {
    keys.issuing_kid(now).map(|_| ())
}

// ---------------------------------------------------------------------------
// The handle: seal and open
// ---------------------------------------------------------------------------

/// What a handle says, in the plaintext's member order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HandleClaims {
    /// The run's root task id.
    #[serde(serialize_with = "serialize_ulid")]
    pub root: Ulid,
    /// The delegation depth at which this principal acts in the run.
    pub dep: u32,
    /// The principal the handle was issued to.
    pub prn: String,
    /// The AI System the run was opened in.
    pub sys: Option<String>,
    /// How the run was opened.
    pub by: String,
    /// When the handle was issued, Unix seconds.
    pub iat: i64,
    /// When it expires, Unix seconds.
    pub exp: i64,
}

fn serialize_ulid<S: serde::Serializer>(root: &Ulid, s: S) -> Result<S::Ok, S::Error> {
    s.collect_str(root)
}

/// The plaintext as it is read back: every member present exactly once,
/// nothing else, each of its type. `sys` is required but may be `null`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadClaims {
    root: String,
    dep: u32,
    prn: String,
    sys: Nullable,
    by: String,
    iat: i64,
    exp: i64,
}

/// A member that must be present and may be `null`.
#[derive(Debug, Deserialize)]
struct Nullable(Option<String>);

/// Why a handle was not issued.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IssueError {
    #[error("{0}")]
    Key(#[from] HandleKeyError),
    #[error("the handle's {0} is not a legal value")]
    Illegal(&'static str),
    #[error("the system random source failed")]
    Random,
    #[error("the handle could not be sealed")]
    Seal,
}

fn associated_data(kid: &str, tenant_id: &str) -> Vec<u8> {
    let mut ad = Vec::with_capacity(AD_PREFIX.len() + 4 + kid.len() + tenant_id.len());
    ad.extend_from_slice(AD_PREFIX);
    ad.extend_from_slice(HANDLE_VERSION.as_bytes());
    ad.push(0);
    ad.extend_from_slice(kid.as_bytes());
    ad.push(0);
    ad.extend_from_slice(tenant_id.as_bytes());
    ad
}

/// The padded plaintext of `claims`, refusing what no verifier would accept.
fn plaintext(claims: &HandleClaims) -> Result<Vec<u8>, IssueError> {
    if claims.dep > MAX_DEP {
        return Err(IssueError::Illegal("depth"));
    }
    if claims.prn.is_empty() || claims.prn.len() > MAX_PRINCIPAL_LEN {
        return Err(IssueError::Illegal("principal"));
    }
    if claims
        .sys
        .as_deref()
        .is_some_and(|s| s.len() > MAX_AI_SYSTEM_ID_LEN)
    {
        return Err(IssueError::Illegal("AI System"));
    }
    if !is_opened_by(&claims.by) {
        return Err(IssueError::Illegal("opener"));
    }
    if claims.exp - claims.iat > RUN_TTL_SECS || claims.exp < claims.iat {
        return Err(IssueError::Illegal("lifetime"));
    }
    let mut text = serde_json::to_vec(claims).map_err(|_| IssueError::Illegal("payload"))?;
    let padded = text.len().div_ceil(PAD_BLOCK) * PAD_BLOCK;
    if padded > MAX_HANDLE_PLAINTEXT {
        return Err(IssueError::Illegal("payload"));
    }
    text.resize(padded, b' ');
    Ok(text)
}

/// Seal `claims` under version `kid` for `tenant_id` with `nonce`. The
/// gateway's only caller is [`issue`], which passes a fresh random nonce.
pub(crate) fn issue_with(
    keys: &dyn HandleKeys,
    kid: &str,
    nonce: &[u8; NONCE_LEN],
    tenant_id: &str,
    claims: &HandleClaims,
) -> Result<String, IssueError> {
    if !is_handle_kid(kid) {
        return Err(HandleKeyError::KidNotCarriable(kid.to_owned()).into());
    }
    let text = Zeroizing::new(plaintext(claims)?);
    let key = keys.key(kid, tenant_id)?;
    let ad = associated_data(kid, tenant_id);
    let sealed = key
        .cipher()
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: &text,
                aad: &ad,
            },
        )
        .map_err(|_| IssueError::Seal)?;
    let mut raw = Vec::with_capacity(NONCE_LEN + sealed.len());
    raw.extend_from_slice(nonce);
    raw.extend_from_slice(&sealed);
    Ok(format!(
        "{HANDLE_PREFIX}{HANDLE_VERSION}.{kid}.{}",
        URL_SAFE_NO_PAD.encode(raw)
    ))
}

/// Seal `claims` for `tenant_id` under the version that seals at `now`,
/// with 192 fresh random bits from the operating system as the nonce.
pub fn issue_claims(
    keys: &dyn HandleKeys,
    tenant_id: &str,
    claims: &HandleClaims,
    now: i64,
) -> Result<String, IssueError> {
    use rand::TryRngCore as _;
    let kid = keys.issuing_kid(now)?;
    let mut nonce = [0u8; NONCE_LEN];
    rand::rngs::OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| IssueError::Random)?;
    issue_with(keys, &kid, &nonce, tenant_id, claims)
}

/// Issue the handle `claims` describe in `tenant_id`, on the gateway's
/// keyring (the version that seals at the claims' issue time).
pub fn issue(
    state: &AppState,
    tenant_id: &str,
    claims: &HandleClaims,
) -> Result<String, IssueError> {
    issue_claims(&handle_keys(state), tenant_id, claims, claims.iat)
}

/// What a handle that verified says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidHandle {
    pub root: Ulid,
    pub dep: u32,
    pub sys: Option<String>,
    pub by: String,
    pub iat: i64,
    pub exp: i64,
    pub kid: String,
}

/// The result of verifying a presented handle. A failure carries nothing of
/// the handle's content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandleCheck {
    /// Every check passed.
    Valid(ValidHandle),
    /// It expired: treated as absent (a new run).
    Expired { kid: String },
    /// It was issued to another principal.
    PrincipalMismatch { kid: String },
    /// It failed check `step` (1 to 5): treated as absent, recorded as a
    /// broken trace.
    SigFailed { step: u8 },
}

/// A handle that opened and read (checks 1 to 5), before its expiry and
/// principal are compared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Opened {
    pub(crate) kid: String,
    pub(crate) key_state: HandleKeyState,
    pub(crate) root: Ulid,
    pub(crate) dep: u32,
    pub(crate) prn: String,
    pub(crate) sys: Option<String>,
    pub(crate) by: String,
    pub(crate) iat: i64,
    pub(crate) exp: i64,
}

/// Whether `root` is a ULID as the issuer writes one: 26 upper-case
/// Crockford characters, the first at most `7`.
fn is_canonical_ulid(root: &str) -> bool {
    let bytes = root.as_bytes();
    bytes.len() == 26
        && (b'0'..=b'7').contains(&bytes[0])
        && bytes.iter().all(|b| {
            b.is_ascii_digit()
                || (b.is_ascii_uppercase() && !matches!(b, b'I' | b'L' | b'O' | b'U'))
        })
}

/// Open and read a handle: checks 1 to 5 of verification, in order. `Err`
/// names the check that failed.
pub(crate) fn open_handle(
    keys: &dyn HandleKeys,
    tenant_id: &str,
    value: &str,
    now: i64,
) -> Result<Opened, u8> {
    // 1. Size and grammar, and the sealed part's decoded size.
    if value.len() > MAX_HANDLE_LEN {
        return Err(1);
    }
    let rest = value.strip_prefix(HANDLE_PREFIX).ok_or(1u8)?;
    let mut parts = rest.split('.');
    let (Some(version), Some(kid), Some(sealed), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(1);
    };
    if version != HANDLE_VERSION || !is_handle_kid(kid) || sealed.is_empty() {
        return Err(1);
    }
    let raw = URL_SAFE_NO_PAD.decode(sealed).map_err(|_| 1u8)?;
    if !(MIN_SEALED_LEN..=MAX_SEALED_LEN).contains(&raw.len()) {
        return Err(1);
    }
    // 2. A version that opens handles.
    let key_state = keys.state(kid, now);
    if key_state == HandleKeyState::Unusable {
        return Err(2);
    }
    let key = keys.key(kid, tenant_id).map_err(|_| 2u8)?;
    // 3. The AEAD, under the request's tenant (constant-time tag check).
    let (nonce, sealed) = raw.split_at(NONCE_LEN);
    let ad = associated_data(kid, tenant_id);
    let text = Zeroizing::new(
        key.cipher()
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: sealed,
                    aad: &ad,
                },
            )
            .map_err(|_| 3u8)?,
    );
    // 4. The plaintext: whole blocks, a JSON object first, then only
    // spaces; exactly the members, each of its type and range.
    if !text.len().is_multiple_of(PAD_BLOCK) || text.first() != Some(&b'{') {
        return Err(4);
    }
    let mut stream = serde_json::Deserializer::from_slice(&text).into_iter::<ReadClaims>();
    let claims = match stream.next() {
        Some(Ok(claims)) => claims,
        _ => return Err(4),
    };
    if !text[stream.byte_offset()..].iter().all(|b| *b == b' ') {
        return Err(4);
    }
    if !is_canonical_ulid(&claims.root) || claims.dep > MAX_DEP || !is_opened_by(&claims.by) {
        return Err(4);
    }
    let root: Ulid = claims.root.parse().map_err(|_| 4u8)?;
    // 5. The times.
    if claims.iat > now.saturating_add(SKEW_SECS)
        || claims.exp.saturating_sub(claims.iat) > RUN_TTL_SECS
    {
        return Err(5);
    }
    Ok(Opened {
        kid: kid.to_owned(),
        key_state,
        root,
        dep: claims.dep,
        prn: claims.prn,
        sys: claims.sys.0,
        by: claims.by,
        iat: claims.iat,
        exp: claims.exp,
    })
}

/// Verify a presented handle with `keys` for the request's tenant and
/// principal at `now`: the seven checks, in order.
pub fn verify_with(
    keys: &dyn HandleKeys,
    tenant_id: &str,
    value: &str,
    principal_ref: Option<&str>,
    now: i64,
) -> HandleCheck {
    let opened = match open_handle(keys, tenant_id, value, now) {
        Ok(opened) => opened,
        Err(step) => return HandleCheck::SigFailed { step },
    };
    // 6. Expired: a new run, before any principal is compared.
    if now >= opened.exp {
        return HandleCheck::Expired { kid: opened.kid };
    }
    // 7. Issued to this principal. A caller with no principal holds no
    // handle.
    if principal_ref != Some(opened.prn.as_str()) {
        return HandleCheck::PrincipalMismatch { kid: opened.kid };
    }
    HandleCheck::Valid(ValidHandle {
        root: opened.root,
        dep: opened.dep,
        sys: opened.sys,
        by: opened.by,
        iat: opened.iat,
        exp: opened.exp,
        kid: opened.kid,
    })
}

/// [`verify_with`] on the gateway's keyring. A failed handle is counted by
/// the check it failed (`brutor_run_handle_rejected_total{step}`), nothing
/// of it logged.
pub fn verify(
    state: &AppState,
    tenant_id: &str,
    value: &str,
    principal_ref: Option<&str>,
    now: i64,
) -> HandleCheck {
    let check = verify_with(&handle_keys(state), tenant_id, value, principal_ref, now);
    if let HandleCheck::SigFailed { step } = check {
        count_rejected(step);
    }
    check
}

fn count_rejected(step: u8) {
    let step: &'static str = match step {
        1 => "1",
        2 => "2",
        3 => "3",
        4 => "4",
        _ => "5",
    };
    metrics::counter!("brutor_run_handle_rejected_total", "step" => step).increment(1);
}

/// The current time, Unix seconds.
pub fn now_secs() -> i64 {
    brutor_keyring::now()
}

// ---------------------------------------------------------------------------
// Resolution: which run a request belongs to
// ---------------------------------------------------------------------------

/// Which run a governed request belongs to, and how it joined it.
#[derive(Debug, Clone)]
pub struct RunResolution {
    /// The parent chain as it arrived, or a root.
    pub chain: CallChain,
    /// This step's own id.
    pub current_task_id: Ulid,
    /// The sealed column's value.
    pub trace_continuity: TraceContinuity,
    /// The caller's principal ([`principal_ref`]).
    pub principal_ref: Option<String>,
    /// How the run was opened: the presented handle's opener, else
    /// `first_call`.
    pub opened_by: String,
    /// The AI System a presented valid handle was opened in.
    pub handle_ai_system_id: Option<String>,
    /// A run this principal starts (minted and asserted roots).
    pub starts_run: bool,
    /// The depth of the verified context presented: the chain's depth, the
    /// handle's, else 0.
    pub presented_depth: u32,
    /// Where the presented depth came from.
    pub depth_source: DepthSource,
    /// The tenant the run is in (the handle's associated data).
    pub tenant_id: String,
    /// Who the caller is, for continuity: a principal, the platform's own
    /// service key, or neither.
    pub caller: crate::services::run_continuity::CallerClass,
}

impl RunResolution {
    /// How the step joined its run.
    pub fn continuity(&self) -> Continuity {
        Continuity::of(self.trace_continuity)
    }

    /// The run's root task id.
    pub fn root_task_id(&self) -> String {
        self.chain.root_task_id.to_string()
    }

    /// The depth every limit, row and outgoing chain reads: the step's
    /// effective depth, the larger of what it presented (a verified chain's
    /// depth, a valid handle's `dep`, else 0) and its principal's delegated
    /// floor ([`resolve`] reads the floor). The resolution's chain carries it,
    /// so every row the chain is put on and every chain forked from it is at
    /// this depth; nothing else computes a depth.
    pub fn depth(&self) -> u32 {
        self.chain.depth
    }

    /// Where [`Self::depth`] came from: the presented context's source, or
    /// [`DepthSource::Floor`] when the floor is the larger term.
    pub fn depth_source(&self) -> DepthSource {
        self.depth_source
    }

    /// The depth of the step this one delegates to: one below its own.
    pub fn forwarded_depth(&self) -> u32 {
        self.depth().saturating_add(1)
    }

    /// The chain a delegation from this step carries: forked from the run
    /// at [`Self::depth`] + 1, with `step` (this step's id) as the child's
    /// parent. A depth past the absolute cap is refused.
    pub fn outgoing_chain(&self, step: Ulid) -> Result<CallChain, a2a_delegation::DelegationError> {
        self.chain.fork_child(step)
    }

    /// The chain of a child of `step` in the run `root` (a surface whose
    /// step is in a run of its own naming, an A2A v1 task): at this step's
    /// depth + 1.
    pub fn child_chain_in(
        &self,
        root: Ulid,
        step: Ulid,
    ) -> Result<CallChain, a2a_delegation::DelegationError> {
        let mut chain = CallChain::root(root);
        chain.depth = self.depth();
        chain.fork_child(step)
    }

    /// Raise the step's depth to the principal's delegated floor when the
    /// floor is the larger term.
    fn apply_floor(&mut self, floor: u32) {
        if floor > self.chain.depth {
            self.chain.depth = floor.min(MAX_DEP);
            self.depth_source = DepthSource::Floor;
        }
    }

    /// The run attribution of the surface's refusal and outcome rows.
    pub fn run_attribution(&self) -> crate::services::llm_refusal::RunAttribution {
        crate::services::llm_refusal::RunAttribution::chain(
            &self.chain,
            &self.current_task_id.to_string(),
            self.trace_continuity,
        )
    }

    /// Put this step's place in its run on an audit row: the root, this
    /// step's id, its parent (when it continues a chain), the depth, the
    /// continuity, and the root kind of a root step.
    pub fn apply_to_row(
        &self,
        log: &mut crate::models::db::ProxyLogInsert,
        root_kind: Option<&str>,
    ) {
        crate::services::proxy_logger::apply_call_chain(
            log,
            &self.chain,
            &self.current_task_id.to_string(),
            self.trace_continuity,
            root_kind,
        );
        log.delegation_depth = Some(self.depth() as i32);
    }

    /// How this step joined its run, as a delegated call the gateway makes
    /// for it carries it beside its chain (`carried_continuity`), so the
    /// receiving route resolves its step as this one was resolved.
    pub fn carried(&self) -> carried_continuity::Carried {
        carried_continuity::Carried {
            trace_continuity: self.trace_continuity,
            depth_source: self.depth_source,
            handle_ai_system_id: self.handle_ai_system_id.clone(),
            opened_by: self.opened_by.clone(),
        }
    }

    /// The header a delegated call the gateway makes for this step carries
    /// beside the chain it presents (this step's own, or a child of it),
    /// whose signature header value is `chain_sig`: `carried` (how this step
    /// joined its run, [`Self::carried`]), for this step's principal. `None`
    /// when the keyring gives no key; the call then carries no chain.
    pub fn carried_header(
        &self,
        state: &AppState,
        chain_sig: &str,
        carried: &carried_continuity::Carried,
    ) -> Option<(&'static str, String)> {
        carried_continuity::header(
            &state.encryption,
            &self.tenant_id,
            chain_sig,
            self.principal_ref.as_deref(),
            carried,
        )
        .map(|value| (carried_continuity::HEADER, value))
    }

    /// Whether this step is the first of its run's tree: no delegation
    /// above it.
    pub fn is_root_step(&self) -> bool {
        self.depth() == 0
    }

    /// The scope the run step judges this step in: the run, this step's
    /// task id, the root kind of a root step, the depth, the principal and
    /// whether the step starts its run, how it joined it.
    pub fn run_scope(&self, root_kind: Option<&str>) -> crate::services::run_controls::RunScope {
        crate::services::run_controls::RunScope {
            run_id: self.root_task_id(),
            parent_task_id: Some(self.current_task_id.to_string()),
            root_kind: root_kind.map(str::to_owned),
            depth: self.depth(),
            depth_source: self.depth_source,
            principal_ref: self.principal_ref.clone(),
            starts_run: self.starts_run,
            continuity: self.continuity(),
            handle_ai_system_id: self.handle_ai_system_id.clone(),
            caller: self.caller,
            opened_by: self.opened_by.clone(),
            depth_binding: depth_binding(self),
        }
    }

    /// A request that presented no run is a step of the run its surface
    /// names for it (an A2A v1 task the call lands on is its own run): that
    /// run replaces the new root. A run the request presented is kept.
    pub fn adopt_task_run(&mut self, root: Ulid) {
        if self.continuity() == Continuity::Minted {
            let depth = self.chain.depth;
            self.chain = CallChain::root(root);
            self.chain.depth = depth;
        }
    }

    /// A new root for a test that needs a run with no request behind it.
    /// Running code never builds a resolution itself (the run-identity
    /// guard forbids this name outside this module): it resolves one.
    #[doc(hidden)]
    pub fn root_for_tests(tenant_id: &str) -> Self {
        Self::minted(tenant_id, None, Ulid::new(), TraceContinuity::Minted)
    }

    /// A step that starts a new run with no context: a minted root.
    pub(crate) fn minted(
        tenant_id: &str,
        principal_ref: Option<&str>,
        current_task_id: Ulid,
        trace_continuity: TraceContinuity,
    ) -> Self {
        Self {
            chain: CallChain::root(current_task_id),
            current_task_id,
            trace_continuity,
            principal_ref: principal_ref.map(str::to_owned),
            opened_by: opened_by::FIRST_CALL.to_owned(),
            handle_ai_system_id: None,
            starts_run: true,
            presented_depth: 0,
            depth_source: DepthSource::Root,
            tenant_id: tenant_id.to_owned(),
            caller: caller_of(principal_ref),
        }
    }
}

/// The caller class a resolution starts from: a principal's, else one
/// without a principal ([`resolve`] names the platform's own key).
fn caller_of(principal_ref: Option<&str>) -> crate::services::run_continuity::CallerClass {
    match principal_ref {
        Some(_) => crate::services::run_continuity::CallerClass::Principal,
        None => crate::services::run_continuity::CallerClass::Unidentified,
    }
}

/// Why a request's run context was refused at resolution: it presented a
/// valid handle issued to another principal (or it has none), or it
/// asserted a run id the keyring gives no key for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunContextRefusal {
    PrincipalMismatch,
    /// The request asserts a run id and the keyring gives no asserted-id
    /// key ([`crate::services::asserted_id_key`]): the run it names cannot
    /// be told, so the step is refused, never resolved as another run.
    AssertedIdKeyUnavailable,
}

/// A request asserts a session id and the keyring gives no asserted-id key:
/// the session it names cannot be told (fail closed, never another session).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssertedIdKeyUnavailable;

/// A header's value as text: UTF-8, not only visible ASCII (an asserted id
/// may be any text). `None` when absent or not UTF-8.
fn header_text<'h>(headers: &'h HeaderMap, name: &str) -> Option<&'h str> {
    headers
        .get(name)
        .and_then(|v| std::str::from_utf8(v.as_bytes()).ok())
}

/// What a resolution reads besides the request's headers.
struct ResolveInput<'a> {
    keys: &'a dyn HandleKeys,
    /// The tenant's call-chain keys: the version a chain names.
    chain_keys: &'a dyn ChainKeys,
    /// The tenant's key of the asserted run ids; `None` when the keyring
    /// gives none (an asserted run id is then refused).
    asserted_key: Option<&'a [u8]>,
    /// The tenant's carried-continuity keys
    /// ([`carried_continuity::verifying_keys`]); none when the keyring gives
    /// none, and a carried value then verifies under none (fail closed).
    carried_keys: &'a [brutor_keyring::DerivedKey],
    tenant_id: &'a str,
    principal_ref: Option<&'a str>,
    now: i64,
}

/// [`resolve`] with the keys, the delegation key and the clock passed in.
/// `on_rejected` hears the check a presented handle failed.
fn resolve_inner(
    input: &ResolveInput<'_>,
    headers: &HeaderMap,
    current_task_id: Ulid,
    on_rejected: &dyn Fn(u8),
) -> Result<RunResolution, RunContextRefusal> {
    let ResolveInput {
        keys,
        chain_keys,
        asserted_key,
        carried_keys,
        tenant_id,
        principal_ref,
        now,
    } = *input;
    let getter = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    // 1. A delegation chain outranks everything; a handle or run id beside
    // it is ignored.
    if a2a_delegation::chain_presented(&getter) {
        // Trusted only when issued for this request's principal and not yet
        // expired: a chain an upstream received (issued for nobody), one
        // issued for another principal, and one past its expiry are spoofed
        // chains (a new root, sig_failed).
        let (chain, trace) =
            a2a_delegation::read_chain(&getter, chain_keys, principal_ref, now, current_task_id);
        if trace == TraceContinuity::Verified {
            let presented_depth = chain.depth;
            // A virtual server's delegated call: the step joins the run as
            // the caller's own request did, never as a verified chain it did
            // not present (`carried_continuity`). A carried value that does
            // not verify is a spoofed chain.
            if let Some(value) = header_text(headers, carried_continuity::HEADER) {
                let chain_sig = header_text(headers, a2a_delegation::HEADER_SIG).unwrap_or("");
                let Some(carried) = carried_continuity::verify_any(
                    carried_keys,
                    chain_sig,
                    principal_ref,
                    value,
                    now,
                ) else {
                    tracing::warn!(
                        tenant_id,
                        "a delegated call's carried continuity does not verify; a new root (sig_failed)"
                    );
                    return Ok(RunResolution::minted(
                        tenant_id,
                        principal_ref,
                        current_task_id,
                        TraceContinuity::SigFailed,
                    ));
                };
                return Ok(RunResolution {
                    chain,
                    current_task_id,
                    trace_continuity: carried.trace_continuity,
                    principal_ref: principal_ref.map(str::to_owned),
                    opened_by: carried.opened_by,
                    handle_ai_system_id: carried.handle_ai_system_id,
                    starts_run: false,
                    presented_depth,
                    depth_source: carried.depth_source,
                    tenant_id: tenant_id.to_owned(),
                    caller: caller_of(principal_ref),
                });
            }
            return Ok(RunResolution {
                chain,
                current_task_id,
                trace_continuity: trace,
                principal_ref: principal_ref.map(str::to_owned),
                opened_by: opened_by::FIRST_CALL.to_owned(),
                handle_ai_system_id: None,
                starts_run: false,
                presented_depth,
                depth_source: DepthSource::Chain,
                tenant_id: tenant_id.to_owned(),
                caller: caller_of(principal_ref),
            });
        }
        return Ok(RunResolution::minted(
            tenant_id,
            principal_ref,
            current_task_id,
            trace,
        ));
    }
    let presented = header_text(headers, a2a_delegation::HEADER_RUN_ID)
        .map(str::trim)
        .filter(|v| !v.is_empty());
    match presented {
        // 2. A handle: only ever read as one.
        Some(value) if value.starts_with(HANDLE_PREFIX) => {
            match verify_with(keys, tenant_id, value, principal_ref, now) {
                HandleCheck::Valid(handle) => Ok(RunResolution {
                    chain: CallChain {
                        depth: handle.dep,
                        ..CallChain::root(handle.root)
                    },
                    current_task_id,
                    trace_continuity: TraceContinuity::Handle,
                    principal_ref: principal_ref.map(str::to_owned),
                    opened_by: handle.by,
                    handle_ai_system_id: handle.sys,
                    starts_run: false,
                    presented_depth: handle.dep,
                    depth_source: DepthSource::Handle,
                    tenant_id: tenant_id.to_owned(),
                    caller: caller_of(principal_ref),
                }),
                HandleCheck::PrincipalMismatch { .. } => Err(RunContextRefusal::PrincipalMismatch),
                HandleCheck::Expired { .. } => Ok(RunResolution::minted(
                    tenant_id,
                    principal_ref,
                    current_task_id,
                    TraceContinuity::Minted,
                )),
                HandleCheck::SigFailed { step } => {
                    on_rejected(step);
                    Ok(RunResolution::minted(
                        tenant_id,
                        principal_ref,
                        current_task_id,
                        TraceContinuity::SigFailed,
                    ))
                }
            }
        }
        // 3. An asserted id, bound to the caller's principal. No principal,
        // nothing to bind it to: a new root.
        Some(value) if value.len() <= MAX_ASSERTED_RUN_ID_LEN => match principal_ref {
            Some(principal) => {
                let Some(asserted_key) = asserted_key else {
                    return Err(RunContextRefusal::AssertedIdKeyUnavailable);
                };
                let root = a2a_delegation::derive_asserted_root(asserted_key, principal, value);
                Ok(RunResolution {
                    chain: CallChain::root(root),
                    trace_continuity: TraceContinuity::ClientAsserted,
                    ..RunResolution::minted(
                        tenant_id,
                        principal_ref,
                        current_task_id,
                        TraceContinuity::ClientAsserted,
                    )
                })
            }
            None => Ok(RunResolution::minted(
                tenant_id,
                principal_ref,
                current_task_id,
                TraceContinuity::Minted,
            )),
        },
        // 4. Nothing usable: a new root.
        _ => Ok(RunResolution::minted(
            tenant_id,
            principal_ref,
            current_task_id,
            TraceContinuity::Minted,
        )),
    }
}

/// A tenant's keys a resolution reads besides the run-handle keys.
pub struct TenantKeys<'a> {
    /// The call-chain keys: the version a chain names
    /// ([`chain_keys`] in the gateway).
    pub chain: &'a dyn ChainKeys,
    /// The key of the asserted run ids and sessions ([`asserted_id_key`]);
    /// `None` when the keyring gives none: a request that asserts a run id
    /// is refused.
    pub asserted: Option<&'a [u8]>,
    /// The carried-continuity keys ([`carried_continuity::verifying_keys`]).
    pub carried: &'a [brutor_keyring::DerivedKey],
}

/// [`resolve`] with the run-handle keys, the tenant's other keys, the
/// caller's principal and the clock passed in.
pub fn resolve_with(
    keys: &dyn HandleKeys,
    tenant_keys: &TenantKeys<'_>,
    tenant_id: &str,
    principal_ref: Option<&str>,
    headers: &HeaderMap,
    now: i64,
) -> Result<RunResolution, RunContextRefusal> {
    resolve_inner(
        &ResolveInput {
            keys,
            chain_keys: tenant_keys.chain,
            asserted_key: tenant_keys.asserted,
            carried_keys: tenant_keys.carried,
            tenant_id,
            principal_ref,
            now,
        },
        headers,
        Ulid::new(),
        &|_| {},
    )
}

/// The tenant's carried-continuity keys, read only for a request that
/// carries a value: a value no key verifies is a spoofed chain (a new root,
/// `sig_failed`), so a keyring that gives none fails closed.
fn carried_keys(
    state: &AppState,
    tenant_id: &str,
    headers: &HeaderMap,
) -> Vec<brutor_keyring::DerivedKey> {
    if !headers.contains_key(carried_continuity::HEADER) {
        return Vec::new();
    }
    carried_continuity::verifying_keys(&state.encryption, tenant_id).unwrap_or_else(|e| {
        tracing::error!(
            tenant_id,
            error = %e,
            "no carried-continuity key: a carried value verifies under none"
        );
        Vec::new()
    })
}

/// The tenant's key of the asserted runs and sessions (`X-Brutor-Run-Id`,
/// `X-Brutor-Session-Id`): the keyring's `asserted-id` purpose, which does
/// not rotate ([`crate::services::asserted_id_key`]).
pub fn asserted_id_key(
    state: &AppState,
    tenant_id: &str,
) -> Result<brutor_keyring::DerivedKey, crate::services::encryption::EncryptionError> {
    crate::services::asserted_id_key::key(&state.encryption, tenant_id)
}

/// The asserted-id key a request needs: read only for a request that
/// asserts a run id or a session id. `None` when it asserts neither, or
/// when the keyring gives none (logged; what it asserts is then refused).
fn asserted_key_for(
    state: &AppState,
    tenant_id: &str,
    headers: &HeaderMap,
) -> Option<brutor_keyring::DerivedKey> {
    if !crate::services::asserted_id_key::asserts_an_id(headers) {
        return None;
    }
    asserted_id_key(state, tenant_id)
        .map_err(|e| {
            tracing::error!(
                tenant_id,
                error = %e,
                "no asserted-id key: an asserted run or session is refused"
            );
        })
        .ok()
}

/// The tenant's key a call chain is signed with now: the keyring's
/// encrypting version of the `call-chain` purpose
/// ([`crate::services::chain_key::signing_key`]). `None` when the keyring
/// gives none: the call then carries no chain (fail closed; the receiver
/// resolves it as a call of its own, never as a continuation).
pub fn chain_signing_key(state: &AppState, tenant_id: &str) -> Option<brutor_keyring::DerivedKey> {
    crate::services::chain_key::signing_key(&state.encryption, tenant_id)
        .map_err(|e| {
            tracing::error!(
                tenant_id,
                error = %e,
                "no call-chain key: the call carries no chain"
            );
        })
        .ok()
}

/// The tenant's call-chain keys: the keyring version a chain names, while
/// the keyring lets it verify.
pub fn chain_keys<'a>(
    state: &'a AppState,
    tenant_id: &'a str,
) -> crate::services::chain_key::KeyringChainKeys<'a> {
    crate::services::chain_key::KeyringChainKeys::new(&state.encryption, tenant_id)
}

/// The run a request belongs to, from what it presents, in this order: a
/// delegation chain; a run handle (`X-Brutor-Run-Id: brr_…`); an asserted
/// run id bound to the caller's principal; nothing (a new run). The session
/// the request asserted (`X-Brutor-Session-Id`), bound to the same
/// principal, is resolved with it, so every row of the request names it.
///
/// `auth` is authenticated and judged: the run is resolved only for a
/// caller the identity policy admitted. `Err` only when the request
/// presents a valid handle issued to another principal; the refusal's row
/// is written here (on a new root), so every surface writes the same one.
pub async fn resolve(
    state: &AppState,
    auth: &AuthContext,
    headers: &HeaderMap,
    tenant_id: &str,
) -> Result<RunResolution, RunRefused> {
    let principal = principal_ref(auth);
    let asserted = asserted_key_for(state, tenant_id, headers);
    let asserted_key = asserted.as_ref().map(|k| k.key.expose().as_slice());
    match resolve_session_with(asserted_key, principal.as_deref(), headers) {
        Ok(Some(session)) => {
            crate::middleware::run_end::set_resolved_session(session.to_string());
        }
        Ok(None) => {}
        Err(AssertedIdKeyUnavailable) => {
            return Err(asserted_key_refused(
                state,
                auth,
                tenant_id,
                principal.as_deref(),
            ));
        }
    }
    let carried_keys = carried_keys(state, tenant_id, headers);
    let resolved = resolve_inner(
        &ResolveInput {
            keys: &handle_keys(state),
            chain_keys: &chain_keys(state, tenant_id),
            asserted_key,
            carried_keys: &carried_keys,
            tenant_id,
            principal_ref: principal.as_deref(),
            now: now_secs(),
        },
        headers,
        Ulid::new(),
        &count_rejected,
    );
    match resolved {
        Ok(mut run) => {
            run.caller = crate::services::run_continuity::CallerClass::of(auth);
            resume_held_run(state, auth, headers, tenant_id, &mut run).await;
            if let Err(refusal) = apply_delegated_floor(state, tenant_id, &mut run).await {
                record_refused(state, auth, &refusal, &run);
                return Err(RunRefused { refusal });
            }
            crate::middleware::run_end::set_depth_source(run.depth_source.as_str());
            Ok(run)
        }
        Err(RunContextRefusal::PrincipalMismatch) => {
            let refusal = principal_mismatch(state, auth, tenant_id).await;
            let run = RunResolution::minted(
                tenant_id,
                principal.as_deref(),
                Ulid::new(),
                TraceContinuity::Minted,
            );
            record_refused(state, auth, &refusal, &run);
            Err(RunRefused { refusal })
        }
        Err(RunContextRefusal::AssertedIdKeyUnavailable) => Err(asserted_key_refused(
            state,
            auth,
            tenant_id,
            principal.as_deref(),
        )),
    }
}

/// The refusal of a request that asserts a run or a session the keyring
/// gives no key for, its row written on a new root.
fn asserted_key_refused(
    state: &AppState,
    auth: &AuthContext,
    tenant_id: &str,
    principal: Option<&str>,
) -> RunRefused {
    let refusal = RunIdentityRefusal::AssertedIdKeyUnavailable;
    let run = RunResolution::minted(tenant_id, principal, Ulid::new(), TraceContinuity::Minted);
    record_refused(state, auth, &refusal, &run);
    RunRefused { refusal }
}

/// The milliseconds of a run's lifetime, for the delegated floor.
fn now_ms() -> i64 {
    crate::services::cache::usage_state::now_epoch_ms()
}

/// The principal's delegated floor joins the step: one atomic step on the
/// shared store refreshes the principal's binding in the run, if it has
/// one, and reads the floor, which raises the step's depth when it is the
/// larger term. Resolving binds nothing: the binding a verified chain asks
/// for ([`depth_binding`]) is made by the step's admission, so a step that
/// is refused (over a depth cap, by any gate) never raises its principal's
/// floor. A step with no principal has no floor. A store that cannot be
/// reached refuses the step (`503`): the depth is never read as 0.
async fn apply_delegated_floor(
    state: &AppState,
    tenant_id: &str,
    run: &mut RunResolution,
) -> Result<(), RunIdentityRefusal> {
    let Some(principal) = run.principal_ref.clone() else {
        return Ok(());
    };
    let floor = read_floor(
        state,
        tenant_id,
        &principal,
        &run.root_task_id(),
        crate::services::cache::usage_state::depth_floor::FloorBinding::Refresh,
    )
    .await
    .map_err(|e| {
            tracing::error!(tenant_id, error = %e, "the delegated depth floor cannot be read; refusing the step (fail closed)");
            RunIdentityRefusal::RunStateUnavailable
        })?;
    run.apply_floor(floor);
    Ok(())
}

/// The binding of a principal's delegated floor an admitted step makes:
/// the run (its root) and the depth.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepthBinding {
    pub principal_ref: String,
    pub root: String,
    pub depth: u32,
}

impl DepthBinding {
    /// The admission dimension that makes this binding
    /// (`DimKind::DepthFloor`): written only when every other dimension of
    /// the step's admission admits.
    pub fn dim(&self, tenant_id: &str) -> crate::services::limits::LimitDim {
        crate::services::limits::LimitDim {
            dim: crate::services::cache::usage_state::Dim::depth_floor(
                tenant_id,
                &self.principal_ref,
                &self.root,
                self.depth,
                crate::services::cache::usage_state::RUN_TTL_SECS,
            ),
            refusal: crate::services::limits::DimRefusal::Accounting,
        }
    }
}

/// What an admitted step binds: a step with a principal on a verified
/// chain at depth 1 or more binds the principal in the chain's run at that
/// depth; any other step binds nothing (its existing binding was refreshed
/// when its run was resolved).
pub fn depth_binding(run: &RunResolution) -> Option<DepthBinding> {
    let principal = run.principal_ref.as_deref()?;
    (run.trace_continuity == TraceContinuity::Verified && run.presented_depth >= 1).then(|| {
        DepthBinding {
            principal_ref: principal.to_owned(),
            root: run.root_task_id(),
            depth: run.presented_depth,
        }
    })
}

/// Make `binding` on a surface whose step can still be refused after its
/// admission (a legacy A2A delegation: the chain limit at the fork, an
/// unbound target, the outbound guardrails): called once every gate has
/// passed, just before the step is dispatched. `Err` when the store cannot
/// be reached: the step is refused (`503`), never dispatched unbound.
pub async fn bind_admitted_step(
    state: &AppState,
    tenant_id: &str,
    binding: Option<&DepthBinding>,
) -> Result<(), RunIdentityRefusal> {
    let Some(b) = binding else {
        return Ok(());
    };
    use crate::services::cache::usage_state::depth_floor::FloorBinding;
    state
        .usage_state
        .depth_floor_step(
            tenant_id,
            &b.principal_ref,
            &b.root,
            FloorBinding::Bind(b.depth),
            crate::services::cache::usage_state::RUN_TTL_SECS,
            now_ms(),
        )
        .await
        .map(|_| ())
        .map_err(|e| {
            tracing::error!(tenant_id, error = %e, "an admitted step cannot bind its delegated depth; refusing (fail closed)");
            RunIdentityRefusal::RunStateUnavailable
        })
}

/// The effective depth of a presented depth and a floor, and where it came
/// from: the floor only when it is strictly larger.
pub fn effective_depth(presented: u32, source: DepthSource, floor: u32) -> (u32, DepthSource) {
    if floor > presented {
        (floor, DepthSource::Floor)
    } else {
        (presented, source)
    }
}

/// The delegated floor of `principal_ref`, read without binding or
/// refreshing anything (an opening, a listing). `Err` when the store cannot
/// be reached.
pub async fn delegated_floor(
    state: &AppState,
    tenant_id: &str,
    principal_ref: &str,
) -> Result<u32, redis::RedisError> {
    read_floor(
        state,
        tenant_id,
        principal_ref,
        "",
        crate::services::cache::usage_state::depth_floor::FloorBinding::ReadOnly,
    )
    .await
}

/// Read (and, with `Refresh`, refresh) `principal_ref`'s delegated floor.
/// While this replica admits on its own store under `divide_by_replicas`,
/// the floor is the durable run ledger's bound of it
/// (`usage_state::run_ledger`): when no read of the ledger is known yet, this
/// call reads it at once (one read at a time, shared with the limits
/// store's watch) and asks again. `Err` when the floor cannot be known: the
/// caller refuses, never reading the depth as 0.
async fn read_floor(
    state: &AppState,
    tenant_id: &str,
    principal_ref: &str,
    root: &str,
    binding: crate::services::cache::usage_state::depth_floor::FloorBinding,
) -> Result<u32, redis::RedisError> {
    let step = || {
        state.usage_state.depth_floor_step(
            tenant_id,
            principal_ref,
            root,
            binding,
            crate::services::cache::usage_state::RUN_TTL_SECS,
            now_ms(),
        )
    };
    match step().await {
        Err(_)
            if state.usage_state.store().is_degraded()
                && state.usage_state.store().run_ledger().is_none() =>
        {
            crate::services::degraded_run_ledger::read_run_ledger_for_degraded_admission(
                &state.db,
                &state.usage_state,
            )
            .await;
            step().await
        }
        r => r,
    }
}

/// The principal a delegation to an agent card is bound to: the agent
/// identity that serves the card (`agent:<id>`), `None` when the card names
/// none.
pub fn serving_principal(serving_agent_id: Option<&str>) -> Option<String> {
    serving_agent_id
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map(|id| format!("agent:{id}"))
}

/// A delegation from `run` leaves for `target` (its name, for the refusal)
/// served by `serving` (its principal, when one can be named). With a
/// target that can be named, the target is bound to the run at the
/// forwarded depth before the delegation leaves, so a delegate that never
/// sends the chain still acts at that depth from its first call. With none,
/// a depth limit in force refuses the delegation
/// (`403 DELEGATION_TARGET_UNBOUND`); with no depth limit the delegation
/// proceeds, and the delegate is bound by its first admitted step with the chain. A
/// binding that cannot be written refuses (`503`).
pub async fn bind_delegation_target(
    state: &AppState,
    tenant_id: &str,
    run: &RunResolution,
    target: &str,
    serving: Option<&str>,
    depth_limit_in_force: bool,
) -> Result<(), RunIdentityRefusal> {
    let Some(principal) = serving else {
        if depth_limit_in_force {
            return Err(RunIdentityRefusal::DelegationTargetUnbound {
                target: target.to_owned(),
            });
        }
        return Ok(());
    };
    use crate::services::cache::usage_state::depth_floor::FloorBinding;
    state
        .usage_state
        .depth_floor_step(
            tenant_id,
            principal,
            &run.root_task_id(),
            FloorBinding::Bind(run.forwarded_depth()),
            crate::services::cache::usage_state::RUN_TTL_SECS,
            now_ms(),
        )
        .await
        .map(|_| ())
        .map_err(|e| {
            tracing::error!(tenant_id, error = %e, "a delegation's target cannot be bound to its depth; refusing (fail closed)");
            RunIdentityRefusal::RunStateUnavailable
        })
}

/// Where the depth of the request being served came from, as its run's
/// resolution recorded it; [`DepthSource::Root`] before (or outside) one.
pub fn request_depth_source() -> DepthSource {
    match crate::middleware::run_end::depth_source() {
        Some("floor") => DepthSource::Floor,
        Some("chain") => DepthSource::Chain,
        Some("handle") => DepthSource::Handle,
        _ => DepthSource::Root,
    }
}

/// The words a depth refusal adds when the depth came from the principal's
/// delegated floor (empty otherwise).
pub fn depth_source_note(source: DepthSource) -> &'static str {
    match source {
        DepthSource::Floor => {
            " (depth_source: floor: this caller holds an open delegation at that depth, and \
             every call it makes is judged at least that deep until that delegation's run ends)"
        }
        DepthSource::Chain | DepthSource::Handle | DepthSource::Root => "",
    }
}

/// The retry of a held call joins the held call's run. A request that
/// presented no run (or a handle that expired while a person decided) and
/// carries approval tokens of holds this principal raised in exactly one
/// run is a step of that run: an approval window may outlast the run's
/// handle, and the approval, a one-time secret bound to the principal and
/// the run, is as strong a proof of the run as its handle.
async fn resume_held_run(
    state: &AppState,
    auth: &AuthContext,
    headers: &HeaderMap,
    tenant_id: &str,
    run: &mut RunResolution,
) {
    let approvals = crate::services::agent_approval::RequestApprovals::from_headers(headers);
    resume_held_run_with(state, auth, tenant_id, approvals.tokens(), run).await;
}

/// [`resume_held_run`] for approval tokens a surface read elsewhere than
/// the headers (a tool argument). Only a run that presented nothing (or a
/// handle that expired) is resumed, only for a caller with a principal.
pub async fn resume_held_run_with(
    state: &AppState,
    auth: &AuthContext,
    tenant_id: &str,
    tokens: &[String],
    run: &mut RunResolution,
) {
    if tokens.is_empty()
        || run.trace_continuity != TraceContinuity::Minted
        || run.principal_ref.is_none()
    {
        return;
    }
    match crate::services::agent_approval::held_run(&state.db, tenant_id, tokens, auth).await {
        Ok(Some(root)) => match root.parse::<Ulid>() {
            Ok(root) => {
                // The run changes; the depth the step acts at does not.
                let depth = run.chain.depth;
                run.chain = CallChain::root(root);
                run.chain.depth = depth;
                run.trace_continuity = TraceContinuity::Handle;
                run.starts_run = false;
                tracing::debug!(tenant_id, run = %root, "a held call's retry joins its run");
            }
            Err(_) => {
                tracing::warn!(
                    tenant_id,
                    "a hold names a run that is no run id; the retry starts its own"
                );
            }
        },
        Ok(None) => {}
        // The approval is examined again where it is redeemed: a token of
        // another run is refused there.
        Err(e) => tracing::warn!(tenant_id, error = %e, "the run of a held call cannot be read"),
    }
}

/// A run handle presented outside the request's headers (an extension's
/// body member), as [`resolve_handle`] reads it.
#[derive(Debug)]
pub enum PresentedHandle {
    /// A valid handle of the caller's: the run it continues.
    Valid(Box<RunResolution>),
    /// A handle of this gateway's that expired.
    Expired,
    /// Not a handle this gateway issued, or one that failed its checks
    /// (another tenant, tampered, malformed).
    Invalid,
    /// A valid handle issued to another principal: refused, its row written
    /// as every surface writes it.
    OtherPrincipal(RunRefused),
}

/// Resolve a run handle an extension received in its own body, as the
/// gateway resolves `X-Brutor-Run-Id`: the same checks, the same
/// resolution, the same refusal row. An extension never reads or writes the
/// run header itself; it asks here, and stamps its answer with
/// [`refreshed_handle`].
pub async fn resolve_handle(
    state: &AppState,
    auth: &AuthContext,
    handle: &str,
    tenant_id: &str,
) -> PresentedHandle {
    if !handle.starts_with(HANDLE_PREFIX) || handle.len() > MAX_HANDLE_LEN {
        return PresentedHandle::Invalid;
    }
    let principal = principal_ref(auth);
    match verify(state, tenant_id, handle, principal.as_deref(), now_secs()) {
        HandleCheck::Valid(_) | HandleCheck::PrincipalMismatch { .. } => {}
        HandleCheck::Expired { .. } => return PresentedHandle::Expired,
        HandleCheck::SigFailed { .. } => return PresentedHandle::Invalid,
    }
    let Ok(value) = HeaderValue::from_str(handle) else {
        return PresentedHandle::Invalid;
    };
    let mut headers = HeaderMap::new();
    headers.insert(crate::constants::headers::X_BRUTOR_RUN_ID, value);
    match resolve(state, auth, &headers, tenant_id).await {
        Ok(run) if run.continuity() == Continuity::Handle => PresentedHandle::Valid(Box::new(run)),
        // Verified a moment ago and not resolved as one: it expired in
        // between, or the keyring moved. Never a new run in its place.
        Ok(_) => PresentedHandle::Expired,
        Err(refused) => PresentedHandle::OtherPrincipal(refused),
    }
}

/// The handle [`stamp`] would put on the response for `resolution` (a
/// freshly issued handle with a sliding expiry, or the raw root for a caller
/// with no principal), for an extension that answers it in its own body.
/// `None` when it cannot be issued (counted and logged, as `stamp` does).
pub async fn refreshed_handle(
    state: &AppState,
    resolution: &RunResolution,
    acting_group_id: Option<&str>,
) -> Option<String> {
    let mut headers = HeaderMap::new();
    stamp(state, &mut headers, resolution, acting_group_id).await;
    headers
        .get(crate::constants::headers::X_BRUTOR_RUN_ID)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

/// The depth a listing previews an agent's grants at (a model or tool list
/// admits no call and resolves no run): the depth of the context the
/// request presents, read as a resolution reads it. A handle issued to
/// another principal presents nothing.
pub async fn listing_depth(
    state: &AppState,
    auth: &AuthContext,
    headers: &HeaderMap,
    tenant_id: &str,
) -> u32 {
    let principal = principal_ref(auth);
    let floor = match principal.as_deref() {
        Some(p) => match delegated_floor(state, tenant_id, p).await {
            Ok(floor) => floor,
            // A listing that cannot read the floor previews the grants at the
            // deepest depth: it shows nothing a depth limit could refuse.
            Err(e) => {
                tracing::error!(tenant_id, error = %e, "the delegated depth floor cannot be read; the listing previews at the deepest depth");
                MAX_DEP
            }
        },
        None => 0,
    };
    let asserted = asserted_key_for(state, tenant_id, headers);
    // An asserted run is a root (depth 0) whatever its key: a listing whose
    // asserted run cannot be told (no key) previews it at that depth too.
    let presented = resolve_inner(
        &ResolveInput {
            keys: &handle_keys(state),
            chain_keys: &chain_keys(state, tenant_id),
            asserted_key: asserted.as_ref().map(|k| k.key.expose().as_slice()),
            carried_keys: &carried_keys(state, tenant_id, headers),
            tenant_id,
            principal_ref: principal.as_deref(),
            now: now_secs(),
        },
        headers,
        Ulid::new(),
        &|_| {},
    )
    .map_or(0, |run| run.depth());
    presented.max(floor)
}

/// A request whose run context was refused when its run was resolved (a
/// valid handle issued to another principal). Its refused row is written;
/// the surface answers with [`RunRefused::respond`] in its own envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunRefused {
    refusal: RunIdentityRefusal,
}

impl RunRefused {
    /// The status of the refusal.
    pub fn status(&self) -> axum::http::StatusCode {
        self.refusal.status()
    }

    /// The message: the code, then the sentence.
    pub fn message(&self) -> String {
        self.refusal.message()
    }

    /// The refusal of the run identity.
    pub fn refusal(&self) -> &RunIdentityRefusal {
        &self.refusal
    }

    /// The surface's own refusal `envelope` (built with [`Self::status`]
    /// and [`Self::message`]) carrying the refusal's code, member and
    /// header.
    pub async fn respond(&self, envelope: axum::response::Response) -> axum::response::Response {
        refusal_envelope::respond(&self.refusal.refusal(), envelope).await
    }

    /// The refusal in the canonical envelope (MCP and VMCP over HTTP).
    pub fn canonical(&self) -> axum::response::Response {
        canonical_refusal(&self.refusal)
    }
}

/// The refusal of a request presenting another principal's handle: it names
/// the caller's own acting group and that group's AI System (never the
/// handle's). A name that cannot be read is left out, never guessed; the
/// request is refused either way.
async fn principal_mismatch(
    state: &AppState,
    auth: &AuthContext,
    tenant_id: &str,
) -> RunIdentityRefusal {
    let group_id = auth.bound_group_id().map(str::to_owned);
    let ai_system_id = match group_id.as_deref() {
        Some(group) => {
            match crate::services::ai_system::nearest_ai_system(&state.db, tenant_id, group).await {
                Ok(found) => found.map(|(id, _)| id),
                Err(e) => {
                    tracing::warn!(error = %e, "the AI System of a refused run context could not be read");
                    None
                }
            }
        }
        None => None,
    };
    let (ai_system_name, group_name) = subject_names(
        state,
        tenant_id,
        ai_system_id.as_deref(),
        group_id.as_deref(),
    )
    .await;
    RunIdentityRefusal::Context(Box::new(RunContext {
        reason: RunContextReason::PrincipalMismatch,
        ai_system_id,
        ai_system_name,
        group_id,
        group_name,
        run_continuity: None,
        action: None,
        presented: Continuity::Handle,
    }))
}

/// The refused row of a run context refused at resolution, on the surface
/// the request came in on: `success = false`, `access_denied`, the
/// refusal's `error_type` and sentence, the new root it lands on.
fn record_refused(
    state: &AppState,
    auth: &AuthContext,
    refusal: &RunIdentityRefusal,
    run: &RunResolution,
) {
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
    let correlation_id = Ulid::new().to_string();
    let sentence = refusal.row_message();
    let mut log = crate::services::proxy_logger::build_proxy_log(
        proxy_type,
        auth,
        method.as_deref().unwrap_or("POST"),
        &endpoint,
        None,
        None,
        refusal.status().as_u16(),
        0.0,
        false,
        Some(&sentence),
        &correlation_id,
    );
    log.proxy_subtype = Some(crate::constants::proxy_subtype::ACCESS_DENIED.to_owned());
    log.error_type = Some(refusal.error_type().to_owned());
    log.resource_group_id = auth.bound_group_id().map(str::to_owned);
    crate::services::proxy_logger::apply_call_chain(
        &mut log,
        &run.chain,
        &run.current_task_id.to_string(),
        run.trace_continuity,
        None,
    );
    log.delegation_depth = Some(run.depth() as i32);
    state
        .background_writer
        .write_proxy_log(state.db.clone(), log);
}

/// The session a request asserted (`X-Brutor-Session-Id`), bound to the
/// caller's principal: the same principal and id always derive the same
/// session, across every refresh of its credential. `None` when nothing
/// usable was asserted, or the caller has no principal.
pub fn resolve_session_with(
    asserted_key: Option<&[u8]>,
    principal_ref: Option<&str>,
    headers: &HeaderMap,
) -> Result<Option<Ulid>, AssertedIdKeyUnavailable> {
    let Some(principal) = principal_ref else {
        return Ok(None);
    };
    let Some(value) = header_text(headers, a2a_delegation::HEADER_SESSION_ID).map(str::trim) else {
        return Ok(None);
    };
    if value.is_empty() || value.len() > MAX_ASSERTED_SESSION_ID_LEN {
        return Ok(None);
    }
    let key = asserted_key.ok_or(AssertedIdKeyUnavailable)?;
    Ok(Some(a2a_delegation::derive_asserted_session(
        key, principal, value,
    )))
}

// ---------------------------------------------------------------------------
// Stamping: the run on every governed response
// ---------------------------------------------------------------------------

/// What the response of a resolved request carries: a fresh handle for a
/// caller with a principal, the raw root for one without (it cannot hold a
/// handle).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stamp {
    Handle(HandleClaims),
    RawRoot(String),
}

/// The stamp of `resolution` at `now`. The handle's AI System is the
/// presented handle's when the run continued by handle, else the AI System
/// the call is attributed to.
pub fn stamp_of(resolution: &RunResolution, acting_ai_system_id: Option<&str>, now: i64) -> Stamp {
    let Some(principal) = resolution.principal_ref.clone() else {
        return Stamp::RawRoot(resolution.root_task_id());
    };
    let sys = match resolution.continuity() {
        Continuity::Handle => resolution.handle_ai_system_id.clone(),
        Continuity::Chain | Continuity::Asserted | Continuity::Minted => {
            acting_ai_system_id.map(str::to_owned)
        }
    };
    Stamp::Handle(HandleClaims {
        root: resolution.chain.root_task_id,
        dep: resolution.depth(),
        prn: principal,
        sys,
        by: resolution.opened_by.clone(),
        iat: now,
        exp: now + RUN_TTL_SECS,
    })
}

/// Stamp the run on a governed response (`X-Brutor-Run-Id`): a freshly
/// issued handle (sliding expiry), or the raw root for a caller with no
/// principal. `acting_group_id` is the group the call is attributed to: a
/// run started or joined by this request is opened in that group's AI
/// System. A handle that cannot be issued is never replaced by anything a
/// client could take for one: the header is left off, the failure counted
/// and logged.
pub async fn stamp(
    state: &AppState,
    headers: &mut HeaderMap,
    resolution: &RunResolution,
    acting_group_id: Option<&str>,
) {
    // A caller that marks its run ended (`X-Brutor-Run-End`) frees its
    // place in its open runs with this response.
    if crate::middleware::run_end::requested_run_end().is_some()
        && let Some(principal) = resolution.principal_ref.as_deref()
    {
        // Only the run's root step ends the run for its delegates too: a
        // delegate that marks the run ended frees its own place, never the
        // depth its delegation binds it to.
        if resolution.depth() == 0 && resolution.continuity() != Continuity::Chain {
            release_open_run_of(
                &state.usage_state,
                &resolution.tenant_id,
                principal,
                &resolution.root_task_id(),
            )
            .await;
            crate::services::skill_activation::end_run(
                &state.db,
                &state.usage_state,
                &resolution.tenant_id,
                &resolution.root_task_id(),
            )
            .await;
        } else {
            close_open_entry(
                &state.usage_state,
                &resolution.tenant_id,
                principal,
                &resolution.root_task_id(),
            )
            .await;
        }
    }
    let needs_ai_system =
        resolution.principal_ref.is_some() && resolution.continuity() != Continuity::Handle;
    let acting = if needs_ai_system {
        acting_ai_system(state, &resolution.tenant_id, acting_group_id).await
    } else {
        Ok(None)
    };
    let value = match acting {
        Err(e) => {
            metrics::counter!("brutor_run_handle_issue_failed_total").increment(1);
            tracing::error!(error = %e, "run handle not issued (the acting AI System could not be read); the response carries no run");
            None
        }
        Ok(acting) => stamp_value(state, resolution, acting.as_deref()),
    };
    match value {
        Some(value) => {
            headers.insert(crate::constants::headers::X_BRUTOR_RUN_ID, value);
        }
        None => {
            headers.remove(crate::constants::headers::X_BRUTOR_RUN_ID);
        }
    }
}

/// The header value [`stamp`] puts on the response.
fn stamp_value(
    state: &AppState,
    resolution: &RunResolution,
    acting_ai_system_id: Option<&str>,
) -> Option<HeaderValue> {
    match stamp_of(resolution, acting_ai_system_id, now_secs()) {
        Stamp::RawRoot(root) => HeaderValue::from_str(&root).ok(),
        Stamp::Handle(claims) => {
            match issue_claims(
                &handle_keys(state),
                &resolution.tenant_id,
                &claims,
                claims.iat,
            ) {
                Ok(handle) => HeaderValue::from_str(&handle).ok(),
                Err(e) => {
                    metrics::counter!("brutor_run_handle_issue_failed_total").increment(1);
                    tracing::error!(error = %e, "run handle not issued; the response carries no run");
                    None
                }
            }
        }
    }
}

/// Put an opened run's handle on the opening's response
/// (`X-Brutor-Run-Id`).
pub fn attach_handle(headers: &mut HeaderMap, handle: &str) {
    match HeaderValue::from_str(handle) {
        Ok(value) => {
            headers.insert(crate::constants::headers::X_BRUTOR_RUN_ID, value);
        }
        Err(_) => {
            headers.remove(crate::constants::headers::X_BRUTOR_RUN_ID);
        }
    }
}

/// The run a request names in `X-Brutor-Run-Id`, as it presented it (a
/// handle, an asserted id): what a record of the request's arrival keeps.
/// It decides nothing; the run is decided by [`resolve`].
pub fn presented_run_id(get: impl Fn(&str) -> Option<String>) -> Option<String> {
    get(crate::constants::headers::X_BRUTOR_RUN_ID)
}

/// The AI System governing `group_id` (the group itself or its nearest
/// ancestor of that kind), from the cached group chain. `Ok(None)` with no
/// group, or a group no AI System governs.
async fn acting_ai_system(
    state: &AppState,
    tenant_id: &str,
    group_id: Option<&str>,
) -> Result<Option<String>, String> {
    let Some(group_id) = group_id else {
        return Ok(None);
    };
    let group = state
        .group_cache
        .try_get_effective_group(tenant_id, group_id)
        .await
        .map_err(|e| format!("the acting group ({e})"))?;
    Ok(group.and_then(|g| {
        g.identity
            .ai_system()
            .map(|i| g.identity.chain[i].id.clone())
    }))
}

// ---------------------------------------------------------------------------
// Refusals of the run context
// ---------------------------------------------------------------------------

/// Where the run-identity refusals are documented.
pub const RUNS_DOCS_PATH: &str = "/build-demo-system-agent/runs/";

/// The response header a run-context refusal names its kind in.
pub const RUN_CONTEXT_HEADER: &str = "brutor-run-context";

/// The `@type` of the run context in a `google.rpc` envelope's `details`.
pub const RUN_CONTEXT_DETAIL_TYPE: &str = "type.brutor.ai/RunContext";

/// The `@type` of the detail a refusal for an unreachable limits store
/// carries in a `google.rpc` envelope (its `limit_type`).
pub const LIMITS_STORE_DETAIL_TYPE: &str = "type.brutor.ai/LimitsStore";

/// The refusal codes of the run identity.
pub mod codes {
    pub const RUN_CONTEXT_REQUIRED: &str = "RUN_CONTEXT_REQUIRED";
    pub const RUN_PRINCIPAL_MISMATCH: &str = "RUN_PRINCIPAL_MISMATCH";
    pub const RUN_PRINCIPAL_REQUIRED: &str = "RUN_PRINCIPAL_REQUIRED";
    pub const RUN_ADMISSION_UNAVAILABLE: &str = "RUN_ADMISSION_UNAVAILABLE";
    pub const DELEGATION_TARGET_UNBOUND: &str = "DELEGATION_TARGET_UNBOUND";
}

/// The `error_type` of a refused row: the run identity's own refusals, and
/// the run admission's.
pub mod error_types {
    pub const RUN_CONTINUITY: &str = "run_continuity";
    pub const RUN_ADMISSION: &str = "run_admission";
}

/// Why a run context was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunContextReason {
    /// A protected action without a run handle.
    ProtectedAction,
    /// A call without a run handle where every call needs one.
    ContinuityRequired,
    /// A handle issued to another principal.
    PrincipalMismatch,
    /// A handle of a run opened in another AI System.
    AiSystemMismatch,
    /// The run admission refused it.
    NotAdmitted,
}

impl RunContextReason {
    /// The wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            RunContextReason::ProtectedAction => "protected_action",
            RunContextReason::ContinuityRequired => "continuity_required",
            RunContextReason::PrincipalMismatch => "principal_mismatch",
            RunContextReason::AiSystemMismatch => "ai_system_mismatch",
            RunContextReason::NotAdmitted => "not_admitted",
        }
    }
}

/// What a run-context refusal names: the AI System the call is attributed
/// to (never the handle's), the acting group, the effective continuity, the
/// action and what the request presented.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunContext {
    pub reason: RunContextReason,
    pub ai_system_id: Option<String>,
    pub ai_system_name: Option<String>,
    pub group_id: Option<String>,
    pub group_name: Option<String>,
    /// The effective `run_continuity`; none where the refusal is not about
    /// continuity and it was not computed.
    pub run_continuity: Option<String>,
    /// The data-scope name of the action, or none.
    pub action: Option<String>,
    pub presented: Continuity,
}

impl RunContext {
    /// Who asks: the AI System, else the acting group, else the tenant.
    fn subject(&self) -> String {
        match (&self.ai_system_name, &self.group_name) {
            (Some(name), _) => format!("AI System '{name}'"),
            (None, Some(name)) => format!("Resource group '{name}'"),
            (None, None) => "This tenant".to_string(),
        }
    }
}

/// A refusal of the run identity, in every surface's envelope
/// ([`refusal_envelope`](crate::services::refusal_envelope)).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunIdentityRefusal {
    /// `428 RUN_CONTEXT_REQUIRED` or `403 RUN_PRINCIPAL_MISMATCH`.
    Context(Box<RunContext>),
    /// The run admission refused: `403` with the admission's own code.
    NotAdmitted {
        context: Box<RunContext>,
        code: &'static str,
        sentence: String,
        docs_path: &'static str,
    },
    /// The run admission could not decide: `503`.
    AdmissionUnavailable,
    /// The run state on the shared store (the principal's delegated depth
    /// floor) could not be read or written: `503`, the same code. The step's
    /// depth is never assumed.
    RunStateUnavailable,
    /// The request asserts a run or a session id and the keyring gives no
    /// asserted-id key: `503`, the same code. The run or session it names
    /// is never assumed (no other key, no new run).
    AssertedIdKeyUnavailable,
    /// A run opening by a caller with no principal: `403`.
    PrincipalRequired,
    /// A delegation a depth limit applies to, to a target whose serving
    /// principal cannot be named: `403`.
    DelegationTargetUnbound { target: String },
}

/// Whether `code` is a code a run admission may refuse with:
/// `^[A-Z][A-Z_]{2,63}$`.
pub fn is_admission_code(code: &str) -> bool {
    let bytes = code.as_bytes();
    (3..=64).contains(&bytes.len())
        && bytes[0].is_ascii_uppercase()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_uppercase() || *b == b'_')
}

impl RunIdentityRefusal {
    /// The refusal of a run admission's answer about `context`. An answer
    /// whose code or docs path is not one a refusal may carry cannot be
    /// stated: it is refused as an admission that could not decide (fail
    /// closed).
    pub fn of_admission(
        refusal: &crate::services::run_admission::AdmissionRefusal,
        mut context: RunContext,
    ) -> Self {
        match refusal {
            crate::services::run_admission::AdmissionRefusal::Refused {
                code,
                sentence,
                docs_path,
            } if is_admission_code(code) && docs_path.starts_with('/') => {
                context.reason = RunContextReason::NotAdmitted;
                RunIdentityRefusal::NotAdmitted {
                    context: Box::new(context),
                    code,
                    sentence: sentence.clone(),
                    docs_path,
                }
            }
            _ => RunIdentityRefusal::AdmissionUnavailable,
        }
    }

    /// The status.
    pub fn status(&self) -> axum::http::StatusCode {
        use axum::http::StatusCode;
        match self {
            RunIdentityRefusal::Context(c) => match c.reason {
                RunContextReason::ProtectedAction | RunContextReason::ContinuityRequired => {
                    StatusCode::PRECONDITION_REQUIRED
                }
                RunContextReason::PrincipalMismatch
                | RunContextReason::AiSystemMismatch
                | RunContextReason::NotAdmitted => StatusCode::FORBIDDEN,
            },
            RunIdentityRefusal::NotAdmitted { .. }
            | RunIdentityRefusal::PrincipalRequired
            | RunIdentityRefusal::DelegationTargetUnbound { .. } => StatusCode::FORBIDDEN,
            RunIdentityRefusal::AdmissionUnavailable
            | RunIdentityRefusal::RunStateUnavailable
            | RunIdentityRefusal::AssertedIdKeyUnavailable => StatusCode::SERVICE_UNAVAILABLE,
        }
    }

    /// The code.
    pub fn code(&self) -> &'static str {
        match self {
            RunIdentityRefusal::Context(c) => match c.reason {
                RunContextReason::ProtectedAction | RunContextReason::ContinuityRequired => {
                    codes::RUN_CONTEXT_REQUIRED
                }
                RunContextReason::PrincipalMismatch
                | RunContextReason::AiSystemMismatch
                | RunContextReason::NotAdmitted => codes::RUN_PRINCIPAL_MISMATCH,
            },
            RunIdentityRefusal::NotAdmitted { code, .. } => code,
            RunIdentityRefusal::AdmissionUnavailable
            | RunIdentityRefusal::RunStateUnavailable
            | RunIdentityRefusal::AssertedIdKeyUnavailable => codes::RUN_ADMISSION_UNAVAILABLE,
            RunIdentityRefusal::PrincipalRequired => codes::RUN_PRINCIPAL_REQUIRED,
            RunIdentityRefusal::DelegationTargetUnbound { .. } => codes::DELEGATION_TARGET_UNBOUND,
        }
    }

    /// The `error_type` of the refused row.
    pub fn error_type(&self) -> &'static str {
        match self {
            RunIdentityRefusal::NotAdmitted { .. }
            | RunIdentityRefusal::AdmissionUnavailable
            | RunIdentityRefusal::RunStateUnavailable
            | RunIdentityRefusal::AssertedIdKeyUnavailable => error_types::RUN_ADMISSION,
            RunIdentityRefusal::Context(_)
            | RunIdentityRefusal::PrincipalRequired
            | RunIdentityRefusal::DelegationTargetUnbound { .. } => error_types::RUN_CONTINUITY,
        }
    }

    /// The human sentence after `"<code>: "`.
    pub fn sentence(&self) -> String {
        const OPEN: &str = "Open a run with POST /v1/runs, or send the X-Brutor-Run-Id handle \
                            from an earlier response";
        match self {
            RunIdentityRefusal::Context(c) => match c.reason {
                RunContextReason::ProtectedAction => format!(
                    "{} requires a run handle for {}; this request presented {}. {OPEN}",
                    c.subject(),
                    c.action.as_deref().unwrap_or("this action"),
                    c.presented.as_str()
                ),
                RunContextReason::ContinuityRequired => format!(
                    "{} requires a run handle on every call; this request presented {}. {OPEN}",
                    c.subject(),
                    c.presented.as_str()
                ),
                RunContextReason::PrincipalMismatch | RunContextReason::NotAdmitted => {
                    "This run handle was issued to another caller; open your own run with \
                     POST /v1/runs"
                        .to_string()
                }
                RunContextReason::AiSystemMismatch => {
                    let subject = match (&c.ai_system_name, &c.group_name) {
                        (Some(name), _) => format!("AI System '{name}'"),
                        (None, Some(name)) => format!("Resource group '{name}'"),
                        (None, None) => "this tenant".to_string(),
                    };
                    format!(
                        "This run handle belongs to another AI System; open a run for {subject} \
                         with POST /v1/runs"
                    )
                }
            },
            RunIdentityRefusal::NotAdmitted { sentence, .. } => sentence.clone(),
            RunIdentityRefusal::AdmissionUnavailable => {
                "The run could not be admitted: the extension that admits runs did not \
                 answer. Retry later"
                    .to_string()
            }
            RunIdentityRefusal::RunStateUnavailable => {
                "The run could not be admitted: the gateway's run state cannot be reached, so \
                 the caller's delegation depth cannot be checked. Retry later"
                    .to_string()
            }
            RunIdentityRefusal::AssertedIdKeyUnavailable => {
                "The run could not be resolved: the request names its own run or session \
                 (X-Brutor-Run-Id, X-Brutor-Session-Id), and the installation keyring gives no \
                 key to tell which one it is. Retry later"
                    .to_string()
            }
            RunIdentityRefusal::PrincipalRequired => {
                "Opening a run needs a caller with a stable identity (an agent, an API key or \
                 a person's session); the platform's own credential and anonymous callers \
                 cannot hold a run handle"
                    .to_string()
            }
            RunIdentityRefusal::DelegationTargetUnbound { target } => format!(
                "A delegation depth limit applies to this call, and '{target}' is served by no \
                 agent identity the gateway can bind the delegation to; bind the target to its \
                 agent identity, or remove the depth limit"
            ),
        }
    }

    /// The message: the code, then the sentence.
    pub fn message(&self) -> String {
        format!("{}: {}", self.code(), self.sentence())
    }

    /// The refused row's `error_message`: the sentence, led by its code
    /// when the code is a run admission's own (an extension's, which the
    /// row's `error_type` alone does not name).
    pub fn row_message(&self) -> String {
        match self {
            RunIdentityRefusal::NotAdmitted { .. } => self.message(),
            _ => self.sentence(),
        }
    }

    /// The `run_context` member, where the refusal has one.
    pub fn run_context(&self) -> Option<serde_json::Value> {
        let (context, docs_url) = match self {
            RunIdentityRefusal::Context(c) => {
                let anchor = match c.reason {
                    RunContextReason::ProtectedAction | RunContextReason::ContinuityRequired => {
                        "#run_context_required"
                    }
                    RunContextReason::PrincipalMismatch
                    | RunContextReason::AiSystemMismatch
                    | RunContextReason::NotAdmitted => "#run_principal_mismatch",
                };
                (
                    c,
                    format!(
                        "{}{RUNS_DOCS_PATH}{anchor}",
                        crate::services::identity_policy::DOCS_BASE_URL
                    ),
                )
            }
            RunIdentityRefusal::NotAdmitted {
                context, docs_path, ..
            } => (
                context,
                format!(
                    "{}{docs_path}",
                    crate::services::identity_policy::DOCS_BASE_URL
                ),
            ),
            RunIdentityRefusal::AdmissionUnavailable
            | RunIdentityRefusal::RunStateUnavailable
            | RunIdentityRefusal::AssertedIdKeyUnavailable
            | RunIdentityRefusal::PrincipalRequired
            | RunIdentityRefusal::DelegationTargetUnbound { .. } => return None,
        };
        Some(serde_json::json!({
            "reason": context.reason.as_str(),
            "ai_system_id": context.ai_system_id,
            "ai_system_name": context.ai_system_name,
            "group_id": context.group_id,
            "run_continuity": context.run_continuity,
            "action": context.action,
            "presented": context.presented.as_str(),
            "docs_url": docs_url,
        }))
    }

    /// The `Brutor-Run-Context` header value, where the refusal has one.
    pub fn header_value(&self) -> Option<&'static str> {
        match self {
            RunIdentityRefusal::Context(c) => Some(match c.reason {
                RunContextReason::ProtectedAction | RunContextReason::ContinuityRequired => {
                    "required"
                }
                RunContextReason::PrincipalMismatch
                | RunContextReason::AiSystemMismatch
                | RunContextReason::NotAdmitted => "mismatch",
            }),
            RunIdentityRefusal::NotAdmitted { .. } => Some("not-admitted"),
            RunIdentityRefusal::AdmissionUnavailable
            | RunIdentityRefusal::RunStateUnavailable
            | RunIdentityRefusal::AssertedIdKeyUnavailable
            | RunIdentityRefusal::PrincipalRequired
            | RunIdentityRefusal::DelegationTargetUnbound { .. } => None,
        }
    }

    /// The refusal as every envelope carries it.
    pub fn refusal(&self) -> crate::services::refusal_envelope::Refusal<'static> {
        crate::services::refusal_envelope::Refusal {
            status: self.status(),
            code: self.code(),
            sentence: self.sentence(),
            member: self.run_context().map(|value| ("run_context", value)),
            detail_type: match self {
                RunIdentityRefusal::RunStateUnavailable => Some(LIMITS_STORE_DETAIL_TYPE),
                _ => self.run_context().map(|_| RUN_CONTEXT_DETAIL_TYPE),
            },
            // The run state is kept on the limits store: its refusal says so
            // in the words every refusal for an unreachable limits store
            // uses, so a client handles both alike.
            fields: match self {
                RunIdentityRefusal::RunStateUnavailable => vec![(
                    "limit_type",
                    serde_json::Value::from(crate::services::limits::LIMITS_UNAVAILABLE),
                )],
                _ => Vec::new(),
            },
            header: self.header_value().map(|value| {
                (
                    axum::http::HeaderName::from_static(RUN_CONTEXT_HEADER),
                    HeaderValue::from_static(value),
                )
            }),
        }
    }
}

// ---------------------------------------------------------------------------
// Opening a run
// ---------------------------------------------------------------------------

/// The `proxy_logs.source` of an opening by the gateway's own route.
pub const OPENING_SOURCE_GATEWAY: &str = crate::services::otel_ingest::SOURCE_GATEWAY;

/// The extensions that may open a run, each with the `source` its opening
/// rows are written with (the opener is read back from it).
pub const EXTENSION_OPENERS: &[(&str, &str)] = &[("runtime_hooks", "hooks")];

/// The `source` of the opening rows of `opened_by`: the gateway's for
/// `api`, the registered extension's otherwise; `None` for a name no
/// extension registered.
pub fn opening_source(opened_by: &str) -> Option<&'static str> {
    if opened_by == opened_by::API {
        return Some(OPENING_SOURCE_GATEWAY);
    }
    EXTENSION_OPENERS
        .iter()
        .find(|(name, _)| *name == opened_by)
        .map(|(_, source)| *source)
}

/// A run that was opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedRun {
    /// The handle (`X-Brutor-Run-Id`), valid for ten minutes until the run
    /// takes its first step.
    pub handle: String,
    pub root: Ulid,
    /// The AI System the run was opened in.
    pub ai_system_id: Option<String>,
    pub opened_by: String,
    /// When the unused handle expires, Unix seconds.
    pub expires_at: i64,
}

/// Why a run was not opened.
#[derive(Debug)]
pub enum OpenRunRefusal {
    /// Refused: the principal, the run admission.
    Refused(RunIdentityRefusal),
    /// Something the opening needs could not be read (the acting group,
    /// the run-handle key): refused, `503`.
    Unavailable(String),
    /// The caller named, in `X-Resource-Group`, a group it is not a member
    /// of: `403`.
    NotMember,
    /// Its principal has started as many runs in the window, or holds as
    /// many open, as its group allows: `429`, the run controls' refusal.
    Limited(crate::services::run_controls::RunRefusal),
}

/// The group a run opening acts in: the caller's bound group (a
/// group-scoped key's, a workload agent's), else the group a person named
/// in `X-Resource-Group` when they are a member of it, else none.
async fn opening_group(
    state: &AppState,
    auth: &AuthContext,
    tenant_id: &str,
    requested: Option<&str>,
) -> Result<Option<String>, OpenRunRefusal> {
    if let Some(bound) = auth.bound_group_id() {
        return Ok(Some(bound.to_owned()));
    }
    let Some(requested) = requested.or(auth.resolved_group_id.as_deref()) else {
        return Ok(None);
    };
    let user = match auth.auth_type {
        crate::models::auth::AuthType::GatewayJwt => auth.gateway_user_id.clone(),
        crate::models::auth::AuthType::ApiKey => auth.api_key_user_id.map(|u| u.to_string()),
        _ => None,
    }
    .filter(|u| u.parse::<i32>().is_ok());
    let Some(user) = user else {
        // A caller with neither a bound group nor a person behind it cannot
        // be placed in a group it names.
        return Err(OpenRunRefusal::NotMember);
    };
    let member_of = state
        .group_cache
        .get_user_group_ids(tenant_id, &user)
        .await
        .map_err(|e| OpenRunRefusal::Unavailable(format!("the caller's groups ({e})")))?;
    if member_of.iter().any(|g| g == requested) {
        Ok(Some(requested.to_owned()))
    } else {
        Err(OpenRunRefusal::NotMember)
    }
}

/// The row of an opening: `proxy_type = run`, written through the
/// background writer like every governed row (chained and sealed). A
/// refused opening writes the refused row: `success = false`, the
/// refusal's subtype, `error_type` and sentence.
struct OpeningRow<'a> {
    group_id: Option<&'a str>,
    root: Ulid,
    dep: u32,
    source: &'a str,
    status: axum::http::StatusCode,
    /// A refused opening's subtype, `error_type` and sentence.
    refusal: Option<(&'a str, Option<&'a str>, &'a str)>,
}

fn write_opening_row(state: &AppState, auth: &AuthContext, row: &OpeningRow<'_>) {
    let OpeningRow {
        group_id,
        root,
        dep,
        source,
        status,
        refusal,
    } = *row;
    let correlation_id = Ulid::new().to_string();
    let mut log = crate::services::proxy_logger::build_proxy_log(
        crate::constants::proxy::RUN,
        auth,
        "POST",
        OPEN_RUN_PATH,
        None,
        None,
        status.as_u16(),
        0.0,
        refusal.is_none(),
        refusal.map(|(_, _, sentence)| sentence),
        &correlation_id,
    );
    match refusal {
        None => {
            log.proxy_subtype = Some(crate::constants::proxy_subtype::RUN_OPEN.to_owned());
        }
        Some((subtype, error_type, _)) => {
            log.proxy_subtype = Some(subtype.to_owned());
            log.error_type = error_type.map(str::to_owned);
        }
    }
    log.resource_group_id = group_id.map(str::to_owned);
    log.root_task_id = Some(root.to_string());
    log.current_task_id = Some(root.to_string());
    log.parent_task_id = None;
    log.delegation_depth = Some(dep as i32);
    log.trace_continuity = Some(TraceContinuity::Minted.as_str().to_owned());
    log.source = source.to_owned();
    state
        .background_writer
        .write_proxy_log(state.db.clone(), log);
}

/// The names of the AI System and the group a refusal names. The opening
/// is refused either way; a name that cannot be read is left out of the
/// refusal, never guessed.
async fn subject_names(
    state: &AppState,
    tenant_id: &str,
    ai_system_id: Option<&str>,
    group_id: Option<&str>,
) -> (Option<String>, Option<String>) {
    let ids: Vec<&str> = ai_system_id.into_iter().chain(group_id).collect();
    if ids.is_empty() {
        return (None, None);
    }
    let rows: Vec<(String, String)> = match sqlx::query_as(
        "SELECT id, name FROM resource_groups WHERE tenant_id = $1 AND id = ANY($2)",
    )
    .bind(tenant_id)
    .bind(&ids)
    .fetch_all(&state.db)
    .await
    {
        Ok(rows) => rows,
        Err(e) => {
            tracing::warn!(error = %e, "the names of a refused run opening could not be read");
            return (None, None);
        }
    };
    let name = |id: Option<&str>| {
        id.and_then(|id| rows.iter().find(|(r, _)| r == id).map(|(_, n)| n.clone()))
    };
    (name(ai_system_id), name(group_id))
}

/// The path of the run-opening route, as its rows name it.
pub const OPEN_RUN_PATH: &str = "/v1/runs";

/// Open a run for `auth` in `group_id` (the acting group, `None` for the
/// caller's own), as `opened_by`: the principal, then the run admission,
/// then the run controls' admission of a new run; then a ten-minute handle
/// and the opening row. Every refusal writes its refused row.
async fn open(
    state: &AppState,
    auth: &AuthContext,
    tenant_id: &str,
    requested_group: Option<&str>,
    opened_by: &str,
    now: i64,
) -> Result<OpenedRun, OpenRunRefusal> {
    let source = opening_source(opened_by).ok_or_else(|| {
        OpenRunRefusal::Unavailable(format!("{opened_by:?} is no registered opener"))
    })?;
    let root = Ulid::new();
    let refuse = |group: Option<&str>, refusal: RunIdentityRefusal| {
        write_opening_row(
            state,
            auth,
            &OpeningRow {
                group_id: group,
                root,
                dep: 0,
                source,
                status: refusal.status(),
                refusal: Some((
                    REFUSED_OPENING_SUBTYPE,
                    Some(refusal.error_type()),
                    &refusal.row_message(),
                )),
            },
        );
        OpenRunRefusal::Refused(refusal)
    };
    let Some(principal) = principal_ref(auth) else {
        return Err(refuse(None, RunIdentityRefusal::PrincipalRequired));
    };
    let group_id = opening_group(state, auth, tenant_id, requested_group).await?;
    let ai_system = match group_id.as_deref() {
        Some(group) => crate::services::ai_system::nearest_ai_system(&state.db, tenant_id, group)
            .await
            .map_err(|e| OpenRunRefusal::Unavailable(format!("the acting AI System ({e})")))?,
        None => None,
    };
    let ai_system_id = ai_system.map(|(id, _)| id);
    if state.run_admission.asks() {
        let question = crate::services::run_admission::AdmissionQuestion {
            tenant_id,
            group_id: group_id.as_deref(),
            ai_system_id: ai_system_id.as_deref(),
            principal_ref: Some(&principal),
            caller: crate::services::run_continuity::CallerClass::Principal,
            root_task_id: &root.to_string(),
            continuity: Continuity::Minted,
            opened_by,
            opening: true,
            kind: crate::services::run_controls::StepKind::Action,
        };
        if let Err(refusal) = state.run_admission.admit(state, &question).await {
            let (ai_system_name, group_name) = subject_names(
                state,
                tenant_id,
                ai_system_id.as_deref(),
                group_id.as_deref(),
            )
            .await;
            let context = RunContext {
                reason: RunContextReason::NotAdmitted,
                ai_system_id: ai_system_id.clone(),
                ai_system_name,
                group_id: group_id.clone(),
                group_name,
                // Continuity is not judged at an opening.
                run_continuity: None,
                action: None,
                presented: Continuity::Minted,
            };
            return Err(refuse(
                group_id.as_deref(),
                RunIdentityRefusal::of_admission(&refusal, context),
            ));
        }
    }
    // The principal ceilings: the new run, and its entry in the
    // principal's open runs for the unused-run lifetime (its first step
    // extends it to a run's), in one admission. Refused, the refused row
    // carries the refusal's own subtype.
    let caps = match group_id.as_deref() {
        Some(group) => crate::services::run_budget::caps_for_group(&state.db, tenant_id, group)
            .await
            .map_err(|e| OpenRunRefusal::Unavailable(format!("the group's ceilings ({e})")))?,
        None => crate::services::run_budget::RunCaps::default(),
    };
    let root_text = root.to_string();
    let dims = vec![
        crate::services::run_budget::new_runs_dim_for(&caps, tenant_id, &principal, &root_text),
        crate::services::run_budget::open_runs_dim_for(
            &caps,
            tenant_id,
            &principal,
            &root_text,
            crate::services::run_budget::OpenEntry::Opening,
        ),
    ];
    match crate::services::limits::admit(
        &state.usage_state,
        None,
        dims,
        crate::services::cache::usage_state::Shape::count(),
    )
    .await
    {
        Ok(Ok(_)) => {}
        Ok(Err(refused)) => {
            let refusal = crate::services::run_controls::refusal_of(&refused).ok_or_else(|| {
                OpenRunRefusal::Unavailable("the principal ceilings refused unreadably".into())
            })?;
            write_opening_row(
                state,
                auth,
                &OpeningRow {
                    group_id: group_id.as_deref(),
                    root,
                    dep: 0,
                    source,
                    status: refusal.status(),
                    refusal: Some((refusal.subtype(), None, &refusal.message())),
                },
            );
            return Err(OpenRunRefusal::Limited(refusal));
        }
        Err(e) => {
            return Err(OpenRunRefusal::Unavailable(format!(
                "the principal ceilings ({e})"
            )));
        }
    }
    // The depth the opener acts at is its delegated floor (0 with none): a
    // delegate cannot open its way back to the root.
    let dep = delegated_floor(state, tenant_id, &principal)
        .await
        .map_err(|e| OpenRunRefusal::Unavailable(format!("the delegated depth floor ({e})")))?;
    let handle = issue(
        state,
        tenant_id,
        &HandleClaims {
            root,
            dep,
            prn: principal,
            sys: ai_system_id.clone(),
            by: opened_by.to_owned(),
            iat: now,
            exp: now + RUN_OPEN_UNUSED_TTL_SECS,
        },
    )
    .map_err(|e| OpenRunRefusal::Unavailable(format!("the run handle ({e})")))?;
    write_opening_row(
        state,
        auth,
        &OpeningRow {
            group_id: group_id.as_deref(),
            root,
            dep,
            source,
            status: axum::http::StatusCode::CREATED,
            refusal: None,
        },
    );
    Ok(OpenedRun {
        handle,
        root,
        ai_system_id,
        opened_by: opened_by.to_owned(),
        expires_at: now + RUN_OPEN_UNUSED_TTL_SECS,
    })
}

/// Open a run on behalf of an extension (`opened_by` its registered name,
/// never `api` or `first_call`): `POST /v1/runs` without HTTP. The caller
/// is authenticated and judged.
pub async fn open_run(
    state: &AppState,
    auth: &AuthContext,
    group_id: Option<&str>,
    opened_by: &'static str,
) -> Result<OpenedRun, OpenRunRefusal> {
    debug_assert!(
        extension_may_open_as(opened_by),
        "an extension opens a run under its own name"
    );
    if !extension_may_open_as(opened_by) || opening_source(opened_by).is_none() {
        return Err(OpenRunRefusal::Unavailable(format!(
            "{opened_by:?} may not open a run"
        )));
    }
    open(
        state,
        auth,
        &auth.tenant_id,
        group_id,
        opened_by,
        now_secs(),
    )
    .await
}

/// A run joined through a delegation chain: the handle for the chain's
/// run, and the hop it joined at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinedRun {
    pub opened: OpenedRun,
    /// The delegating step (the chain's parent task).
    pub parent_task_id: Ulid,
    /// The chain's depth: the principal acts at it in the run.
    pub depth: u32,
}

/// Why a chain join issued no handle.
#[derive(Debug)]
pub enum JoinChainRefusal {
    /// The chain does not verify for the caller's tenant: tampered,
    /// malformed, signed with another tenant's key, or stale; or a carried
    /// continuity is beside it.
    Invalid,
    /// The delegation was not sent to the caller: its principal is not
    /// bound to the chain's run (the delegation's target binding), or the
    /// acting AI System is not where the caller serves.
    TargetMismatch,
    /// The chain's depth is beyond the acting AI System's depth ceiling.
    DepthExceeded { depth: u32, limit: i64 },
    /// The run admission refused, or the caller has no principal.
    Refused(RunIdentityRefusal),
    /// Something the join needs could not be read: refused, `503`.
    Unavailable(String),
    /// The caller named a group it is not a member of: `403`.
    NotMember,
    /// Its principal's ceilings refused one more run opened: `429`.
    Limited(crate::services::run_controls::RunRefusal),
}

/// The delegation headers a join reads, by name: every
/// `x-brutor-delegation-*` member of `delegation`, nothing else.
fn delegation_getter(delegation: &HeaderMap) -> impl Fn(&str) -> Option<String> + '_ {
    move |name: &str| {
        if !name.starts_with("x-brutor-delegation-") {
            return None;
        }
        delegation
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    }
}

/// Join, as `opened_by`, the run a delegation names: the caller (the
/// delegate's principal) presents the delegation headers it received, and
/// gets a handle for the delegating caller's run at the chain's depth in
/// its own AI System. No run is opened: the caller's root is the chain's.
///
/// In order, each refusal stopping the join:
///
/// 1. the chain verifies for the caller's tenant and is fresh, and no
///    carried continuity ([`carried_continuity::HEADER`]) is beside it
///    ([`JoinChainRefusal::Invalid`]);
/// 2. the delegation was sent to the caller: its principal is bound to the
///    chain's run at the chain's depth by the delegation's target binding
///    ([`bind_delegation_target`]) ([`JoinChainRefusal::TargetMismatch`]);
/// 3. the acting AI System is the caller's own: a caller bound to a group
///    joins in it, and names no other ([`JoinChainRefusal::TargetMismatch`]);
/// 4. the chain's depth is within the acting AI System's depth ceiling
///    ([`JoinChainRefusal::DepthExceeded`]);
/// 5. the run admission, asked as an opening by `opened_by` presenting the
///    chain;
/// 6. the principal's ceilings count one run opened (a join is a run the
///    principal starts serving; no open-run slot is taken, the delegating
///    caller holds it).
///
/// `opened_by` is an extension's registered opener, never `api` or
/// `first_call`. No Community route calls this.
pub async fn join_chain(
    state: &AppState,
    auth: &AuthContext,
    group_id: Option<&str>,
    delegation: &HeaderMap,
    opened_by: &'static str,
) -> Result<JoinedRun, JoinChainRefusal> {
    if !extension_may_open_as(opened_by) || opening_source(opened_by).is_none() {
        return Err(JoinChainRefusal::Unavailable(format!(
            "{opened_by:?} may not join a run"
        )));
    }
    let tenant_id = auth.tenant_id.as_str();
    let Some(principal) = principal_ref(auth) else {
        return Err(JoinChainRefusal::Refused(
            RunIdentityRefusal::PrincipalRequired,
        ));
    };
    let now = now_secs();
    // 1. The chain verifies, and is fresh. A carried continuity is made only
    // for the gateway's own loopback hop and says how another request joined
    // its run; a delegation the delegate received never carries one, so a
    // chain beside one is refused, whether or not the value verifies.
    if delegation.contains_key(carried_continuity::HEADER) {
        return Err(JoinChainRefusal::Invalid);
    }
    let getter = delegation_getter(delegation);
    let chain = crate::services::a2a_delegation::DelegationChain::parse_and_verify(
        &getter,
        &chain_keys(state, tenant_id),
        Some(principal.as_str()),
        now,
    )
    .map_err(|_| JoinChainRefusal::Invalid)?;
    let now_ms = u64::try_from(now).unwrap_or(0).saturating_mul(1000);
    chain
        .check_fresh(
            now_ms,
            crate::services::a2a_delegation::delegation_max_age_secs(),
            crate::services::a2a_delegation::DELEGATION_FRESHNESS_LEEWAY_SECS,
        )
        .map_err(|_| JoinChainRefusal::Invalid)?;
    // 2. The delegation was sent to this principal.
    let root = chain.root_task_id;
    let bound = state
        .usage_state
        .depth_floor_binding(
            tenant_id,
            &principal,
            &root.to_string(),
            now.saturating_mul(1000),
        )
        .await
        .map_err(|e| {
            JoinChainRefusal::Unavailable(format!("the delegation's target binding ({e})"))
        })?;
    match bound {
        Some((depth, _)) if depth >= chain.depth && chain.depth >= 1 => {}
        _ => return Err(JoinChainRefusal::TargetMismatch),
    }
    // 3. The acting AI System is the caller's own.
    let group = opening_group(state, auth, tenant_id, group_id)
        .await
        .map_err(|refusal| match refusal {
            OpenRunRefusal::NotMember => JoinChainRefusal::NotMember,
            OpenRunRefusal::Unavailable(what) => JoinChainRefusal::Unavailable(what),
            OpenRunRefusal::Refused(r) => JoinChainRefusal::Refused(r),
            OpenRunRefusal::Limited(r) => JoinChainRefusal::Limited(r),
        })?;
    if let (Some(bound), Some(named)) = (auth.bound_group_id(), group_id)
        && bound != named
    {
        return Err(JoinChainRefusal::TargetMismatch);
    }
    let Some(group) = group else {
        return Err(JoinChainRefusal::TargetMismatch);
    };
    let ai_system_id = crate::services::ai_system::nearest_ai_system(&state.db, tenant_id, &group)
        .await
        .map_err(|e| JoinChainRefusal::Unavailable(format!("the acting AI System ({e})")))?
        .map(|(id, _)| id)
        .ok_or(JoinChainRefusal::TargetMismatch)?;
    // 4. The depth ceiling of the acting AI System.
    let caps = crate::services::run_budget::caps_for_group(&state.db, tenant_id, &group)
        .await
        .map_err(|e| JoinChainRefusal::Unavailable(format!("the group's ceilings ({e})")))?;
    if let Some(limit) = caps.max_depth
        && i64::from(chain.depth) > limit
    {
        return Err(JoinChainRefusal::DepthExceeded {
            depth: chain.depth,
            limit,
        });
    }
    // 5. The run admission: an opening by `opened_by`, presenting the chain.
    let root_text = root.to_string();
    if state.run_admission.asks() {
        let question = crate::services::run_admission::AdmissionQuestion {
            tenant_id,
            group_id: Some(&group),
            ai_system_id: Some(&ai_system_id),
            principal_ref: Some(&principal),
            caller: crate::services::run_continuity::CallerClass::Principal,
            root_task_id: &root_text,
            continuity: Continuity::Chain,
            opened_by,
            opening: true,
            kind: crate::services::run_controls::StepKind::Action,
        };
        if let Err(refusal) = state.run_admission.admit(state, &question).await {
            let (ai_system_name, group_name) =
                subject_names(state, tenant_id, Some(&ai_system_id), Some(&group)).await;
            let context = RunContext {
                reason: RunContextReason::NotAdmitted,
                ai_system_id: Some(ai_system_id.clone()),
                ai_system_name,
                group_id: Some(group.clone()),
                group_name,
                run_continuity: None,
                action: None,
                presented: Continuity::Chain,
            };
            return Err(JoinChainRefusal::Refused(RunIdentityRefusal::of_admission(
                &refusal, context,
            )));
        }
    }
    // 6. One run opened for the principal's ceilings (no open-run slot).
    let dims = vec![crate::services::run_budget::new_runs_dim_for(
        &caps, tenant_id, &principal, &root_text,
    )];
    match crate::services::limits::admit(
        &state.usage_state,
        None,
        dims,
        crate::services::cache::usage_state::Shape::count(),
    )
    .await
    {
        Ok(Ok(_)) => {}
        Ok(Err(refused)) => {
            let refusal = crate::services::run_controls::refusal_of(&refused).ok_or_else(|| {
                JoinChainRefusal::Unavailable("the principal ceilings refused unreadably".into())
            })?;
            return Err(JoinChainRefusal::Limited(refusal));
        }
        Err(e) => {
            return Err(JoinChainRefusal::Unavailable(format!(
                "the principal ceilings ({e})"
            )));
        }
    }
    // The principal acts at the chain's depth in the run from now on.
    state
        .usage_state
        .depth_floor_step(
            tenant_id,
            &principal,
            &root_text,
            crate::services::cache::usage_state::depth_floor::FloorBinding::Bind(chain.depth),
            crate::services::cache::usage_state::RUN_TTL_SECS,
            now.saturating_mul(1000),
        )
        .await
        .map_err(|e| JoinChainRefusal::Unavailable(format!("the delegated depth floor ({e})")))?;
    let handle = issue(
        state,
        tenant_id,
        &HandleClaims {
            root,
            dep: chain.depth,
            prn: principal,
            sys: Some(ai_system_id.clone()),
            by: opened_by.to_owned(),
            iat: now,
            exp: now + RUN_OPEN_UNUSED_TTL_SECS,
        },
    )
    .map_err(|e| JoinChainRefusal::Unavailable(format!("the run handle ({e})")))?;
    Ok(JoinedRun {
        opened: OpenedRun {
            handle,
            root,
            ai_system_id: Some(ai_system_id),
            opened_by: opened_by.to_owned(),
            expires_at: now + RUN_OPEN_UNUSED_TTL_SECS,
        },
        parent_task_id: chain.parent_task_id,
        depth: chain.depth,
    })
}

/// `POST /v1/runs`: the gateway's own opening (`opened_by = api`).
pub(crate) async fn open_by_api(
    state: &AppState,
    auth: &AuthContext,
    tenant_id: &str,
    requested_group: Option<&str>,
) -> Result<OpenedRun, OpenRunRefusal> {
    open(
        state,
        auth,
        tenant_id,
        requested_group,
        opened_by::API,
        now_secs(),
    )
    .await
}

/// The principal of a run's first row (the run's opener: its opening
/// row, else its first step). `None` when the run has no row or its first
/// row names no principal.
pub async fn run_opener(
    db: &sqlx::PgPool,
    tenant_id: &str,
    root_task_id: &str,
) -> Result<Option<String>, sqlx::Error> {
    let row: Option<(Option<String>, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT actor_agent_id, credential_kind, credential_ref FROM proxy_logs \
          WHERE tenant_id = $1 AND root_task_id = $2 \
          ORDER BY timestamp, id LIMIT 1",
    )
    .bind(tenant_id)
    .bind(root_task_id)
    .fetch_optional(db)
    .await?;
    Ok(row.and_then(|(agent, kind, reference)| {
        principal_of_row(agent.as_deref(), kind.as_deref(), reference.as_deref())
    }))
}

/// Free a run's place in its opener's open runs: the run ended, was
/// finalised or aborted. A failure is logged: the entry then lapses at its
/// expiry, never later.
pub async fn release_open_run(
    db: &sqlx::PgPool,
    usage: &crate::services::cache::usage_state::UsageState,
    tenant_id: &str,
    root_task_id: &str,
) {
    release_depth_floors(usage, tenant_id, root_task_id).await;
    crate::services::skill_activation::end_run(db, usage, tenant_id, root_task_id).await;
    match run_opener(db, tenant_id, root_task_id).await {
        Ok(Some(principal)) => close_open_entry(usage, tenant_id, &principal, root_task_id).await,
        Ok(None) => {}
        Err(e) => {
            tracing::warn!(tenant_id, root_task_id, error = %e, "the opener of a closed run cannot be read; its open entry lapses at its expiry");
        }
    }
}

/// [`release_open_run`] for a run ended by `ender`: when the caller ending
/// it is bound to the run as a delegate (or its binding cannot be read), the
/// run's delegated floors are kept and lapse at their expiry; the opener's
/// open entry is freed either way.
pub async fn release_ended_run(
    db: &sqlx::PgPool,
    usage: &crate::services::cache::usage_state::UsageState,
    tenant_id: &str,
    root_task_id: &str,
    ender: Option<&str>,
) {
    let delegate = match ender {
        Some(p) => usage
            .depth_floor_binding(tenant_id, p, root_task_id, now_ms())
            .await
            .map_or(true, |b| b.is_some()),
        None => false,
    };
    if !delegate {
        release_depth_floors(usage, tenant_id, root_task_id).await;
    }
    // The run ended, whoever ended it: its skill activations stop serving
    // and restricting.
    crate::services::skill_activation::end_run(db, usage, tenant_id, root_task_id).await;
    match run_opener(db, tenant_id, root_task_id).await {
        Ok(Some(principal)) => close_open_entry(usage, tenant_id, &principal, root_task_id).await,
        Ok(None) => {}
        Err(e) => {
            tracing::warn!(tenant_id, root_task_id, error = %e, "the opener of a closed run cannot be read; its open entry lapses at its expiry");
        }
    }
}

/// [`release_open_run`] for a run whose opener is known.
pub async fn release_open_run_of(
    usage: &crate::services::cache::usage_state::UsageState,
    tenant_id: &str,
    principal_ref: &str,
    root_task_id: &str,
) {
    release_depth_floors(usage, tenant_id, root_task_id).await;
    close_open_entry(usage, tenant_id, principal_ref, root_task_id).await;
}

/// Free the run's entry in its opener's open runs.
async fn close_open_entry(
    usage: &crate::services::cache::usage_state::UsageState,
    tenant_id: &str,
    principal_ref: &str,
    root_task_id: &str,
) {
    if let Err(e) = usage
        .close_open_run(tenant_id, principal_ref, root_task_id)
        .await
    {
        tracing::warn!(tenant_id, root_task_id, error = %e, "an open run could not be released; its entry lapses at its expiry");
    }
}

/// Release every delegated floor bound in the run: its delegates act at the
/// depth they present again. A failure is logged: the bindings then lapse at
/// their expiry (a day after their last step), never later.
pub async fn release_depth_floors(
    usage: &crate::services::cache::usage_state::UsageState,
    tenant_id: &str,
    root_task_id: &str,
) {
    if let Err(e) = usage.release_depth_floors(tenant_id, root_task_id).await {
        tracing::warn!(tenant_id, root_task_id, error = %e, "the delegated floors of a closed run could not be released; they lapse at their expiry");
    }
}

/// The `proxy_type` of an opening's row.
pub const OPENING_PROXY_TYPE: &str = crate::constants::proxy::RUN;
/// The subtype of a successful opening's row.
pub const OPENING_SUBTYPE: &str = crate::constants::proxy_subtype::RUN_OPEN;
/// The subtype of an opening refused by the principal or the run admission.
pub const REFUSED_OPENING_SUBTYPE: &str = crate::constants::proxy_subtype::ACCESS_DENIED;

// ---------------------------------------------------------------------------
// The run path: `/v1/runs/{run}`
// ---------------------------------------------------------------------------

/// What the `{run}` segment of a run route names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunPath {
    /// A valid handle of the caller: its root.
    Handle(String),
    /// A raw root: the run access check decides.
    RawRoot(String),
    /// A valid handle issued to another principal.
    Mismatch,
    /// A value that starts as a handle and is none the caller holds:
    /// expired, tampered, under a retired key, garbage.
    NotAHandle,
}

/// The status of a run path naming another principal's handle.
pub const RUN_PATH_MISMATCH_STATUS: axum::http::StatusCode = axum::http::StatusCode::FORBIDDEN;

/// [`run_path`] with the keys and the clock passed in.
pub fn run_path_with(
    keys: &dyn HandleKeys,
    tenant_id: &str,
    segment: &str,
    principal_ref: Option<&str>,
    now: i64,
) -> RunPath {
    if !segment.starts_with(HANDLE_PREFIX) {
        return RunPath::RawRoot(segment.to_owned());
    }
    match verify_with(keys, tenant_id, segment, principal_ref, now) {
        HandleCheck::Valid(handle) => RunPath::Handle(handle.root.to_string()),
        HandleCheck::PrincipalMismatch { .. } => RunPath::Mismatch,
        HandleCheck::Expired { .. } | HandleCheck::SigFailed { .. } => RunPath::NotAHandle,
    }
}

/// What the `{run}` segment of `/v1/runs/{run}/end` and `/v1/runs/{run}`
/// names for this caller: the handle of a run it holds, or a raw root.
pub fn run_path(state: &AppState, auth: &AuthContext, tenant_id: &str, segment: &str) -> RunPath {
    let principal = principal_ref(auth);
    let keys = handle_keys(state);
    let path = run_path_with(&keys, tenant_id, segment, principal.as_deref(), now_secs());
    if path == RunPath::NotAHandle
        && let Err(step) = open_handle(&keys, tenant_id, segment, now_secs())
    {
        count_rejected(step);
    }
    path
}

/// The refusal of a run path that names another principal's handle.
pub fn run_path_mismatch() -> RunIdentityRefusal {
    RunIdentityRefusal::Context(Box::new(RunContext {
        reason: RunContextReason::PrincipalMismatch,
        ai_system_id: None,
        ai_system_name: None,
        group_id: None,
        group_name: None,
        run_continuity: None,
        action: None,
        presented: Continuity::Handle,
    }))
}

/// A run-identity refusal in the canonical envelope.
pub fn canonical_refusal(refusal: &RunIdentityRefusal) -> axum::response::Response {
    refusal_envelope::canonical(&refusal.refusal())
}

/// The shared cases' run-handle keys (fixed test material).
#[cfg(test)]
#[path = "../../tests/support/run_identity_fixture_keys.rs"]
mod fixture_keys;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::auth::AuthType;
    use serde_json::Value;

    const FIXTURE: &str = include_str!("../../tests/fixtures/run_identity_cases.json");

    fn fixture() -> Value {
        serde_json::from_str(FIXTURE).expect("the fixture is JSON")
    }

    fn cases(section: &str) -> Vec<Value> {
        let cases = fixture()[section].as_array().expect("cases").clone();
        assert!(!cases.is_empty(), "{section}");
        cases
    }

    use super::fixture_keys;

    /// The fixture's run-handle keys.
    /// The tests' call-chain key, of the version `kr-test`.
    fn test_chain_key() -> brutor_keyring::DerivedKey {
        brutor_keyring::DerivedKey {
            kid: "kr-test".into(),
            key: brutor_keyring::SecretKey::from_bytes([9; 32]),
        }
    }

    /// The tenant keys of a resolution: `chain`, the asserted-id key `b"k"`
    /// and `carried`.
    fn tenant_keys<'a>(
        chain: &'a brutor_keyring::DerivedKey,
        carried: &'a [brutor_keyring::DerivedKey],
    ) -> TenantKeys<'a> {
        TenantKeys {
            chain,
            asserted: Some(b"k"),
            carried,
        }
    }

    fn fixture_keys_of() -> fixture_keys::FixtureKeys {
        fixture_keys::FixtureKeys::new(&fixture()["constants"])
    }

    fn nonce(case: &Value) -> [u8; 24] {
        hex::decode(case["nonce_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    }

    fn text(v: &Value) -> Option<String> {
        v.as_str().map(str::to_owned)
    }

    /// The draft-irtf-cfrg-xchacha A.3.1 vector: the primitive is
    /// XChaCha20-Poly1305 and nothing else.
    #[test]
    fn the_aead_is_xchacha20_poly1305() {
        let v = &fixture()["constants"]["xchacha20poly1305_vector"];
        let key: [u8; 32] = hex::decode(v["key"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let nonce = hex::decode(v["nonce"].as_str().unwrap()).unwrap();
        let aad = hex::decode(v["aad"].as_str().unwrap()).unwrap();
        let sealed = HandleKey::from_bytes(key)
            .cipher()
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: v["plaintext"].as_str().unwrap().as_bytes(),
                    aad: &aad,
                },
            )
            .unwrap();
        assert_eq!(hex::encode(sealed), v["sealed"].as_str().unwrap());
    }

    #[test]
    fn principal_cases() {
        for case in cases("principal_cases") {
            let a = &case["auth"];
            let auth_type = match a["auth_type"].as_str().unwrap() {
                "api_key" => AuthType::ApiKey,
                "gateway_jwt" => AuthType::GatewayJwt,
                "idp_oauth" => AuthType::IdpOauth,
                "anonymous" => AuthType::Anonymous,
                // The fixture's other auth types are descriptive: the
                // principal reads none.
                _ => AuthType::BrutorToken,
            };
            let mut auth = crate::models::auth::make_auth_context(auth_type, "t-fixture");
            auth.credential_kind =
                CredentialKind::parse(a["credential_kind"].as_str().unwrap()).unwrap();
            auth.actor_agent_id = text(&a["actor_agent_id"]);
            auth.api_key_id = text(&a["api_key_id"]);
            auth.api_key_is_platform = a["api_key_is_platform"].as_bool().unwrap();
            auth.session_token_type = match a["session_token_type"].as_str() {
                Some("admin") => Some("admin"),
                Some("portal") => Some("portal"),
                Some("gateway") => Some("gateway"),
                Some(other) => panic!("token type {other}"),
                None => None,
            };
            auth.gateway_user_id = text(&a["gateway_user_id"]);
            assert_eq!(
                principal_ref(&auth),
                text(&case["expect"]),
                "{}",
                case["name"]
            );
        }
    }

    /// Every credential kind (held equal to the declaration below).
    const KINDS: [CredentialKind; 8] = [
        CredentialKind::ApiKey,
        CredentialKind::PlatformService,
        CredentialKind::WorkloadToken,
        CredentialKind::X509Svid,
        CredentialKind::BrutorToken,
        CredentialKind::HumanSession,
        CredentialKind::McpOAuthToken,
        CredentialKind::Anonymous,
    ];

    /// The row a credential kind's principal is decided by. No catch-all:
    /// a new kind does not compile until it names its row.
    fn principal_row(kind: CredentialKind) -> &'static str {
        match kind {
            CredentialKind::PlatformService | CredentialKind::Anonymous => "none",
            CredentialKind::WorkloadToken
            | CredentialKind::X509Svid
            | CredentialKind::BrutorToken => "agent:<actor_agent_id>, else none",
            CredentialKind::ApiKey => "agent:<actor_agent_id>, else api_key:<api_key_id>",
            CredentialKind::HumanSession => {
                "agent:<actor_agent_id>, else session:<token type>:<user id>"
            }
            CredentialKind::McpOAuthToken => {
                "agent:<actor_agent_id>, else mcp_oauth:<identity provider>:<subject>"
            }
        }
    }

    /// Class-level: every credential kind the source declares, and every
    /// kind every way of authenticating carries, has a named principal row.
    #[test]
    fn every_credential_kind_has_a_principal_row() {
        let src = include_str!("../models/auth.rs");
        let start = src
            .find("pub enum CredentialKind {")
            .expect("CredentialKind is declared");
        let body = &src[start + "pub enum CredentialKind {".len()..];
        let body = &body[..body.find('}').expect("the enum ends")];
        let declared: Vec<&str> = body
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with("//") && !l.starts_with("#["))
            .map(|l| l.trim_end_matches(','))
            .collect();
        for name in &declared {
            let kind = KINDS
                .iter()
                .find(|k| format!("{k:?}") == *name)
                .unwrap_or_else(|| panic!("{name} has no principal row"));
            assert!(!principal_row(*kind).is_empty());
        }
        assert_eq!(declared.len(), KINDS.len());
        for auth_type in AuthType::ALL {
            for kind in auth_type.credential_kinds() {
                assert!(!principal_row(*kind).is_empty(), "{auth_type:?} {kind:?}");
            }
        }
    }

    #[test]
    fn handle_issue_cases_seal_to_the_exact_bytes() {
        let keys = fixture_keys_of();
        for case in cases("handle_issue_cases") {
            let claims = HandleClaims {
                root: case["root"].as_str().unwrap().parse().unwrap(),
                dep: case["dep"].as_u64().unwrap() as u32,
                prn: case["principal_ref"].as_str().unwrap().to_owned(),
                sys: text(&case["ai_system_id"]),
                by: case["opened_by"].as_str().unwrap().to_owned(),
                iat: case["iat"].as_i64().unwrap(),
                exp: case["exp"].as_i64().unwrap(),
            };
            let name = &case["name"];
            assert_eq!(
                hex::encode(plaintext(&claims).unwrap()),
                case["plaintext_hex"].as_str().unwrap(),
                "{name}"
            );
            let handle = issue_with(
                &keys,
                case["kid"].as_str().unwrap(),
                &nonce(&case),
                case["tenant"].as_str().unwrap(),
                &claims,
            )
            .unwrap();
            assert_eq!(handle, case["handle"].as_str().unwrap(), "{name}");
            assert_eq!(handle.len() as u64, case["handle_bytes"].as_u64().unwrap());
        }
    }

    #[test]
    fn stamp_cases_seal_to_the_exact_bytes() {
        let keys = fixture_keys_of();
        for case in cases("stamp_cases") {
            let continuity = match case["continuity"].as_str() {
                Some("handle") => TraceContinuity::Handle,
                Some("chain") => TraceContinuity::Verified,
                Some("asserted") => TraceContinuity::ClientAsserted,
                _ => TraceContinuity::Minted,
            };
            let resolution = RunResolution {
                chain: CallChain {
                    depth: case["effective_depth"].as_u64().unwrap() as u32,
                    ..CallChain::root(case["root"].as_str().unwrap().parse().unwrap())
                },
                current_task_id: Ulid::new(),
                trace_continuity: continuity,
                principal_ref: text(&case["principal_ref"]),
                opened_by: case["opened_by"].as_str().unwrap().to_owned(),
                handle_ai_system_id: text(&case["presented_sys"]),
                starts_run: true,
                presented_depth: case["effective_depth"].as_u64().unwrap() as u32,
                depth_source: DepthSource::Root,
                tenant_id: "t-fixture".into(),
                caller: crate::services::run_continuity::CallerClass::Principal,
            };
            let now = case["now"].as_i64().unwrap();
            let got = match stamp_of(&resolution, case["acting_ai_system_id"].as_str(), now) {
                Stamp::RawRoot(root) => root,
                Stamp::Handle(claims) => issue_with(
                    &keys,
                    case["kid"].as_str().unwrap(),
                    &nonce(&case),
                    "t-fixture",
                    &claims,
                )
                .unwrap(),
            };
            assert_eq!(got, case["expect"].as_str().unwrap(), "{}", case["name"]);
        }
    }

    /// The key id of a value with the header's shape (`brr_`, two dots, a
    /// key id of the grammar), whatever else is wrong with it.
    fn header_kid(value: &str) -> Option<&str> {
        let rest = value.strip_prefix(HANDLE_PREFIX)?;
        let parts: Vec<&str> = rest.split('.').collect();
        (parts.len() == 3 && is_handle_kid(parts[1])).then(|| parts[1])
    }

    fn rfc3339(t: i64) -> String {
        brutor_time::UtcDateTime::from_unix(t, 0)
            .unwrap()
            .format("%Y-%m-%dT%H:%M:%SZ")
            .to_string()
    }

    /// Support's decode reads the handle exactly as verification does
    /// (checks 1 to 6, no principal): the core's reading agrees with every
    /// inspection vector.
    #[test]
    fn handle_inspect_cases() {
        let keys = fixture_keys_of();
        for case in cases("handle_inspect_cases") {
            let handle = case["handle"].as_str().unwrap();
            let now = case["now"].as_i64().unwrap();
            let got =
                match open_handle(&keys, case["request_tenant"].as_str().unwrap(), handle, now) {
                    Err(step) => serde_json::json!({"valid": false, "result": "sig_failed",
                    "failed_step": step, "kid": header_kid(handle)}),
                    Ok(o) => {
                        let expired = now >= o.exp;
                        serde_json::json!({
                            "valid": !expired, "result": if expired { "expired" } else { "valid" },
                            "kid": o.kid,
                            "key_state": match o.key_state {
                                HandleKeyState::Active => "active",
                                HandleKeyState::DecryptOnly => "decrypt_only",
                                HandleKeyState::Unusable => "unusable",
                            },
                            "root_task_id": o.root.to_string(), "delegation_depth": o.dep,
                            "principal_ref": o.prn, "ai_system_id": o.sys, "opened_by": o.by,
                            "issued_at": rfc3339(o.iat), "expires_at": rfc3339(o.exp),
                            "expired": expired, "run_url": format!("/v1/admin/runs/{}", o.root),
                        })
                    }
                };
            assert_eq!(got, case["expect"], "{}", case["name"]);
        }
    }

    #[test]
    fn two_issues_of_the_same_input_differ() {
        let keys = fixture_keys_of();
        let claims = HandleClaims {
            root: Ulid::new(),
            dep: 0,
            prn: "agent:a1".into(),
            sys: None,
            by: opened_by::FIRST_CALL.into(),
            iat: 1_796_126_400,
            exp: 1_796_126_400 + RUN_TTL_SECS,
        };
        let a = issue_claims(&keys, "t", &claims, claims.iat).unwrap();
        let b = issue_claims(&keys, "t", &claims, claims.iat).unwrap();
        assert_ne!(a, b, "every handle has a fresh random nonce");
        for h in [&a, &b] {
            assert!(matches!(
                verify_with(&keys, "t", h, Some("agent:a1"), claims.iat),
                HandleCheck::Valid(_)
            ));
        }
    }

    #[test]
    fn issue_refuses_what_no_verifier_accepts() {
        let keys = fixture_keys_of();
        let base = HandleClaims {
            root: Ulid::new(),
            dep: 0,
            prn: "agent:a1".into(),
            sys: None,
            by: opened_by::API.into(),
            iat: 100,
            exp: 700,
        };
        let refused = |c: HandleClaims| issue_with(&keys, "k2", &[0; 24], "t", &c).unwrap_err();
        assert_eq!(
            refused(HandleClaims {
                dep: MAX_DEP + 1,
                ..base.clone()
            }),
            IssueError::Illegal("depth")
        );
        assert_eq!(
            refused(HandleClaims {
                prn: "a".repeat(MAX_PRINCIPAL_LEN + 1),
                ..base.clone()
            }),
            IssueError::Illegal("principal")
        );
        assert_eq!(
            refused(HandleClaims {
                sys: Some("s".repeat(MAX_AI_SYSTEM_ID_LEN + 1)),
                ..base.clone()
            }),
            IssueError::Illegal("AI System")
        );
        assert_eq!(
            refused(HandleClaims {
                by: "API".into(),
                ..base.clone()
            }),
            IssueError::Illegal("opener")
        );
        assert_eq!(
            refused(HandleClaims {
                exp: 100 + RUN_TTL_SECS + 1,
                ..base.clone()
            }),
            IssueError::Illegal("lifetime")
        );
        assert!(matches!(
            issue_with(&keys, "Kid", &[0; 24], "t", &base),
            Err(IssueError::Key(HandleKeyError::KidNotCarriable(_)))
        ));
    }

    #[test]
    fn a_failed_handle_tells_nothing_but_its_step() {
        let keys = fixture_keys_of();
        let claims = HandleClaims {
            root: Ulid::new(),
            dep: 0,
            prn: "agent:secret-principal".into(),
            sys: Some("sys-secret".into()),
            by: opened_by::FIRST_CALL.into(),
            iat: 100,
            exp: 1000,
        };
        let handle = issue_with(&keys, "k2", &[7; 24], "t", &claims).unwrap();
        let check = verify_with(&keys, "other-tenant", &handle, Some("agent:x"), 100);
        assert_eq!(check, HandleCheck::SigFailed { step: 3 });
        let shown = format!("{check:?}");
        assert!(!shown.contains("secret"), "{shown}");
    }

    /// A value starting `brr_` is never an asserted run id, whatever it is.
    #[test]
    fn a_brr_value_is_never_asserted() {
        let keys = fixture_keys_of();
        for value in ["brr_", "brr_x", "brr_v1.k2.AAAA", "brr_bds-app-42"] {
            let mut headers = HeaderMap::new();
            headers.insert(
                a2a_delegation::HEADER_RUN_ID,
                HeaderValue::from_str(value).unwrap(),
            );
            let r = resolve_with(
                &keys,
                &tenant_keys(&test_chain_key(), &[]),
                "t",
                Some("agent:a1"),
                &headers,
                100,
            )
            .unwrap();
            assert_eq!(r.trace_continuity, TraceContinuity::SigFailed, "{value}");
            assert_eq!(r.root_task_id(), r.current_task_id.to_string(), "{value}");
        }
    }

    /// A chain attempt that does not verify is a new root: a malformed
    /// header set, a lone signature, a tampered signature; each step gets
    /// its own id, and a new root is its own step.
    #[test]
    fn a_chain_that_does_not_verify_is_a_new_root() {
        let keys = fixture_keys_of();
        let key = &test_chain_key();
        let signed = CallChain::root(Ulid::new())
            .fork_child(Ulid::new())
            .unwrap()
            .to_header_pairs(key, &a2a_delegation::Issue::at(Some("agent:a1"), 100));
        let mut cases: Vec<(&str, Vec<(&str, String)>, TraceContinuity)> = vec![
            (
                "malformed root",
                vec![
                    (a2a_delegation::HEADER_ROOT, "not-a-ulid".into()),
                    (a2a_delegation::HEADER_PARENT, Ulid::new().to_string()),
                    (a2a_delegation::HEADER_DEPTH, "1".into()),
                    (a2a_delegation::HEADER_SIG, "AAAA".into()),
                ],
                TraceContinuity::SigFailed,
            ),
            (
                "only a signature",
                vec![(a2a_delegation::HEADER_SIG, "AAAA".into())],
                TraceContinuity::SigFailed,
            ),
            (
                "no signature",
                signed
                    .iter()
                    .filter(|(n, _)| *n != a2a_delegation::HEADER_SIG)
                    .cloned()
                    .collect(),
                TraceContinuity::ClientDropped,
            ),
        ];
        let tampered: Vec<(&str, String)> = signed
            .iter()
            .map(|(n, v)| match *n {
                a2a_delegation::HEADER_DEPTH => (*n, "5".to_string()),
                _ => (*n, v.clone()),
            })
            .collect();
        cases.push(("tampered", tampered, TraceContinuity::SigFailed));
        for (name, pairs, expected) in cases {
            let mut headers = HeaderMap::new();
            for (n, v) in &pairs {
                headers.insert(*n, HeaderValue::from_str(v).unwrap());
            }
            let r = resolve_with(
                &keys,
                &tenant_keys(key, &[]),
                "t",
                Some("agent:a1"),
                &headers,
                100,
            )
            .unwrap();
            assert_eq!(r.trace_continuity, expected, "{name}");
            assert!(r.starts_run, "{name}");
            assert_eq!(r.depth(), 0, "{name}");
            assert_eq!(r.root_task_id(), r.current_task_id.to_string(), "{name}");
        }
        // The signed chain itself verifies, at its depth, and starts nothing.
        let mut headers = HeaderMap::new();
        for (n, v) in &signed {
            headers.insert(*n, HeaderValue::from_str(v).unwrap());
        }
        let r = resolve_with(
            &keys,
            &tenant_keys(key, &[]),
            "t",
            Some("agent:a1"),
            &headers,
            100,
        )
        .unwrap();
        assert_eq!(r.trace_continuity, TraceContinuity::Verified);
        assert_eq!(r.depth(), 1);
        assert!(!r.starts_run);
    }

    /// A virtual server's delegated call joins its run as the caller's own
    /// request did (`carried_continuity`): a chain beside a carried value is
    /// the run of that chain at the carried continuity, never a verified
    /// chain the caller did not present; a carried value that does not
    /// verify (another principal, altered, expired) is a spoofed chain.
    #[test]
    fn a_chain_with_a_carried_continuity_joins_as_the_caller_did() {
        use crate::services::carried_continuity::{self, Carried};
        let keys = fixture_keys_of();
        let key = &test_chain_key();
        let carried_key = brutor_keyring::DerivedKey {
            kid: "kr-test".into(),
            key: brutor_keyring::SecretKey::from_bytes([7; 32]),
        };
        let ck = &carried_key.key.expose()[..];
        let chain = CallChain::root(Ulid::new());
        let now = 100;
        let issue = a2a_delegation::Issue::at(Some("agent:a1"), now);
        let sig = chain.sign(key, &issue);
        let headers_with = |carried: Option<String>| {
            let mut headers = HeaderMap::new();
            for (n, v) in chain.to_header_pairs(key, &issue) {
                headers.insert(n, HeaderValue::from_str(&v).unwrap());
            }
            if let Some(c) = carried {
                headers.insert(
                    carried_continuity::HEADER,
                    HeaderValue::from_str(&c).unwrap(),
                );
            }
            headers
        };
        let carried_keys = [carried_key.clone()];
        let resolve = |h: &HeaderMap| {
            resolve_with(
                &keys,
                &tenant_keys(key, &carried_keys),
                "t",
                Some("agent:a1"),
                h,
                now,
            )
            .unwrap()
        };
        for (trace, source, sys) in [
            (TraceContinuity::Minted, DepthSource::Root, None),
            (TraceContinuity::ClientAsserted, DepthSource::Root, None),
            (TraceContinuity::SigFailed, DepthSource::Root, None),
            (TraceContinuity::Handle, DepthSource::Handle, Some("sys-a")),
            (TraceContinuity::Verified, DepthSource::Chain, None),
        ] {
            let carried = Carried {
                trace_continuity: trace,
                depth_source: source,
                handle_ai_system_id: sys.map(str::to_owned),
                opened_by: opened_by::FIRST_CALL.to_owned(),
            };
            let value = carried_continuity::sign(ck, &sig, Some("agent:a1"), &carried, now);
            let r = resolve(&headers_with(Some(value)));
            assert_eq!(r.trace_continuity, trace);
            assert_eq!(r.depth_source, source);
            assert_eq!(r.handle_ai_system_id.as_deref(), sys);
            assert_eq!(
                r.root_task_id(),
                chain.root_task_id.to_string(),
                "the chain's run"
            );
            assert!(!r.starts_run);
        }
        let minted = Carried {
            trace_continuity: TraceContinuity::Minted,
            depth_source: DepthSource::Root,
            handle_ai_system_id: None,
            opened_by: opened_by::FIRST_CALL.to_owned(),
        };
        for spoofed in [
            carried_continuity::sign(ck, &sig, Some("agent:other"), &minted, now),
            // Made with the call-chain key, not the carried-continuity key.
            carried_continuity::sign(&key.key.expose()[..], &sig, Some("agent:a1"), &minted, now),
            carried_continuity::sign(ck, &sig, Some("agent:a1"), &minted, now).replacen(
                "minted.root",
                "handle.handle",
                1,
            ),
            carried_continuity::sign(ck, &sig, Some("agent:a1"), &minted, now - 61),
            "v1".to_string(),
        ] {
            let r = resolve(&headers_with(Some(spoofed.clone())));
            assert_eq!(r.trace_continuity, TraceContinuity::SigFailed, "{spoofed}");
            assert!(r.starts_run, "{spoofed}");
            assert_ne!(
                r.root_task_id(),
                chain.root_task_id.to_string(),
                "{spoofed}"
            );
        }
        // Without one, the chain is what it always was.
        assert_eq!(
            resolve(&headers_with(None)).trace_continuity,
            TraceContinuity::Verified
        );
    }

    /// A chain the gateway sent an upstream, replayed: as another principal,
    /// by a caller with no principal, after it expired, issued for nobody
    /// (an MCP server's or an LLM provider's copy), or in an earlier format.
    /// None is trusted; each is a spoofed chain, a new root.
    #[test]
    fn a_replayed_chain_is_a_spoofed_chain() {
        let keys = fixture_keys_of();
        let key = &test_chain_key();
        let now = 1_800_000_000;
        let chain = CallChain::root(Ulid::new())
            .fork_child(Ulid::new())
            .unwrap();
        let headers_of = |pairs: Vec<(&'static str, String)>| {
            let mut headers = HeaderMap::new();
            for (n, v) in pairs {
                headers.insert(n, HeaderValue::from_str(&v).unwrap());
            }
            headers
        };
        let for_a1 = headers_of(
            chain.to_header_pairs(key, &a2a_delegation::Issue::at(Some("agent:a1"), now)),
        );
        let ok = resolve_with(
            &keys,
            &tenant_keys(key, &[]),
            "t",
            Some("agent:a1"),
            &for_a1,
            now,
        )
        .unwrap();
        assert_eq!(ok.trace_continuity, TraceContinuity::Verified);
        assert_eq!(ok.root_task_id(), chain.root_task_id.to_string());
        let late = now
            + a2a_delegation::chain_ttl_secs()
            + a2a_delegation::DELEGATION_FRESHNESS_LEEWAY_SECS as i64
            + 1;
        let unbound = headers_of(chain.to_header_pairs(key, &a2a_delegation::Issue::at(None, now)));
        let mut v2 = for_a1.clone();
        v2.insert(
            a2a_delegation::HEADER_SIG,
            HeaderValue::from_static("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
        );
        for (name, headers, principal, at) in [
            ("another principal", &for_a1, Some("agent:upstream"), now),
            ("no principal", &for_a1, None, now),
            ("expired", &for_a1, Some("agent:a1"), late),
            ("issued for nobody", &unbound, Some("agent:a1"), now),
            ("issued for nobody, no principal", &unbound, None, now),
            ("an earlier format", &v2, Some("agent:a1"), now),
        ] {
            let r =
                resolve_with(&keys, &tenant_keys(key, &[]), "t", principal, headers, at).unwrap();
            assert_eq!(r.trace_continuity, TraceContinuity::SigFailed, "{name}");
            assert!(r.starts_run, "{name}");
            assert_eq!(r.depth(), 0, "{name}");
            assert_eq!(r.root_task_id(), r.current_task_id.to_string(), "{name}");
        }
    }

    /// Every resolution names a step of its own.
    #[test]
    fn each_resolution_is_a_step_of_its_own() {
        let keys = fixture_keys_of();
        let headers = HeaderMap::new();
        let a = resolve_with(
            &keys,
            &tenant_keys(&test_chain_key(), &[]),
            "t",
            Some("agent:a1"),
            &headers,
            100,
        )
        .unwrap();
        let b = resolve_with(
            &keys,
            &tenant_keys(&test_chain_key(), &[]),
            "t",
            Some("agent:a1"),
            &headers,
            100,
        )
        .unwrap();
        assert_ne!(a.current_task_id, b.current_task_id);
        assert_ne!(a.root_task_id(), b.root_task_id());
    }

    /// A task run is adopted only by a request that presented no run.
    #[test]
    fn a_task_run_is_adopted_only_where_nothing_was_presented() {
        let keys = fixture_keys_of();
        let task = Ulid::new();
        let mut minted = resolve_with(
            &keys,
            &tenant_keys(&test_chain_key(), &[]),
            "t",
            Some("agent:a1"),
            &HeaderMap::new(),
            100,
        )
        .unwrap();
        minted.adopt_task_run(task);
        assert_eq!(minted.root_task_id(), task.to_string());
        let mut headers = HeaderMap::new();
        headers.insert(
            a2a_delegation::HEADER_RUN_ID,
            HeaderValue::from_static("task-9"),
        );
        let mut asserted = resolve_with(
            &keys,
            &tenant_keys(&test_chain_key(), &[]),
            "t",
            Some("agent:a1"),
            &headers,
            100,
        )
        .unwrap();
        let root = asserted.root_task_id();
        asserted.adopt_task_run(task);
        assert_eq!(asserted.root_task_id(), root);
    }

    #[test]
    fn an_extension_opens_only_under_its_registered_name() {
        assert!(!extension_may_open_as(opened_by::API));
        assert!(!extension_may_open_as(opened_by::FIRST_CALL));
        assert!(extension_may_open_as("runtime_hooks"));
        assert_eq!(opening_source("runtime_hooks"), Some("hooks"));
        assert_eq!(opening_source(opened_by::API), Some("gateway"));
        assert_eq!(opening_source("unregistered"), None);
        for (name, _) in EXTENSION_OPENERS {
            assert!(extension_may_open_as(name), "{name}");
        }
    }

    #[test]
    fn the_key_context_is_the_purpose_prefix_and_the_tenant() {
        assert_eq!(
            handle_key_context("t-1"),
            b"brutor-run-handle-v1\0t-1".to_vec()
        );
    }

    /// The installation keyring's key ids fit a handle, whose key-id limit
    /// is the keyring's own: a rotation id (`kr-` and 12 hex digits) and the
    /// bootstrap id (`boot-` and 11 hex digits) are both carried, so a fresh
    /// installation issues handles under its bootstrap version.
    #[test]
    fn the_keyring_kid_must_fit_the_handle() {
        let longest = "k".repeat(brutor_keyring::MAX_KID_LEN);
        assert!(is_handle_kid(&longest));
        assert!(!is_handle_kid(&format!("{longest}k")));
        let rotated = brutor_keyring::rotation::new_kid().unwrap();
        assert!(is_handle_kid(&rotated), "{rotated}");
        let encryption = crate::services::encryption::EncryptionService::new("a-master-secret");
        let keys = KeyringHandleKeys::new(&encryption);
        let now = now_secs();
        let kid = encryption
            .keyring()
            .current()
            .encrypting_kid(now)
            .to_owned();
        assert!(kid.starts_with("boot-"), "{kid}");
        assert!(is_handle_kid(&kid), "{kid}");
        assert_eq!(check_keyring(&keys, now), Ok(()));
        assert_eq!(keys.issuing_kid(now), Ok(kid));
    }

    /// The keyring's key, under its `run-handle` purpose and the tenant's
    /// context: the same version and tenant give the same key (cached or
    /// not), another tenant another key.
    #[test]
    fn the_keyring_key_is_per_version_and_tenant() {
        let encryption = crate::services::encryption::EncryptionService::new("a-master-secret");
        let keys = KeyringHandleKeys::new(&encryption);
        let kid = encryption
            .keyring()
            .current()
            .encrypting_kid(now_secs())
            .to_owned();
        let a = keys.key(&kid, "t-1").unwrap();
        let again = keys.key(&kid, "t-1").unwrap();
        let other = keys.key(&kid, "t-2").unwrap();
        assert_eq!(a.0.as_ref(), again.0.as_ref());
        assert_ne!(a.0.as_ref(), other.0.as_ref());
        let direct = encryption
            .derive_with(
                &kid,
                brutor_keyring::Purpose::RunHandle,
                &handle_key_context("t-1"),
            )
            .unwrap();
        assert_eq!(a.0.as_ref(), direct.key.expose());
        assert_eq!(keys.state(&kid, now_secs()), HandleKeyState::Active);
        assert_eq!(
            keys.state("kr-unknown", now_secs()),
            HandleKeyState::Unusable
        );
    }

    /// A chain join never takes a carried continuity beside its chain: the
    /// carried value is made only for the gateway's own loopback hop (a
    /// virtual server's delegated call, a self-call), never for a delegation
    /// a delegate received, and it says how *another* request joined its run.
    /// A delegation that carries one, genuine or forged, is refused as
    /// invalid before its chain is read; the same chain without it passes
    /// the chain check.
    #[tokio::test]
    async fn a_chain_join_refuses_a_carried_continuity_beside_its_chain() {
        use crate::services::a2a_delegation::{DelegationChain, HEADER_SIG, Issue};
        use crate::services::carried_continuity::{self, Carried};
        let url = "postgres://test:test@127.0.0.1:1/never_connected";
        let state = crate::services::AppState::new(
            crate::config::AppConfig::for_test(url.to_string()),
            sqlx::postgres::PgPoolOptions::new()
                .connect_lazy(url)
                .expect("connect_lazy never fails on a syntactically valid URL"),
            None,
            reqwest::Client::new(),
            crate::services::upstream_send::ProviderClient::for_local_upstreams()
                .expect("a provider client"),
            crate::services::telemetry::TelemetryState {
                prometheus_handle: None,
            },
        );
        let tenant = "t1";
        let mut auth = crate::models::auth::make_auth_context(AuthType::ApiKey, tenant);
        auth.actor_agent_id = Some("a1".into());
        let principal = principal_ref(&auth).expect("an agent principal");
        let chain = DelegationChain::root(Ulid::new())
            .fork_child(Ulid::new())
            .expect("one hop");
        let mut delegation = HeaderMap::new();
        for (name, value) in chain.to_header_pairs(
            &chain_signing_key(&state, tenant).expect("the test keyring gives a call-chain key"),
            &Issue::now(Some(&principal)),
        ) {
            delegation.insert(name, HeaderValue::from_str(&value).unwrap());
        }
        let join = |headers: HeaderMap| {
            let state = &state;
            let auth = &auth;
            async move { join_chain(state, auth, None, &headers, "runtime_hooks").await }
        };

        // The chain alone passes the chain check (it was sent to nobody).
        match join(delegation.clone()).await {
            Err(JoinChainRefusal::Invalid) => panic!("the chain alone verifies"),
            Err(JoinChainRefusal::TargetMismatch | JoinChainRefusal::Unavailable(_)) => {}
            other => panic!("refused at the target binding: {other:?}"),
        }

        // A genuine carried value, bound to this chain and principal, that
        // the request resolution would accept as a verified chain.
        let sig = delegation[HEADER_SIG].to_str().unwrap().to_owned();
        let verified = Carried {
            trace_continuity: TraceContinuity::Verified,
            depth_source: DepthSource::Chain,
            handle_ai_system_id: None,
            opened_by: opened_by::FIRST_CALL.to_owned(),
        };
        let genuine = carried_continuity::header(
            &state.encryption,
            tenant,
            &sig,
            Some(&principal),
            &verified,
        )
        .expect("the test keyring gives a carried-continuity key");
        let keys = carried_continuity::verifying_keys(&state.encryption, tenant).unwrap();
        assert!(
            carried_continuity::verify_any(&keys, &sig, Some(&principal), &genuine, now_secs())
                .is_some(),
            "the carried value is genuine"
        );
        for carried in [genuine, "v1.forged".to_owned(), String::new()] {
            let mut headers = delegation.clone();
            headers.insert(
                carried_continuity::HEADER,
                HeaderValue::from_str(&carried).unwrap(),
            );
            assert!(
                matches!(join(headers).await, Err(JoinChainRefusal::Invalid)),
                "a delegation carrying {carried:?} is refused as invalid"
            );
        }
    }
}
