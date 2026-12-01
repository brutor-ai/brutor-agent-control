// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The trusted activation context of a skill (BEH-01) and the scopes it puts
//! on a run's steps (BEH-02).
//!
//! **The handle.** Loading a skill (`skills__load`, `skill__<name>`) issues
//! an activation: server state that binds one skill row (its id, version and
//! content hash) to the run the load resolved and the principal that loaded
//! it. The caller is handed an opaque reference to it:
//!
//! ```text
//! bsa_v1.<kid>.<id>.<mac>
//! id  = base64url(16 random bytes)
//! mac = base64url(HMAC-SHA256(K, "bsa\0v1\0" ‖ kid ‖ "\0" ‖ tenant ‖ "\0" ‖ id))
//! K   = the keyring's `skill-activation` key of version <kid>, derived for
//!       "brutor-skill-activation-v1\0" ‖ tenant
//! ```
//!
//! The handle proves only that the gateway issued that id for that tenant.
//! Everything else is server state (`usage_state::skill_activations`), read
//! on every presentation: the run, the principal, the row, the parent, the
//! lifetime. A handle that fails any check refuses the call
//! (`403 SKILL_ACTIVATION_INVALID` with its reason); it is never read as
//! "no handle".
//!
//! **Lifetime.** An activation is usable (for the skill's L3 verbs and for
//! attribution) for its AI System's sliding lifetime
//! (`skill_activation_ttl_secs`, default 30 min), renewed by each L3 call,
//! never past a day from its issue, with 60 s of clock skew. It nests (a
//! load that presents a live handle makes a child, at most 8 deep) and runs
//! in parallel (at most 16 usable per run and principal).
//!
//! **Scopes (what restricts a step).** Every activation a principal made in
//! the run restricts every step of that principal, whether or not the step
//! presents a handle, and every step of every principal it delegated to in
//! the run (the run's delegation lineage, [`bind_delegate`]). Restrictions
//! are sticky: closing an activation (`skills__close`) ends its attribution
//! and its use, never its restrictions, and neither does its expiry or its
//! skill's revocation. Only the end of the run lifts them. A handle decides
//! attribution and parenting, never which restrictions apply: omitting it
//! cannot widen anything.
//!
//! **Revocation.** A revoked skill stops the run: while any activation of
//! the run names a revoked version, every governed step of the run is
//! refused (`SKILL_ACTIVATION_REVOKED`). A version that is otherwise no
//! longer published (deprecated, archived, disabled) or whose content
//! changed is dead for use: its handle refuses (`revoked`,
//! `stale_version`), its restrictions stay.
//!
//! This module is the only place that names the handle's prefix and the
//! keyring purpose (`tests/skill_activation_guard.rs`).

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::Mac as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::services::run_identity::HandleKeyState;
use crate::services::run_policy::scoped::ScopeActivation;

type HmacSha256 = hmac::Hmac<sha2::Sha256>;

/// The handle's prefix: the scheme and its version.
pub const HANDLE_PREFIX: &str = "bsa_v1.";
/// The keyring purpose of the handle's MAC key. The only place it is named.
const PURPOSE: brutor_keyring::Purpose = brutor_keyring::Purpose::SkillActivation;
/// What the key is derived for, before the tenant id.
const KEY_CONTEXT_PREFIX: &[u8] = b"brutor-skill-activation-v1\0";
/// What the MAC is over, before the kid.
const MAC_LABEL: &[u8] = b"bsa\0v1\0";
/// The random bytes of an activation id.
const ID_BYTES: usize = 16;
/// An id's and a MAC's encoded lengths.
const ID_LEN: usize = 22;
const MAC_LEN: usize = 43;

/// Where a governed call other than a skill verb presents its handle.
pub const HEADER: &str = "x-brutor-skill-activation";
/// The MCP `_meta` member of the handle (on a `tools/call` and on a load's
/// result).
pub const META: &str = "brutor/activation";
/// The member of a skill verb's arguments (and of a REST or A2A skill
/// call) that presents the handle.
pub const ARGUMENT: &str = "activation";

/// The sliding lifetime of an activation when its AI System sets none.
pub const TTL_DEFAULT_SECS: i64 = 1800;
/// The shortest sliding lifetime a system may set.
pub const TTL_MIN_SECS: i64 = 60;
/// The longest an activation lives from its issue, however often it slides.
pub const LIFETIME_MAX_SECS: i64 = brutor_keyring::SKILL_ACTIVATION_LIFETIME_MAX_SECS;
/// The clock skew an expiry is judged with (as a run handle's).
pub const SKEW_SECS: i64 = crate::services::run_identity::SKEW_SECS;
/// The deepest nesting: a skill loaded under a skill under ... 8 deep.
pub const MAX_DEPTH: u32 = 8;
/// The most usable activations of one principal in one run.
pub const MAX_LIVE_PER_RUN_PRINCIPAL: usize = 16;
/// The most activations one run records (every one restricts until the run
/// ends): a bound on what each step reads.
pub const MAX_PER_RUN: usize = 256;
/// How long a run's document lives after its last write: the run's state,
/// and never shorter than an activation's capped lifetime.
const DOC_TTL_SECS: u64 = {
    let run = crate::services::cache::usage_state::RUN_TTL_SECS;
    let life = (LIFETIME_MAX_SECS + SKEW_SECS) as u64;
    if run > life { run } else { life }
};
/// How many times a write is tried against a document that moved.
const WRITE_ROUNDS: usize = 8;

/// `resource_groups.skill_activation`.
pub mod mode {
    pub const OPTIONAL: &str = "optional";
    pub const REQUIRED: &str = "required";
    pub const ALL: [&str; 2] = [OPTIONAL, REQUIRED];
}

/// How an activation was delivered (`agent_skill_activations.origin`, the
/// evidence's `delivery_mode` of a load).
pub mod origin {
    pub const MCP_LOAD: &str = "mcp_load";
    pub const MCP_SKILL_ENTRY: &str = "mcp_skill_entry";
    pub const REST: &str = "rest";
    pub const A2A: &str = "a2a";
    pub const ALL: [&str; 4] = [MCP_LOAD, MCP_SKILL_ENTRY, REST, A2A];
}

/// How a step's row names the skill it acted under
/// (`proxy_logs.skill_attribution`).
pub mod attribution {
    /// It presented a valid handle.
    pub const BOUND: &str = "bound";
    /// A skill verb named the skill, and exactly one usable activation of
    /// it was the caller's in the run.
    pub const BOUND_BY_TARGET: &str = "bound_by_target";
    /// Activations scope the step, and it named none of them.
    pub const UNKNOWN: &str = "unknown";
    /// No activation scopes the step.
    pub const NONE: &str = "none";
    pub const ALL: [&str; 4] = [BOUND, BOUND_BY_TARGET, UNKNOWN, NONE];
}

/// Why an activation stopped being usable
/// (`agent_skill_activations.close_reason`).
pub mod close_reason {
    pub const CLOSED: &str = "closed";
    pub const RUN_ENDED: &str = "run_ended";
    pub const EXPIRED: &str = "expired";
    pub const CASCADE: &str = "cascade";
    pub const ALL: [&str; 4] = [CLOSED, RUN_ENDED, EXPIRED, CASCADE];
}

/// The refusal codes (the vocabulary's).
pub mod code {
    pub const INVALID: &str = "SKILL_ACTIVATION_INVALID";
    pub const MISMATCH: &str = "SKILL_ACTIVATION_MISMATCH";
    pub const REQUIRED: &str = "SKILL_ACTIVATION_REQUIRED";
    pub const LIMIT: &str = "SKILL_ACTIVATION_LIMIT";
    pub const NO_RUN: &str = "SKILL_ACTIVATION_NO_RUN";
    pub const UNAVAILABLE: &str = "SKILL_ACTIVATION_UNAVAILABLE";
    pub const REVOKED: &str = "SKILL_ACTIVATION_REVOKED";
    pub const DELEGATE_UNBOUND: &str = "SKILL_ACTIVATION_DELEGATE_UNBOUND";
    pub const ALL: [&str; 8] = [
        INVALID,
        MISMATCH,
        REQUIRED,
        LIMIT,
        NO_RUN,
        UNAVAILABLE,
        REVOKED,
        DELEGATE_UNBOUND,
    ];
}

/// Why a presented handle was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Invalid {
    /// Not a handle the gateway made for this tenant.
    Forged,
    /// A well-made handle the gateway holds no activation for.
    Unknown,
    /// An activation of another run.
    OtherRun,
    /// An activation of another principal.
    OtherPrincipal,
    /// Past its lifetime.
    Expired,
    /// Closed, or its run ended.
    Closed,
    /// Its skill version is no longer published (deprecated, archived,
    /// disabled, revoked).
    Revoked,
    /// Its skill version's content changed.
    StaleVersion,
}

impl Invalid {
    pub const ALL: [Invalid; 8] = [
        Invalid::Forged,
        Invalid::Unknown,
        Invalid::OtherRun,
        Invalid::OtherPrincipal,
        Invalid::Expired,
        Invalid::Closed,
        Invalid::Revoked,
        Invalid::StaleVersion,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Forged => "forged",
            Self::Unknown => "unknown",
            Self::OtherRun => "other_run",
            Self::OtherPrincipal => "other_principal",
            Self::Expired => "expired",
            Self::Closed => "closed",
            Self::Revoked => "revoked",
            Self::StaleVersion => "stale_version",
        }
    }
}

/// Why the activation layer refused a call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// A presented handle failed a check.
    Invalid(Invalid),
    /// A skill verb names a skill other than its handle's.
    Mismatch,
    /// The AI System requires a handle and the call presented none.
    Required,
    /// A load past the nesting depth or the usable activations.
    Limit(&'static str),
    /// A load that resolved no run: no handle is issued unbound.
    NoRun,
    /// The activation state cannot be read where it decides (fail closed).
    Unavailable,
    /// A skill an activation of the run names is revoked: the run stops.
    Revoked { skill_name: String, version: String },
    /// A delegation leaves for a principal that cannot be named while
    /// skill restrictions bind the delegator: they could not follow it.
    DelegateUnbound,
}

impl Refusal {
    pub fn status(&self) -> u16 {
        match self {
            Self::Unavailable => 503,
            Self::Limit(_) => 429,
            _ => 403,
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            Self::Invalid(_) => code::INVALID,
            Self::Mismatch => code::MISMATCH,
            Self::Required => code::REQUIRED,
            Self::Limit(_) => code::LIMIT,
            Self::NoRun => code::NO_RUN,
            Self::Unavailable => code::UNAVAILABLE,
            Self::Revoked { .. } => code::REVOKED,
            Self::DelegateUnbound => code::DELEGATE_UNBOUND,
        }
    }

    /// The `error_type` the refused step's row carries.
    pub fn error_type(&self) -> &'static str {
        match self {
            Self::Invalid(_) => "skill_activation_invalid",
            Self::Mismatch => "skill_activation_mismatch",
            Self::Required => "skill_activation_required",
            Self::Limit(_) => "skill_activation_limit",
            Self::NoRun => "skill_activation_no_run",
            Self::Unavailable => "skill_activation_unavailable",
            Self::Revoked { .. } => "skill_activation_revoked",
            Self::DelegateUnbound => "skill_activation_delegate_unbound",
        }
    }

    /// The reason a handle was refused, when one was.
    pub fn reason(&self) -> Option<&'static str> {
        match self {
            Self::Invalid(i) => Some(i.as_str()),
            Self::Limit(what) => Some(what),
            _ => None,
        }
    }

    pub fn message(&self) -> String {
        match self {
            Self::Invalid(i) => format!(
                "Refused: the skill activation handle is not valid ({}). Load the skill again \
                 to get a new handle.",
                i.as_str()
            ),
            Self::Mismatch => "Refused: the call names a skill other than its activation's".into(),
            Self::Required => "Refused: this AI System requires every governed call to present \
                               its skill activation handle"
                .into(),
            Self::Limit(what) => format!(
                "Refused: the skill activation limit is reached ({what}); close an activation \
                 you no longer use"
            ),
            Self::NoRun => "Refused: a skill is loaded only within a run".into(),
            Self::Unavailable => {
                "Refused: the skill activation state cannot be read right now".into()
            }
            Self::Revoked {
                skill_name,
                version,
            } => format!(
                "Refused: skill '{skill_name}' version {version}, active in this run, is \
                 revoked; the run cannot take another step"
            ),
            Self::DelegateUnbound => "Refused: skill restrictions bind this run and the \
                                      delegate cannot be named, so they could not follow it"
                .into(),
        }
    }

    /// The refusal as the gateway's canonical envelope.
    pub fn to_refusal(&self) -> crate::services::refusal_envelope::Refusal<'static> {
        crate::services::refusal_envelope::Refusal {
            status: axum::http::StatusCode::from_u16(self.status())
                .unwrap_or(axum::http::StatusCode::FORBIDDEN),
            code: self.code(),
            sentence: self.message(),
            member: self
                .reason()
                .map(|r| ("skill_activation", serde_json::json!({"reason": r}))),
            detail_type: None,
            fields: Vec::new(),
            header: None,
        }
    }
}

// ---------------------------------------------------------------------------
// The handle
// ---------------------------------------------------------------------------

/// Why no handle key is available.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the skill activation key is not available: {0}")]
pub struct KeyUnavailable(pub String);

/// Where handle keys come from: the installation keyring, or fixed test
/// material.
pub trait ActivationKeys: Send + Sync {
    /// The version that issues at `now`.
    fn issuing_kid(&self, now: i64) -> Result<String, KeyUnavailable>;
    /// What version `kid` may do at `now`.
    fn state(&self, kid: &str, now: i64) -> HandleKeyState;
    /// The MAC key of version `kid` for `tenant_id`.
    fn key(&self, kid: &str, tenant_id: &str) -> Result<[u8; 32], KeyUnavailable>;
}

/// The context a version's key is derived for.
fn key_context(tenant_id: &str) -> Vec<u8> {
    let mut c = Vec::with_capacity(KEY_CONTEXT_PREFIX.len() + tenant_id.len());
    c.extend_from_slice(KEY_CONTEXT_PREFIX);
    c.extend_from_slice(tenant_id.as_bytes());
    c
}

/// The handle keys of the installation keyring.
pub struct KeyringActivationKeys<'a> {
    encryption: &'a crate::services::encryption::EncryptionService,
}

impl<'a> KeyringActivationKeys<'a> {
    pub fn new(encryption: &'a crate::services::encryption::EncryptionService) -> Self {
        Self { encryption }
    }
}

impl ActivationKeys for KeyringActivationKeys<'_> {
    fn issuing_kid(&self, now: i64) -> Result<String, KeyUnavailable> {
        use crate::services::run_identity::HandleKeys as _;
        crate::services::run_identity::KeyringHandleKeys::new(self.encryption)
            .issuing_kid(now)
            .map_err(|e| KeyUnavailable(e.to_string()))
    }

    fn state(&self, kid: &str, now: i64) -> HandleKeyState {
        // What a version may do does not depend on the purpose: the run
        // handle's reading of the keyring is the one reading.
        use crate::services::run_identity::HandleKeys as _;
        crate::services::run_identity::KeyringHandleKeys::new(self.encryption).state(kid, now)
    }

    fn key(&self, kid: &str, tenant_id: &str) -> Result<[u8; 32], KeyUnavailable> {
        let derived = self
            .encryption
            .derive_with(kid, PURPOSE, &key_context(tenant_id))
            .map_err(|e| KeyUnavailable(e.to_string()))?;
        Ok(*derived.key.expose())
    }
}

/// The keys of the gateway's keyring.
pub fn keys(state: &crate::services::AppState) -> KeyringActivationKeys<'_> {
    KeyringActivationKeys::new(&state.encryption)
}

fn mac_over(key: &[u8; 32], kid: &str, tenant_id: &str, id: &str) -> HmacSha256 {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC takes a key of any length");
    mac.update(MAC_LABEL);
    mac.update(kid.as_bytes());
    mac.update(b"\0");
    mac.update(tenant_id.as_bytes());
    mac.update(b"\0");
    mac.update(id.as_bytes());
    mac
}

/// A fresh activation id: 16 random bytes, base64url.
pub fn new_id() -> Result<String, KeyUnavailable> {
    let mut raw = [0u8; ID_BYTES];
    brutor_keyring::secret::fill_random(&mut raw)
        .map_err(|_| KeyUnavailable("the system random source failed".into()))?;
    Ok(URL_SAFE_NO_PAD.encode(raw))
}

/// The handle of activation `id` of `tenant_id`, under the issuing version.
pub fn make_handle(
    keys: &dyn ActivationKeys,
    tenant_id: &str,
    id: &str,
    now: i64,
) -> Result<String, KeyUnavailable> {
    let kid = keys.issuing_kid(now)?;
    let key = keys.key(&kid, tenant_id)?;
    let mac = URL_SAFE_NO_PAD.encode(mac_over(&key, &kid, tenant_id, id).finalize().into_bytes());
    Ok(format!("{HANDLE_PREFIX}{kid}.{id}.{mac}"))
}

/// A canonical base64url string of exactly `len` characters that decodes to
/// `bytes` bytes and encodes back to itself.
fn canonical_b64(s: &str, len: usize, bytes: usize) -> bool {
    s.len() == len
        && URL_SAFE_NO_PAD
            .decode(s)
            .is_ok_and(|raw| raw.len() == bytes && URL_SAFE_NO_PAD.encode(&raw) == s)
}

/// The activation id a handle names, once its MAC verifies for `tenant_id`
/// under a version that still verifies. Parsed strictly: the prefix, a kid
/// a handle carries, an id and a MAC of their exact canonical lengths.
pub fn activation_id_of(
    keys: &dyn ActivationKeys,
    tenant_id: &str,
    handle: &str,
    now: i64,
) -> Result<String, Invalid> {
    let rest = handle.strip_prefix(HANDLE_PREFIX).ok_or(Invalid::Forged)?;
    let mut parts = rest.split('.');
    let (Some(kid), Some(id), Some(mac), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Invalid::Forged);
    };
    if !crate::services::run_identity::is_handle_kid(kid)
        || !canonical_b64(id, ID_LEN, ID_BYTES)
        || !canonical_b64(mac, MAC_LEN, 32)
    {
        return Err(Invalid::Forged);
    }
    match keys.state(kid, now) {
        HandleKeyState::Active | HandleKeyState::DecryptOnly => {}
        // A version retired (or never known): a handle under it is past
        // every lifetime the version's overlap covers, or was never made.
        HandleKeyState::Unusable => return Err(Invalid::Expired),
    }
    let key = keys.key(kid, tenant_id).map_err(|_| Invalid::Forged)?;
    let got = URL_SAFE_NO_PAD.decode(mac).map_err(|_| Invalid::Forged)?;
    // `verify_slice` compares in constant time.
    mac_over(&key, kid, tenant_id, id)
        .verify_slice(&got)
        .map_err(|_| Invalid::Forged)?;
    Ok(id.to_owned())
}

/// What a call presents: a handle, none, or a presentation that is itself
/// invalid (two carriers that disagree, a member that is no string).
pub type Presented = Result<Option<String>, Invalid>;

/// A call that presents no handle.
pub const NOT_PRESENTED: Presented = Ok(None);

/// The handle a call presents: a skill verb's `activation` argument, else
/// the MCP `_meta` member, else the header. Two carriers that name
/// different handles are a forged presentation (one handle per call).
pub fn presented(
    arguments: Option<&Value>,
    meta: Option<&Value>,
    headers: Option<&axum::http::HeaderMap>,
) -> Result<Option<String>, Invalid> {
    let from_args = arguments
        .and_then(|a| a.get(ARGUMENT))
        .map(|v| v.as_str().map(str::to_owned).ok_or(Invalid::Forged))
        .transpose()?;
    let from_meta = meta
        .and_then(|m| m.get(META))
        .map(|v| v.as_str().map(str::to_owned).ok_or(Invalid::Forged))
        .transpose()?;
    let from_header = match headers {
        None => None,
        Some(h) => {
            let mut values = h.get_all(HEADER).iter();
            match (values.next(), values.next()) {
                (None, _) => None,
                (Some(v), None) => Some(v.to_str().map_err(|_| Invalid::Forged)?.to_owned()),
                (Some(_), Some(_)) => return Err(Invalid::Forged),
            }
        }
    };
    let mut seen: Option<String> = None;
    for h in [from_args, from_meta, from_header].into_iter().flatten() {
        match &seen {
            Some(s) if *s != h => return Err(Invalid::Forged),
            _ => seen = Some(h),
        }
    }
    Ok(seen)
}

// ---------------------------------------------------------------------------
// The record and the run's document
// ---------------------------------------------------------------------------

/// One activation, as the run's document records it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Activation {
    pub id: String,
    /// The loader (`run_identity::principal_ref`).
    pub prn: String,
    /// The AI System of the load.
    pub sys: Option<String>,
    pub skill_id: String,
    pub skill_name: String,
    pub skill_version: String,
    pub content_hash: Option<String>,
    pub parent: Option<String>,
    pub depth: u32,
    pub origin: String,
    /// Unix seconds.
    pub iat: i64,
    pub exp: i64,
    /// The sliding lifetime (s).
    pub ttl: i64,
    pub closed_at: Option<i64>,
    pub close_reason: Option<String>,
    /// The run ended: the activation neither serves nor restricts.
    #[serde(default)]
    pub run_ended: bool,
    /// The run's history seq at the issue.
    pub issued_seq: u32,
}

impl Activation {
    /// Usable for L3 and attribution at `now`.
    pub fn usable(&self, now: i64) -> bool {
        self.closed_at.is_none() && !self.run_ended && now <= self.exp.saturating_add(SKEW_SECS)
    }

    /// Restricts the steps of its lineage (until the run ends).
    pub fn restricts(&self) -> bool {
        !self.run_ended
    }

    /// The activation as a policy sees it.
    pub fn scope(&self) -> ScopeActivation {
        ScopeActivation {
            id: self.id.clone(),
            skill_name: self.skill_name.clone(),
            content_hash: self.content_hash.clone(),
            issued_seq: self.issued_seq,
        }
    }
}

const ACT_FIELD: &str = "a:";
const DELEGATORS_FIELD: &str = "d:";

/// A run's activations and delegation lineage, as read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RunActivations {
    pub version: i64,
    pub acts: BTreeMap<String, Activation>,
    /// Principal → the principals that delegated to it in the run.
    pub delegators: BTreeMap<String, BTreeSet<String>>,
}

/// A run's document could not be read or written.
#[derive(Debug, thiserror::Error)]
#[error("the skill activation state is unavailable: {0}")]
pub struct StoreError(pub String);

impl RunActivations {
    fn of(
        doc: crate::services::cache::usage_state::skill_activations::ActivationDoc,
    ) -> Result<Self, StoreError> {
        let mut out = Self {
            version: doc.version,
            ..Self::default()
        };
        for (k, v) in doc.fields {
            if let Some(id) = k.strip_prefix(ACT_FIELD) {
                let a: Activation = serde_json::from_str(&v)
                    .map_err(|_| StoreError("an activation record is unreadable".into()))?;
                if a.id != id {
                    return Err(StoreError("an activation record names another id".into()));
                }
                out.acts.insert(id.to_owned(), a);
            } else if let Some(p) = k.strip_prefix(DELEGATORS_FIELD) {
                let set: BTreeSet<String> = serde_json::from_str(&v)
                    .map_err(|_| StoreError("a delegation lineage is unreadable".into()))?;
                out.delegators.insert(p.to_owned(), set);
            } else {
                // A member this gateway does not write: refuse to decide on
                // a document it cannot read whole (fail closed).
                return Err(StoreError(format!("an unknown member {k:?}")));
            }
        }
        Ok(out)
    }

    /// The fields that differ from `before`, as a write sends them.
    fn changes(&self, before: &Self) -> Vec<(String, Option<String>)> {
        let mut out = Vec::new();
        for (id, a) in &self.acts {
            if before.acts.get(id) != Some(a) {
                out.push((
                    format!("{ACT_FIELD}{id}"),
                    Some(serde_json::to_string(a).unwrap_or_default()),
                ));
            }
        }
        for id in before.acts.keys().filter(|id| !self.acts.contains_key(*id)) {
            out.push((format!("{ACT_FIELD}{id}"), None));
        }
        for (p, set) in &self.delegators {
            if before.delegators.get(p) != Some(set) {
                out.push((
                    format!("{DELEGATORS_FIELD}{p}"),
                    Some(serde_json::to_string(set).unwrap_or_default()),
                ));
            }
        }
        for p in before
            .delegators
            .keys()
            .filter(|p| !self.delegators.contains_key(*p))
        {
            out.push((format!("{DELEGATORS_FIELD}{p}"), None));
        }
        out
    }

    /// `prn` and every principal that delegated to it, transitively.
    pub fn lineage(&self, prn: &str) -> BTreeSet<String> {
        let mut seen = BTreeSet::from([prn.to_owned()]);
        let mut todo = vec![prn.to_owned()];
        while let Some(p) = todo.pop() {
            for d in self.delegators.get(&p).into_iter().flatten() {
                if seen.insert(d.clone()) {
                    todo.push(d.clone());
                }
            }
        }
        seen
    }

    /// The activations that restrict a step of `prn`: every one its lineage
    /// made in the run, in issue order.
    pub fn restricting(&self, prn: &str) -> Vec<&Activation> {
        let lineage = self.lineage(prn);
        let mut out: Vec<&Activation> = self
            .acts
            .values()
            .filter(|a| a.restricts() && lineage.contains(&a.prn))
            .collect();
        out.sort_by(|a, b| (a.iat, &a.id).cmp(&(b.iat, &b.id)));
        out
    }

    /// The usable activations `prn` made in the run.
    pub fn usable_of(&self, prn: &str, now: i64) -> Vec<&Activation> {
        self.acts
            .values()
            .filter(|a| a.prn == prn && a.usable(now))
            .collect()
    }

    /// Check activation `id` for a call of `prn` in this run at `now`.
    pub fn check(&self, id: &str, prn: Option<&str>, now: i64) -> Result<&Activation, Invalid> {
        let a = self.acts.get(id).ok_or(Invalid::Unknown)?;
        if prn != Some(a.prn.as_str()) {
            return Err(Invalid::OtherPrincipal);
        }
        if a.closed_at.is_some() || a.run_ended {
            return Err(Invalid::Closed);
        }
        if now > a.exp.saturating_add(SKEW_SECS) {
            return Err(Invalid::Expired);
        }
        Ok(a)
    }

    /// Admit `new` under the limits: its parent usable and not too deep,
    /// its principal under the usable limit, the run under its total.
    pub fn admit(&mut self, new: Activation, now: i64) -> Result<(), Refusal> {
        if self.acts.len() >= MAX_PER_RUN {
            return Err(Refusal::Limit("activations_per_run"));
        }
        if new.depth > MAX_DEPTH {
            return Err(Refusal::Limit("depth"));
        }
        if let Some(p) = &new.parent {
            let parent = self
                .check(p, Some(&new.prn), now)
                .map_err(Refusal::Invalid)?;
            if parent.depth + 1 != new.depth {
                return Err(Refusal::Limit("depth"));
            }
        }
        if self.usable_of(&new.prn, now).len() >= MAX_LIVE_PER_RUN_PRINCIPAL {
            return Err(Refusal::Limit("live_activations"));
        }
        self.acts.insert(new.id.clone(), new);
        Ok(())
    }

    /// Close `id` and every usable descendant; the ids closed (empty when
    /// it was closed already: closing is idempotent).
    pub fn close(&mut self, id: &str, now: i64) -> Vec<String> {
        let mut closed = Vec::new();
        let mut todo = vec![(id.to_owned(), close_reason::CLOSED)];
        while let Some((cur, reason)) = todo.pop() {
            let children: Vec<String> = self
                .acts
                .values()
                .filter(|a| a.parent.as_deref() == Some(cur.as_str()))
                .map(|a| a.id.clone())
                .collect();
            if let Some(a) = self.acts.get_mut(&cur)
                && a.closed_at.is_none()
                && !a.run_ended
            {
                a.closed_at = Some(now);
                a.close_reason = Some(
                    if now > a.exp.saturating_add(SKEW_SECS) {
                        close_reason::EXPIRED
                    } else {
                        reason
                    }
                    .to_owned(),
                );
                closed.push(cur.clone());
            }
            todo.extend(children.into_iter().map(|c| (c, close_reason::CASCADE)));
        }
        closed
    }

    /// Slide `id`'s lifetime by its ttl, never past its cap.
    pub fn slide(&mut self, id: &str, now: i64) {
        if let Some(a) = self.acts.get_mut(id)
            && a.usable(now)
        {
            let cap = a.iat.saturating_add(LIFETIME_MAX_SECS);
            a.exp = a.exp.max(now.saturating_add(a.ttl).min(cap));
        }
    }

    /// The run ended: nothing of it serves or restricts any more; its
    /// lineage is dropped. A reopened run starts with no activation.
    pub fn end(&mut self, now: i64) {
        for a in self.acts.values_mut() {
            if !a.run_ended {
                a.run_ended = true;
                if a.closed_at.is_none() {
                    a.closed_at = Some(now);
                    a.close_reason = Some(close_reason::RUN_ENDED.to_owned());
                }
            }
        }
        self.delegators.clear();
    }

    /// `delegate` acts for `delegator` in the run from now on.
    pub fn bind(&mut self, delegator: &str, delegate: &str) {
        if delegator != delegate {
            self.delegators
                .entry(delegate.to_owned())
                .or_default()
                .insert(delegator.to_owned());
        }
    }
}

fn now_secs() -> i64 {
    crate::services::cache::usage_state::now_epoch_ms().div_euclid(1000)
}

fn now_ms() -> i64 {
    crate::services::cache::usage_state::now_epoch_ms()
}

/// The run's activations as they stand.
pub async fn read(
    usage: &crate::services::cache::usage_state::UsageState,
    tenant_id: &str,
    run_id: &str,
) -> Result<RunActivations, StoreError> {
    let doc = usage
        .skill_activation_read(tenant_id, run_id, now_ms())
        .await
        .map_err(|e| StoreError(e.to_string()))?;
    RunActivations::of(doc)
}

/// Change the run's document with `f`, decided again on the document as it
/// stands whenever another write landed in between.
async fn update<T>(
    usage: &crate::services::cache::usage_state::UsageState,
    tenant_id: &str,
    run_id: &str,
    mut f: impl FnMut(&mut RunActivations) -> Result<T, Refusal>,
) -> Result<(T, RunActivations), Refusal> {
    for _ in 0..WRITE_ROUNDS {
        let before = read(usage, tenant_id, run_id).await.map_err(|e| {
            tracing::error!(tenant_id, error = %e, "the run's skill activations cannot be read; refusing (fail closed)");
            Refusal::Unavailable
        })?;
        let mut after = before.clone();
        let out = f(&mut after)?;
        let changes = after.changes(&before);
        if changes.is_empty() {
            return Ok((out, after));
        }
        let written = usage
            .skill_activation_write(
                tenant_id,
                run_id,
                before.version,
                &changes,
                DOC_TTL_SECS,
                now_ms(),
            )
            .await
            .map_err(|e| {
                tracing::error!(tenant_id, error = %e, "the run's skill activations cannot be written; refusing (fail closed)");
                Refusal::Unavailable
            })?;
        if written {
            after.version = before.version + 1;
            return Ok((out, after));
        }
    }
    tracing::error!(
        tenant_id,
        "the run's skill activations kept moving under the write; refusing (fail closed)"
    );
    Err(Refusal::Unavailable)
}

// ---------------------------------------------------------------------------
// The skill row and revocation
// ---------------------------------------------------------------------------

/// Whether the row an activation binds still serves it: published, enabled,
/// the content it was loaded with. Read now (never a cached row), so a
/// deprecation, a revocation or a change of content applies at once.
async fn row_check(
    state: &crate::services::AppState,
    tenant_id: &str,
    a: &Activation,
) -> Result<(), Refusal> {
    let row: Option<(String, bool, Option<String>)> = sqlx::query_as(
        "SELECT status::text, enabled, content_hash FROM agent_skills \
          WHERE id = $1 AND tenant_id = $2",
    )
    .bind(&a.skill_id)
    .bind(tenant_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| {
        tracing::error!(tenant_id, skill_id = %a.skill_id, error = %e, "an activation's skill cannot be read; refusing (fail closed)");
        Refusal::Unavailable
    })?;
    let Some((status, enabled, content_hash)) = row else {
        return Err(Refusal::Invalid(Invalid::Revoked));
    };
    if !enabled || status != crate::services::skill_lifecycle::status::PUBLISHED {
        return Err(Refusal::Invalid(Invalid::Revoked));
    }
    if content_hash != a.content_hash {
        return Err(Refusal::Invalid(Invalid::StaleVersion));
    }
    Ok(())
}

/// The first revoked version among the skills the run's activations name,
/// read now (never a cached row): the lifecycle's one revocation check
/// (`skill_lifecycle::ensure_not_revoked`), once per distinct skill row. A
/// row deleted since the load is not a revocation (its restrictions stay);
/// a check that cannot be read refuses (fail closed).
async fn revoked_among(
    state: &crate::services::AppState,
    tenant_id: &str,
    acts: &[&Activation],
) -> Result<Option<(String, String)>, Refusal> {
    let mut seen = BTreeSet::new();
    for a in acts {
        if !seen.insert(a.skill_id.as_str()) {
            continue;
        }
        match crate::services::skill_lifecycle::ensure_not_revoked(
            &state.db,
            tenant_id,
            &a.skill_id,
        )
        .await
        {
            Ok(()) => {}
            Err(e) if e.refusal == Some(crate::constants::proxy_subtype::SKILL_REVOKED) => {
                return Ok(Some((a.skill_name.clone(), a.skill_version.clone())));
            }
            Err(e) if e.status_code == 404 => {}
            Err(e) => {
                tracing::error!(tenant_id, skill_id = %a.skill_id, error = %e.message, "the revocation of the run's skills cannot be read; refusing (fail closed)");
                return Err(Refusal::Unavailable);
            }
        }
    }
    Ok(None)
}

// ---------------------------------------------------------------------------
// The AI System's settings
// ---------------------------------------------------------------------------

/// What the step's AI System says about activations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    pub required: bool,
    pub ttl_secs: i64,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            required: false,
            ttl_secs: TTL_DEFAULT_SECS,
        }
    }
}

/// The AI System's settings could not be read: the caller fails closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettingsUnavailable;

/// The settings of the AI System a step of `group_id` is attributed to.
/// `Err` when its chain cannot be read: the caller fails closed.
pub async fn settings(
    state: &crate::services::AppState,
    tenant_id: &str,
    group_id: Option<&str>,
) -> Result<Settings, SettingsUnavailable> {
    let Some(group_id) = group_id else {
        return Ok(Settings::default());
    };
    let group = state
        .group_cache
        .try_get_effective_group(tenant_id, group_id)
        .await
        .map_err(|e| {
            tracing::error!(tenant_id, group_id, error = %e, "the AI System's skill activation settings cannot be read; refusing (fail closed)");
            SettingsUnavailable
        })?;
    let Some(group) = group else {
        return Ok(Settings::default());
    };
    let Some(node) = group.identity.ai_system().map(|i| &group.identity.chain[i]) else {
        return Ok(Settings::default());
    };
    Ok(Settings {
        // An unknown value is the stricter one.
        required: node
            .skill_activation
            .as_deref()
            .is_some_and(|m| m != mode::OPTIONAL),
        ttl_secs: node
            .skill_activation_ttl_secs
            .map_or(TTL_DEFAULT_SECS, i64::from)
            .clamp(TTL_MIN_SECS, LIFETIME_MAX_SECS),
    })
}

// ---------------------------------------------------------------------------
// Issue, close, slide, end, delegate
// ---------------------------------------------------------------------------

/// What a load asks to issue.
pub struct IssueAsk<'a> {
    pub tenant_id: &'a str,
    pub run_id: &'a str,
    pub principal_ref: Option<&'a str>,
    pub ai_system_id: Option<&'a str>,
    pub skill: &'a crate::models::db::AgentSkill,
    /// The handle the load presented: the new activation is its child.
    pub parent: Option<&'a str>,
    pub origin: &'static str,
    pub ttl_secs: i64,
}

/// An issued activation and its handle.
#[derive(Debug, Clone)]
pub struct Issued {
    pub handle: String,
    pub activation: Activation,
}

/// The run's history seq now (0 when it keeps none): every event the new
/// activation scopes comes after it.
async fn history_seq(
    state: &crate::services::AppState,
    tenant_id: &str,
    run_id: &str,
) -> Result<u32, Refusal> {
    let Some(mut conn) = state.redis.clone() else {
        return Ok(0);
    };
    let key = crate::services::run_history::RunRef::new(tenant_id, run_id).meta_key();
    let seq: Option<u64> = crate::services::cache::usage_state::store::within_deadline(
        redis::cmd("HGET").arg(&key).arg("seq").query_async(&mut conn),
    )
    .await
    .map_err(|e| {
        tracing::error!(tenant_id, error = %e, "the run's history cannot be read to issue an activation; refusing (fail closed)");
        Refusal::Unavailable
    })?;
    Ok(seq.map_or(0, |s| u32::try_from(s).unwrap_or(u32::MAX)))
}

/// Issue an activation of `ask.skill` in `ask.run_id` for its principal.
pub async fn issue(
    state: &crate::services::AppState,
    ask: IssueAsk<'_>,
) -> Result<Issued, Refusal> {
    let Some(prn) = ask.principal_ref else {
        // An activation binds a principal: a caller that names none (the
        // platform's own key) has no activation to bind.
        return Err(Refusal::NoRun);
    };
    let keys = keys(state);
    let now = now_secs();
    let id = new_id().map_err(|_| Refusal::Unavailable)?;
    let handle = make_handle(&keys, ask.tenant_id, &id, now).map_err(|e| {
        tracing::error!(tenant_id = ask.tenant_id, error = %e, "no skill activation handle can be made; refusing (fail closed)");
        Refusal::Unavailable
    })?;
    let parent = match ask.parent {
        None => None,
        Some(h) => Some(
            verify_handle(state, ask.tenant_id, ask.run_id, Some(prn), h)
                .await?
                .id,
        ),
    };
    let issued_seq = history_seq(state, ask.tenant_id, ask.run_id).await?;
    let ttl = ask.ttl_secs.clamp(TTL_MIN_SECS, LIFETIME_MAX_SECS);
    let mut made: Option<Activation> = None;
    update(&state.usage_state, ask.tenant_id, ask.run_id, |doc| {
        let depth = match &parent {
            None => 1,
            Some(p) => doc.acts.get(p).map_or(MAX_DEPTH + 1, |p| p.depth + 1),
        };
        let a = Activation {
            id: id.clone(),
            prn: prn.to_owned(),
            sys: ask.ai_system_id.map(str::to_owned),
            skill_id: ask.skill.id.clone(),
            skill_name: ask.skill.name.clone(),
            skill_version: ask.skill.version.clone(),
            content_hash: ask.skill.content_hash.clone(),
            parent: parent.clone(),
            depth,
            origin: ask.origin.to_owned(),
            iat: now,
            exp: now.saturating_add(ttl),
            ttl,
            closed_at: None,
            close_reason: None,
            run_ended: false,
            issued_seq,
        };
        doc.admit(a.clone(), now)?;
        made = Some(a);
        Ok(())
    })
    .await?;
    let activation = made.ok_or(Refusal::Unavailable)?;
    state
        .usage_state
        .skill_activation_index(
            ask.tenant_id,
            &id,
            ask.run_id,
            (LIFETIME_MAX_SECS + SKEW_SECS) as u64,
            now_ms(),
        )
        .await
        .map_err(|e| {
            tracing::error!(tenant_id = ask.tenant_id, error = %e, "an activation's run cannot be indexed; refusing (fail closed)");
            Refusal::Unavailable
        })?;
    persist(&state.db, ask.tenant_id, ask.run_id, &activation);
    Ok(Issued { handle, activation })
}

/// Verify a presented handle for a call of `prn` in run `run_id`: the MAC,
/// the record, its run, its principal, its lifetime, its row.
pub async fn verify_handle(
    state: &crate::services::AppState,
    tenant_id: &str,
    run_id: &str,
    prn: Option<&str>,
    handle: &str,
) -> Result<Activation, Refusal> {
    let doc = read(&state.usage_state, tenant_id, run_id)
        .await
        .map_err(|e| {
            tracing::error!(tenant_id, error = %e, "the run's skill activations cannot be read; refusing (fail closed)");
            Refusal::Unavailable
        })?;
    verify_in(state, tenant_id, run_id, prn, handle, &doc).await
}

async fn verify_in(
    state: &crate::services::AppState,
    tenant_id: &str,
    run_id: &str,
    prn: Option<&str>,
    handle: &str,
    doc: &RunActivations,
) -> Result<Activation, Refusal> {
    let now = now_secs();
    let id = activation_id_of(&keys(state), tenant_id, handle, now).map_err(Refusal::Invalid)?;
    let a = match doc.check(&id, prn, now) {
        Ok(a) => a.clone(),
        Err(Invalid::Unknown) => {
            let other = state
                .usage_state
                .skill_activation_run_of(tenant_id, &id, now_ms())
                .await
                .map_err(|_| Refusal::Unavailable)?;
            return Err(Refusal::Invalid(match other {
                Some(r) if r != run_id => Invalid::OtherRun,
                _ => Invalid::Unknown,
            }));
        }
        Err(e) => return Err(Refusal::Invalid(e)),
    };
    row_check(state, tenant_id, &a).await?;
    Ok(a)
}

/// Close the presented activation and its descendants (`skills__close`).
/// Closing ends their use and attribution; their restrictions stay until
/// the run ends. Idempotent: a closed one closes nothing.
pub async fn close(
    state: &crate::services::AppState,
    tenant_id: &str,
    run_id: &str,
    prn: Option<&str>,
    handle: &str,
) -> Result<Vec<String>, Refusal> {
    let now = now_secs();
    let id = activation_id_of(&keys(state), tenant_id, handle, now).map_err(Refusal::Invalid)?;
    let (closed, doc) = update(&state.usage_state, tenant_id, run_id, |doc| {
        match doc.check(&id, prn, now) {
            // Closed or expired already: nothing more to close.
            Ok(_) | Err(Invalid::Closed | Invalid::Expired) => {}
            Err(e) => return Err(Refusal::Invalid(e)),
        }
        Ok(doc.close(&id, now))
    })
    .await?;
    for c in &closed {
        if let Some(a) = doc.acts.get(c) {
            persist(&state.db, tenant_id, run_id, a);
        }
    }
    Ok(closed)
}

/// Slide the lifetime of an activation an L3 call used. A failure is
/// logged: the activation then lapses at its current expiry, never later.
pub async fn touch(state: &crate::services::AppState, tenant_id: &str, run_id: &str, id: &str) {
    let now = now_secs();
    if let Err(e) = update(&state.usage_state, tenant_id, run_id, |doc| {
        doc.slide(id, now);
        Ok(())
    })
    .await
    {
        tracing::warn!(tenant_id, error = %e.message(), "an activation's lifetime could not slide; it lapses at its current expiry");
    }
}

/// The run ended (explicitly, at a terminal step, or idle): its activations
/// stop serving and restricting. A failure is logged: they then lapse with
/// the run's state.
pub async fn end_run(
    db: &sqlx::PgPool,
    usage: &crate::services::cache::usage_state::UsageState,
    tenant_id: &str,
    run_id: &str,
) {
    let now = now_secs();
    match update(usage, tenant_id, run_id, |doc| {
        let ended: Vec<String> = doc
            .acts
            .values()
            .filter(|a| !a.run_ended)
            .map(|a| a.id.clone())
            .collect();
        doc.end(now);
        Ok(ended)
    })
    .await
    {
        Ok((ended, doc)) => {
            for id in ended {
                if let Some(a) = doc.acts.get(&id) {
                    persist(db, tenant_id, run_id, a);
                }
            }
        }
        Err(e) => {
            tracing::warn!(tenant_id, run_id, error = %e.message(), "a closed run's skill activations could not be ended; they lapse with the run's state");
        }
    }
}

/// A delegation leaves the run from `delegator` for `delegate`: from now on
/// the delegator's skill restrictions bind the delegate's steps in the run
/// (and the delegate's delegates). With restrictions on the delegator and a
/// delegate that cannot be named, the delegation is refused: they could not
/// follow it.
pub async fn bind_delegate(
    state: &crate::services::AppState,
    tenant_id: &str,
    run_id: &str,
    delegator: Option<&str>,
    delegate: Option<&str>,
) -> Result<(), Refusal> {
    let Some(delegator) = delegator else {
        return Ok(());
    };
    let doc = read(&state.usage_state, tenant_id, run_id)
        .await
        .map_err(|_| Refusal::Unavailable)?;
    if doc.restricting(delegator).is_empty() {
        // Nothing to carry now. A later activation of the delegator still
        // binds the delegate once it is named here: bind it when it can be.
        let Some(delegate) = delegate else {
            return Ok(());
        };
        return update(&state.usage_state, tenant_id, run_id, |doc| {
            doc.bind(delegator, delegate);
            Ok(())
        })
        .await
        .map(|_| ());
    }
    let Some(delegate) = delegate else {
        return Err(Refusal::DelegateUnbound);
    };
    update(&state.usage_state, tenant_id, run_id, |doc| {
        doc.bind(delegator, delegate);
        Ok(())
    })
    .await
    .map(|_| ())
}

/// Record an activation's durable row (`agent_skill_activations`), off the
/// request's path. The row is evidence and the admin view; liveness is
/// never read from it. A failure is logged and counted.
fn persist(db: &sqlx::PgPool, tenant_id: &str, run_id: &str, a: &Activation) {
    let db = db.clone();
    let (tenant_id, run_id, a) = (tenant_id.to_owned(), run_id.to_owned(), a.clone());
    tokio::spawn(async move {
        let at = |s: i64| brutor_time::UtcDateTime::from_unix(s, 0);
        let out = sqlx::query(
            "INSERT INTO agent_skill_activations \
               (id, tenant_id, root_task_id, principal_ref, group_id, skill_id, skill_name, \
                skill_version, content_hash, parent_id, depth, origin, issued_at, expires_at, \
                closed_at, close_reason) \
             VALUES ($1, $2, $3, $4, $5, \
                     (SELECT id FROM agent_skills WHERE id = $6 AND tenant_id = $2), \
                     $7, $8, $9, $10, $11, $12, $13, $14, $15, $16) \
             ON CONFLICT (id) DO UPDATE SET expires_at = EXCLUDED.expires_at, \
               closed_at = EXCLUDED.closed_at, close_reason = EXCLUDED.close_reason",
        )
        .bind(&a.id)
        .bind(&tenant_id)
        .bind(&run_id)
        .bind(&a.prn)
        .bind(&a.sys)
        .bind(&a.skill_id)
        .bind(&a.skill_name)
        .bind(&a.skill_version)
        .bind(&a.content_hash)
        .bind(&a.parent)
        .bind(i32::try_from(a.depth).unwrap_or(i32::MAX))
        .bind(&a.origin)
        .bind(at(a.iat))
        .bind(at(a.exp))
        .bind(a.closed_at.and_then(at))
        .bind(&a.close_reason)
        .execute(&db)
        .await;
        if let Err(e) = out {
            metrics::counter!("brutor_skill_activation_rows_failed_total").increment(1);
            tracing::warn!(tenant_id, activation_id = %a.id, error = %e, "a skill activation's durable row could not be written");
        }
    });
}

// ---------------------------------------------------------------------------
// The row
// ---------------------------------------------------------------------------

/// The row metadata key (`proxy_logs.custom_metadata`, covered by the row's
/// hash; sealed as the record's `context.skill_activation`).
pub const ROW_KEY: &str = "skill_activation";

/// Name a step's activation and attribution on its row. A step no skill
/// scoped (`none`) writes nothing: a system that uses no skill keeps its
/// rows exactly as they were.
pub fn stamp_row(
    log: &mut crate::models::db::ProxyLogInsert,
    activation_id: Option<&str>,
    attribution: &str,
) {
    if attribution == attribution::NONE {
        return;
    }
    let mut meta = match log.custom_metadata.take() {
        Some(Value::Object(m)) => m,
        Some(other) => {
            let mut m = serde_json::Map::new();
            m.insert("value".into(), other);
            m
        }
        None => serde_json::Map::new(),
    };
    let mut block = serde_json::Map::new();
    block.insert("v".into(), Value::from(1));
    block.insert("attribution".into(), Value::from(attribution));
    if let Some(id) = activation_id {
        block.insert("activation_id".into(), Value::from(id));
    }
    meta.insert(ROW_KEY.into(), Value::Object(block));
    log.custom_metadata = Some(Value::Object(meta));
}

/// The row's activation block, re-validated for its record: the
/// attribution one of the vocabulary's, the id a well-formed one. `None`
/// when the row has none or it does not validate.
pub fn of_row(custom_metadata: Option<&Value>) -> Option<Value> {
    let b = custom_metadata?.get(ROW_KEY)?.as_object()?;
    if b.get("v").and_then(Value::as_u64) != Some(1) {
        return None;
    }
    let attribution = b.get("attribution")?.as_str()?;
    if !attribution::ALL.contains(&attribution) || attribution == attribution::NONE {
        return None;
    }
    let mut out = serde_json::Map::new();
    out.insert("attribution".into(), Value::from(attribution));
    match b.get("activation_id") {
        None => {}
        Some(Value::String(id)) if canonical_b64(id, ID_LEN, ID_BYTES) => {
            out.insert("activation_id".into(), Value::from(id.as_str()));
        }
        Some(_) => return None,
    }
    Some(Value::Object(out))
}

// ---------------------------------------------------------------------------
// The step
// ---------------------------------------------------------------------------

/// What kind of call a step is, for the activation layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verb<'a> {
    /// A skill's L3 verb (`read_resource`, `render_template`, `run_script`),
    /// naming the skill it acts on when it does.
    L3 { skill_name: Option<&'a str> },
    /// A load (`skills__load`, `skill__<name>`): it may start the first
    /// activation, so it needs no handle.
    Load,
    /// `skills__close`.
    Close,
    /// Any other governed call.
    Other,
}

impl<'a> Verb<'a> {
    /// The verb of a canonical action and its arguments.
    pub fn of(action: &str, args: Option<&'a Value>) -> Self {
        use crate::constants::system_server::agent_skill as ask;
        let Some(tool) = action.strip_prefix("system:") else {
            return Self::Other;
        };
        let skill_name = || {
            args.and_then(|a| a.get("skill_name"))
                .and_then(Value::as_str)
        };
        if [
            ask::TOOL_READ_RESOURCE,
            ask::TOOL_RENDER_TEMPLATE,
            ask::TOOL_RUN_SCRIPT,
        ]
        .iter()
        .any(|t| tool == *t || tool.ends_with(&format!("__{t}")))
        {
            return Self::L3 {
                skill_name: skill_name(),
            };
        }
        if tool == ask::TOOL_CLOSE || tool.ends_with(&format!("__{}", ask::TOOL_CLOSE)) {
            return Self::Close;
        }
        if tool == ask::TOOL_LOAD
            || tool.ends_with(&format!("__{}", ask::TOOL_LOAD))
            || tool.contains(&format!("{}__", ask::TOOL_PREFIX)) && !tool.contains("skills__")
        {
            return Self::Load;
        }
        Self::Other
    }
}

/// What the activation layer asks about a step.
pub struct StepAsk<'a> {
    pub tenant_id: &'a str,
    pub group_id: Option<&'a str>,
    pub run_id: &'a str,
    pub principal_ref: Option<&'a str>,
    pub presented: Option<&'a str>,
    pub verb: Verb<'a>,
    /// The call is enforced: the bound activation is named on the
    /// request's evidence (an evaluation records nothing).
    pub enforcing: bool,
}

/// The activations of a step: what scopes it, and what it is attributed to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StepActivations {
    /// Every activation that restricts the step (`scoped`).
    pub scopes: Vec<ScopeActivation>,
    /// The activation the step is bound to (a valid handle, or the one
    /// usable activation of the skill an L3 verb names).
    pub bound: Option<Activation>,
    /// `attribution::*`.
    pub attribution: &'static str,
}

impl StepActivations {
    /// The ids its event records.
    pub fn ids(&self) -> Vec<String> {
        self.scopes.iter().map(|s| s.id.clone()).collect()
    }
}

/// Whether the step's AI System has a skill-scoped policy (a run policy
/// with `during`, or a tenant argument policy with `during_skill`).
/// `Err` when that cannot be read.
async fn has_scoped_policies(
    state: &crate::services::AppState,
    tenant_id: &str,
    group_id: Option<&str>,
) -> Result<bool, ()> {
    let by_argument = crate::services::argument_policy::has_scoped(&state.db, tenant_id)
        .await
        .map_err(|e| {
            tracing::error!(tenant_id, error = %e, "the tenant's skill-scoped argument policies cannot be read");
        })?;
    if by_argument {
        return Ok(true);
    }
    let Some(group_id) = group_id else {
        return Ok(false);
    };
    let group = state
        .group_cache
        .try_get_effective_group(tenant_id, group_id)
        .await
        .map_err(|_| ())?;
    let Some(sys) = group.as_ref().and_then(|g| {
        g.identity
            .ai_system()
            .map(|i| g.identity.chain[i].id.clone())
    }) else {
        return Ok(false);
    };
    let set = crate::services::run_controls::run_policy_set(state, tenant_id, &sys)
        .await
        .map_err(|_| ())?;
    Ok(set.all().iter().any(|p| p.during.is_some()) || !set.unreadable.is_empty())
}

/// The activation layer's judgement of a step (the action gate's run step):
/// a presented handle verified (a bad one refuses), the run stopped by a
/// revoked skill, the AI System's requirement, and the scopes and
/// attribution of the step.
pub async fn assess(
    state: &crate::services::AppState,
    ask: &StepAsk<'_>,
) -> Result<StepActivations, Refusal> {
    let settings = settings(state, ask.tenant_id, ask.group_id)
        .await
        .map_err(|SettingsUnavailable| Refusal::Unavailable)?;
    let doc = match read(&state.usage_state, ask.tenant_id, ask.run_id).await {
        Ok(doc) => doc,
        Err(e) => {
            // Fail closed exactly where the state decides: a handle to
            // check, a requirement, or a scoped policy to apply.
            let scoped = has_scoped_policies(state, ask.tenant_id, ask.group_id)
                .await
                .unwrap_or(true);
            if ask.presented.is_some() || settings.required || scoped {
                tracing::error!(tenant_id = ask.tenant_id, error = %e, "the run's skill activations cannot be read; refusing (fail closed)");
                return Err(Refusal::Unavailable);
            }
            tracing::warn!(tenant_id = ask.tenant_id, error = %e, "the run's skill activations cannot be read; no skill-scoped control applies to the step");
            return Ok(StepActivations {
                attribution: attribution::UNKNOWN,
                ..StepActivations::default()
            });
        }
    };
    let now = now_secs();
    let mut bound = match ask.presented {
        None => None,
        Some(h) => {
            match verify_in(state, ask.tenant_id, ask.run_id, ask.principal_ref, h, &doc).await {
                Ok(a) => Some(a),
                // Closing is idempotent: closing a closed or expired activation
                // again closes nothing, and binds nothing.
                Err(Refusal::Invalid(Invalid::Closed | Invalid::Expired))
                    if ask.verb == Verb::Close =>
                {
                    None
                }
                Err(r) => return Err(r),
            }
        }
    };
    // A revoked skill stops the run: every governed step of it.
    let in_force: Vec<&Activation> = doc.acts.values().filter(|a| a.restricts()).collect();
    if let Some((skill_name, version)) = revoked_among(state, ask.tenant_id, &in_force).await? {
        return Err(Refusal::Revoked {
            skill_name,
            version,
        });
    }
    let scopes: Vec<ScopeActivation> = match ask.principal_ref {
        Some(p) => doc
            .restricting(p)
            .into_iter()
            .map(Activation::scope)
            .collect(),
        None => Vec::new(),
    };
    let mut attribution = if bound.is_some() {
        attribution::BOUND
    } else if scopes.is_empty() {
        attribution::NONE
    } else {
        attribution::UNKNOWN
    };
    if let Verb::L3 { skill_name } = ask.verb {
        match (&bound, skill_name) {
            (Some(b), Some(n)) if b.skill_name != n => return Err(Refusal::Mismatch),
            (None, Some(n)) => {
                let of_skill: Vec<&Activation> = ask
                    .principal_ref
                    .map(|p| doc.usable_of(p, now))
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|a| a.skill_name == n)
                    .collect();
                if let [one] = of_skill.as_slice() {
                    row_check(state, ask.tenant_id, one).await?;
                    bound = Some((*one).clone());
                    attribution = attribution::BOUND_BY_TARGET;
                }
            }
            _ => {}
        }
    }
    if settings.required && ask.presented.is_none() {
        let refused = match ask.verb {
            Verb::L3 { .. } | Verb::Close => true,
            Verb::Load => false,
            Verb::Other => !scopes.is_empty(),
        };
        if refused {
            return Err(Refusal::Required);
        }
    }
    if ask.enforcing
        && let Some(b) = &bound
    {
        crate::services::evidence::request::record_activation(&b.skill_id, &b.id);
    }
    Ok(StepActivations {
        scopes,
        bound,
        attribution,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixed;

    impl ActivationKeys for Fixed {
        fn issuing_kid(&self, _: i64) -> Result<String, KeyUnavailable> {
            Ok("v2".into())
        }
        fn state(&self, kid: &str, _: i64) -> HandleKeyState {
            match kid {
                "v2" => HandleKeyState::Active,
                "v1" => HandleKeyState::DecryptOnly,
                _ => HandleKeyState::Unusable,
            }
        }
        fn key(&self, kid: &str, tenant_id: &str) -> Result<[u8; 32], KeyUnavailable> {
            let mut k = [0u8; 32];
            for (i, b) in kid.bytes().chain(tenant_id.bytes()).enumerate() {
                k[i % 32] ^= b.wrapping_add(i as u8);
            }
            Ok(k)
        }
    }

    /// Issues under `v1` (now decrypt-only).
    struct Older;

    impl ActivationKeys for Older {
        fn issuing_kid(&self, _: i64) -> Result<String, KeyUnavailable> {
            Ok("v1".into())
        }
        fn state(&self, kid: &str, now: i64) -> HandleKeyState {
            Fixed.state(kid, now)
        }
        fn key(&self, kid: &str, tenant_id: &str) -> Result<[u8; 32], KeyUnavailable> {
            Fixed.key(kid, tenant_id)
        }
    }

    fn id() -> String {
        URL_SAFE_NO_PAD.encode([7u8; ID_BYTES])
    }

    #[test]
    fn a_handle_round_trips_to_its_id() {
        let h = make_handle(&Fixed, "t1", &id(), 0).unwrap();
        assert!(h.starts_with("bsa_v1.v2."));
        assert_eq!(activation_id_of(&Fixed, "t1", &h, 0), Ok(id()));
        assert_eq!(new_id().unwrap().len(), ID_LEN);
        assert_ne!(new_id().unwrap(), new_id().unwrap());
    }

    #[test]
    fn every_byte_flipped_is_forged() {
        let h = make_handle(&Fixed, "t1", &id(), 0).unwrap();
        let bytes = h.as_bytes();
        for i in 0..bytes.len() {
            let mut b = bytes.to_vec();
            b[i] = if b[i] == b'A' { b'B' } else { b'A' };
            let Ok(s) = String::from_utf8(b) else {
                continue;
            };
            if s == h {
                continue;
            }
            assert!(
                activation_id_of(&Fixed, "t1", &s, 0).is_err(),
                "byte {i}: {s}"
            );
        }
    }

    #[test]
    fn a_non_canonical_or_misshapen_handle_is_forged() {
        let h = make_handle(&Fixed, "t1", &id(), 0).unwrap();
        let (head, mac) = h.rsplit_once('.').unwrap();
        // base64url's last character carries unused bits: another one
        // decodes to the same bytes and is not the canonical form.
        let last = mac.chars().last().unwrap();
        let other = if last == 'A' { 'B' } else { 'A' };
        let noncanon = format!("{head}.{}{other}", &mac[..mac.len() - 1]);
        assert_eq!(
            activation_id_of(&Fixed, "t1", &noncanon, 0),
            Err(Invalid::Forged)
        );
        for bad in [
            String::new(),
            "bsa_v2.v2.x.y".into(),
            format!("{h}."),
            format!("{h}=="),
            h.replace("bsa_v1.", "bsa_v1"),
            h.replace('.', ".."),
            format!("{}.{}", h, "x"),
            format!("bsa_v1.{}.{}.{}", "K", id(), mac),
            format!("bsa_v1.{}.{}.{}", "x".repeat(65), id(), mac),
        ] {
            assert_eq!(
                activation_id_of(&Fixed, "t1", &bad, 0),
                Err(Invalid::Forged),
                "{bad}"
            );
        }
    }

    #[test]
    fn another_tenants_key_does_not_verify() {
        let h = make_handle(&Fixed, "t1", &id(), 0).unwrap();
        assert_eq!(activation_id_of(&Fixed, "t2", &h, 0), Err(Invalid::Forged));
    }

    #[test]
    fn a_decrypt_only_version_verifies_and_a_retired_one_is_dead() {
        let h = make_handle(&Older, "t1", &id(), 0).unwrap();
        assert!(h.starts_with("bsa_v1.v1."));
        assert_eq!(activation_id_of(&Fixed, "t1", &h, 0), Ok(id()));
        let retired = h.replace("bsa_v1.v1.", "bsa_v1.v0.");
        assert_eq!(
            activation_id_of(&Fixed, "t1", &retired, 0),
            Err(Invalid::Expired)
        );
    }

    #[test]
    fn one_handle_per_call() {
        let a = serde_json::json!({"activation": "bsa_v1.a"});
        let m = serde_json::json!({"brutor/activation": "bsa_v1.a"});
        let mut h = axum::http::HeaderMap::new();
        h.insert(HEADER, "bsa_v1.b".parse().unwrap());
        assert_eq!(
            presented(Some(&a), Some(&m), None),
            Ok(Some("bsa_v1.a".into()))
        );
        assert_eq!(presented(Some(&a), None, Some(&h)), Err(Invalid::Forged));
        assert_eq!(presented(None, None, Some(&h)), Ok(Some("bsa_v1.b".into())));
        h.append(HEADER, "bsa_v1.b".parse().unwrap());
        assert_eq!(presented(None, None, Some(&h)), Err(Invalid::Forged));
        let n = serde_json::json!({"activation": 7});
        assert_eq!(presented(Some(&n), None, None), Err(Invalid::Forged));
        assert_eq!(presented(None, None, None), Ok(None));
    }

    fn act(id: &str, prn: &str, parent: Option<&str>, depth: u32, iat: i64) -> Activation {
        Activation {
            id: id.into(),
            prn: prn.into(),
            sys: Some("sys".into()),
            skill_id: format!("sk-{id}"),
            skill_name: format!("skill-{id}"),
            skill_version: "1.0.0".into(),
            content_hash: Some("a".repeat(64)),
            parent: parent.map(str::to_owned),
            depth,
            origin: origin::MCP_LOAD.into(),
            iat,
            exp: iat + TTL_DEFAULT_SECS,
            ttl: TTL_DEFAULT_SECS,
            closed_at: None,
            close_reason: None,
            run_ended: false,
            issued_seq: 0,
        }
    }

    #[test]
    fn nesting_stops_at_depth_eight_and_closing_a_parent_closes_its_children() {
        let mut d = RunActivations::default();
        let mut parent: Option<String> = None;
        for depth in 1..=MAX_DEPTH {
            let id = format!("n{depth}");
            d.admit(act(&id, "p", parent.as_deref(), depth, 0), 0)
                .unwrap();
            parent = Some(id);
        }
        assert_eq!(
            d.admit(act("n9", "p", parent.as_deref(), MAX_DEPTH + 1, 0), 0),
            Err(Refusal::Limit("depth"))
        );
        let closed = d.close("n3", 10);
        assert_eq!(closed.len(), 6);
        assert_eq!(
            d.acts["n3"].close_reason.as_deref(),
            Some(close_reason::CLOSED)
        );
        assert_eq!(
            d.acts["n8"].close_reason.as_deref(),
            Some(close_reason::CASCADE)
        );
        assert!(d.acts["n2"].usable(10));
        // Idempotent.
        assert!(d.close("n3", 11).is_empty());
        // Closed, they still restrict (sticky until the run ends).
        assert_eq!(d.restricting("p").len(), 8);
        d.end(12);
        assert!(d.restricting("p").is_empty());
        assert_eq!(
            d.acts["n1"].close_reason.as_deref(),
            Some(close_reason::RUN_ENDED)
        );
        assert_eq!(d.check("n1", Some("p"), 12), Err(Invalid::Closed));
    }

    #[test]
    fn a_principal_holds_at_most_sixteen_usable_activations() {
        let mut d = RunActivations::default();
        for i in 0..MAX_LIVE_PER_RUN_PRINCIPAL {
            d.admit(act(&format!("a{i}"), "p", None, 1, 0), 0).unwrap();
        }
        assert_eq!(
            d.admit(act("x", "p", None, 1, 0), 0),
            Err(Refusal::Limit("live_activations"))
        );
        // Another principal has its own.
        d.admit(act("y", "q", None, 1, 0), 0).unwrap();
        // A closed one frees its place, and keeps restricting.
        d.close("a0", 1);
        d.admit(act("x", "p", None, 1, 1), 1).unwrap();
        assert_eq!(d.restricting("p").len(), MAX_LIVE_PER_RUN_PRINCIPAL + 1);
    }

    #[test]
    fn the_lifetime_slides_and_stops_at_its_cap() {
        let mut d = RunActivations::default();
        d.admit(act("a", "p", None, 1, 0), 0).unwrap();
        // Within the skew past its expiry it is still usable; past it, not.
        assert!(
            d.check("a", Some("p"), TTL_DEFAULT_SECS + SKEW_SECS)
                .is_ok()
        );
        assert_eq!(
            d.check("a", Some("p"), TTL_DEFAULT_SECS + SKEW_SECS + 1),
            Err(Invalid::Expired)
        );
        let mut t = 0;
        while t < LIFETIME_MAX_SECS + 10 * TTL_DEFAULT_SECS {
            d.slide("a", t);
            t += TTL_DEFAULT_SECS / 2;
        }
        assert_eq!(d.acts["a"].exp, LIFETIME_MAX_SECS);
        assert_eq!(
            d.check("a", Some("p"), LIFETIME_MAX_SECS + SKEW_SECS + 1),
            Err(Invalid::Expired)
        );
    }

    #[test]
    fn restrictions_follow_the_delegation_lineage_and_never_climb_it() {
        let mut d = RunActivations::default();
        d.admit(act("a", "agent:a", None, 1, 0), 0).unwrap();
        d.bind("agent:a", "agent:b");
        d.bind("agent:b", "agent:c");
        fn ids(d: &RunActivations, p: &str) -> Vec<String> {
            d.restricting(p).iter().map(|a| a.id.clone()).collect()
        }
        assert_eq!(ids(&d, "agent:b"), vec!["a"]);
        assert_eq!(ids(&d, "agent:c"), vec!["a"]);
        // The delegate's own activation does not bind its delegator.
        d.admit(act("b", "agent:b", None, 1, 1), 1).unwrap();
        assert_eq!(ids(&d, "agent:a"), vec!["a"]);
        assert_eq!(ids(&d, "agent:c"), vec!["a", "b"]);
        // A cycle terminates.
        d.bind("agent:c", "agent:a");
        assert_eq!(ids(&d, "agent:a"), vec!["a", "b"]);
        // But the delegate's handle is never the delegator's to present.
        assert_eq!(
            d.check("a", Some("agent:b"), 1),
            Err(Invalid::OtherPrincipal)
        );
    }

    #[test]
    fn a_document_round_trips_through_its_changes() {
        let mut d = RunActivations::default();
        d.admit(act("a", "p", None, 1, 0), 0).unwrap();
        d.bind("p", "q");
        let changes = d.changes(&RunActivations::default());
        let doc = crate::services::cache::usage_state::skill_activations::ActivationDoc {
            version: 3,
            fields: changes.into_iter().map(|(k, v)| (k, v.unwrap())).collect(),
        };
        let back = RunActivations::of(doc).unwrap();
        assert_eq!(back.acts, d.acts);
        assert_eq!(back.delegators, d.delegators);
        // A member this gateway does not write: unreadable, never ignored.
        let odd = crate::services::cache::usage_state::skill_activations::ActivationDoc {
            version: 1,
            fields: [("x".to_owned(), "1".to_owned())].into(),
        };
        assert!(RunActivations::of(odd).is_err());
    }

    #[test]
    fn the_verbs_are_read_from_the_action() {
        let args = serde_json::json!({"skill_name": "crm"});
        assert_eq!(
            Verb::of("system:skills__run_script", Some(&args)),
            Verb::L3 {
                skill_name: Some("crm")
            }
        );
        assert_eq!(
            Verb::of("system:brutor__skills__read_resource", None),
            Verb::L3 { skill_name: None }
        );
        assert_eq!(Verb::of("system:skills__close", None), Verb::Close);
        assert_eq!(Verb::of("system:skills__load", None), Verb::Load);
        assert_eq!(Verb::of("system:skill__crm", None), Verb::Load);
        assert_eq!(Verb::of("system:skills__list", None), Verb::Other);
        assert_eq!(Verb::of("mcp:crm/read", None), Verb::Other);
    }
}
