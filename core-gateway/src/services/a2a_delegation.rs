// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A2A Delegation Chain — HMAC-signed propagation.
//!
//! When agent A calls agent B via Brutor's A2A proxy, B's call to C via
//! the proxy needs to know:
//!
//!   * the **root task ID** — the ULID of the originating A2A call, so
//!     every step in the chain audits against the same correlation key
//!     in proxy_logs.
//!   * the **parent task ID** — the step directly above this one.
//!   * the **depth** — how far from root, used to enforce the
//!     policy-defined `max_delegation_depth` cap at the gateway edge
//!     without trusting the caller's self-reported number.
//!
//! These travel as HTTP headers on every inter-agent call the proxy
//! either produces or consumes:
//!
//!   x-brutor-delegation-root   : <ULID>
//!   x-brutor-delegation-parent : <ULID>
//!   x-brutor-delegation-depth  : <u32>
//!   x-brutor-delegation-actor  : <agent id>          (optional)
//!   x-brutor-delegation-subject: <kind:id>           (optional)
//!   x-brutor-delegation-sig    : v4.<kid>.<expires_at>.<base64url HMAC-SHA256>
//!
//! The HMAC is keyed by the tenant's key of the installation keyring's
//! `call-chain` purpose ([`crate::services::chain_key`]), of the key
//! version the signature names (`kid`, inside the signed bytes too): a
//! chain is signed with the encrypting version and verified with the one it
//! names while the keyring keeps that version usable, so keys rotate and a
//! chain under a retired version is refused ([`ChainKeys`]). Spoofing depth
//! would let a malicious caller bypass the depth cap; the signature is what
//! stops that. Because the key never leaves the gateway process, even a
//! rogue downstream agent cannot forge a chain — it can only forward what
//! the gateway signed.
//!
//! Forwarding is not enough, though: the gateway sends signed chains to
//! every upstream (MCP servers, LLM providers, A2A peers), so a chain is
//! also bound to **the principal it was issued for** and to a **short
//! expiry** ([`Issue`], format [`CHAIN_FORMAT`]). The principal is inside
//! the signed bytes but never sent; the verifier supplies the principal of
//! the request presenting the chain. A chain an upstream received — issued
//! for nobody, or for the delegate an A2A card names — therefore verifies
//! for no one else, and for no one at all once it expires. An unbound,
//! mismatched, expired or earlier-format chain is not trusted on any route:
//! it is a spoofed chain (a new root, `sig_failed`).
//!
//! This module intentionally has zero knowledge of HTTP or Axum. It's
//! a pure function library over headers so it's trivial to unit-test
//! and can be used equally from the outbound route, the
//! inbound route, and the Mission Control aggregation queries.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use brutor_keyring::DerivedKey;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::fmt;
use std::num::ParseIntError;
use ulid::Ulid;

type HmacSha256 = Hmac<Sha256>;

// ---------------------------------------------------------------------------
// Header names
// ---------------------------------------------------------------------------

pub const HEADER_ROOT: &str = "x-brutor-delegation-root";
pub const HEADER_PARENT: &str = "x-brutor-delegation-parent";
pub const HEADER_DEPTH: &str = "x-brutor-delegation-depth";
/// `v4.<kid>.<expires_at>.<base64url HMAC-SHA256>`: the format version, the
/// key version that signed it, the signed expiry and the tag
/// ([`DelegationChain::sign`]).
pub const HEADER_SIG: &str = "x-brutor-delegation-sig";

/// The chain format this gateway signs, and the only one it verifies: a
/// signature of any other format (every earlier one included) is not
/// trusted. Bumped whenever the signed bytes change.
pub const CHAIN_FORMAT: &str = "v4";

/// The domain label that opens the signed bytes, so a chain's MAC can never
/// be read as any other value made under the same key.
const CHAIN_DOMAIN: &[u8] = b"brutor-call-chain";
/// The agent principal (actor) that originated the chain — propagated
/// unchanged across every step so a downstream peer can prove *who* is really
/// acting, not just which task. Optional.
pub const HEADER_ACTOR: &str = "x-brutor-delegation-actor";
/// The delegating subject on whose behalf the actor acts, encoded `kind:id`
/// (e.g. `user:42`). Optional.
pub const HEADER_SUBJECT: &str = "x-brutor-delegation-subject";

/// Client-asserted run correlation.
///
/// An agent that drives its own control flow — a LangGraph or CrewAI process
/// calling the gateway step by step — never receives a signed chain, because
/// the gateway only signs chains it forwards. Every one of its calls would
/// otherwise mint a fresh root and land as a separate run, which makes the
/// run ledger useless for exactly the systems it exists to describe.
///
/// This header lets such a client say "these steps are one unit of work". It
/// is a *correlation* assertion, never a chain assertion: the client supplies
/// an opaque id of its own choosing and the gateway derives the real
/// `root_task_id` from it (see [`derive_asserted_root`]). The client cannot
/// name another principal's run, because the derivation is keyed by the
/// tenant secret and bound to the caller's own credential.
pub const HEADER_RUN_ID: &str = "x-brutor-run-id";

/// Client-asserted **session** correlation.
///
/// A run is one unit of work — for a chat assistant, one user message. A
/// session is the conversation those runs belong to, and it can last months.
/// The distinction matters because they answer different questions: a run is
/// the unit assurance *compares* (drift baselines need ~50 of them, envelope
/// grading 20), while a session is the scope a human's spend *accumulates*
/// in. A conversation that quietly costs $500 trips no per-run ceiling and
/// no daily user quota; only a session scope sees it.
///
/// Like the run assertion this is a *correlation* claim, not an authorisation
/// one: the client sends an opaque id of its own choosing and the gateway
/// derives the real session key from it (see [`derive_asserted_session`]).
/// A caller cannot name another principal's session, because the derivation
/// is keyed by the tenant secret and bound to the caller's own credential.
///
/// There is deliberately no "session start" signal. The first request
/// carrying a new id starts the session, exactly as the first step of a run
/// starts the run — a separate start call would be one more thing a client
/// can forget, and would make the gateway stateful for no gain.
pub const HEADER_SESSION_ID: &str = "x-brutor-session-id";

/// Upper bound on an asserted session id, mirroring [`MAX_RUN_ID_LEN`].
pub const MAX_SESSION_ID_LEN: usize = 200;

// ---------------------------------------------------------------------------
// Hard caps
// ---------------------------------------------------------------------------

/// Absolute maximum depth the gateway will forward, regardless of what
/// policy allows. Belt-and-braces — if a misconfigured policy disables
/// the depth cap, this prevents runaway chains from turning into
/// exponential fan-outs. Tuned conservatively; the expected production
/// range is 3–8 based on common multi-agent patterns.
pub const ABSOLUTE_MAX_DEPTH: u32 = 32;

/// Default freshness window (seconds) for an inbound delegation chain. A
/// chain whose most recent step (parent ULID) is older than this is rejected
/// as a replay. Generous by default so legitimate slow or clock-skewed chains
/// pass — the point is to bound replay to minutes instead of forever, not to
/// enforce a tight SLA. Override with `BRUTOR_A2A_DELEGATION_MAX_AGE_SECS`.
pub const DEFAULT_DELEGATION_MAX_AGE_SECS: u64 = 600;

/// Clock-skew tolerance (seconds) for the freshness check, applied in both
/// directions — a parent ULID minted slightly in the future on another host
/// must not be rejected.
pub const DELEGATION_FRESHNESS_LEEWAY_SECS: u64 = brutor_keyring::CALL_CHAIN_LEEWAY_SECS as u64;

/// The longest window a gateway accepts: the keyring registers the
/// call-chain key's overlap for it, so a version is never retired while a
/// header made under it is still accepted.
pub const MAX_DELEGATION_MAX_AGE_SECS: u64 = brutor_keyring::CALL_CHAIN_WINDOW_MAX_SECS as u64;

/// The freshness window `env` configures
/// (`BRUTOR_A2A_DELEGATION_MAX_AGE_SECS`). 0, more than
/// [`MAX_DELEGATION_MAX_AGE_SECS`] and anything that is not a number are
/// refused: the gateway does not start with them (`config::check`).
pub fn max_age_from(env: &crate::env_registry::Env) -> Result<u64, crate::env_registry::EnvError> {
    crate::env_vars::positive_at_most(
        env,
        &crate::env_vars::BRUTOR_A2A_DELEGATION_MAX_AGE_SECS,
        MAX_DELEGATION_MAX_AGE_SECS,
    )
}

/// How long a header made under a key version is accepted here: the
/// configured window and the skew. Never longer than the overlap the keyring
/// registers for the call-chain key.
pub fn call_chain_overlap_secs(window_secs: u64) -> i64 {
    brutor_keyring::call_chain_overlap_secs(window_secs as i64)
}

/// The configured freshness window, read once.
pub fn delegation_max_age_secs() -> u64 {
    static MAX_AGE: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *MAX_AGE.get_or_init(|| {
        max_age_from(&crate::env_vars::process()).unwrap_or(DEFAULT_DELEGATION_MAX_AGE_SECS)
    })
}

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
pub enum DelegationError {
    /// Signature header missing or malformed.
    MissingSignature,
    /// Signature present but does not verify against the tenant key.
    SignatureMismatch,
    /// One of the required headers failed to parse as its expected type.
    MalformedHeader(&'static str),
    /// Depth overflowed the hard cap — hang up before forwarding.
    DepthOverflow { depth: u32 },
    /// The chain's most recent step (parent ULID) is older than the freshness
    /// window — a captured header set being replayed. Bounds replay to the
    /// window instead of forever.
    Stale { age_secs: u64, max_age_secs: u64 },
    /// The signature is not of the format this gateway signs
    /// ([`CHAIN_FORMAT`]): an earlier format or none. Never verified.
    UnsupportedFormat,
    /// The request presenting the chain has no principal: a chain is bound
    /// to the principal it was issued for, and such a caller has none.
    Unbound,
    /// The chain's signed expiry (plus the clock-skew leeway) has passed, or
    /// lies further ahead than any gateway issues.
    Expired { expires_at: i64, now: i64 },
    /// The chain names a key version that verifies nothing here: unknown to
    /// this keyring, retired, or staged and not yet active.
    UnknownKey,
}

impl fmt::Display for DelegationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DelegationError::MissingSignature => {
                write!(f, "Delegation signature header missing")
            }
            DelegationError::SignatureMismatch => {
                write!(f, "Delegation signature did not verify")
            }
            DelegationError::MalformedHeader(which) => {
                write!(f, "Malformed delegation header: {}", which)
            }
            DelegationError::DepthOverflow { depth } => write!(
                f,
                "Delegation depth {} exceeds absolute cap {}",
                depth, ABSOLUTE_MAX_DEPTH
            ),
            DelegationError::Stale {
                age_secs,
                max_age_secs,
            } => write!(
                f,
                "Delegation chain is stale ({age_secs}s old > {max_age_secs}s window) — possible replay"
            ),
            DelegationError::UnsupportedFormat => write!(
                f,
                "Delegation signature is not of the {CHAIN_FORMAT} format"
            ),
            DelegationError::Unbound => write!(
                f,
                "Delegation chain presented by a caller with no principal"
            ),
            DelegationError::Expired { expires_at, now } => write!(
                f,
                "Delegation chain expired or out of range (expires {expires_at}, now {now}) — possible replay"
            ),
            DelegationError::UnknownKey => write!(
                f,
                "Delegation chain names a key version that verifies no chain"
            ),
        }
    }
}

impl std::error::Error for DelegationError {}

impl From<ParseIntError> for DelegationError {
    fn from(_: ParseIntError) -> Self {
        DelegationError::MalformedHeader("depth")
    }
}

// ---------------------------------------------------------------------------
// Chain header struct
// ---------------------------------------------------------------------------

/// A parsed, verified delegation chain header set.
///
/// Construct only through `DelegationChain::root()` (for the originating
/// step) or `DelegationChain::parse_and_verify()` (for an inbound step) —
/// those are the only paths that guarantee invariants (signature valid,
/// depth ≤ ABSOLUTE_MAX_DEPTH).
#[derive(Debug, Clone)]
pub struct DelegationChain {
    pub root_task_id: Ulid,
    pub parent_task_id: Ulid,
    pub depth: u32,
    /// The originating agent principal (actor), propagated unchanged across
    /// steps. `None` on non-agent traffic.
    pub actor_agent_id: Option<String>,
    /// The delegating subject, encoded `kind:id` (e.g. `user:42`). Propagated
    /// unchanged across steps.
    pub subject: Option<String>,
}

impl DelegationChain {
    /// Build a root (depth=0) chain for a new A2A call. The root and
    /// parent IDs are the same — at root, the "parent" of the current
    /// step is itself. The next step flips this: that step's parent
    /// becomes this current_task_id.
    pub fn root(root_task_id: Ulid) -> Self {
        Self {
            root_task_id,
            parent_task_id: root_task_id,
            depth: 0,
            actor_agent_id: None,
            subject: None,
        }
    }

    /// Attach the originating principal (agent actor + delegating subject) to a
    /// root chain. Both are propagated unchanged to every downstream step and
    /// folded into the HMAC so a peer can't forge "this came from principal X".
    pub fn with_principal(mut self, actor: Option<String>, subject: Option<String>) -> Self {
        self.actor_agent_id = actor.filter(|s| !s.is_empty());
        self.subject = subject.filter(|s| !s.is_empty());
        self
    }

    /// Produce the chain for the next step, generating a fresh current
    /// task ID. The new chain's `parent` is the caller's current task
    /// ID (i.e. the ULID the proxy minted when it entered this step),
    /// and depth increments by 1.
    ///
    /// Fails if incrementing would exceed `ABSOLUTE_MAX_DEPTH` — policy
    /// may enforce a lower cap on top, but this module refuses to
    /// produce a chain above the hard ceiling no matter what the caller
    /// asks for.
    pub fn fork_child(&self, new_task_id: Ulid) -> Result<Self, DelegationError> {
        let next = self.depth.saturating_add(1);
        if next > ABSOLUTE_MAX_DEPTH {
            return Err(DelegationError::DepthOverflow { depth: next });
        }
        Ok(Self {
            root_task_id: self.root_task_id,
            parent_task_id: new_task_id,
            depth: next,
            // The principal propagates unchanged — that's the point: a
            // downstream peer learns who originally acted, on whose behalf.
            actor_agent_id: self.actor_agent_id.clone(),
            subject: self.subject.clone(),
        })
    }

    /// Reject a replayed chain by bounding the age of its most recent step.
    ///
    /// The `parent_task_id` is a ULID minted when this hop was created, and it
    /// is already inside the HMAC-signed payload — so its embedded timestamp
    /// is tamper-evident without adding any new signed field. A captured
    /// header set replayed later carries an old parent ULID and is rejected.
    ///
    /// `now_ms` is passed in (rather than read here) so the check is
    /// deterministic and unit-testable; the route boundary supplies wall clock.
    /// A parent minted slightly in the future (cross-host skew) is tolerated
    /// up to `leeway_secs`.
    ///
    /// This bounds the age of the *step*; the signed expiry
    /// ([`Issue::expires_at`]), checked on every route by
    /// [`parse_and_verify`](Self::parse_and_verify), bounds the age of the
    /// *header set*. Both apply.
    pub fn check_fresh(
        &self,
        now_ms: u64,
        max_age_secs: u64,
        leeway_secs: u64,
    ) -> Result<(), DelegationError> {
        let parent_ms = self.parent_task_id.timestamp_ms();
        // Age in seconds; saturating so a future timestamp yields 0 age.
        let age_secs = now_ms.saturating_sub(parent_ms) / 1000;
        if age_secs > max_age_secs.saturating_add(leeway_secs) {
            return Err(DelegationError::Stale {
                age_secs,
                max_age_secs,
            });
        }
        Ok(())
    }

    /// The bytes the HMAC signs (format [`CHAIN_FORMAT`]): every field
    /// length-prefixed (8-byte big-endian length, then the bytes), so no
    /// value can run into the next whatever it contains, behind a domain
    /// label and the format version:
    ///
    /// ```text
    /// lp("brutor-call-chain") lp("v4") lp(kid) lp(root) lp(parent) lp(depth)
    /// lp(actor) lp(subject) lp(presenter) lp(expires_at)
    /// ```
    ///
    /// An absent actor, subject or presenter is the empty string (the
    /// headers treat an empty value as absent, so the two cannot differ).
    /// `presenter` is never sent: the verifier supplies the principal of
    /// the request presenting the chain, so a chain presented by anyone but
    /// the principal it was issued for does not verify.
    fn canonical_signing_bytes(&self, kid: &str, presenter: &str, expires_at: i64) -> Vec<u8> {
        let mut out = Vec::with_capacity(192);
        let mut part = |bytes: &[u8]| {
            out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
            out.extend_from_slice(bytes);
        };
        part(CHAIN_DOMAIN);
        part(CHAIN_FORMAT.as_bytes());
        part(kid.as_bytes());
        part(self.root_task_id.to_string().as_bytes());
        part(self.parent_task_id.to_string().as_bytes());
        part(self.depth.to_string().as_bytes());
        part(self.actor_agent_id.as_deref().unwrap_or("").as_bytes());
        part(self.subject.as_deref().unwrap_or("").as_bytes());
        part(presenter.as_bytes());
        part(expires_at.to_string().as_bytes());
        out
    }

    fn mac(&self, key: &DerivedKey, presenter: &str, expires_at: i64) -> HmacSha256 {
        let mut mac = HmacSha256::new_from_slice(key.key.expose())
            .expect("HMAC-SHA256 accepts keys of any length");
        mac.update(&self.canonical_signing_bytes(&key.kid, presenter, expires_at));
        mac
    }

    /// The signature header value of this chain issued as `issue`, under the
    /// tenant's call-chain key `key` ([`crate::services::chain_key::signing_key`]):
    /// `v4.<kid>.<expires_at>.<base64url HMAC-SHA256>` (no padding; neither
    /// a key id nor base64url has a `.`, so the four parts are unambiguous).
    pub fn sign(&self, key: &DerivedKey, issue: &Issue<'_>) -> String {
        let tag = self
            .mac(key, issue.presenter_bytes(), issue.expires_at)
            .finalize()
            .into_bytes();
        format!(
            "{CHAIN_FORMAT}.{}.{}.{}",
            key.kid,
            issue.expires_at,
            URL_SAFE_NO_PAD.encode(tag)
        )
    }

    /// Render the header set ready to write onto an HTTP request, issued as
    /// `issue` (whom for, until when).
    ///
    /// Returns tuples rather than a HashMap to avoid needing a concrete
    /// HTTP crate import here — callers can push the tuples into
    /// whatever header-map type they use.
    pub fn to_header_pairs(
        &self,
        key: &DerivedKey,
        issue: &Issue<'_>,
    ) -> Vec<(&'static str, String)> {
        let mut pairs = vec![
            (HEADER_ROOT, self.root_task_id.to_string()),
            (HEADER_PARENT, self.parent_task_id.to_string()),
            (HEADER_DEPTH, self.depth.to_string()),
            (HEADER_SIG, self.sign(key, issue)),
        ];
        if let Some(actor) = self.actor_agent_id.as_deref() {
            pairs.push((HEADER_ACTOR, actor.to_string()));
        }
        if let Some(subject) = self.subject.as_deref() {
            pairs.push((HEADER_SUBJECT, subject.to_string()));
        }
        pairs
    }

    /// Parse a header set produced by an earlier call (possibly by another
    /// replica of the installation, which shares its keyring), presented
    /// by `presenter` (the request's principal, `run_identity::principal_ref`)
    /// at `now` (Unix seconds), and verify it.
    ///
    /// The chain verifies only when all of these hold; otherwise the error
    /// says which failed and the chain is not trusted on any route:
    /// * the signature is of the current format ([`CHAIN_FORMAT`]; any other,
    ///   including every earlier one, is [`DelegationError::UnsupportedFormat`]);
    /// * the key version it names is one `keys` lets verify at `now`
    ///   ([`DelegationError::UnknownKey`] for an unknown, retired or
    ///   not-yet-active version; no other version is tried);
    /// * the request has a principal ([`DelegationError::Unbound`]: a caller
    ///   with no principal holds no chain, as it holds no run handle);
    /// * the HMAC verifies for that principal ([`DelegationError::SignatureMismatch`]
    ///   for a tampered field, another tenant's key, and a chain issued for
    ///   another principal or for none);
    /// * the chain has not expired ([`DelegationError::Expired`]), allowing
    ///   [`DELEGATION_FRESHNESS_LEEWAY_SECS`] of clock skew between the
    ///   replica that issued it and this one;
    /// * its expiry is no further away than the longest window a gateway
    ///   issues ([`MAX_DELEGATION_MAX_AGE_SECS`] plus the skew;
    ///   [`DelegationError::Expired`] otherwise).
    ///
    /// `getter` is a closure the caller provides so we stay HTTP-crate
    /// agnostic. For Axum's `HeaderMap`, pass
    /// `|name| map.get(name).and_then(|v| v.to_str().ok()).map(str::to_owned)`.
    pub fn parse_and_verify<F, K>(
        getter: F,
        keys: &K,
        presenter: Option<&str>,
        now: i64,
    ) -> Result<Self, DelegationError>
    where
        F: Fn(&str) -> Option<String>,
        K: ChainKeys + ?Sized,
    {
        let root = getter(HEADER_ROOT).ok_or(DelegationError::MalformedHeader("root"))?;
        let parent = getter(HEADER_PARENT).ok_or(DelegationError::MalformedHeader("parent"))?;
        let depth = getter(HEADER_DEPTH).ok_or(DelegationError::MalformedHeader("depth"))?;
        let sig = getter(HEADER_SIG).ok_or(DelegationError::MissingSignature)?;

        // Every signed value is read in the one spelling it was signed in
        // (`canonical_signing_bytes`): a value that parses to it from another
        // spelling (a sign, a leading zero, `-0`, a lower-case ULID) is
        // malformed, so the headers carry one spelling of a chain.
        let root_task_id: Ulid =
            canonical(&root).ok_or(DelegationError::MalformedHeader("root"))?;
        let parent_task_id: Ulid =
            canonical(&parent).ok_or(DelegationError::MalformedHeader("parent"))?;
        let depth: u32 = canonical(&depth).ok_or(DelegationError::MalformedHeader("depth"))?;

        if depth > ABSOLUTE_MAX_DEPTH {
            return Err(DelegationError::DepthOverflow { depth });
        }

        // `v4.<kid>.<expires_at>.<tag>`. Anything else — a v1/v2 bare tag, a
        // v3 value (no key id), another version label, a missing part — is
        // not this format, and there is no fallback to an earlier one.
        let mut parts = sig.split('.');
        let (Some(format), Some(kid), Some(expires_at), Some(tag), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return Err(DelegationError::UnsupportedFormat);
        };
        if format != CHAIN_FORMAT {
            return Err(DelegationError::UnsupportedFormat);
        }
        if !crate::services::run_identity::is_handle_kid(kid) {
            return Err(DelegationError::MalformedHeader("sig"));
        }
        let expires_at: i64 =
            canonical(expires_at).ok_or(DelegationError::MalformedHeader("sig"))?;
        let tag = URL_SAFE_NO_PAD
            .decode(tag.as_bytes())
            .map_err(|_| DelegationError::MalformedHeader("sig"))?;

        let actor_agent_id = getter(HEADER_ACTOR).filter(|s| !s.is_empty());
        let subject = getter(HEADER_SUBJECT).filter(|s| !s.is_empty());

        let chain = Self {
            root_task_id,
            parent_task_id,
            depth,
            actor_agent_id,
            subject,
        };

        // A caller with no principal has nothing a chain can be bound to.
        let Some(presenter) = presenter.filter(|p| !p.is_empty()) else {
            return Err(DelegationError::Unbound);
        };

        // The one key the chain names, if that version may still verify.
        let key = keys
            .chain_key(kid, now)
            .ok_or(DelegationError::UnknownKey)?;

        // Constant-time comparison (`verify_slice`). The presenter is part of
        // the signed bytes, so a chain issued for another principal — or for
        // none (an upstream's copy) — fails here exactly as a tampered one.
        chain
            .mac(&key, presenter, expires_at)
            .verify_slice(&tag)
            .map_err(|_| DelegationError::SignatureMismatch)?;

        // Checked after the MAC, so a forged expiry is a mismatch, never an
        // expiry. Skew is tolerated in both directions by the same leeway.
        let leeway = DELEGATION_FRESHNESS_LEEWAY_SECS as i64;
        let longest = MAX_DELEGATION_MAX_AGE_SECS as i64 + leeway;
        if now > expires_at.saturating_add(leeway) || expires_at > now.saturating_add(longest) {
            return Err(DelegationError::Expired { expires_at, now });
        }
        Ok(chain)
    }
}

/// `text` read as a `T`, only when it is the spelling `T` writes itself in
/// (`to_string`): the spelling a chain value is signed in.
fn canonical<T: std::str::FromStr + ToString>(text: &str) -> Option<T> {
    let value: T = text.parse().ok()?;
    (value.to_string() == text).then_some(value)
}

/// Whom a chain is issued for and until when: the part of the signed
/// payload that is not the chain itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Issue<'a> {
    /// The principal (`run_identity::principal_ref`) that may present the
    /// chain back to a gateway: the caller itself for the gateway's own
    /// self-calls (a virtual server's member, an embedding, the semantic
    /// judge), the agent identity serving the card for an A2A delegate.
    /// `None` for an upstream that is no principal (an MCP server, an LLM
    /// provider, an A2A peer whose card names no serving identity): it
    /// receives the chain for correlation, and no gateway trusts it from
    /// anyone.
    pub presenter: Option<&'a str>,
    /// Unix seconds; the chain is not trusted after it (plus the skew).
    pub expires_at: i64,
}

impl<'a> Issue<'a> {
    /// A chain for `presenter` (`None`: for nobody), issued at `now` for
    /// [`chain_ttl_secs`].
    pub fn at(presenter: Option<&'a str>, now: i64) -> Self {
        Self {
            presenter: presenter.filter(|p| !p.is_empty()),
            expires_at: now.saturating_add(chain_ttl_secs()),
        }
    }

    /// A chain for `presenter` (`None`: for nobody), issued now.
    pub fn now(presenter: Option<&'a str>) -> Self {
        Self::at(presenter, brutor_keyring::now())
    }

    /// A chain for an upstream that is no principal, issued now.
    pub fn unbound() -> Self {
        Self::now(None)
    }

    fn presenter_bytes(&self) -> &str {
        self.presenter.unwrap_or("")
    }
}

/// How long a chain is trusted after it is issued: the configured
/// delegation window (`BRUTOR_A2A_DELEGATION_MAX_AGE_SECS`, default
/// [`DEFAULT_DELEGATION_MAX_AGE_SECS`] = 600 s, at most
/// [`MAX_DELEGATION_MAX_AGE_SECS`]).
///
/// Every hop gets a fresh chain (a child is signed when the hop leaves), so
/// the TTL bounds one hop, never a run. The longest legitimate hop is an A2A
/// delegate working on its task: it presents the chain it received on every
/// call it makes for that task, and the A2A routes already refuse its chain
/// once the delegating step is older than this window ([`DelegationChain::check_fresh`]).
/// The gateway's own self-calls are made within the request that issues
/// them, the latest being the semantic cache's store after a long LLM
/// stream ends, which the same window covers. One window therefore bounds
/// every route alike, and the call-chain key's registered overlap
/// (`call_chain_overlap_secs`) already covers it plus the skew.
pub fn chain_ttl_secs() -> i64 {
    delegation_max_age_secs() as i64
}

// ---------------------------------------------------------------------------
// The keys a chain verifies under
// ---------------------------------------------------------------------------

/// Where a chain's verifying key comes from: the key version the chain
/// names picks it. The gateway's are the keyring's
/// ([`crate::services::chain_key::KeyringChainKeys`]); a fixed key or a set
/// of them serves the tests.
pub trait ChainKeys: Send + Sync {
    /// The tenant's chain key of version `kid` when a chain signed under it
    /// may be verified at `now`; `None` for a version that verifies nothing
    /// (unknown, retired, not yet active).
    fn chain_key(&self, kid: &str, now: i64) -> Option<DerivedKey>;
}

/// One fixed key: the version it names, whatever the time.
impl ChainKeys for DerivedKey {
    fn chain_key(&self, kid: &str, _now: i64) -> Option<DerivedKey> {
        (self.kid == kid).then(|| self.clone())
    }
}

/// A fixed set of keys: the one of the version named.
impl ChainKeys for [DerivedKey] {
    fn chain_key(&self, kid: &str, _now: i64) -> Option<DerivedKey> {
        self.iter().find(|k| k.kid == kid).cloned()
    }
}

// ---------------------------------------------------------------------------
// Generalisation to all surfaces
// ---------------------------------------------------------------------------
//
// The DelegationChain primitive above was built specifically for A2A.
// It is now the gateway's canonical call-chain
// identity across LLM, MCP, A2A, and Skill surfaces. The public type
// alias below names it; the run identity (`run_identity::resolve`) reads
// it from a request.

/// Public alias for the gateway's canonical call-chain primitive.
///
/// `DelegationChain` was the original name from the A2A work; we
/// expose `CallChain` so non-A2A surfaces (LLM, MCP, Skill) can call
/// the same machinery without the naming friction. The two are
/// identical — the alias keeps existing A2A code working byte-for-byte.
pub type CallChain = DelegationChain;

/// How a row joined the call chain. Written to `proxy_logs.trace_continuity`
/// so the audit dashboard can surface fragmented or spoofed traces
/// instead of silently masking them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TraceContinuity {
    /// No inbound `x-brutor-delegation-*` headers — gateway minted a
    /// fresh root chain for this call. Normal for the first step of any
    /// agent flow that starts at the gateway.
    Minted,
    /// Inbound headers present and HMAC signature verified — this step
    /// is the legitimate continuation of an existing chain.
    Verified,
    /// Inbound headers were absent on a request that the gateway
    /// expected to carry them (e.g. the body identifies itself as a
    /// `role: tool` follow-up but no chain headers came along). A new
    /// root was minted but the dashboard flags this so operators can
    /// see when their agent SDK is stripping headers.
    ClientDropped,
    /// Inbound headers present but HMAC signature verification failed.
    /// A new root is minted (we don't trust the supplied chain) and the
    /// failure is surfaced — this is the spoofed-trace case.
    SigFailed,
    /// No delegation chain, but the caller supplied `x-brutor-run-id` and the
    /// gateway derived this step's root from it.
    ///
    /// Deliberately distinct from [`Verified`](Self::Verified): the gateway
    /// vouches that these steps came from the same credential, not that it
    /// signed the linkage itself. An operator reading a run must be able to
    /// tell "the gateway forwarded this chain" from "the client grouped these
    /// calls", so the UI never renders the two as the same guarantee.
    ClientAsserted,
    /// No delegation chain; the caller presented a run handle the gateway
    /// issued to the same principal, and the step continues that handle's
    /// run. Distinct from [`ClientAsserted`](Self::ClientAsserted): the
    /// gateway sealed this linkage itself, so the run cannot be named by
    /// anyone the handle was not issued to.
    Handle,
}

impl TraceContinuity {
    /// String form used in the `proxy_logs.trace_continuity` column.
    pub fn as_str(self) -> &'static str {
        match self {
            TraceContinuity::Minted => "minted",
            TraceContinuity::Verified => "verified",
            TraceContinuity::ClientDropped => "client_dropped",
            TraceContinuity::SigFailed => "sig_failed",
            TraceContinuity::ClientAsserted => "client_asserted",
            TraceContinuity::Handle => "handle",
        }
    }
}

/// Longest client-supplied run id we will look at. A correlation id is an
/// opaque handle, not a payload; anything longer is a caller bug and we would
/// rather truncate the attack surface than the id.
pub const MAX_RUN_ID_LEN: usize = 128;

/// Derive the stable session key a principal asserted via
/// [`HEADER_SESSION_ID`].
///
/// Same construction as [`derive_asserted_root`] with a DIFFERENT domain
/// separator. That separation is the point: without it a client that reused
/// one id for both headers would derive the same value for its run and its
/// session, silently welding two different scopes together.
///
/// Pure — no clock, no randomness — so a conversation resumed next week
/// derives the same key and its spend keeps accumulating instead of
/// resetting. Keyed by the caller's stable principal, never by the
/// credential it presented, so a session survives every refresh of a
/// short-lived token. Resolved only by the run identity, after the caller
/// is authenticated and judged.
pub fn derive_asserted_session(tenant_key: &[u8], principal_ref: &str, session_id: &str) -> Ulid {
    let mut mac = HmacSha256::new_from_slice(tenant_key).expect("HMAC accepts any key length");
    mac.update(b"brutor-session-assert-v1\0");
    mac.update(principal_ref.as_bytes());
    mac.update(b"\0");
    mac.update(session_id.as_bytes());
    let digest = mac.finalize().into_bytes();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    Ulid::from(u128::from_be_bytes(bytes))
}

/// Derive the real `root_task_id` for a client-asserted run.
///
/// ```text
/// root = ULID( HMAC(tenant_key, "brutor-run-assert-v1" ‖ principal ‖ run_id)[0..16] )
/// ```
///
/// Three properties make this safe to expose to untrusted clients:
///
/// * **Cross-principal isolation.** The caller's principal is an input, so
///   two principals sending the *same* `run_id` derive different roots. A
///   client can only ever group its own calls; it cannot append to, read or
///   corrupt another agent's run.
/// * **Unforgeable.** The tenant key never leaves the gateway, so a client
///   cannot compute the resulting root and therefore cannot aim at a run it
///   did not create.
/// * **Stable across refreshes.** The principal, not the credential, is the
///   input: a workload token refreshed mid-run keeps the run.
///
/// The ULID's timestamp prefix is derived rather than temporal. Nothing reads
/// it — the ledger orders steps by `proxy_logs.timestamp` — and determinism is
/// worth more here than a sortable prefix. Resolved only by the run identity.
pub fn derive_asserted_root(tenant_key: &[u8], principal_ref: &str, run_id: &str) -> Ulid {
    let mut mac = HmacSha256::new_from_slice(tenant_key).expect("HMAC accepts any key length");
    mac.update(b"brutor-run-assert-v1\0");
    mac.update(principal_ref.as_bytes());
    mac.update(b"\0");
    mac.update(run_id.as_bytes());
    let digest = mac.finalize().into_bytes();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    Ulid::from(u128::from_be_bytes(bytes))
}

/// Whether the request carries any of the four delegation-chain headers: a
/// chain attempt, which outranks every other way of naming a run.
pub(crate) fn chain_presented<F>(getter: &F) -> bool
where
    F: Fn(&str) -> Option<String>,
{
    getter(HEADER_ROOT).is_some()
        || getter(HEADER_PARENT).is_some()
        || getter(HEADER_DEPTH).is_some()
        || getter(HEADER_SIG).is_some()
}

/// The chain path of a request that presented chain headers, presented by
/// `presenter` (the request's principal) at `now`: the verified parent chain
/// (`Verified`), or a new root at `new_task_id` when the signature is
/// missing (`ClientDropped`) or the chain is not trusted (`SigFailed`:
/// tampered, malformed, too deep, of an earlier format, issued for another
/// principal or for none, presented by a caller with no principal, or
/// expired).
pub(crate) fn read_chain<F, K>(
    getter: &F,
    keys: &K,
    presenter: Option<&str>,
    now: i64,
    new_task_id: Ulid,
) -> (CallChain, TraceContinuity)
where
    F: Fn(&str) -> Option<String>,
    K: ChainKeys + ?Sized,
{
    match DelegationChain::parse_and_verify(getter, keys, presenter, now) {
        Ok(parent_chain) => (parent_chain, TraceContinuity::Verified),
        // Some chain headers present but not the signature: the client
        // dropped it or never produced one.
        Err(DelegationError::MissingSignature) => {
            (CallChain::root(new_task_id), TraceContinuity::ClientDropped)
        }
        // SignatureMismatch / MalformedHeader / DepthOverflow /
        // UnsupportedFormat / Unbound / Expired / UnknownKey: not trusted,
        // as spoofed.
        Err(_) => (CallChain::root(new_task_id), TraceContinuity::SigFailed),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    // -----------------------------------------------------------------------
    // XREPO-13 — the trace_continuity vocabulary is a cross-repo contract
    // -----------------------------------------------------------------------

    /// Pin every value `TraceContinuity` can write.
    ///
    /// The control plane keeps its own copy in
    /// `app/services/trace_service.py::KNOWN_CONTINUITY`, and had four of
    /// these six for months: this enum gained `ClientAsserted` and the OTel
    /// inlet added `external`, and nothing on either side had to notice. The
    /// CP's test pinned only the CP's constant, so it stayed green while the
    /// contract drifted — a one-sided pin is not a contract test, it is a
    /// changelog for one repo.
    ///
    /// This is the other end. A new variant fails here; the matching CP test
    /// fails there. Add a value to both, in the same change.
    #[test]
    fn trace_continuity_values_are_pinned() {
        use super::TraceContinuity;
        let all = [
            TraceContinuity::Minted,
            TraceContinuity::Verified,
            TraceContinuity::ClientDropped,
            TraceContinuity::SigFailed,
            TraceContinuity::ClientAsserted,
            TraceContinuity::Handle,
        ];
        let mut seen: Vec<&str> = all.iter().map(|c| c.as_str()).collect();
        seen.sort_unstable();
        assert_eq!(
            seen,
            vec![
                "client_asserted",
                "client_dropped",
                "handle",
                "minted",
                "sig_failed",
                "verified",
            ],
            "TraceContinuity changed. Update KNOWN_CONTINUITY in \
             brutor-gateway-control/app/services/trace_service.py and its test \
             in the same change — the control plane validates filters against \
             that set, so a value it does not know is a filter that silently \
             matches nothing."
        );
        // `external` completes the column's vocabulary but is written by the
        // OTel inlet (services/otel_ingest.rs::CONTINUITY_EXTERNAL), not by
        // this enum. Named here so the two lists can be compared by eye.
        assert_eq!(
            crate::services::otel_ingest::CONTINUITY_EXTERNAL,
            "external"
        );
    }

    use super::*;

    // ── Client-asserted run correlation ──────────────────────
    //
    // The threat these guard against: a client using `x-brutor-run-id` to
    // write its calls into a run belonging to someone else.

    #[test]
    fn session_derivation_is_stable_across_processes() {
        // Pure — no clock, no randomness. A conversation resumed next week
        // must derive the same key or its accumulated spend resets, which is
        // the one thing a session budget cannot survive.
        let key = test_key("tenant-a");
        assert_eq!(
            derive_asserted_session(&key, "fp-1", "chat-42"),
            derive_asserted_session(&key, "fp-1", "chat-42"),
        );
    }

    #[test]
    fn different_conversations_derive_different_sessions() {
        let key = test_key("tenant-a");
        assert_ne!(
            derive_asserted_session(&key, "fp-1", "chat-42"),
            derive_asserted_session(&key, "fp-1", "chat-43"),
        );
    }

    #[test]
    fn one_caller_cannot_claim_another_principals_session() {
        // The security property. Same asserted id, different credential →
        // different session. Otherwise a caller could guess a colleague's
        // chat id and spend against their budget.
        let key = test_key("tenant-a");
        assert_ne!(
            derive_asserted_session(&key, "fp-1", "chat-42"),
            derive_asserted_session(&key, "fp-2", "chat-42"),
        );
    }

    #[test]
    fn sessions_do_not_cross_tenants() {
        assert_ne!(
            derive_asserted_session(&test_key("tenant-a"), "fp-1", "chat-42"),
            derive_asserted_session(&test_key("tenant-b"), "fp-1", "chat-42"),
        );
    }

    #[test]
    fn a_session_and_a_run_never_collide_on_the_same_id() {
        // The reason the two derivations use different domain separators. A
        // client that reuses one id for both headers must not weld its run
        // scope and its session scope into the same key.
        let key = test_key("tenant-a");
        assert_ne!(
            derive_asserted_session(&key, "fp-1", "same-id"),
            derive_asserted_root(&key, "fp-1", "same-id"),
        );
    }

    #[test]
    fn asserted_root_is_stable_across_processes() {
        // Derivation must be pure — no clock, no randomness — or a restarted
        // agent would fragment its own run.
        let key = test_key("tenant-a");
        let a = derive_asserted_root(&key, "fp-1", "task-42");
        let b = derive_asserted_root(&key, "fp-1", "task-42");
        assert_eq!(a, b);
        assert_ne!(a, derive_asserted_root(&key, "fp-1", "task-43"));
    }

    /// A tenant's fixed test key (the gateway's asserted-id key is the
    /// keyring's, [`crate::services::asserted_id_key`]; its tests hold it
    /// there): a digest of the tenant id, a different key per tenant.
    fn test_key(tenant_id: &str) -> Vec<u8> {
        use sha2::Digest as _;
        sha2::Sha256::digest(format!("asserted-id-test-key/{tenant_id}")).to_vec()
    }

    /// The principal the test chains are issued for and presented by.
    const P: &str = "agent:caller";
    /// The test clock (Unix seconds).
    const NOW: i64 = 1_800_000_000;

    fn issue() -> Issue<'static> {
        Issue::at(Some(P), NOW)
    }

    /// The bytes of a tenant's test chain key: fixed test material (an HMAC
    /// of a test secret and the tenant id), which the v4 signature vector
    /// below was computed under.
    fn chain_test_key(tenant_id: &str) -> Vec<u8> {
        let mut mac = HmacSha256::new_from_slice(b"test-master-key-DO-NOT-USE-IN-PROD").unwrap();
        mac.update(b"brutor-a2a-delegation-v1\0");
        mac.update(tenant_id.as_bytes());
        mac.finalize().into_bytes().to_vec()
    }

    /// A tenant's chain key of the test version `kr-test`.
    fn tenant_key(tid: &str) -> DerivedKey {
        DerivedKey {
            kid: "kr-test".into(),
            key: brutor_keyring::SecretKey::from_slice(&chain_test_key(tid)).unwrap(),
        }
    }

    fn make_getter<'a>(
        pairs: &'a [(&'static str, String)],
    ) -> impl Fn(&str) -> Option<String> + 'a {
        move |name: &str| {
            pairs
                .iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| v.clone())
        }
    }

    // --- Canonical bytes --------------------------------------------------

    #[test]
    fn canonical_bytes_are_stable_per_chain() {
        let id = Ulid::from_string("01HQJ8MYV6RYMHVY9V2YBKFQP4").unwrap();
        let c = DelegationChain::root(id);
        let a = c.canonical_signing_bytes("kr-test", P, NOW);
        let b = c.canonical_signing_bytes("kr-test", P, NOW);
        assert_eq!(a, b);
    }

    #[test]
    fn canonical_bytes_are_length_prefixed_behind_the_label_and_version() {
        let id = Ulid::from_string("01HQJ8MYV6RYMHVY9V2YBKFQP4").unwrap();
        let c = DelegationChain::root(id);
        let bytes = c.canonical_signing_bytes("kr-test", P, NOW);
        let lp = |v: &[u8]| {
            let mut o = (v.len() as u64).to_be_bytes().to_vec();
            o.extend_from_slice(v);
            o
        };
        let mut want = Vec::new();
        for field in [
            &b"brutor-call-chain"[..],
            b"v4",
            b"kr-test",
            id.to_string().as_bytes(),
            id.to_string().as_bytes(),
            b"0",
            b"",
            b"",
            P.as_bytes(),
            NOW.to_string().as_bytes(),
        ] {
            want.extend(lp(field));
        }
        assert_eq!(bytes, want);
    }

    #[test]
    fn a_byte_moved_between_fields_changes_the_signature() {
        // Length prefixes, not separators: no value can run into the next.
        let key = tenant_key("t1");
        let id = Ulid::new();
        let a = DelegationChain::root(id).with_principal(Some("ab".into()), Some("c".into()));
        let b = DelegationChain::root(id).with_principal(Some("a".into()), Some("bc".into()));
        assert_ne!(a.sign(&key, &issue()), b.sign(&key, &issue()));
        let c = DelegationChain::root(id).with_principal(Some("a\0".into()), None);
        let d = DelegationChain::root(id).with_principal(Some("a".into()), Some("\0".into()));
        assert_ne!(c.sign(&key, &issue()), d.sign(&key, &issue()));
    }

    // --- Sign / verify round-trip ----------------------------------------

    #[test]
    fn sign_then_verify_round_trip() {
        let id = Ulid::new();
        let chain = DelegationChain::root(id);
        let key = tenant_key("t1");
        let headers = chain.to_header_pairs(&key, &issue());

        let pairs: Vec<_> = headers.iter().map(|(k, v)| (*k, v.clone())).collect();
        let getter = make_getter(&pairs);
        let verified = DelegationChain::parse_and_verify(getter, &key, Some(P), NOW)
            .expect("valid chain must verify");
        assert_eq!(verified.root_task_id, chain.root_task_id);
        assert_eq!(verified.parent_task_id, chain.parent_task_id);
        assert_eq!(verified.depth, chain.depth);
    }

    #[test]
    fn verify_fails_when_depth_tampered() {
        let chain = DelegationChain::root(Ulid::new());
        let key = tenant_key("t1");
        let headers = chain.to_header_pairs(&key, &issue());
        let mut pairs: Vec<_> = headers.iter().map(|(k, v)| (*k, v.clone())).collect();
        // Pretend a malicious caller bumped the claimed depth but
        // left the signature intact. Use 5 (well within ABSOLUTE_MAX_
        // DEPTH so the overflow check doesn't short-circuit) — we're
        // exercising the signature-mismatch branch specifically.
        for p in pairs.iter_mut() {
            if p.0 == HEADER_DEPTH {
                p.1 = "5".to_string();
            }
        }
        let getter = make_getter(&pairs);
        let err = DelegationChain::parse_and_verify(getter, &key, Some(P), NOW)
            .expect_err("tampered depth must not verify");
        assert_eq!(err, DelegationError::SignatureMismatch);
    }

    #[test]
    fn verify_fails_when_root_tampered() {
        let chain = DelegationChain::root(Ulid::new());
        let key = tenant_key("t1");
        let headers = chain.to_header_pairs(&key, &issue());
        let mut pairs: Vec<_> = headers.iter().map(|(k, v)| (*k, v.clone())).collect();
        for p in pairs.iter_mut() {
            if p.0 == HEADER_ROOT {
                p.1 = Ulid::new().to_string();
            }
        }
        let getter = make_getter(&pairs);
        assert_eq!(
            DelegationChain::parse_and_verify(getter, &key, Some(P), NOW).unwrap_err(),
            DelegationError::SignatureMismatch
        );
    }

    #[test]
    fn verify_fails_with_wrong_tenant_key() {
        let chain = DelegationChain::root(Ulid::new());
        let key_a = tenant_key("t1");
        let key_b = tenant_key("t2");
        let headers = chain.to_header_pairs(&key_a, &issue());
        let pairs: Vec<_> = headers.iter().map(|(k, v)| (*k, v.clone())).collect();
        let getter = make_getter(&pairs);
        assert_eq!(
            DelegationChain::parse_and_verify(getter, &key_b, Some(P), NOW).unwrap_err(),
            DelegationError::SignatureMismatch
        );
    }

    // --- Tenant isolation at the KDF level -------------------------------

    #[test]
    fn derived_keys_differ_across_tenants() {
        let k1 = tenant_key("t1");
        let k2 = tenant_key("t2");
        assert_ne!(k1.key.expose(), k2.key.expose());
    }

    #[test]
    fn derived_keys_are_stable_within_tenant() {
        assert_eq!(tenant_key("t1").key.expose(), tenant_key("t1").key.expose());
    }

    // --- Chain propagation -------------------------------------------------

    #[test]
    fn fork_child_increments_depth_and_updates_parent() {
        let root_id = Ulid::new();
        let chain = DelegationChain::root(root_id);

        let step_task_id = Ulid::new();
        let child = chain.fork_child(step_task_id).unwrap();
        assert_eq!(child.depth, 1);
        assert_eq!(child.root_task_id, root_id);
        assert_eq!(child.parent_task_id, step_task_id);
    }

    #[test]
    fn fork_child_refuses_to_exceed_absolute_cap() {
        // Construct by hand to get to the cap quickly.
        let chain = DelegationChain {
            root_task_id: Ulid::new(),
            parent_task_id: Ulid::new(),
            depth: ABSOLUTE_MAX_DEPTH,
            actor_agent_id: None,
            subject: None,
        };
        let err = chain.fork_child(Ulid::new()).unwrap_err();
        assert!(matches!(err, DelegationError::DepthOverflow { .. }));
    }

    // --- Parse-and-verify error paths ------------------------------------

    #[test]
    fn missing_signature_header_returns_specific_error() {
        let pairs = [
            (HEADER_ROOT, Ulid::new().to_string()),
            (HEADER_PARENT, Ulid::new().to_string()),
            (HEADER_DEPTH, "0".to_string()),
        ];
        let v: Vec<_> = pairs.iter().map(|(k, v)| (*k, v.clone())).collect();
        let getter = make_getter(&v);
        assert_eq!(
            DelegationChain::parse_and_verify(getter, &tenant_key("t1"), Some(P), NOW).unwrap_err(),
            DelegationError::MissingSignature
        );
    }

    #[test]
    fn malformed_depth_returns_specific_error() {
        let chain = DelegationChain::root(Ulid::new());
        let key = tenant_key("t1");
        let headers = chain.to_header_pairs(&key, &issue());
        let mut pairs: Vec<_> = headers.iter().map(|(k, v)| (*k, v.clone())).collect();
        for p in pairs.iter_mut() {
            if p.0 == HEADER_DEPTH {
                p.1 = "not-a-number".to_string();
            }
        }
        let getter = make_getter(&pairs);
        assert_eq!(
            DelegationChain::parse_and_verify(getter, &key, Some(P), NOW).unwrap_err(),
            DelegationError::MalformedHeader("depth")
        );
    }

    #[test]
    fn overflow_depth_rejected_before_signature_check() {
        // Any depth above ABSOLUTE_MAX_DEPTH must be rejected regardless
        // of whether the signature would have been valid. Crafting a
        // valid signature for an overflow depth is possible only if the
        // key leaks; even then, refusing such requests is the right
        // response.
        let chain = DelegationChain {
            root_task_id: Ulid::new(),
            parent_task_id: Ulid::new(),
            depth: ABSOLUTE_MAX_DEPTH + 5,
            actor_agent_id: None,
            subject: None,
        };
        let key = tenant_key("t1");
        let headers = chain.to_header_pairs(&key, &issue());
        let pairs: Vec<_> = headers.iter().map(|(k, v)| (*k, v.clone())).collect();
        let getter = make_getter(&pairs);
        let err = DelegationChain::parse_and_verify(getter, &key, Some(P), NOW).unwrap_err();
        assert!(matches!(err, DelegationError::DepthOverflow { .. }));
    }

    // --- Error display -----------------------------------------------------

    #[test]
    fn error_display_is_human_readable() {
        let err = DelegationError::DepthOverflow { depth: 99 };
        let msg = err.to_string();
        assert!(msg.contains("99"));
        assert!(msg.contains("exceeds"));
    }

    // --- Replay freshness (check_fresh) ----------------------------------

    fn chain_with_parent_minted_at(ms: u64) -> DelegationChain {
        DelegationChain {
            root_task_id: Ulid::new(),
            parent_task_id: Ulid::from_parts(ms, 0),
            depth: 1,
            actor_agent_id: None,
            subject: None,
        }
    }

    #[test]
    fn check_fresh_accepts_a_recent_chain() {
        let now_ms = 1_700_000_000_000;
        let chain = chain_with_parent_minted_at(now_ms - 5_000); // 5s old
        assert!(chain.check_fresh(now_ms, 600, 60).is_ok());
    }

    #[test]
    fn check_fresh_rejects_a_stale_chain_as_replay() {
        let now_ms = 1_700_000_000_000;
        // Parent minted 20 minutes ago, window 600s (+60s leeway) → stale.
        let chain = chain_with_parent_minted_at(now_ms - 1_200_000);
        match chain.check_fresh(now_ms, 600, 60) {
            Err(DelegationError::Stale {
                age_secs,
                max_age_secs,
            }) => {
                assert_eq!(max_age_secs, 600);
                assert!(age_secs >= 1_140, "age should be ~1200s, got {age_secs}");
            }
            other => panic!("expected Stale, got {other:?}"),
        }
    }

    #[test]
    fn check_fresh_tolerates_forward_clock_skew_within_leeway() {
        let now_ms = 1_700_000_000_000;
        // Parent minted 30s in the "future" (other host's clock ahead).
        let chain = chain_with_parent_minted_at(now_ms + 30_000);
        assert!(
            chain.check_fresh(now_ms, 600, 60).is_ok(),
            "a small forward skew must not be rejected"
        );
    }

    #[test]
    fn the_window_is_bounded_and_its_overlap_is_registered() {
        let env = |v: &str| {
            crate::env_registry::Env::from_pairs(
                &crate::env_vars::REGISTRY,
                [("BRUTOR_A2A_DELEGATION_MAX_AGE_SECS", v)],
            )
            .unwrap()
        };
        assert_eq!(max_age_from(&env("86400")), Ok(86400));
        assert!(max_age_from(&env("86401")).is_err());
        assert!(max_age_from(&env("0")).is_err());
        let registered = brutor_keyring::Purpose::CallChain.min_decrypt_only_secs();
        for window in [
            1,
            DEFAULT_DELEGATION_MAX_AGE_SECS,
            3600,
            MAX_DELEGATION_MAX_AGE_SECS,
        ] {
            let overlap = call_chain_overlap_secs(window);
            assert_eq!(
                overlap,
                window as i64 + DELEGATION_FRESHNESS_LEEWAY_SECS as i64
            );
            assert!(
                overlap <= registered,
                "window {window}: {overlap} > {registered}"
            );
            // A header accepted at the edge of the window is within the overlap.
            assert!(window + DELEGATION_FRESHNESS_LEEWAY_SECS <= overlap as u64);
        }
        assert_eq!(
            registered,
            call_chain_overlap_secs(MAX_DELEGATION_MAX_AGE_SECS)
        );
        assert!(registered <= brutor_keyring::rotation::retirement_wait_secs());
    }

    #[test]
    fn check_fresh_boundary_at_window_plus_leeway() {
        let now_ms = 1_700_000_000_000;
        // Exactly at window+leeway (660s) → allowed; one second past → stale.
        let at_edge = chain_with_parent_minted_at(now_ms - 660_000);
        assert!(at_edge.check_fresh(now_ms, 600, 60).is_ok());
        let past_edge = chain_with_parent_minted_at(now_ms - 661_000);
        assert!(matches!(
            past_edge.check_fresh(now_ms, 600, 60),
            Err(DelegationError::Stale { .. })
        ));
    }

    /// Is a fixed 600 s window safe for long-running parent tasks? No. The parent ULID is minted
    /// when the gateway forwards the call to the agent, so an agent that
    /// works on that task for longer than window + leeway and only then
    /// delegates further presents a chain the gateway refuses as a replay.
    /// The window therefore stays a setting (documented as advanced): an
    /// operator whose agents run long tasks raises it, and the refusal is
    /// lifted by exactly that.
    #[test]
    fn a_long_running_parent_task_that_delegates_late_is_refused_unless_the_window_is_raised() {
        let now_ms = 1_700_000_000_000;
        // Forwarded to the agent 15 minutes ago; it delegates only now.
        let forwarded_15_min_ago = chain_with_parent_minted_at(now_ms - 15 * 60 * 1000);
        assert!(matches!(
            forwarded_15_min_ago.check_fresh(
                now_ms,
                DEFAULT_DELEGATION_MAX_AGE_SECS,
                DELEGATION_FRESHNESS_LEEWAY_SECS
            ),
            Err(DelegationError::Stale { .. })
        ));
        let env = crate::env_registry::Env::from_pairs(
            &crate::env_vars::REGISTRY,
            [("BRUTOR_A2A_DELEGATION_MAX_AGE_SECS", "3600")],
        )
        .unwrap();
        let raised = max_age_from(&env).unwrap();
        assert_eq!(raised, 3600);
        assert!(
            forwarded_15_min_ago
                .check_fresh(now_ms, raised, DELEGATION_FRESHNESS_LEEWAY_SECS)
                .is_ok()
        );
        // And the default still bounds a replay to the window.
        let default = crate::env_registry::Env::from_pairs(
            &crate::env_vars::REGISTRY,
            [] as [(&str, &str); 0],
        )
        .unwrap();
        assert_eq!(max_age_from(&default), Ok(DEFAULT_DELEGATION_MAX_AGE_SECS));
    }

    // --- Principal carry -------------------------------------------------

    #[test]
    fn principal_round_trips_and_emits_extra_headers() {
        let key = tenant_key("t1");
        let chain = DelegationChain::root(Ulid::new())
            .with_principal(Some("agent-x".to_string()), Some("user:42".to_string()));
        let headers = chain.to_header_pairs(&key, &issue());
        // 4 base headers + actor + subject.
        assert_eq!(headers.len(), 6, "principal chain emits 6 headers");
        assert!(
            headers
                .iter()
                .any(|(k, v)| *k == HEADER_ACTOR && v == "agent-x")
        );
        assert!(
            headers
                .iter()
                .any(|(k, v)| *k == HEADER_SUBJECT && v == "user:42")
        );

        let pairs: Vec<_> = headers.iter().map(|(k, v)| (*k, v.clone())).collect();
        let verified = DelegationChain::parse_and_verify(make_getter(&pairs), &key, Some(P), NOW)
            .expect("principal chain must verify");
        assert_eq!(verified.actor_agent_id.as_deref(), Some("agent-x"));
        assert_eq!(verified.subject.as_deref(), Some("user:42"));
    }

    #[test]
    fn a_principal_less_chain_emits_the_four_headers() {
        let key = tenant_key("t1");
        let chain = DelegationChain::root(Ulid::new());
        let headers = chain.to_header_pairs(&key, &issue());
        assert_eq!(headers.len(), 4);
        assert!(!headers.iter().any(|(k, _)| *k == HEADER_ACTOR));
        assert!(!headers.iter().any(|(k, _)| *k == HEADER_SUBJECT));
    }

    #[test]
    fn verify_fails_when_actor_tampered() {
        let key = tenant_key("t1");
        let chain = DelegationChain::root(Ulid::new())
            .with_principal(Some("agent-x".to_string()), Some("user:42".to_string()));
        let headers = chain.to_header_pairs(&key, &issue());
        let mut pairs: Vec<_> = headers.iter().map(|(k, v)| (*k, v.clone())).collect();
        // Forge the actor while keeping the signature — must not verify.
        for p in pairs.iter_mut() {
            if p.0 == HEADER_ACTOR {
                p.1 = "agent-evil".to_string();
            }
        }
        let err = DelegationChain::parse_and_verify(make_getter(&pairs), &key, Some(P), NOW)
            .expect_err("forged actor must not verify");
        assert_eq!(err, DelegationError::SignatureMismatch);
    }

    #[test]
    fn verify_fails_when_subject_tampered() {
        let key = tenant_key("t1");
        let chain = DelegationChain::root(Ulid::new())
            .with_principal(Some("agent-x".to_string()), Some("user:42".to_string()));
        let headers = chain.to_header_pairs(&key, &issue());
        let mut pairs: Vec<_> = headers.iter().map(|(k, v)| (*k, v.clone())).collect();
        for p in pairs.iter_mut() {
            if p.0 == HEADER_SUBJECT {
                p.1 = "user:9999".to_string();
            }
        }
        let err = DelegationChain::parse_and_verify(make_getter(&pairs), &key, Some(P), NOW)
            .expect_err("forged subject must not verify");
        assert_eq!(err, DelegationError::SignatureMismatch);
    }

    #[test]
    fn fork_child_preserves_principal() {
        let key = tenant_key("t1");
        let root = DelegationChain::root(Ulid::new())
            .with_principal(Some("agent-x".to_string()), Some("user:42".to_string()));
        let child = root.fork_child(Ulid::new()).expect("fork within cap");
        assert_eq!(child.actor_agent_id.as_deref(), Some("agent-x"));
        assert_eq!(child.subject.as_deref(), Some("user:42"));
        assert_eq!(child.depth, 1);
        // The child chain must itself sign + verify with the carried principal.
        let headers = child.to_header_pairs(&key, &issue());
        let pairs: Vec<_> = headers.iter().map(|(k, v)| (*k, v.clone())).collect();
        let verified = DelegationChain::parse_and_verify(make_getter(&pairs), &key, Some(P), NOW)
            .expect("forked principal chain verifies");
        assert_eq!(verified.actor_agent_id.as_deref(), Some("agent-x"));
        assert_eq!(verified.depth, 1);
    }

    #[test]
    fn principal_added_to_a_principal_less_signature_is_rejected() {
        // Attacker takes a valid principal-less chain and bolts on actor/
        // subject headers without re-signing: the signed bytes differ.
        let key = tenant_key("t1");
        let chain = DelegationChain::root(Ulid::new());
        let mut pairs: Vec<_> = chain
            .to_header_pairs(&key, &issue())
            .iter()
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        pairs.push((HEADER_ACTOR, "agent-injected".to_string()));
        let err = DelegationChain::parse_and_verify(make_getter(&pairs), &key, Some(P), NOW)
            .expect_err("principal bolted onto a principal-less sig must not verify");
        assert_eq!(err, DelegationError::SignatureMismatch);
    }

    // --- v4: bound to its presenter, with a signed expiry ------------------
    //
    // The threat: the gateway sends signed chains to every upstream (MCP
    // servers, LLM providers, A2A peers). An upstream that replays one — as
    // itself, as anyone, later — must never be read as continuing the run.

    fn pairs_of(chain: &DelegationChain, issue: &Issue<'_>) -> Vec<(&'static str, String)> {
        chain.to_header_pairs(&tenant_key("t1"), issue)
    }

    fn presented(
        pairs: &[(&'static str, String)],
        presenter: Option<&str>,
        now: i64,
    ) -> Result<DelegationChain, DelegationError> {
        DelegationChain::parse_and_verify(make_getter(pairs), &tenant_key("t1"), presenter, now)
    }

    /// Pinned vector, computed independently (Python, `hmac` + `hashlib`)
    /// from the canonical bytes the contract states. A change of the signed
    /// bytes fails here before it reaches any peer.
    #[test]
    fn the_v4_signature_matches_its_vector() {
        let id = Ulid::from_string("01HQJ8MYV6RYMHVY9V2YBKFQP4").unwrap();
        let chain = DelegationChain::root(id)
            .with_principal(Some("agent-x".into()), Some("user:42".into()));
        let issue = Issue {
            presenter: Some("agent:caller"),
            expires_at: 1_800_000_600,
        };
        assert_eq!(
            chain.sign(&tenant_key("t1"), &issue),
            "v4.kr-test.1800000600.hDv8R5kx2Ax2Zl1pdSvciB1RXSXq93RRyFD6IlrM3ok"
        );
    }

    #[test]
    fn a_chain_verifies_for_the_principal_it_was_issued_for() {
        let chain = DelegationChain::root(Ulid::new());
        let pairs = pairs_of(&chain, &issue());
        let sig = &pairs.iter().find(|(k, _)| *k == HEADER_SIG).unwrap().1;
        assert!(
            sig.starts_with(&format!("v4.kr-test.{}.", NOW + chain_ttl_secs())),
            "{sig}"
        );
        assert!(presented(&pairs, Some(P), NOW).is_ok());
    }

    #[test]
    fn a_chain_replayed_by_another_principal_does_not_verify() {
        let pairs = pairs_of(&DelegationChain::root(Ulid::new()), &issue());
        assert_eq!(
            presented(&pairs, Some("agent:upstream"), NOW).unwrap_err(),
            DelegationError::SignatureMismatch
        );
        assert_eq!(
            presented(&pairs, Some("api_key:other"), NOW).unwrap_err(),
            DelegationError::SignatureMismatch
        );
    }

    #[test]
    fn a_caller_with_no_principal_holds_no_chain() {
        let pairs = pairs_of(&DelegationChain::root(Ulid::new()), &issue());
        assert_eq!(
            presented(&pairs, None, NOW).unwrap_err(),
            DelegationError::Unbound
        );
        assert_eq!(
            presented(&pairs, Some(""), NOW).unwrap_err(),
            DelegationError::Unbound
        );
    }

    #[test]
    fn an_unbound_chain_verifies_for_nobody() {
        // What an MCP server or an LLM provider receives.
        let unbound = Issue::at(None, NOW);
        let pairs = pairs_of(&DelegationChain::root(Ulid::new()), &unbound);
        for who in [P, "agent:upstream", "api_key:k", "session:portal:7"] {
            assert_eq!(
                presented(&pairs, Some(who), NOW).unwrap_err(),
                DelegationError::SignatureMismatch,
                "{who}"
            );
        }
        assert_eq!(
            presented(&pairs, None, NOW).unwrap_err(),
            DelegationError::Unbound
        );
        // An empty presenter at issue is no presenter.
        assert_eq!(Issue::at(Some(""), NOW).presenter, None);
    }

    #[test]
    fn a_chain_expires_at_its_signed_expiry_plus_the_skew() {
        let pairs = pairs_of(&DelegationChain::root(Ulid::new()), &issue());
        let exp = NOW + chain_ttl_secs();
        let leeway = DELEGATION_FRESHNESS_LEEWAY_SECS as i64;
        assert!(presented(&pairs, Some(P), exp).is_ok());
        assert!(presented(&pairs, Some(P), exp + leeway).is_ok());
        assert_eq!(
            presented(&pairs, Some(P), exp + leeway + 1).unwrap_err(),
            DelegationError::Expired {
                expires_at: exp,
                now: exp + leeway + 1
            }
        );
        // A verifier whose clock is behind the issuer's accepts it.
        assert!(presented(&pairs, Some(P), NOW - leeway).is_ok());
    }

    #[test]
    fn an_expiry_further_ahead_than_any_gateway_issues_is_refused() {
        let leeway = DELEGATION_FRESHNESS_LEEWAY_SECS as i64;
        let longest = MAX_DELEGATION_MAX_AGE_SECS as i64 + leeway;
        let chain = DelegationChain::root(Ulid::new());
        let at_edge = Issue {
            presenter: Some(P),
            expires_at: NOW + longest,
        };
        assert!(presented(&pairs_of(&chain, &at_edge), Some(P), NOW).is_ok());
        let beyond = Issue {
            presenter: Some(P),
            expires_at: NOW + longest + 1,
        };
        assert!(matches!(
            presented(&pairs_of(&chain, &beyond), Some(P), NOW),
            Err(DelegationError::Expired { .. })
        ));
    }

    #[test]
    fn a_forged_expiry_is_a_mismatch() {
        let mut pairs = pairs_of(&DelegationChain::root(Ulid::new()), &issue());
        for p in pairs.iter_mut() {
            if p.0 == HEADER_SIG {
                let exp = NOW + chain_ttl_secs();
                p.1 = p.1.replacen(&exp.to_string(), &(exp + 3600).to_string(), 1);
            }
        }
        assert_eq!(
            presented(&pairs, Some(P), NOW).unwrap_err(),
            DelegationError::SignatureMismatch
        );
    }

    /// The v2 canonical bytes (`"v2"\0root\0parent\0depth\0actor\0subject`)
    /// and the v1 ones (`root\0parent\0depth`), as the previous gateway
    /// signed them.
    fn earlier_format_tag(chain: &DelegationChain, v2: bool) -> String {
        let mut bytes = Vec::new();
        if v2 {
            bytes.extend_from_slice(b"v2\0");
        }
        bytes.extend_from_slice(
            format!(
                "{}\0{}\0{}",
                chain.root_task_id, chain.parent_task_id, chain.depth
            )
            .as_bytes(),
        );
        if v2 {
            bytes.extend_from_slice(
                format!(
                    "\0{}\0{}",
                    chain.actor_agent_id.as_deref().unwrap_or(""),
                    chain.subject.as_deref().unwrap_or("")
                )
                .as_bytes(),
            );
        }
        let mut mac = HmacSha256::new_from_slice(tenant_key("t1").key.expose()).unwrap();
        mac.update(&bytes);
        URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
    }

    #[test]
    fn an_earlier_format_is_never_verified() {
        let chain = DelegationChain::root(Ulid::new())
            .with_principal(Some("agent-x".into()), Some("user:42".into()));
        let v3 = pairs_of(&chain, &issue());
        let tag = |v: &str| v.rsplit('.').next().unwrap().to_owned();
        let v3_sig = v3.iter().find(|(k, _)| *k == HEADER_SIG).unwrap().1.clone();
        let exp = NOW + chain_ttl_secs();
        for sig in [
            earlier_format_tag(&chain, true),
            earlier_format_tag(&DelegationChain::root(chain.root_task_id), false),
            format!("v2.{exp}.{}", tag(&v3_sig)),
            // v3: the same tag with no key id, and with one.
            format!("v3.{exp}.{}", tag(&v3_sig)),
            format!("v3.kr-test.{exp}.{}", tag(&v3_sig)),
            format!("v5.kr-test.{exp}.{}", tag(&v3_sig)),
            format!("V4.kr-test.{exp}.{}", tag(&v3_sig)),
            format!("v4.{exp}.{}", tag(&v3_sig)),
            format!("v4.kr-test.{}", tag(&v3_sig)),
            format!("{v3_sig}.extra"),
            String::new(),
        ] {
            let mut pairs = v3.clone();
            for p in pairs.iter_mut() {
                if p.0 == HEADER_SIG {
                    p.1 = sig.clone();
                }
            }
            assert_eq!(
                presented(&pairs, Some(P), NOW).unwrap_err(),
                DelegationError::UnsupportedFormat,
                "{sig}"
            );
        }
    }

    #[test]
    fn read_chain_trusts_only_a_bound_live_chain() {
        let step = Ulid::new();
        let key = tenant_key("t1");
        let chain = DelegationChain::root(Ulid::new());
        let bound = pairs_of(&chain, &issue());
        let get = make_getter(&bound);
        let (c, t) = read_chain(&get, &key, Some(P), NOW, step);
        assert_eq!(t, TraceContinuity::Verified);
        assert_eq!(c.root_task_id, chain.root_task_id);
        let late = NOW + chain_ttl_secs() + DELEGATION_FRESHNESS_LEEWAY_SECS as i64 + 1;
        for (presenter, now) in [(Some("agent:upstream"), NOW), (None, NOW), (Some(P), late)] {
            let (c, t) = read_chain(&get, &key, presenter, now, step);
            assert_eq!(t, TraceContinuity::SigFailed, "{presenter:?} at {now}");
            assert_eq!(c.root_task_id, step, "a new root");
            assert_eq!(c.depth, 0);
        }
        let unbound = pairs_of(&chain, &Issue::at(None, NOW));
        let get = make_getter(&unbound);
        assert_eq!(
            read_chain(&get, &key, Some(P), NOW, step).1,
            TraceContinuity::SigFailed
        );
    }

    #[test]
    fn the_ttl_is_the_delegation_window() {
        assert_eq!(chain_ttl_secs(), delegation_max_age_secs() as i64);
        assert!(chain_ttl_secs() > 0);
        assert!(chain_ttl_secs() <= MAX_DELEGATION_MAX_AGE_SECS as i64);
        assert_eq!(Issue::at(Some(P), NOW).expires_at, NOW + chain_ttl_secs());
    }

    /// Every signed value of a chain is read in the one spelling it was
    /// signed in (`to_string`): an integer with a sign, a leading zero or a
    /// negative zero, or a ULID in lower case, parses to the signed value,
    /// and would let the headers carry several spellings of one chain. Each
    /// is malformed; the canonical spelling verifies.
    #[test]
    fn a_chain_is_read_in_its_canonical_spelling_only() {
        let key = tenant_key("t1");
        let chain = DelegationChain::root(Ulid::new())
            .fork_child(Ulid::new())
            .unwrap();
        // Issued so that its expiry is 0, the value with a negative zero.
        for now in [NOW, -chain_ttl_secs()] {
            let issue = Issue::at(Some(P), now);
            let pairs = pairs_of(&chain, &issue);
            let verify = |pairs: &[(&'static str, String)]| {
                DelegationChain::parse_and_verify(make_getter(pairs), &key, Some(P), now)
            };
            let read = verify(&pairs).expect("the canonical spelling verifies");
            assert_eq!(
                (read.root_task_id, read.parent_task_id, read.depth),
                (chain.root_task_id, chain.parent_task_id, chain.depth)
            );
            let respelled = |name: &'static str, value: String| {
                let mut pairs = pairs.clone();
                for pair in pairs.iter_mut().filter(|(n, _)| *n == name) {
                    pair.1 = value.clone();
                }
                pairs
            };
            let sig = pairs
                .iter()
                .find(|(n, _)| *n == HEADER_SIG)
                .unwrap()
                .1
                .clone();
            let mut parts = sig.splitn(4, '.');
            let (format, kid, expires_at, tag) = (
                parts.next().unwrap(),
                parts.next().unwrap(),
                parts.next().unwrap(),
                parts.next().unwrap(),
            );
            assert_eq!(expires_at, issue.expires_at.to_string());
            let mut spellings = vec![
                format!("+{expires_at}"),
                format!("0{expires_at}"),
                format!("00{expires_at}"),
                format!("+0{expires_at}"),
            ];
            if issue.expires_at == 0 {
                spellings.extend(["-0".to_owned(), "-00".to_owned()]);
            }
            for spelling in spellings {
                let pairs = respelled(HEADER_SIG, format!("{format}.{kid}.{spelling}.{tag}"));
                assert_eq!(
                    verify(&pairs).unwrap_err(),
                    DelegationError::MalformedHeader("sig"),
                    "expires_at {spelling:?}"
                );
            }
            for spelling in ["+1", "01", "001", "+01"] {
                assert_eq!(
                    verify(&respelled(HEADER_DEPTH, spelling.to_owned())).unwrap_err(),
                    DelegationError::MalformedHeader("depth"),
                    "depth {spelling:?}"
                );
            }
            for (name, id, what) in [
                (HEADER_ROOT, chain.root_task_id, "root"),
                (HEADER_PARENT, chain.parent_task_id, "parent"),
            ] {
                assert_eq!(
                    verify(&respelled(name, id.to_string().to_lowercase())).unwrap_err(),
                    DelegationError::MalformedHeader(what),
                    "a lower-case {what}"
                );
            }
        }
    }

    // --- v4: the key version a chain names --------------------------------

    fn key_of(kid: &str, byte: u8) -> brutor_keyring::DerivedKey {
        brutor_keyring::DerivedKey {
            kid: kid.into(),
            key: brutor_keyring::SecretKey::from_bytes([byte; 32]),
        }
    }

    #[test]
    fn a_chain_names_its_key_version_and_the_verifier_picks_that_key() {
        let (old, new) = (key_of("kr-old", 1), key_of("kr-new", 2));
        let chain = DelegationChain::root(Ulid::new());
        let pairs = chain.to_header_pairs(&old, &issue());
        let sig = &pairs.iter().find(|(k, _)| *k == HEADER_SIG).unwrap().1;
        assert!(sig.starts_with("v4.kr-old."), "{sig}");
        let keys = [new.clone(), old.clone()];
        assert!(
            DelegationChain::parse_and_verify(make_getter(&pairs), &keys[..], Some(P), NOW).is_ok()
        );
        // Without the version it names, no other key is tried.
        assert_eq!(
            DelegationChain::parse_and_verify(make_getter(&pairs), &new, Some(P), NOW).unwrap_err(),
            DelegationError::UnknownKey
        );
        let none: [brutor_keyring::DerivedKey; 0] = [];
        assert_eq!(
            DelegationChain::parse_and_verify(make_getter(&pairs), &none[..], Some(P), NOW)
                .unwrap_err(),
            DelegationError::UnknownKey
        );
    }

    #[test]
    fn the_key_id_is_signed() {
        // The same key bytes under another key id: the signed bytes name the
        // version, so a chain cannot be moved to another one.
        let a = key_of("kr-a", 7);
        let b = key_of("kr-b", 7);
        let chain = DelegationChain::root(Ulid::new());
        let mut pairs = chain.to_header_pairs(&a, &issue());
        for p in pairs.iter_mut() {
            if p.0 == HEADER_SIG {
                p.1 = p.1.replacen("v4.kr-a.", "v4.kr-b.", 1);
            }
        }
        assert_eq!(
            DelegationChain::parse_and_verify(make_getter(&pairs), &b, Some(P), NOW).unwrap_err(),
            DelegationError::SignatureMismatch
        );
    }

    #[test]
    fn a_key_id_a_chain_cannot_carry_is_malformed() {
        let key = tenant_key("t1");
        let chain = DelegationChain::root(Ulid::new());
        let good = chain.to_header_pairs(&key, &issue());
        let sig = good
            .iter()
            .find(|(k, _)| *k == HEADER_SIG)
            .unwrap()
            .1
            .clone();
        let rest = sig
            .strip_prefix(&format!("v4.{}.", key.kid))
            .unwrap()
            .to_owned();
        for kid in [
            "",
            "KR-UPPER",
            "kr_under",
            "kr-0123456789abcdef0",
            "kr \u{e9}",
        ] {
            let mut pairs = good.clone();
            for p in pairs.iter_mut() {
                if p.0 == HEADER_SIG {
                    p.1 = format!("v4.{kid}.{rest}");
                }
            }
            assert_eq!(
                DelegationChain::parse_and_verify(make_getter(&pairs), &key, Some(P), NOW)
                    .unwrap_err(),
                DelegationError::MalformedHeader("sig"),
                "{kid:?}"
            );
        }
    }
}
