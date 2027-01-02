// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # Trust bundles: the authorities each `spiffe` identity provider trusts
//!
//! A `spiffe` identity provider has 0 to 8 trust bundle **sources**
//! (`idp_trust_bundle_sources`): `https_web` and `https_spiffe` endpoints,
//! fetched and refreshed ([`super::bundle_fetch`]), and static `pem`
//! documents. Each source is loaded, refreshed, graced and reported on its
//! own:
//!
//! * an endpoint is refreshed every `spiffe_refresh_hint`; after a failure
//!   it is retried after `min(30 s × 2^n, hint)`; its last good bundle is
//!   kept until `stale_after = min(first_failure_at + grace,
//!   last_success + hint + grace)` (exclusive), where `first_failure_at` is
//!   the first failed attempt since the last success: an outage gets the
//!   provider's whole grace, counted from the first failure, and a
//!   refresher that stopped attempting cannot keep a bundle alive;
//! * a PEM source is read at each load and never refreshed or graced.
//!
//! A source **serves** while `ok` or `grace`. The provider's **merged**
//! authorities are those published by at least `trust_bundle_quorum`
//! serving sources (by DER SHA-256 for an X.509 authority, by `kid` and RFC
//! 7638 thumbprint for a JWT authority; a `kid` that serving sources publish
//! with different keys verifies nothing). The provider's state, first that
//! holds: `distrusted` → `awaiting_fetch` (re-trusted, fewer than quorum
//! sources loaded since) → `stale` (fewer than quorum serving, some held a
//! bundle) / `error` (none ever loaded, a load failed) / `not_loaded` →
//! `degraded` (quorum met, some source not serving) → `grace` (quorum met
//! only with sources in grace) → `ok`. Only `ok`, `degraded` and `grace`
//! authenticate.
//!
//! **Distrust** (an administrator's decision, read from `idp_servers`)
//! discards every bundle of the provider, its revocation caches, stops its
//! fetches and refuses its credentials (401). A **re-trust** needs bundles
//! loaded at or after `trust_bundle_retrusted_at` by quorum sources; until
//! then the provider is `awaiting_fetch` and still refuses. A fetch that
//! completes after a distrust is discarded.
//!
//! Every certificate path asks [`TrustBundles::authenticates`] (or the
//! union builder, both here) first, so no path reads a bundle without the
//! distrust and staleness check; JWT-SVIDs of a provider with sources are
//! verified only against [`TrustBundles::jwt_authorities`].
//!
//! The configuration is read at start, on the identity provider's change
//! notification and every 30 s (a replica that missed a notification
//! applies a distrust within 30 s); see [`IDPS_SQL`], [`SOURCES_SQL`] and
//! the deny list's statement. [`spawn`] runs the loads, the fetches and the
//! signals of one gateway.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use arc_swap::ArcSwap;
use brutor_time::{SignedDuration, UtcDateTime};
use rustls::pki_types::CertificateDer;
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use super::authority::{Authority, TenantAnchors, UnionAnchors};
use super::bundle_fetch::{self, BundleDocument, EndpointAuth, FetchError, JwtAuthority};
use super::{CertRefusal, CertificateTrust, StatusCheck, TrustDomainProvider, VerifyingBundle};

use crate::services::tenant_gate::{TenantGate, Work, held_by_gate_sql};
use crate::services::tenant_limits::{self, TenantLimits};

/// How often the configuration is read even without a notification.
pub const SAFETY_POLL: Duration = Duration::from_secs(30);
/// How often the states are judged against the clock (staleness, due
/// fetches, the union).
pub const TICK: Duration = Duration::from_secs(1);
/// The first retry after a failed refresh; each further one doubles, up to
/// the refresh hint.
pub const RETRY_BASE_S: i64 = 30;
/// The most sources a provider has.
pub const MAX_SOURCES: usize = 8;
/// Fetches in flight at once on a replica.
const MAX_FETCHES_IN_FLIGHT: usize = 16;

// ── states ─────────────────────────────────────────────────────────────────

/// The state of one provider's trust bundles (see the module
/// documentation for the precedence). States that authenticate: `Ok`,
/// `Degraded` and `Grace`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BundleState {
    NotLoaded,
    Ok,
    Degraded,
    Grace,
    Stale,
    Error,
    Distrusted,
    AwaitingFetch,
}

impl BundleState {
    /// Every state, in the order the readiness detail lists them.
    pub const ALL: [BundleState; 8] = [
        Self::Ok,
        Self::Degraded,
        Self::Grace,
        Self::Stale,
        Self::Error,
        Self::Distrusted,
        Self::AwaitingFetch,
        Self::NotLoaded,
    ];

    /// The name in the status and the metrics.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotLoaded => "not_loaded",
            Self::Ok => "ok",
            Self::Degraded => "degraded",
            Self::Grace => "grace",
            Self::Stale => "stale",
            Self::Error => "error",
            Self::Distrusted => "distrusted",
            Self::AwaitingFetch => "awaiting_fetch",
        }
    }

    /// Whether credentials of the provider are accepted in this state.
    pub fn authenticates(self) -> bool {
        matches!(self, Self::Ok | Self::Degraded | Self::Grace)
    }

    fn refusal(self) -> Option<BundleRefusal> {
        match self {
            Self::Ok | Self::Degraded | Self::Grace => None,
            Self::Distrusted | Self::AwaitingFetch => Some(BundleRefusal::Distrusted),
            Self::NotLoaded | Self::Stale | Self::Error => Some(BundleRefusal::Unavailable),
        }
    }
}

/// The state of one source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SourceState {
    NotLoaded,
    Ok,
    Grace,
    Stale,
    Error,
    AwaitingFetch,
}

impl SourceState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotLoaded => "not_loaded",
            Self::Ok => "ok",
            Self::Grace => "grace",
            Self::Stale => "stale",
            Self::Error => "error",
            Self::AwaitingFetch => "awaiting_fetch",
        }
    }

    /// Whether the source's authorities count towards the quorum.
    pub fn serves(self) -> bool {
        matches!(self, Self::Ok | Self::Grace)
    }
}

/// Why a provider's bundles authenticate nothing now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BundleRefusal {
    /// An administrator distrusted the trust domain, or it was re-trusted
    /// and quorum sources have not been loaded since (401: a security
    /// decision).
    Distrusted,
    /// Not loaded, or stale past its grace (503: fail closed).
    Unavailable,
}

/// The generation of the authorities a verification used. A connection
/// re-runs the chain verification when the generation it verified against
/// changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Generation(pub u64);

/// Counts of providers per state, for readiness and the metrics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BundleHealth {
    pub ok: usize,
    pub degraded: usize,
    pub grace: usize,
    pub stale: usize,
    pub error: usize,
    pub distrusted: usize,
    pub awaiting_fetch: usize,
    pub not_loaded: usize,
}

impl BundleHealth {
    fn count(&mut self, state: BundleState) {
        let slot = match state {
            BundleState::Ok => &mut self.ok,
            BundleState::Degraded => &mut self.degraded,
            BundleState::Grace => &mut self.grace,
            BundleState::Stale => &mut self.stale,
            BundleState::Error => &mut self.error,
            BundleState::Distrusted => &mut self.distrusted,
            BundleState::AwaitingFetch => &mut self.awaiting_fetch,
            BundleState::NotLoaded => &mut self.not_loaded,
        };
        *slot += 1;
    }

    /// Whether some trust domain is not fully served (readiness's flag; the
    /// replica stays ready).
    pub fn is_degraded(&self) -> bool {
        self.degraded + self.grace + self.stale + self.error > 0
    }

    /// The readiness detail `trust_bundles`.
    pub fn detail(&self) -> Value {
        json!({
            "ok": self.ok,
            "degraded": self.degraded,
            "grace": self.grace,
            "stale": self.stale,
            "error": self.error,
            "distrusted": self.distrusted,
            "awaiting_fetch": self.awaiting_fetch,
            "not_loaded": self.not_loaded,
            "degraded_detail": self.is_degraded(),
        })
    }
}

// ── configuration ──────────────────────────────────────────────────────────

/// How a provider judges the revocation status of its certificates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RevocationMode {
    /// A certificate that names a revocation source needs a fresh good
    /// status; one that names none is judged by its lifetime.
    #[default]
    IfPublished,
    /// Every certificate of the path must have a fresh good status.
    Require,
}

impl RevocationMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::IfPublished => "if_published",
            Self::Require => "require",
        }
    }

    /// The column's value; anything else is the strictest mode.
    pub fn parse(raw: &str) -> Self {
        match raw {
            "if_published" => Self::IfPublished,
            _ => Self::Require,
        }
    }
}

/// A source's kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SourceKind {
    HttpsWeb,
    HttpsSpiffe,
    Pem,
}

impl SourceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HttpsWeb => "https_web",
            Self::HttpsSpiffe => "https_spiffe",
            Self::Pem => "pem",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "https_web" => Some(Self::HttpsWeb),
            "https_spiffe" => Some(Self::HttpsSpiffe),
            "pem" => Some(Self::Pem),
            _ => None,
        }
    }

    /// Whether the source is fetched (and so refreshed and graced).
    pub fn is_endpoint(self) -> bool {
        !matches!(self, Self::Pem)
    }
}

/// One source as configured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceConfig {
    pub id: String,
    pub kind: SourceKind,
    pub label: String,
    pub url: Option<String>,
    pub endpoint_spiffe_id: Option<String>,
    pub bootstrap_pem: Option<String>,
    pub pem: Option<String>,
    /// A change of it is a new source: its state starts over.
    pub updated_at: UtcDateTime,
}

/// One `spiffe` identity provider with sources, as configured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdpConfig {
    pub id: String,
    pub tenant_id: String,
    pub trust_domain: String,
    pub issuer: String,
    pub audiences: Vec<String>,
    pub max_token_lifetime_s: Option<i64>,
    pub grace_s: i64,
    pub quorum: usize,
    pub revocation_mode: RevocationMode,
    pub distrusted_at: Option<UtcDateTime>,
    pub distrusted_by: Option<String>,
    pub distrust_reason: Option<String>,
    pub retrusted_at: Option<UtcDateTime>,
}

impl IdpConfig {
    /// A provider of `trust_domain` in `tenant_id` with the defaults (no
    /// audience, grace 14400 s, quorum 1, `if_published`).
    pub fn new(id: &str, tenant_id: &str, trust_domain: &str) -> Self {
        Self {
            id: id.to_string(),
            tenant_id: tenant_id.to_string(),
            trust_domain: trust_domain.to_string(),
            issuer: format!("spiffe://{trust_domain}"),
            audiences: Vec::new(),
            max_token_lifetime_s: None,
            grace_s: 14_400,
            quorum: 1,
            revocation_mode: RevocationMode::IfPublished,
            distrusted_at: None,
            distrusted_by: None,
            distrust_reason: None,
            retrusted_at: None,
        }
    }
}

/// What a source's endpoint was authenticated with when its bundle was
/// loaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifiedWith {
    /// `https_spiffe`, own trust domain: the bootstrap authorities.
    Bootstrap,
    /// `https_spiffe`, own trust domain: the source's latest bundle.
    Latest,
    /// Loaded from the database snapshot at start.
    Snapshot,
    /// `https_web`: the web PKI.
    Webpki,
    /// A PEM source.
    Pem,
    /// `https_spiffe`, another trust domain: that provider's authorities.
    OtherTrustDomain,
}

impl VerifiedWith {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bootstrap => "bootstrap",
            Self::Latest => "latest",
            Self::Snapshot => "snapshot",
            Self::Webpki => "webpki",
            Self::Pem => "pem",
            Self::OtherTrustDomain => "other_trust_domain",
        }
    }
}

// ── signals ────────────────────────────────────────────────────────────────

/// What a provider's bundles raise in the Assurance Inbox
/// ([`super::bundle_signals`] raises them; nothing else does).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalKind {
    /// The first failed refresh of an episode.
    RefreshFailed,
    /// The provider stopped serving: fewer than quorum sources serve.
    Stale,
    /// One source went stale while the provider still serves (a warning).
    SourceStale,
    /// A success ended the episode: the items raised in it are marked.
    Recovered,
}

/// One signal, with its evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signal {
    pub kind: SignalKind,
    pub idp_server_id: String,
    pub tenant_id: String,
    pub trust_domain: String,
    pub source_id: String,
    pub source_kind: SourceKind,
    pub last_error: Option<&'static str>,
    pub first_failure_at: Option<UtcDateTime>,
    pub stale_after: Option<UtcDateTime>,
    pub grace_s: i64,
    /// When it happened: the failure, the instant the bundle went stale,
    /// the success.
    pub at: UtcDateTime,
    /// For [`SignalKind::Recovered`]: which items the episode raised.
    pub recovers_refresh_failed: bool,
    pub recovers_stale: bool,
    pub recovers_source_stale: Vec<String>,
}

#[derive(Debug, Default, Clone)]
struct Episode {
    refresh_failed: bool,
    stale: bool,
    source_stale: HashSet<String>,
}

// ── one source, one provider: the lifecycle ────────────────────────────────

#[derive(Debug, Clone)]
struct Loaded {
    document: Arc<BundleDocument>,
    /// When it was loaded (for a snapshot, when it was fetched): judged
    /// against the re-trust.
    loaded_at: UtcDateTime,
    verified_with: VerifiedWith,
    /// Moves with every load (a new merge, a new generation).
    seq: u64,
}

/// One source's runtime state.
#[derive(Debug, Clone)]
pub struct SourceRuntime {
    config: SourceConfig,
    loaded: Option<Loaded>,
    last_success_at: Option<UtcDateTime>,
    last_attempt_at: Option<UtcDateTime>,
    first_failure_at: Option<UtcDateTime>,
    last_error: Option<FetchError>,
    failures: u32,
    next_attempt_at: Option<UtcDateTime>,
    snapshot_at: Option<UtcDateTime>,
    refresh_hint_s: i64,
    in_flight: bool,
}

impl SourceRuntime {
    fn new(config: SourceConfig) -> Self {
        Self {
            config,
            loaded: None,
            last_success_at: None,
            last_attempt_at: None,
            first_failure_at: None,
            last_error: None,
            failures: 0,
            next_attempt_at: None,
            snapshot_at: None,
            refresh_hint_s: bundle_fetch::DEFAULT_REFRESH_HINT_S,
            in_flight: false,
        }
    }

    pub fn config(&self) -> &SourceConfig {
        &self.config
    }

    fn discard(&mut self) {
        let config = self.config.clone();
        *self = Self::new(config);
    }

    /// `stale_after` of the bundle held: `min(first_failure_at + grace,
    /// last_success + hint + grace)`; `None` without a bundle or for a PEM
    /// source.
    fn stale_after(&self, grace_s: i64) -> Option<UtcDateTime> {
        if !self.config.kind.is_endpoint() {
            return None;
        }
        let last_success = self.last_success_at?;
        self.loaded.as_ref()?;
        let grace = SignedDuration::from_secs(grace_s);
        let bound = last_success + SignedDuration::from_secs(self.refresh_hint_s) + grace;
        Some(match self.first_failure_at {
            Some(first) => bound.min(first + grace),
            None => bound,
        })
    }

    fn state(
        &self,
        now: UtcDateTime,
        grace_s: i64,
        retrusted_at: Option<UtcDateTime>,
    ) -> SourceState {
        if let Some(retrusted) = retrusted_at
            && self.loaded.as_ref().is_none_or(|l| l.loaded_at < retrusted)
        {
            return SourceState::AwaitingFetch;
        }
        if self.loaded.is_none() {
            return if self.last_error.is_some() {
                SourceState::Error
            } else {
                SourceState::NotLoaded
            };
        }
        match self.stale_after(grace_s) {
            Some(stale_after) if now >= stale_after => SourceState::Stale,
            _ if self.config.kind.is_endpoint() && self.first_failure_at.is_some() => {
                SourceState::Grace
            }
            _ => SourceState::Ok,
        }
    }
}

/// One provider's sources and their states: the lifecycle every replica
/// runs, judged with an explicit clock (`now` and each event's `at`), so
/// it can be driven without a network.
#[derive(Debug, Clone)]
pub struct IdpBundles {
    config: IdpConfig,
    sources: Vec<SourceRuntime>,
    episode: Episode,
    /// Moves on every distrust and re-trust: a fetch started before is
    /// discarded when it completes.
    trust_epoch: u64,
    load_seq: u64,
    merged: Arc<Mutex<Option<(Vec<(usize, u64)>, Arc<Merged>)>>>,
}

/// A provider's merged authorities for one set of serving sources.
#[derive(Debug)]
pub struct Merged {
    pub generation: Generation,
    pub authorities: Arc<[Authority]>,
    /// How many serving sources publish each merged authority (by SHA-256).
    pub authority_sources: HashMap<[u8; 32], usize>,
    /// The JWT authorities, by `kid`.
    pub jwt: BTreeMap<String, (JwtAuthority, usize)>,
    /// `kid`s serving sources publish with different keys.
    pub jwt_kid_conflicts: Vec<String>,
}

/// Process-wide generation counter: every new merge gets a new one.
static GENERATIONS: AtomicU64 = AtomicU64::new(1);

fn next_generation() -> Generation {
    Generation(GENERATIONS.fetch_add(1, Ordering::Relaxed))
}

/// Who a fetch result belongs to: discarded when the source changed or the
/// provider was distrusted or re-trusted meanwhile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchTicket {
    pub idp_server_id: String,
    pub source_id: String,
    updated_at: UtcDateTime,
    trust_epoch: u64,
}

impl IdpBundles {
    /// A provider and its sources, nothing loaded.
    pub fn new(config: IdpConfig, sources: Vec<SourceConfig>) -> Self {
        Self {
            config,
            sources: sources.into_iter().map(SourceRuntime::new).collect(),
            episode: Episode::default(),
            trust_epoch: 0,
            load_seq: 0,
            merged: Arc::new(Mutex::new(None)),
        }
    }

    pub fn config(&self) -> &IdpConfig {
        &self.config
    }

    pub fn sources(&self) -> &[SourceRuntime] {
        &self.sources
    }

    fn source_mut(&mut self, source_id: &str) -> Option<&mut SourceRuntime> {
        self.sources.iter_mut().find(|s| s.config.id == source_id)
    }

    fn signal(&self, kind: SignalKind, source: &SourceRuntime, at: UtcDateTime) -> Signal {
        Signal {
            kind,
            idp_server_id: self.config.id.clone(),
            tenant_id: self.config.tenant_id.clone(),
            trust_domain: self.config.trust_domain.clone(),
            source_id: source.config.id.clone(),
            source_kind: source.config.kind,
            last_error: source.last_error.map(FetchError::code),
            first_failure_at: source.first_failure_at,
            stale_after: source.stale_after(self.config.grace_s),
            grace_s: self.config.grace_s,
            at,
            recovers_refresh_failed: false,
            recovers_stale: false,
            recovers_source_stale: Vec::new(),
        }
    }

    /// The configuration changed (a load): grace, quorum and mode apply at
    /// once (a shorter grace can make a source stale at once); a new
    /// distrust discards every bundle; a re-trust asks every source again.
    pub fn set_config(&mut self, config: IdpConfig, now: UtcDateTime) -> Vec<Signal> {
        let signals = self.advance(now);
        let newly_distrusted =
            config.distrusted_at.is_some() && config.distrusted_at != self.config.distrusted_at;
        let retrusted =
            config.retrusted_at.is_some() && config.retrusted_at != self.config.retrusted_at;
        self.config = config;
        if newly_distrusted {
            for source in &mut self.sources {
                source.discard();
            }
            self.episode = Episode::default();
            self.trust_epoch += 1;
        }
        if retrusted {
            self.trust_epoch += 1;
            for source in &mut self.sources {
                source.next_attempt_at = Some(now);
                source.in_flight = false;
            }
        }
        signals
    }

    /// The sources changed (a load): a source whose `updated_at` or kind
    /// changed starts over, a new one starts empty, a removed one goes.
    pub fn set_sources(&mut self, sources: Vec<SourceConfig>) {
        let mut previous: HashMap<String, SourceRuntime> = self
            .sources
            .drain(..)
            .map(|s| (s.config.id.clone(), s))
            .collect();
        self.sources = sources
            .into_iter()
            .map(|config| match previous.remove(&config.id) {
                Some(runtime) if runtime.config == config => runtime,
                _ => SourceRuntime::new(config),
            })
            .collect();
        let live: HashSet<&String> = self.sources.iter().map(|s| &s.config.id).collect();
        self.episode.source_stale.retain(|id| live.contains(id));
    }

    /// The ids of sources that are new (nothing loaded, never attempted):
    /// their snapshots are read.
    pub fn fresh_sources(&self) -> Vec<String> {
        self.sources
            .iter()
            .filter(|s| {
                s.config.kind.is_endpoint()
                    && s.loaded.is_none()
                    && s.last_attempt_at.is_none()
                    && s.snapshot_at.is_none()
            })
            .map(|s| s.config.id.clone())
            .collect()
    }

    /// A ticket for a fetch of `source_id` starting now.
    pub fn ticket(&self, source_id: &str) -> Option<FetchTicket> {
        let source = self.sources.iter().find(|s| s.config.id == source_id)?;
        Some(FetchTicket {
            idp_server_id: self.config.id.clone(),
            source_id: source_id.to_string(),
            updated_at: source.config.updated_at,
            trust_epoch: self.trust_epoch,
        })
    }

    fn ticket_holds(&self, ticket: &FetchTicket) -> bool {
        ticket.trust_epoch == self.trust_epoch
            && self.config.distrusted_at.is_none()
            && self.sources.iter().any(|s| {
                s.config.id == ticket.source_id && s.config.updated_at == ticket.updated_at
            })
    }

    /// A source loaded `document` at `at` (a fetch, a PEM read). Ignored
    /// while the provider is distrusted.
    pub fn loaded(
        &mut self,
        source_id: &str,
        document: BundleDocument,
        verified_with: VerifiedWith,
        at: UtcDateTime,
    ) -> Vec<Signal> {
        let mut signals = self.advance(at);
        if self.config.distrusted_at.is_some() {
            return signals;
        }
        self.load_seq += 1;
        let seq = self.load_seq;
        let Some(source) = self.source_mut(source_id) else {
            return signals;
        };
        source.refresh_hint_s = document.refresh_hint_s;
        source.loaded = Some(Loaded {
            document: Arc::new(document),
            loaded_at: at,
            verified_with,
            seq,
        });
        source.last_success_at = Some(at);
        source.last_attempt_at = Some(at);
        source.first_failure_at = None;
        source.last_error = None;
        source.failures = 0;
        source.in_flight = false;
        source.next_attempt_at = source
            .config
            .kind
            .is_endpoint()
            .then(|| at + SignedDuration::from_secs(source.refresh_hint_s));
        signals.extend(self.recovered(source_id, at));
        signals
    }

    /// A snapshot of a source, fetched at `fetched_at`: loaded as its last
    /// good bundle when it is not older than the re-trust and the provider
    /// is not distrusted; the source is fetched at once either way.
    pub fn snapshot(
        &mut self,
        source_id: &str,
        document: BundleDocument,
        fetched_at: UtcDateTime,
        now: UtcDateTime,
    ) -> bool {
        let retrusted_at = self.config.retrusted_at;
        if self.config.distrusted_at.is_some() || retrusted_at.is_some_and(|r| fetched_at < r) {
            if let Some(source) = self.source_mut(source_id) {
                source.next_attempt_at = Some(now);
            }
            return false;
        }
        self.load_seq += 1;
        let seq = self.load_seq;
        let Some(source) = self.source_mut(source_id) else {
            return false;
        };
        source.refresh_hint_s = document.refresh_hint_s;
        source.loaded = Some(Loaded {
            document: Arc::new(document),
            loaded_at: fetched_at,
            verified_with: VerifiedWith::Snapshot,
            seq,
        });
        source.last_success_at = Some(fetched_at);
        source.snapshot_at = Some(fetched_at);
        source.next_attempt_at = Some(now);
        true
    }

    /// A source's load failed at `at` (a fetch; a PEM that does not read).
    /// The last good bundle is kept; the first failure of an episode raises
    /// the refresh-failed item. Ignored while distrusted.
    pub fn failed(&mut self, source_id: &str, error: FetchError, at: UtcDateTime) -> Vec<Signal> {
        let mut signals = self.advance(at);
        if self.config.distrusted_at.is_some() {
            return signals;
        }
        let Some(source) = self.source_mut(source_id) else {
            return signals;
        };
        source.first_failure_at.get_or_insert(at);
        source.last_attempt_at = Some(at);
        source.last_error = Some(error);
        source.failures = source.failures.saturating_add(1);
        source.in_flight = false;
        let backoff = RETRY_BASE_S
            .saturating_mul(1_i64 << (source.failures.saturating_sub(1)).min(20))
            .min(source.refresh_hint_s);
        source.next_attempt_at = Some(at + SignedDuration::from_secs(backoff));
        let is_endpoint = source.config.kind.is_endpoint();
        if is_endpoint && !self.episode.refresh_failed {
            self.episode.refresh_failed = true;
            let source = self
                .sources
                .iter()
                .find(|s| s.config.id == source_id)
                .expect("found above");
            signals.push(self.signal(SignalKind::RefreshFailed, source, at));
        }
        signals
    }

    /// The signals a success at `at` ends.
    fn recovered(&mut self, source_id: &str, at: UtcDateTime) -> Vec<Signal> {
        let mut signals = Vec::new();
        let grace = self.config.grace_s;
        let source = self
            .sources
            .iter()
            .find(|s| s.config.id == source_id)
            .cloned();
        let Some(source) = source else { return signals };
        if self.episode.source_stale.remove(source_id) {
            let mut s = self.signal(SignalKind::Recovered, &source, at);
            s.recovers_source_stale = vec![source_id.to_string()];
            signals.push(s);
        }
        let any_failing = self.sources.iter().any(|s| {
            s.first_failure_at.is_some() || s.state(at, grace, None) == SourceState::Stale
        });
        if !any_failing && (self.episode.refresh_failed || self.episode.stale) {
            let mut s = self.signal(SignalKind::Recovered, &source, at);
            s.recovers_refresh_failed = self.episode.refresh_failed;
            s.recovers_stale = self.episode.stale;
            signals.push(s);
            self.episode.refresh_failed = false;
            self.episode.stale = false;
        }
        signals
    }

    /// The signals the clock raises by `now`: the provider going stale (at
    /// the instant it did), a source going stale while the provider still
    /// serves.
    pub fn advance(&mut self, now: UtcDateTime) -> Vec<Signal> {
        let mut signals = Vec::new();
        if self.config.distrusted_at.is_some() {
            return signals;
        }
        let state = self.state(now);
        let grace = self.config.grace_s;
        if state == BundleState::Stale && !self.episode.stale {
            self.episode.stale = true;
            // The instant fewer than quorum sources served: the quorum-th
            // latest stale_after of the sources that held a bundle.
            let mut ends: Vec<(UtcDateTime, usize)> = self
                .sources
                .iter()
                .enumerate()
                .filter_map(|(i, s)| s.stale_after(grace).map(|t| (t, i)))
                .collect();
            ends.sort_by_key(|end| std::cmp::Reverse(end.0));
            let (at, index) = ends
                .get(self.config.quorum.saturating_sub(1))
                .copied()
                .or_else(|| ends.first().copied())
                .unwrap_or((now, 0));
            let at = at.min(now);
            if let Some(source) = self.sources.get(index) {
                let mut s = self.signal(SignalKind::Stale, source, at);
                s.stale_after = Some(at);
                signals.push(s);
            }
        }
        if state.authenticates() {
            for source in &self.sources {
                if let Some(stale_after) = source.stale_after(grace)
                    && now >= stale_after
                    && !self.episode.source_stale.contains(&source.config.id)
                {
                    signals.push(self.signal(SignalKind::SourceStale, source, stale_after));
                }
            }
            for signal in &signals {
                if signal.kind == SignalKind::SourceStale {
                    self.episode.source_stale.insert(signal.source_id.clone());
                }
            }
        }
        signals
    }

    /// Each source's state at `now`.
    pub fn source_states(&self, now: UtcDateTime) -> Vec<SourceState> {
        self.sources
            .iter()
            .map(|s| s.state(now, self.config.grace_s, self.config.retrusted_at))
            .collect()
    }

    /// The provider's state at `now` (module documentation).
    pub fn state(&self, now: UtcDateTime) -> BundleState {
        if self.config.distrusted_at.is_some() {
            return BundleState::Distrusted;
        }
        let quorum = self.config.quorum.max(1);
        let states = self.source_states(now);
        if let Some(retrusted) = self.config.retrusted_at {
            let fresh = self
                .sources
                .iter()
                .filter(|s| s.loaded.as_ref().is_some_and(|l| l.loaded_at >= retrusted))
                .count();
            if fresh < quorum {
                return BundleState::AwaitingFetch;
            }
        }
        let serving = states.iter().filter(|s| s.serves()).count();
        if serving < quorum {
            if self.sources.iter().any(|s| s.loaded.is_some()) {
                return BundleState::Stale;
            }
            if states.contains(&SourceState::Error) {
                return BundleState::Error;
            }
            return BundleState::NotLoaded;
        }
        if self.sources.len() > 1 && serving < self.sources.len() {
            return BundleState::Degraded;
        }
        if states.iter().filter(|s| **s == SourceState::Ok).count() < quorum {
            return BundleState::Grace;
        }
        BundleState::Ok
    }

    /// The `stale_after` of a source's bundle, when it holds one.
    pub fn stale_after(&self, source_id: &str) -> Option<UtcDateTime> {
        self.sources
            .iter()
            .find(|s| s.config.id == source_id)?
            .stale_after(self.config.grace_s)
    }

    /// The first failed attempt of a source's current episode.
    pub fn first_failure_at(&self, source_id: &str) -> Option<UtcDateTime> {
        self.sources
            .iter()
            .find(|s| s.config.id == source_id)?
            .first_failure_at
    }

    /// The merged authorities of the sources serving at `now`.
    pub fn merged(&self, now: UtcDateTime) -> Arc<Merged> {
        let states = self.source_states(now);
        let key: Vec<(usize, u64)> = self
            .sources
            .iter()
            .enumerate()
            .filter(|(i, _)| states[*i].serves())
            .filter_map(|(i, s)| s.loaded.as_ref().map(|l| (i, l.seq)))
            .collect();
        let mut cached = self.merged.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((k, merged)) = cached.as_ref()
            && *k == key
        {
            return merged.clone();
        }
        let merged = Arc::new(self.merge(&key));
        *cached = Some((key, merged.clone()));
        merged
    }

    fn merge(&self, key: &[(usize, u64)]) -> Merged {
        let quorum = self.config.quorum.max(1);
        let mut x509: Vec<(Authority, usize)> = Vec::new();
        let mut jwt: BTreeMap<String, Vec<(JwtAuthority, usize)>> = BTreeMap::new();
        for (index, _) in key {
            let Some(loaded) = &self.sources[*index].loaded else {
                continue;
            };
            for authority in &loaded.document.authorities {
                match x509
                    .iter_mut()
                    .find(|(a, _)| a.sha256() == authority.sha256())
                {
                    Some((_, n)) => *n += 1,
                    None => x509.push((authority.clone(), 1)),
                }
            }
            for authority in &loaded.document.jwt_authorities {
                let keys = jwt.entry(authority.kid.clone()).or_default();
                match keys
                    .iter_mut()
                    .find(|(a, _)| a.thumbprint == authority.thumbprint)
                {
                    Some((_, n)) => *n += 1,
                    None => keys.push((authority.clone(), 1)),
                }
            }
        }
        let authority_sources: HashMap<[u8; 32], usize> =
            x509.iter().map(|(a, n)| (*a.sha256(), *n)).collect();
        let authorities: Vec<Authority> = x509
            .into_iter()
            .filter(|(_, n)| *n >= quorum)
            .map(|(a, _)| a)
            .collect();
        let mut conflicts = Vec::new();
        let mut merged_jwt = BTreeMap::new();
        for (kid, mut keys) in jwt {
            if keys.len() > 1 {
                conflicts.push(kid);
                continue;
            }
            if let Some((authority, n)) = keys.pop()
                && n >= quorum
            {
                merged_jwt.insert(kid, (authority, n));
            }
        }
        Merged {
            generation: next_generation(),
            authorities: authorities.into(),
            authority_sources,
            jwt: merged_jwt,
            jwt_kid_conflicts: conflicts,
        }
    }

    /// The endpoint sources whose next attempt is due at `now`.
    fn due(&self, now: UtcDateTime) -> Vec<String> {
        if self.config.distrusted_at.is_some() {
            return Vec::new();
        }
        self.sources
            .iter()
            .filter(|s| s.config.kind.is_endpoint() && !s.in_flight)
            .filter(|s| s.next_attempt_at.is_none_or(|t| t <= now))
            .map(|s| s.config.id.clone())
            .collect()
    }

    fn the_latest_time_a_state_can_change(&self, now: UtcDateTime) -> Option<UtcDateTime> {
        self.sources
            .iter()
            .filter_map(|s| s.stale_after(self.config.grace_s))
            .filter(|t| *t > now)
            .min()
    }
}

// ── the statements ─────────────────────────────────────────────────────────

/// The `spiffe` identity providers with sources, of every tenant (the
/// union needs them all).
pub const IDPS_SQL: &str = "\
SELECT i.id, i.tenant_id, i.spiffe_trust_domain, i.issuer, i.workload_audiences, i.max_token_lifetime_s, \
       i.trust_bundle_grace_s, i.trust_bundle_quorum, i.certificate_revocation_mode, \
       i.trust_bundle_distrusted_at, i.trust_bundle_distrusted_by, i.trust_bundle_distrust_reason, \
       i.trust_bundle_retrusted_at \
  FROM idp_servers i \
 WHERE i.enabled AND i.protocol = 'oidc' AND i.workload_kind = 'spiffe' \
   AND EXISTS (SELECT 1 FROM idp_trust_bundle_sources s WHERE s.idp_server_id = i.id)";

/// Their sources (a source of any other provider authenticates nothing).
pub const SOURCES_SQL: &str = "\
SELECT s.id, s.idp_server_id, s.kind, s.label, s.url, s.endpoint_spiffe_id, s.bootstrap_pem, s.pem, s.updated_at \
  FROM idp_trust_bundle_sources s JOIN idp_servers i ON i.id = s.idp_server_id \
 WHERE i.enabled AND i.protocol = 'oidc' AND i.workload_kind = 'spiffe' \
 ORDER BY s.idp_server_id, s.created_at, s.id";

type IdpRow = (
    String,
    String,
    Option<String>,
    String,
    Option<sqlx::types::Json<Value>>,
    Option<i32>,
    i32,
    i16,
    String,
    Option<UtcDateTime>,
    Option<String>,
    Option<String>,
    Option<UtcDateTime>,
);

type SourceRow = (
    String,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    UtcDateTime,
);

/// Read every provider with sources and their sources. None of a tenant for
/// which the gate says that nothing is finished either: its agents are
/// refused, so nothing is fetched for them.
pub async fn read_configuration(
    db: &PgPool,
    gate: &dyn TenantGate,
) -> Result<Vec<(IdpConfig, Vec<SourceConfig>)>, sqlx::Error> {
    let sql = format!(
        "{IDPS_SQL} AND NOT {}",
        held_by_gate_sql(gate, Work::Finish, "i.tenant_id")
    );
    // The text is built from constants only.
    let idps: Vec<IdpRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .fetch_all(db)
        .await?;
    let sources: Vec<SourceRow> = sqlx::query_as(SOURCES_SQL).fetch_all(db).await?;
    let mut by_idp: HashMap<String, Vec<SourceConfig>> = HashMap::new();
    for (id, idp_server_id, kind, label, url, endpoint_spiffe_id, bootstrap_pem, pem, updated_at) in
        sources
    {
        // A kind this build does not know is no source (it authenticates
        // nothing); the schema allows none.
        let Some(kind) = SourceKind::parse(&kind) else {
            continue;
        };
        by_idp.entry(idp_server_id).or_default().push(SourceConfig {
            id,
            kind,
            label,
            url,
            endpoint_spiffe_id,
            bootstrap_pem,
            pem,
            updated_at,
        });
    }
    let mut out = Vec::new();
    for row in idps {
        let (
            id,
            tenant_id,
            trust_domain,
            issuer,
            audiences,
            max,
            grace,
            quorum,
            mode,
            d_at,
            d_by,
            d_reason,
            r_at,
        ) = row;
        // A spiffe provider has its trust domain (CHECK); without one it is
        // no provider of any.
        let Some(trust_domain) = trust_domain else {
            continue;
        };
        let mut sources = by_idp.remove(&id).unwrap_or_default();
        sources.truncate(MAX_SOURCES);
        let audiences = audiences
            .and_then(|j| j.0.as_array().cloned())
            .unwrap_or_default()
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|a| !a.is_empty())
            .map(str::to_owned)
            .collect();
        out.push((
            IdpConfig {
                id,
                tenant_id,
                trust_domain,
                issuer,
                audiences,
                max_token_lifetime_s: max.map(i64::from),
                grace_s: i64::from(grace).clamp(0, 86_400),
                quorum: usize::try_from(quorum).unwrap_or(1).clamp(1, MAX_SOURCES),
                revocation_mode: RevocationMode::parse(&mode),
                distrusted_at: d_at,
                distrusted_by: d_by,
                distrust_reason: d_reason,
                retrusted_at: r_at,
            },
            sources,
        ));
    }
    Ok(out)
}

// ── every provider of the replica ──────────────────────────────────────────

#[derive(Debug, Default)]
struct Registry {
    idps: BTreeMap<String, IdpBundles>,
    /// (tenant, trust domain) → provider id.
    by_domain: HashMap<(String, String), String>,
    /// tenant → its provider ids, in order.
    by_tenant: HashMap<String, Vec<String>>,
    loaded: bool,
}

impl Registry {
    fn index(&mut self) {
        self.by_domain = self
            .idps
            .values()
            .map(|idp| {
                (
                    (
                        idp.config.tenant_id.clone(),
                        idp.config.trust_domain.clone(),
                    ),
                    idp.config.id.clone(),
                )
            })
            .collect();
        self.by_tenant.clear();
        for idp in self.idps.values() {
            let of = self.by_tenant.entry(idp.config.tenant_id.clone());
            of.or_default().push(idp.config.id.clone());
        }
    }
}

/// A provider whose JWT-SVIDs are verified against its bundles: its
/// configuration as loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwtProvider {
    pub idp_server_id: String,
    pub tenant_id: String,
    pub trust_domain: String,
    pub issuer: String,
    pub audiences: Vec<String>,
    pub max_token_lifetime_s: Option<i64>,
}

/// The JWT authorities a provider's bundles trust now.
#[derive(Debug, Clone)]
pub struct JwtAuthorities {
    pub generation: Generation,
    merged: Arc<Merged>,
}

/// Why a `kid` verifies no token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KidRefusal {
    /// No merged JWT authority has this `kid`.
    Unknown,
    /// Serving sources publish the `kid` with different keys.
    Conflict,
}

impl JwtAuthorities {
    /// The authority of `kid`.
    pub fn key(&self, kid: &str) -> Result<&JwtAuthority, KidRefusal> {
        if self.merged.jwt_kid_conflicts.iter().any(|k| k == kid) {
            return Err(KidRefusal::Conflict);
        }
        self.merged
            .jwt
            .get(kid)
            .map(|(a, _)| a)
            .ok_or(KidRefusal::Unknown)
    }

    /// How many JWT authorities are trusted.
    pub fn len(&self) -> usize {
        self.merged.jwt.len()
    }

    pub fn is_empty(&self) -> bool {
        self.merged.jwt.is_empty()
    }
}

/// The trust bundles of every `spiffe` identity provider of every tenant,
/// the certificate deny list and the revocation caches: the gateway's
/// [`CertificateTrust`].
pub struct TrustBundles {
    registry: RwLock<Registry>,
    union: ArcSwap<UnionAnchors>,
    /// Every tenant has an address of its own ([`Self::only_by_tenant`]).
    no_union: AtomicBool,
    /// The union's authorities as last built, to see a change.
    union_key: Mutex<Vec<[u8; 32]>>,
    /// The earliest instant (Unix seconds) a state can change by the clock
    /// alone: the union is rebuilt when it passes.
    union_until: std::sync::atomic::AtomicI64,
    /// The JWT authorities each provider had at the last look: a change
    /// flushes the provider's verified tokens.
    jwt_seen: Mutex<HashMap<String, Vec<(String, String)>>>,
    /// The state each provider was last logged in (one line per change).
    logged: Mutex<HashMap<String, BundleState>>,
    denials: super::denials::Denials,
    revocation: super::revocation::Revocation,
    /// This gateway instance's id: in the status and on each snapshot it
    /// writes.
    instance_id: String,
    changed: Notify,
    /// The endpoint fetcher; the installation's trust unless a test set
    /// its own.
    fetcher: arc_swap::ArcSwapOption<bundle_fetch::Fetcher>,
    /// Test hook: notifications are dropped (the safety poll still runs).
    drop_notifications: AtomicBool,
    /// Where each tenant's sources may lead (`services::tenant_limits`); not
    /// set: wherever the process's policy allows.
    limits: std::sync::OnceLock<Arc<dyn TenantLimits>>,
}

impl std::fmt::Debug for TrustBundles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let registry = self.registry.read().unwrap_or_else(PoisonError::into_inner);
        f.debug_struct("TrustBundles")
            .field("providers", &registry.idps.len())
            .field("union", &self.union.load().generation)
            .finish_non_exhaustive()
    }
}

impl Default for TrustBundles {
    fn default() -> Self {
        Self::new()
    }
}

impl TrustBundles {
    /// No provider loaded: every certificate is refused at rule 9 and the
    /// handshake has no anchor (fail closed).
    pub fn new() -> Self {
        Self::with_instance_id(&crate::services::instance_lease::mint_instance_id())
    }

    /// [`Self::new`] under another instance id (tests of several gateway
    /// processes in one). [`Self::new`] mints this process's id the way the
    /// instance lease does (`services::instance_lease::mint_instance_id`):
    /// the host's name, which tells an operator the machine or container,
    /// and a random part, so that a process and its restart differ. The
    /// status and the snapshots it writes name it.
    pub fn with_instance_id(instance_id: &str) -> Self {
        Self {
            registry: RwLock::new(Registry::default()),
            union: ArcSwap::from_pointee(UnionAnchors::empty()),
            no_union: AtomicBool::new(false),
            union_key: Mutex::new(Vec::new()),
            union_until: std::sync::atomic::AtomicI64::new(i64::MAX),
            jwt_seen: Mutex::new(HashMap::new()),
            logged: Mutex::new(HashMap::new()),
            denials: super::denials::Denials::new(),
            revocation: super::revocation::Revocation::new(),
            instance_id: instance_id.to_string(),
            changed: Notify::new(),
            fetcher: arc_swap::ArcSwapOption::empty(),
            drop_notifications: AtomicBool::new(false),
            limits: std::sync::OnceLock::new(),
        }
    }

    /// Fetch endpoints with `fetcher` (a test's own web PKI).
    pub fn set_fetcher(&self, fetcher: bundle_fetch::Fetcher) {
        self.fetcher.store(Some(Arc::new(fetcher)));
    }

    /// From now on no set of everybody's authorities is made: each tenant has
    /// an address of its own, and the handshake there asks for the tenant's
    /// ([`CertificateTrust::anchors_of`]). The union trusts nobody.
    pub fn only_by_tenant(&self) {
        self.no_union.store(true, Ordering::Relaxed);
        self.rebuild(UtcDateTime::now());
    }

    fn fetcher(&self) -> Arc<bundle_fetch::Fetcher> {
        if let Some(fetcher) = self.fetcher.load_full() {
            return fetcher;
        }
        let fetcher = Arc::new(bundle_fetch::Fetcher::installation());
        self.fetcher.store(Some(fetcher.clone()));
        fetcher
    }

    /// This gateway instance's id ([`Self::with_instance_id`]).
    pub fn instance_id(&self) -> &str {
        &self.instance_id
    }

    /// The deny list.
    pub fn denials(&self) -> &super::denials::Denials {
        &self.denials
    }

    /// The revocation checks and caches.
    pub fn revocation(&self) -> &super::revocation::Revocation {
        &self.revocation
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, Registry> {
        self.registry.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, Registry> {
        self.registry
            .write()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the configuration was read at least once.
    pub fn is_loaded(&self) -> bool {
        self.read().loaded
    }

    /// The state of the provider's bundles at `now`; `NotLoaded` for a
    /// provider this replica does not hold.
    pub fn state(&self, idp_server_id: &str, now: UtcDateTime) -> BundleState {
        self.read()
            .idps
            .get(idp_server_id)
            .map_or(BundleState::NotLoaded, |idp| idp.state(now))
    }

    /// Counts per state at `now` over every provider of this replica.
    pub fn health(&self, now: UtcDateTime) -> BundleHealth {
        let mut health = BundleHealth::default();
        for idp in self.read().idps.values() {
            health.count(idp.state(now));
        }
        health
    }

    /// A provider's JWT-SVID configuration, when it is a provider with
    /// sources this replica holds.
    pub fn jwt_provider_by_id(&self, idp_server_id: &str) -> Option<JwtProvider> {
        self.read()
            .idps
            .get(idp_server_id)
            .map(|idp| jwt_provider(&idp.config))
    }

    /// The tenant's provider with sources for `trust_domain`.
    pub fn jwt_provider(&self, tenant_id: &str, trust_domain: &str) -> Option<JwtProvider> {
        let registry = self.read();
        let id = registry
            .by_domain
            .get(&(tenant_id.to_string(), trust_domain.to_string()))?;
        registry.idps.get(id).map(|idp| jwt_provider(&idp.config))
    }

    /// The provider's merged JWT authorities at `now`, when its bundles
    /// authenticate: `Distrusted` (distrusted or awaiting a fetch after a
    /// re-trust: 401 `trust_domain_distrusted`) or `Unavailable` (503
    /// `TRUST_BUNDLE_UNAVAILABLE`) otherwise.
    pub fn jwt_authorities(
        &self,
        idp_server_id: &str,
        now: UtcDateTime,
    ) -> Result<JwtAuthorities, BundleRefusal> {
        let registry = self.read();
        let Some(idp) = registry.idps.get(idp_server_id) else {
            return Err(BundleRefusal::Unavailable);
        };
        if let Some(refusal) = idp.state(now).refusal() {
            if refusal == BundleRefusal::Distrusted {
                super::bundle_signals::distrusted_refusal(idp_server_id);
            }
            return Err(refusal);
        }
        let merged = idp.merged(now);
        Ok(JwtAuthorities {
            generation: merged.generation,
            merged,
        })
    }

    // ── loading ────────────────────────────────────────────────────────────

    /// Apply a configuration read at `now`: providers and sources added,
    /// changed and removed; distrusts and re-trusts; PEM sources read. The
    /// signals it raises, and the sources whose snapshots are to be read.
    pub fn apply(
        &self,
        configuration: Vec<(IdpConfig, Vec<SourceConfig>)>,
        now: UtcDateTime,
    ) -> (Vec<Signal>, Vec<(String, String)>) {
        let mut signals = Vec::new();
        let mut fresh = Vec::new();
        let mut forgotten = Vec::new();
        {
            let mut registry = self.write();
            let mut previous = std::mem::take(&mut registry.idps);
            for (config, sources) in configuration {
                let id = config.id.clone();
                let mut idp = match previous.remove(&id) {
                    // Another tenant or trust domain under the same id is
                    // another provider.
                    Some(idp)
                        if idp.config.tenant_id == config.tenant_id
                            && idp.config.trust_domain == config.trust_domain =>
                    {
                        idp
                    }
                    _ => IdpBundles::new(config.clone(), Vec::new()),
                };
                let was_distrusted = idp.config.distrusted_at;
                signals.extend(idp.set_config(config, now));
                if idp.config.distrusted_at.is_some() && idp.config.distrusted_at != was_distrusted
                {
                    forgotten.push(id.clone());
                    tracing::warn!(
                        idp_server_id = %id,
                        "trust domain distrusted: its bundles are discarded and every credential of it is refused"
                    );
                }
                idp.set_sources(sources);
                signals.extend(load_pems(&mut idp, now));
                fresh.extend(idp.fresh_sources().into_iter().map(|s| (id.clone(), s)));
                registry.idps.insert(id, idp);
            }
            forgotten.extend(previous.into_keys());
            registry.index();
            registry.loaded = true;
        }
        for id in &forgotten {
            self.revocation.forget_idp(id);
        }
        self.rebuild(now);
        (signals, fresh)
    }

    /// Load the snapshots read for fresh sources at `now`.
    pub fn apply_snapshots(&self, snapshots: Vec<bundle_fetch::Snapshot>, now: UtcDateTime) {
        {
            let mut registry = self.write();
            for snapshot in snapshots {
                let Some(idp) = registry.idps.values_mut().find(|idp| {
                    idp.sources
                        .iter()
                        .any(|s| s.config.id == snapshot.source_id)
                }) else {
                    continue;
                };
                // Validated as a fetched document, at the time it was fetched
                // (an authority that expired since is refused per request).
                match bundle_fetch::parse_document(snapshot.document.as_bytes(), now) {
                    Ok(document) => {
                        idp.snapshot(&snapshot.source_id, document, snapshot.fetched_at, now);
                    }
                    Err(error) => tracing::warn!(
                        source_id = %snapshot.source_id,
                        error = error.code(),
                        "trust bundle snapshot not used"
                    ),
                }
            }
        }
        self.rebuild(now);
    }

    /// One load: the configuration, the snapshots of new sources, the deny
    /// list. A read that fails keeps everything as it is (the next poll
    /// tries again).
    pub async fn reload(
        &self,
        db: &PgPool,
        gate: &dyn TenantGate,
    ) -> Result<Vec<Signal>, sqlx::Error> {
        let configuration = read_configuration(db, gate).await?;
        let (signals, fresh) = self.apply(configuration, UtcDateTime::now());
        if !fresh.is_empty() {
            let ids: Vec<String> = fresh.into_iter().map(|(_, s)| s).collect();
            match bundle_fetch::read_snapshots(db, &ids).await {
                Ok(snapshots) => self.apply_snapshots(snapshots, UtcDateTime::now()),
                Err(e) => tracing::warn!(error = %e, "trust bundle snapshots not read"),
            }
        }
        self.denials.reload(db).await?;
        Ok(signals)
    }

    /// Judge the clock at `now`: staleness signals, the union, the verified
    /// tokens of providers whose JWT authorities changed.
    pub fn tick(&self, now: UtcDateTime) -> Vec<Signal> {
        let mut signals = Vec::new();
        {
            let mut registry = self.write();
            for idp in registry.idps.values_mut() {
                signals.extend(idp.advance(now));
            }
        }
        self.rebuild(now);
        signals
    }

    /// Rebuild the union and look at what changed (states, JWT authorities).
    fn rebuild(&self, now: UtcDateTime) {
        let no_union = self.no_union.load(Ordering::Relaxed);
        let registry = self.read();
        let mut authorities = Vec::new();
        let mut domains = 0;
        let mut until: Option<UtcDateTime> = None;
        let mut jwt_now = HashMap::new();
        let mut states = HashMap::new();
        for (id, idp) in &registry.idps {
            let state = idp.state(now);
            states.insert(id.clone(), (state, idp.config.tenant_id.clone()));
            if let Some(t) = idp.the_latest_time_a_state_can_change(now) {
                until = Some(until.map_or(t, |u| u.min(t)));
            }
            let merged = idp.merged(now);
            if state.authenticates() {
                if !no_union {
                    if !merged.authorities.is_empty() {
                        domains += 1;
                    }
                    authorities.extend(merged.authorities.iter().cloned());
                }
                jwt_now.insert(
                    id.clone(),
                    merged
                        .jwt
                        .iter()
                        .map(|(k, (a, _))| (k.clone(), a.thumbprint.clone()))
                        .collect::<Vec<_>>(),
                );
            } else {
                jwt_now.insert(id.clone(), Vec::new());
            }
        }
        drop(registry);
        self.union_until.store(
            until.map_or(i64::MAX, |t| t.unix_seconds()),
            Ordering::Relaxed,
        );
        let mut key: Vec<[u8; 32]> = authorities.iter().map(|a| *a.sha256()).collect();
        key.sort_unstable();
        key.dedup();
        let mut previous = self
            .union_key
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if *previous != key || self.union.load().trust_domains != domains {
            *previous = key;
            self.union.store(Arc::new(UnionAnchors::new(
                next_generation(),
                authorities,
                domains,
            )));
        }
        drop(previous);
        // Verified tokens of a provider whose JWT authorities (or whose
        // authenticating) changed go.
        let mut seen = self.jwt_seen.lock().unwrap_or_else(PoisonError::into_inner);
        for (id, keys) in &jwt_now {
            if seen.get(id) != Some(keys) {
                if let Some((_, tenant)) = states.get(id) {
                    crate::services::verified_token_cache::invalidate_issuer(tenant, id);
                }
                seen.insert(id.clone(), keys.clone());
            }
        }
        seen.retain(|id, _| jwt_now.contains_key(id));
        drop(seen);
        let mut logged = self.logged.lock().unwrap_or_else(PoisonError::into_inner);
        for (id, (state, _)) in &states {
            if logged.get(id) != Some(state) {
                logged.insert(id.clone(), *state);
                tracing::info!(idp_server_id = %id, state = state.as_str(), "trust bundle state");
            }
            super::bundle_signals::record_state(id, *state);
        }
        logged.retain(|id, _| states.contains_key(id));
        for idp in self.read().idps.values() {
            let last = idp.sources.iter().filter_map(|s| s.last_success_at).max();
            super::bundle_signals::record_seconds_since_success(&idp.config.id, last, now);
        }
    }

    // ── fetching ───────────────────────────────────────────────────────────

    /// What a due fetch of `source` of `idp` is verified with, at `now`.
    fn endpoint_auth(
        &self,
        registry: &Registry,
        idp: &IdpBundles,
        source: &SourceRuntime,
        now: UtcDateTime,
    ) -> Result<(EndpointAuth, VerifiedWith), FetchError> {
        match source.config.kind {
            SourceKind::HttpsWeb => Ok((EndpointAuth::WebPki, VerifiedWith::Webpki)),
            SourceKind::Pem => Err(FetchError::DocumentInvalid),
            SourceKind::HttpsSpiffe => {
                let endpoint_id = source
                    .config
                    .endpoint_spiffe_id
                    .clone()
                    .ok_or(FetchError::EndpointSvidUntrusted)?;
                let endpoint_domain = crate::services::spiffe_id::parse(&endpoint_id)
                    .map_err(|_| FetchError::EndpointSvidUntrusted)?
                    .trust_domain;
                if endpoint_domain == idp.config.trust_domain {
                    // The latest bundle of this endpoint, when one was loaded
                    // since the last re-trust; else the bootstrap.
                    let latest = source.loaded.as_ref().filter(|l| {
                        idp.config.retrusted_at.is_none_or(|r| l.loaded_at >= r)
                            && !l.document.authorities.is_empty()
                    });
                    if let Some(latest) = latest {
                        let authorities: Arc<[Authority]> =
                            latest.document.authorities.clone().into();
                        return Ok((
                            EndpointAuth::Spiffe {
                                spiffe_id: endpoint_id,
                                authorities,
                            },
                            VerifiedWith::Latest,
                        ));
                    }
                    let bootstrap = source
                        .config
                        .bootstrap_pem
                        .as_deref()
                        .ok_or(FetchError::BootstrapInvalid)?;
                    let loaded = super::authority::parse_pem_bundle(bootstrap, now)
                        .map_err(|_| FetchError::BootstrapInvalid)?;
                    Ok((
                        EndpointAuth::Spiffe {
                            spiffe_id: endpoint_id,
                            authorities: loaded.authorities.into(),
                        },
                        VerifiedWith::Bootstrap,
                    ))
                } else {
                    let other = registry
                        .by_domain
                        .get(&(idp.config.tenant_id.clone(), endpoint_domain))
                        .and_then(|id| registry.idps.get(id))
                        .ok_or(FetchError::EndpointTrustDomainUnavailable)?;
                    if !other.state(now).authenticates() {
                        return Err(FetchError::EndpointTrustDomainUnavailable);
                    }
                    let merged = other.merged(now);
                    if merged.authorities.is_empty() {
                        return Err(FetchError::EndpointTrustDomainUnavailable);
                    }
                    Ok((
                        EndpointAuth::Spiffe {
                            spiffe_id: endpoint_id,
                            authorities: merged.authorities.clone(),
                        },
                        VerifiedWith::OtherTrustDomain,
                    ))
                }
            }
        }
    }

    /// Fetch each tenant's sources under the tenant's own outbound policy.
    pub fn of_tenants(&self, limits: Arc<dyn TenantLimits>) {
        let _ = self.limits.set(limits);
    }

    /// Fetch every endpoint source due at `now` (at most 16 at once), apply
    /// the results that still belong to their source, and write the
    /// snapshots. The signals they raise.
    pub async fn refresh_due(&self, db: Option<&PgPool>) -> Vec<Signal> {
        let now = UtcDateTime::now();
        let mut jobs = Vec::new();
        let mut signals = Vec::new();
        {
            let mut registry = self.write();
            let due: Vec<(String, String)> = registry
                .idps
                .values()
                .flat_map(|idp| idp.due(now).into_iter().map(|s| (idp.config.id.clone(), s)))
                .collect();
            for (idp_id, source_id) in due {
                let prepared = {
                    let registry_ref: &Registry = &registry;
                    let idp = &registry_ref.idps[&idp_id];
                    let Some(source) = idp.sources.iter().find(|s| s.config.id == source_id) else {
                        continue;
                    };
                    let ticket = idp.ticket(&source_id).expect("the source exists");
                    let auth = self.endpoint_auth(registry_ref, idp, source, now);
                    (
                        ticket,
                        source.config.url.clone(),
                        auth,
                        idp.config.tenant_id.clone(),
                    )
                };
                let (ticket, url, auth, tenant_id) = prepared;
                let idp = registry.idps.get_mut(&idp_id).expect("held");
                match (url, auth) {
                    (Some(url), Ok((auth, verified_with))) => {
                        if let Some(source) = idp.source_mut(&source_id) {
                            source.in_flight = true;
                        }
                        jobs.push((ticket, url, auth, verified_with, tenant_id));
                    }
                    (_, Err(error)) => {
                        super::bundle_signals::refresh_failure(&idp_id, error);
                        signals.extend(idp.failed(&source_id, error, now));
                    }
                    (None, Ok(_)) => {
                        super::bundle_signals::refresh_failure(&idp_id, FetchError::FetchFailed);
                        signals.extend(idp.failed(&source_id, FetchError::FetchFailed, now));
                    }
                }
            }
        }
        use futures::StreamExt as _;
        let fetcher = self.fetcher();
        let results: Vec<_> = futures::stream::iter(jobs.into_iter().map(
            |(ticket, url, auth, verified_with, tenant_id)| {
                let fetcher = fetcher.clone();
                async move {
                    let fetch = fetcher.fetch(&url, &auth, UtcDateTime::now());
                    let result = match (self.limits.get(), db) {
                        (Some(limits), Some(db)) => {
                            tenant_limits::as_tenant(limits.as_ref(), db, &tenant_id, fetch).await
                        }
                        _ => fetch.await,
                    };
                    (ticket, verified_with, tenant_id, result, UtcDateTime::now())
                }
            },
        ))
        .buffer_unordered(MAX_FETCHES_IN_FLIGHT)
        .collect()
        .await;
        let mut snapshots = Vec::new();
        {
            let mut registry = self.write();
            for (ticket, verified_with, tenant_id, result, at) in results {
                let Some(idp) = registry.idps.get_mut(&ticket.idp_server_id) else {
                    continue;
                };
                if !idp.ticket_holds(&ticket) {
                    // Distrusted, re-trusted or changed while it ran: the
                    // result belongs to nothing that is trusted now.
                    tracing::info!(
                        idp_server_id = %ticket.idp_server_id,
                        source_id = %ticket.source_id,
                        "a trust bundle fetch that completed after a distrust, a re-trust or a \
                         change of its source was discarded"
                    );
                    if let Some(source) = idp.source_mut(&ticket.source_id) {
                        source.in_flight = false;
                    }
                    continue;
                }
                match result {
                    Ok(fetched) => {
                        let document = fetched.document;
                        snapshots.push((ticket.source_id.clone(), tenant_id, document.clone(), at));
                        signals.extend(idp.loaded(&ticket.source_id, document, verified_with, at));
                    }
                    Err(error) => {
                        super::bundle_signals::refresh_failure(&ticket.idp_server_id, error);
                        signals.extend(idp.failed(&ticket.source_id, error, at));
                    }
                }
            }
        }
        self.rebuild(UtcDateTime::now());
        if let Some(db) = db {
            for (source_id, tenant_id, document, at) in snapshots {
                if let Err(e) = bundle_fetch::write_snapshot(
                    db,
                    &source_id,
                    &tenant_id,
                    &document,
                    at,
                    &self.instance_id,
                )
                .await
                {
                    tracing::warn!(source_id = %source_id, error = %e, "trust bundle snapshot not written");
                }
            }
        }
        signals
    }

    // ── notifications ──────────────────────────────────────────────────────

    /// An identity provider or a deny-list change was notified: the next
    /// load runs now (the 30 s poll bounds a missed one).
    pub fn notify_changed(&self) {
        if !self.drop_notifications.load(Ordering::Relaxed) {
            self.changed.notify_one();
        }
    }

    /// Test hook: every endpoint source of every provider that is not
    /// distrusted is due now (as if its refresh hint or backoff had run
    /// out).
    pub fn make_due(&self) {
        let now = UtcDateTime::now();
        for idp in self.write().idps.values_mut() {
            for source in &mut idp.sources {
                source.next_attempt_at = Some(now);
            }
        }
    }

    /// Test hook: drop every notification (only the safety poll loads).
    pub fn drop_notifications(&self, dropped: bool) {
        self.drop_notifications.store(dropped, Ordering::Relaxed);
    }

    /// Resolves at the next notification.
    pub async fn changed(&self) {
        self.changed.notified().await;
    }

    // ── status ─────────────────────────────────────────────────────────────

    /// The provider's status as this replica sees it at `now` (the console's
    /// shape), `None` for a provider this replica does not hold.
    pub fn status(&self, idp_server_id: &str, now: UtcDateTime) -> Option<Value> {
        let registry = self.read();
        let idp = registry.idps.get(idp_server_id)?;
        let state = idp.state(now);
        let merged = idp.merged(now);
        let authorities: Vec<Value> = merged
            .authorities
            .iter()
            .map(|a| {
                json!({
                    "subject": a.subject(),
                    "sha256": a.sha256_hex(),
                    "not_after": a.not_after(),
                    "sources": merged.authority_sources.get(a.sha256()).copied().unwrap_or(0),
                })
            })
            .collect();
        let jwt: Vec<Value> = merged
            .jwt
            .values()
            .map(|(a, n)| jwt_json(a, Some(*n)))
            .collect();
        let states = idp.source_states(now);
        let sources: Vec<Value> = idp
            .sources
            .iter()
            .zip(states)
            .map(|(s, state)| {
                let doc = s.loaded.as_ref().map(|l| &l.document);
                json!({
                    "id": s.config.id,
                    "kind": s.config.kind.as_str(),
                    "label": s.config.label,
                    "state": state.as_str(),
                    "verified_with": s.loaded.as_ref().map(|l| l.verified_with.as_str()),
                    "authorities": doc.map_or_else(Vec::new, |d| d.authorities.iter().map(authority_json).collect()),
                    "jwt_authorities": doc.map_or_else(Vec::new, |d| d.jwt_authorities.iter().map(|a| jwt_json(a, None)).collect()),
                    "sequence": doc.and_then(|d| d.sequence),
                    "refresh_hint_s": s.config.kind.is_endpoint().then_some(s.refresh_hint_s),
                    "last_success_at": s.last_success_at,
                    "last_attempt_at": s.last_attempt_at,
                    "first_failure_at": s.first_failure_at,
                    "stale_after": s.stale_after(idp.config.grace_s),
                    "last_error": s.last_error.map(FetchError::code),
                    "dropped_expired": doc.map_or_else(Vec::new, |d| d.dropped_expired.iter().map(authority_json).collect()),
                    "snapshot_at": s.snapshot_at,
                })
            })
            .collect();
        Some(json!({
            "state": state.as_str(),
            "instance_id": self.instance_id,
            "quorum": idp.config.quorum,
            "grace_s": idp.config.grace_s,
            "authorities": authorities,
            "jwt_authorities": jwt,
            "jwt_kid_conflicts": merged.jwt_kid_conflicts,
            "sources": sources,
            "distrusted_at": idp.config.distrusted_at,
            "distrusted_by": idp.config.distrusted_by,
            "distrust_reason": idp.config.distrust_reason,
            "retrusted_at": idp.config.retrusted_at,
            "revocation": self.revocation.status(idp_server_id, idp.config.revocation_mode, now),
            "denials": self.denials.count(&idp.config.tenant_id),
        }))
    }

    /// The tenant of a provider this replica holds.
    pub fn tenant_of(&self, idp_server_id: &str) -> Option<String> {
        self.read()
            .idps
            .get(idp_server_id)
            .map(|i| i.config.tenant_id.clone())
    }

    fn revocation_mode(&self, idp_server_id: &str) -> RevocationMode {
        self.read()
            .idps
            .get(idp_server_id)
            .map_or(RevocationMode::Require, |i| i.config.revocation_mode)
    }
}

fn jwt_provider(config: &IdpConfig) -> JwtProvider {
    JwtProvider {
        idp_server_id: config.id.clone(),
        tenant_id: config.tenant_id.clone(),
        trust_domain: config.trust_domain.clone(),
        issuer: config.issuer.clone(),
        audiences: config.audiences.clone(),
        max_token_lifetime_s: config.max_token_lifetime_s,
    }
}

fn authority_json(a: &Authority) -> Value {
    json!({"subject": a.subject(), "sha256": a.sha256_hex(), "not_after": a.not_after()})
}

fn jwt_json(a: &JwtAuthority, sources: Option<usize>) -> Value {
    let mut v = json!({
        "kid": a.kid,
        "kty": a.kty,
        "alg": a.alg.map(|alg| format!("{alg:?}")),
        "thumbprint": a.thumbprint,
    });
    if let Some(n) = sources {
        v["sources"] = json!(n);
    }
    v
}

/// Read the PEM sources of `idp` that need it at `now`: a new or changed
/// one, and one loaded before the last re-trust.
fn load_pems(idp: &mut IdpBundles, now: UtcDateTime) -> Vec<Signal> {
    if idp.config.distrusted_at.is_some() {
        return Vec::new();
    }
    let retrusted = idp.config.retrusted_at;
    let wanted: Vec<(String, String)> = idp
        .sources
        .iter()
        .filter(|s| s.config.kind == SourceKind::Pem)
        .filter(|s| match &s.loaded {
            None => s
                .last_attempt_at
                .is_none_or(|t| retrusted.is_some_and(|r| t < r)),
            Some(l) => retrusted.is_some_and(|r| l.loaded_at < r),
        })
        .filter_map(|s| s.config.pem.clone().map(|p| (s.config.id.clone(), p)))
        .collect();
    let mut signals = Vec::new();
    for (id, pem) in wanted {
        match BundleDocument::from_pem(&pem, now) {
            Ok(document) => signals.extend(idp.loaded(&id, document, VerifiedWith::Pem, now)),
            Err(error) => {
                tracing::error!(
                    idp_server_id = %idp.config.id,
                    source_id = %id,
                    error = error.code(),
                    "a PEM trust bundle source could not be read: it authenticates nothing"
                );
                signals.extend(idp.failed(&id, error, now));
            }
        }
    }
    signals
}

// ── the trust every certificate path reads ─────────────────────────────────

impl CertificateTrust for TrustBundles {
    fn identity_provider(
        &self,
        tenant_id: &str,
        trust_domain: &str,
    ) -> Option<TrustDomainProvider> {
        let registry = self.read();
        let id = registry
            .by_domain
            .get(&(tenant_id.to_string(), trust_domain.to_string()))?;
        let idp = registry.idps.get(id)?;
        Some(TrustDomainProvider {
            idp_server_id: idp.config.id.clone(),
            max_token_lifetime_s: idp.config.max_token_lifetime_s,
        })
    }

    fn authenticates(
        &self,
        idp_server_id: &str,
        now: UtcDateTime,
    ) -> Result<VerifyingBundle, BundleRefusal> {
        let registry = self.read();
        let Some(idp) = registry.idps.get(idp_server_id) else {
            return Err(BundleRefusal::Unavailable);
        };
        if let Some(refusal) = idp.state(now).refusal() {
            if refusal == BundleRefusal::Distrusted {
                super::bundle_signals::distrusted_refusal(idp_server_id);
            }
            return Err(refusal);
        }
        let merged = idp.merged(now);
        Ok(VerifyingBundle {
            generation: merged.generation,
            authorities: merged.authorities.clone(),
        })
    }

    fn union(&self) -> Arc<UnionAnchors> {
        let now = UtcDateTime::now();
        if now.unix_seconds() >= self.union_until.load(Ordering::Relaxed) {
            self.rebuild(now);
        }
        self.union.load_full()
    }

    fn anchors_of(&self, tenant_id: &str, now: UtcDateTime) -> TenantAnchors {
        let registry = self.read();
        let mut anchors = TenantAnchors::default();
        let own = registry.by_tenant.get(tenant_id).into_iter().flatten();
        for idp in own.filter_map(|id| registry.idps.get(id)) {
            if idp.state(now).authenticates() {
                let merged = idp.merged(now);
                anchors.generations.push(merged.generation);
                anchors.bundles.push(merged.authorities.clone());
            }
        }
        anchors
    }

    fn certificate_status<'a>(
        &'a self,
        check: StatusCheck<'a>,
    ) -> futures::future::BoxFuture<'a, Result<(), CertRefusal>> {
        Box::pin(async move {
            // 12a: the tenant's deny list, before any network.
            if self.denials.is_denied(check.tenant_id, check.leaf_x5t_s256) {
                super::bundle_signals::certificate_denied(check.idp_server_id);
                return Err(CertRefusal::Denied);
            }
            // 12d, 12b, 12c.
            let mode = self.revocation_mode(check.idp_server_id);
            self.revocation
                .check(check.idp_server_id, mode, &check)
                .await
        })
    }

    fn denied_at_handshake(&self, leaf: &CertificateDer<'_>) -> bool {
        let Ok((_, trust_domain)) = super::svid::workload_spiffe_id(leaf.as_ref()) else {
            return false;
        };
        let tenants: Vec<String> = {
            let registry = self.read();
            registry
                .by_domain
                .keys()
                .filter(|(_, td)| *td == trust_domain)
                .map(|(tenant, _)| tenant.clone())
                .collect()
        };
        if tenants.is_empty() {
            return false;
        }
        let x5t = super::denials::x5t_s256(leaf.as_ref());
        tenants
            .iter()
            .all(|tenant| self.denials.is_denied(tenant, &x5t))
    }

    fn denies(&self, tenant_id: &str, x5t_s256: &str) -> bool {
        self.denials.is_denied(tenant_id, x5t_s256)
    }
}

// ── the gateway's task ─────────────────────────────────────────────────────

/// Run the bundles of `state` until it stops: a load at once, then on every
/// notification and every 30 s; the clock judged every second; due fetches
/// run; signals raised. Returns at once (spawns).
pub fn spawn(state: crate::services::SharedState) {
    let bundles = state.pop.bundles().clone();
    bundles.of_tenants(state.tenant_limits.clone());
    let db = state.db.clone();
    let shutdown = state.shutdown_token.clone();
    tokio::spawn(run(bundles, db, state.tenant_gate.clone(), shutdown));
}

/// The loop [`spawn`] starts.
pub async fn run(
    bundles: Arc<TrustBundles>,
    db: PgPool,
    gate: Arc<dyn TenantGate>,
    shutdown: CancellationToken,
) {
    let mut poll = tokio::time::interval(SAFETY_POLL);
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        let load = tokio::select! {
            () = shutdown.cancelled() => return,
            _ = poll.tick() => true,
            () = bundles.changed() => true,
            _ = tick.tick() => false,
        };
        let mut signals = Vec::new();
        if load {
            match bundles.reload(&db, gate.as_ref()).await {
                Ok(s) => signals.extend(s),
                Err(e) => {
                    tracing::warn!(error = %e, "trust bundles not read; the loaded ones stay in force")
                }
            }
        }
        signals.extend(bundles.tick(UtcDateTime::now()));
        // Fetches run beside the loop, so a slow endpoint never delays a
        // distrust.
        let fetcher = bundles.clone();
        let fetch_db = db.clone();
        let fetching = tokio::spawn(async move { fetcher.refresh_due(Some(&fetch_db)).await });
        super::bundle_signals::raise_all(&db, signals).await;
        let raise_db = db.clone();
        tokio::spawn(async move {
            if let Ok(signals) = fetching.await {
                super::bundle_signals::raise_all(&raise_db, signals).await;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    fn t(secs: i64) -> UtcDateTime {
        UtcDateTime::from_unix(1_800_000_000 + secs, 0).expect("a time")
    }

    fn ca(name: &str) -> rustls::pki_types::CertificateDer<'static> {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        params.not_before = rcgen::date_time_ymd(2026, 1, 1);
        params.not_after = rcgen::date_time_ymd(2030, 1, 1);
        let key = rcgen::KeyPair::generate().expect("key");
        params.self_signed(&key).expect("ca").der().clone()
    }

    fn jwk(kid: &str) -> Value {
        let key = rcgen::KeyPair::generate().expect("key");
        // An uncompressed P-256 point: 0x04 || x || y.
        let raw = key.public_key_raw();
        let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
        json!({"use": "jwt-svid", "kid": kid, "kty": "EC", "crv": "P-256",
               "x": b64(&raw[1..33]), "y": b64(&raw[33..65])})
    }

    fn doc(cas: &[&rustls::pki_types::CertificateDer<'static>], jwks: &[Value]) -> BundleDocument {
        let mut keys: Vec<Value> = cas
            .iter()
            .map(|der| {
                json!({"use": "x509-svid", "x5c": [base64::engine::general_purpose::STANDARD.encode(der.as_ref())]})
            })
            .collect();
        keys.extend(jwks.iter().cloned());
        bundle_fetch::parse_document(json!({"keys": keys}).to_string().as_bytes(), t(0))
            .expect("a bundle")
    }

    fn source(id: &str) -> SourceConfig {
        SourceConfig {
            id: id.to_string(),
            kind: SourceKind::HttpsWeb,
            label: id.to_string(),
            url: Some(format!("https://{id}.example/bundle")),
            endpoint_spiffe_id: None,
            bootstrap_pem: None,
            pem: None,
            updated_at: t(0),
        }
    }

    fn two(quorum: usize) -> IdpBundles {
        let mut config = IdpConfig::new("idp-1", "tenant-a", "example.org");
        config.quorum = quorum;
        config.grace_s = 600;
        IdpBundles::new(config, vec![source("a"), source("b")])
    }

    #[test]
    fn quorum_one_is_the_union_and_one_stale_source_is_degraded() {
        let (ra, rb) = (ca("root a"), ca("root b"));
        let mut idp = two(1);
        assert_eq!(idp.state(t(0)), BundleState::NotLoaded);
        idp.loaded("a", doc(&[&ra], &[]), VerifiedWith::Webpki, t(0));
        assert_eq!(
            idp.state(t(1)),
            BundleState::Degraded,
            "b serves nothing yet"
        );
        idp.loaded("b", doc(&[&rb], &[]), VerifiedWith::Webpki, t(0));
        assert_eq!(idp.state(t(1)), BundleState::Ok);
        assert_eq!(idp.merged(t(1)).authorities.len(), 2, "the union");
        // b fails and goes stale past its grace: still served, degraded.
        idp.loaded("a", doc(&[&ra], &[]), VerifiedWith::Webpki, t(600));
        let signals = idp.failed("b", FetchError::FetchFailed, t(10));
        assert_eq!(signals[0].kind, SignalKind::RefreshFailed);
        assert_eq!(idp.state(t(20)), BundleState::Ok, "b in grace still serves");
        let signals = idp.advance(t(700));
        assert_eq!(idp.state(t(700)), BundleState::Degraded);
        assert!(
            signals
                .iter()
                .any(|s| s.kind == SignalKind::SourceStale && s.source_id == "b")
        );
        assert!(
            !signals.iter().any(|s| s.kind == SignalKind::Stale),
            "the provider still serves"
        );
        assert_eq!(
            idp.merged(t(700)).authorities.len(),
            1,
            "b's authority left the merge"
        );
        // b back: the warning recovers, the episode ends.
        let signals = idp.loaded("b", doc(&[&rb], &[]), VerifiedWith::Webpki, t(710));
        assert!(
            signals
                .iter()
                .any(|s| s.recovers_source_stale == vec!["b".to_string()])
        );
        assert!(signals.iter().any(|s| s.recovers_refresh_failed));
        assert_eq!(idp.state(t(711)), BundleState::Ok);
    }

    #[test]
    fn quorum_two_trusts_only_what_both_publish_and_one_source_down_is_stale() {
        let (shared, only_a) = (ca("shared root"), ca("a's own root"));
        let mut idp = two(2);
        idp.loaded(
            "a",
            doc(&[&shared, &only_a], &[]),
            VerifiedWith::Webpki,
            t(0),
        );
        assert_eq!(
            idp.state(t(1)),
            BundleState::Stale,
            "one source of two serves"
        );
        idp.loaded("b", doc(&[&shared], &[]), VerifiedWith::Webpki, t(0));
        assert_eq!(idp.state(t(1)), BundleState::Ok);
        let merged = idp.merged(t(1));
        assert_eq!(merged.authorities.len(), 1);
        assert_eq!(merged.authorities[0].der().as_ref(), shared.as_ref());
        assert_eq!(
            merged.authority_sources.get(merged.authorities[0].sha256()),
            Some(&2)
        );
        // One source past its grace: fewer than quorum serving.
        idp.failed("b", FetchError::HttpStatus, t(10));
        assert_eq!(
            idp.state(t(20)),
            BundleState::Grace,
            "quorum met with b in grace"
        );
        let signals = idp.advance(t(700));
        assert_eq!(idp.state(t(700)), BundleState::Stale);
        let stale = signals
            .iter()
            .find(|s| s.kind == SignalKind::Stale)
            .expect("stale raised");
        assert_eq!(
            stale.at,
            t(610),
            "stale from b's stale_after: the second latest"
        );
        assert!(idp.merged(t(700)).authorities.is_empty());
    }

    #[test]
    fn a_kid_published_with_different_keys_verifies_nothing() {
        let r = ca("root");
        let (one, other) = (jwk("k1"), jwk("k1"));
        let mut idp = two(1);
        idp.loaded(
            "a",
            doc(&[&r], &[one.clone(), jwk("k2")]),
            VerifiedWith::Webpki,
            t(0),
        );
        idp.loaded("b", doc(&[&r], &[other]), VerifiedWith::Webpki, t(0));
        let merged = idp.merged(t(1));
        assert_eq!(merged.jwt_kid_conflicts, vec!["k1".to_string()]);
        assert!(merged.jwt.contains_key("k2"));
        assert!(!merged.jwt.contains_key("k1"));
        // The same key in both: one authority, two sources.
        idp.loaded("b", doc(&[&r], &[one]), VerifiedWith::Webpki, t(5));
        let merged = idp.merged(t(6));
        assert!(merged.jwt_kid_conflicts.is_empty());
        assert_eq!(merged.jwt.get("k1").map(|(_, n)| *n), Some(2));
    }

    #[test]
    fn a_fetch_that_completes_after_a_distrust_or_a_change_is_discarded() {
        let r = ca("root");
        let mut idp = two(1);
        idp.loaded("a", doc(&[&r], &[]), VerifiedWith::Webpki, t(0));
        let ticket = idp.ticket("a").expect("a ticket");
        let mut distrusted = idp.config.clone();
        distrusted.distrusted_at = Some(t(5));
        distrusted.distrusted_by = Some("admin".into());
        distrusted.distrust_reason = Some("compromised".into());
        idp.set_config(distrusted, t(5));
        assert_eq!(idp.state(t(6)), BundleState::Distrusted);
        assert!(
            idp.sources.iter().all(|s| s.loaded.is_none()),
            "bundles discarded"
        );
        assert!(idp.due(t(100)).is_empty(), "no fetch while distrusted");
        assert!(!idp.ticket_holds(&ticket));
        // Re-trusted: the ticket of before still does not hold.
        let mut retrusted = idp.config.clone();
        retrusted.distrusted_at = None;
        retrusted.distrusted_by = None;
        retrusted.distrust_reason = None;
        retrusted.retrusted_at = Some(t(10));
        idp.set_config(retrusted, t(10));
        assert!(!idp.ticket_holds(&ticket));
        assert_eq!(idp.state(t(11)), BundleState::AwaitingFetch);
        // A changed source is a new source.
        let fresh = idp.ticket("a").expect("a ticket");
        assert!(idp.ticket_holds(&fresh));
        let mut changed = source("a");
        changed.updated_at = t(12);
        idp.set_sources(vec![changed, source("b")]);
        assert!(!idp.ticket_holds(&fresh));
        idp.loaded("a", doc(&[&r], &[]), VerifiedWith::Webpki, t(13));
        assert_eq!(
            idp.state(t(14)),
            BundleState::Degraded,
            "a loaded after the re-trust"
        );
    }

    #[test]
    fn re_trust_needs_quorum_sources_loaded_since_and_ignores_older_snapshots() {
        let r = ca("root");
        let mut config = IdpConfig::new("idp-1", "tenant-a", "example.org");
        config.quorum = 2;
        config.retrusted_at = Some(t(100));
        let mut idp = IdpBundles::new(config, vec![source("a"), source("b")]);
        assert!(
            !idp.snapshot("a", doc(&[&r], &[]), t(99), t(200)),
            "older than the re-trust"
        );
        assert!(
            idp.snapshot("b", doc(&[&r], &[]), t(100), t(200)),
            "at the re-trust counts"
        );
        assert_eq!(idp.state(t(200)), BundleState::AwaitingFetch);
        idp.loaded("a", doc(&[&r], &[]), VerifiedWith::Webpki, t(201));
        assert_eq!(idp.state(t(202)), BundleState::Ok);
        assert_eq!(
            idp.sources[1].loaded.as_ref().map(|l| l.verified_with),
            Some(VerifiedWith::Snapshot)
        );
    }

    #[test]
    fn retries_back_off_from_30_s_to_the_refresh_hint() {
        let mut config = IdpConfig::new("idp-1", "tenant-a", "example.org");
        config.grace_s = 14_400;
        let mut idp = IdpBundles::new(config, vec![source("a")]);
        let mut at = t(0);
        let mut waits = Vec::new();
        for _ in 0..6 {
            idp.failed("a", FetchError::FetchFailed, at);
            let next = idp.sources[0].next_attempt_at.expect("scheduled");
            waits.push((next - at).as_secs());
            at = next;
        }
        assert_eq!(
            waits,
            vec![30, 60, 120, 240, 300, 300],
            "capped by the default hint"
        );
    }

    #[test]
    fn the_health_detail_counts_every_state_and_flags_degraded() {
        let mut health = BundleHealth::default();
        health.count(BundleState::Ok);
        assert!(!health.is_degraded());
        health.count(BundleState::Stale);
        assert!(health.is_degraded());
        let detail = health.detail();
        for state in BundleState::ALL {
            assert!(detail.get(state.as_str()).is_some(), "{}", state.as_str());
        }
        assert_eq!(detail["degraded_detail"], true);
    }
}
