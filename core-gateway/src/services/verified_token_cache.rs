// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The verified-token cache: a workload token that verified, and the
//! principal it resolved to, kept for at most its remaining life, the
//! remaining life of the agent identity it names (its `expires_at`, which
//! no notification announces) or 60 s, keyed by the token's SHA-256 and the purpose it was verified for. A hit
//! skips the signature check and the agent lookup; group resolution still
//! runs on every request. A change of an agent identity evicts exactly that
//! agent's entries ([`invalidate_agent`]), and a change of an identity
//! provider exactly the entries it vouched for ([`invalidate_issuer`]): the
//! next request verifies again and sees the change (a disabled, revoked or
//! expired agent stops authenticating). A tenant-wide clear remains for a
//! change no handler knows. A fetch or verification error is never cached.
//!
//! Bounded: at most [`MAX_ENTRIES`] entries per process, least recently
//! used out first. Clearing a tenant bumps that tenant's generation, and
//! clearing everything bumps the process's: an entry of an older generation
//! is a miss. Every verification and every targeted eviction takes a stamp
//! from one process-wide sequence: an entry is a miss when its agent or its
//! issuer was evicted at a later stamp than its verification began. A
//! verification takes its [`Ticket`] (the generations and its stamp) before
//! it starts, so a clear or an eviction that lands while it runs makes its
//! entry a miss too.

use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use dashmap::DashMap;
use sha2::{Digest, Sha256};

use crate::services::token_service::VerifiedBrutorToken;
use crate::services::workload_identity::{Purpose, ResolvedAgent, WorkloadKind};

/// The most entries kept.
pub const MAX_ENTRIES: u64 = 10_000;
/// The longest an entry is kept, whatever the token's own expiry.
pub const MAX_TTL_S: i64 = 60;

/// What a cached token verified as.
#[derive(Debug, Clone)]
pub enum Principal {
    /// A workload token of an identity provider of the tenant, naming an
    /// agent that stood (and whose pinned claims it fitted) when verified;
    /// `exp` is the token's, `kind` its issuer's.
    Workload {
        agent: ResolvedAgent,
        exp: i64,
        kind: WorkloadKind,
    },
    /// A Brutor token whose agent stood when verified, with the agent's
    /// name and credential binding as they were then.
    Brutor {
        token: VerifiedBrutorToken,
        agent: AgentStanding,
    },
}

/// What a Brutor token's use reads of its agent, besides that it stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentStanding {
    pub name: String,
    pub credential_binding: crate::models::auth::CredentialBinding,
}

#[derive(Debug)]
struct Entry {
    tenant_id: String,
    generation: (u64, u64),
    /// The stamp of the verification that produced it.
    stamp: u64,
    /// Epoch seconds from which the entry is a miss.
    until: i64,
    principal: Principal,
}

struct Cache {
    entries: moka::sync::Cache<[u8; 33], Arc<Entry>>,
    tenants: DashMap<String, u64>,
    all: AtomicU64,
    /// `(tenant, agent id)` → the stamp of its last eviction.
    agents: moka::sync::Cache<(String, String), u64>,
    /// `(tenant, identity provider id)` → the stamp of its last eviction.
    issuers: moka::sync::Cache<(String, String), u64>,
}

/// How long an eviction's stamp is remembered: longer than any entry lives
/// ([`MAX_TTL_S`]) plus the longest a verification runs, so no entry
/// verified before the eviction can outlive the memory of it.
const EVICTION_MEMORY: Duration = Duration::from_secs(600);
/// The most evictions remembered (each a few bytes).
const MAX_EVICTIONS: u64 = 100_000;

/// The process-wide sequence of verification and eviction stamps.
static SEQ: AtomicU64 = AtomicU64::new(0);

fn next_stamp() -> u64 {
    SEQ.fetch_add(1, Ordering::AcqRel) + 1
}

impl Principal {
    /// The agent the principal is.
    fn agent_id(&self) -> &str {
        match self {
            Principal::Workload { agent, .. } => &agent.agent_id,
            Principal::Brutor { token, .. } => &token.agent_id,
        }
    }

    /// The identity provider that vouched for it, when one did.
    fn issuer(&self) -> Option<&str> {
        match self {
            Principal::Workload { agent, .. } => Some(&agent.idp_server_id),
            Principal::Brutor { .. } => None,
        }
    }
}

fn cache() -> &'static Cache {
    static CACHE: OnceLock<Cache> = OnceLock::new();
    CACHE.get_or_init(|| Cache {
        entries: moka::sync::Cache::builder()
            .max_capacity(MAX_ENTRIES)
            .time_to_live(Duration::from_secs(MAX_TTL_S as u64))
            .build(),
        tenants: DashMap::new(),
        all: AtomicU64::new(0),
        agents: moka::sync::Cache::builder()
            .max_capacity(MAX_EVICTIONS)
            .time_to_live(EVICTION_MEMORY)
            .build(),
        issuers: moka::sync::Cache::builder()
            .max_capacity(MAX_EVICTIONS)
            .time_to_live(EVICTION_MEMORY)
            .build(),
    })
}

/// Whether `principal` of `tenant_id`, verified from `stamp` on, was evicted
/// since (its agent or its issuer).
fn evicted_since(tenant_id: &str, principal: &Principal, stamp: u64) -> bool {
    let cache = cache();
    let after = |m: &moka::sync::Cache<(String, String), u64>, id: &str| {
        m.get(&(tenant_id.to_string(), id.to_string()))
            .is_some_and(|evicted| evicted >= stamp)
    };
    after(&cache.agents, principal.agent_id())
        || principal.issuer().is_some_and(|i| after(&cache.issuers, i))
}

fn key(token: &str, purpose: Purpose) -> [u8; 33] {
    let mut key = [0u8; 33];
    key[0] = match purpose {
        Purpose::Governed => 0,
        Purpose::Exchange => 1,
    };
    key[1..].copy_from_slice(&Sha256::digest(token.as_bytes()));
    key
}

fn generation(tenant_id: &str) -> (u64, u64) {
    let cache = cache();
    (
        cache.all.load(Ordering::Acquire),
        cache.tenants.get(tenant_id).map_or(0, |g| *g),
    )
}

/// Seconds added to the clock the cache reads: a test's seam, zero
/// otherwise.
static CLOCK_OFFSET_S: AtomicI64 = AtomicI64::new(0);

/// Move the cache's clock forward by `seconds`, for a test of an entry's
/// lifetime (the process's other clocks are not moved).
#[cfg(any(test, feature = "db-tests"))]
pub fn advance_clock_for_tests(seconds: i64) {
    CLOCK_OFFSET_S.fetch_add(seconds, Ordering::AcqRel);
}

// Seconds added to the clock on this thread only: a unit test's seam that
// moves no other test's clock (the unit tests share one process).
#[cfg(test)]
thread_local! {
    static THREAD_CLOCK_OFFSET_S: std::cell::Cell<i64> = const { std::cell::Cell::new(0) };
}

fn thread_clock_offset_s() -> i64 {
    #[cfg(test)]
    {
        THREAD_CLOCK_OFFSET_S.with(std::cell::Cell::get)
    }
    #[cfg(not(test))]
    {
        0
    }
}

fn now_s() -> Option<i64> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    i64::try_from(now.as_secs())
        .ok()?
        .checked_add(CLOCK_OFFSET_S.load(Ordering::Acquire))?
        .checked_add(thread_clock_offset_s())
}

/// What a verification may cache its result under: taken before it starts.
#[derive(Debug, Clone)]
pub struct Ticket {
    tenant_id: String,
    generation: (u64, u64),
    stamp: u64,
}

/// The ticket of a verification of a token of `tenant_id` about to start.
pub fn ticket(tenant_id: &str) -> Ticket {
    Ticket {
        tenant_id: tenant_id.to_string(),
        generation: generation(tenant_id),
        stamp: next_stamp(),
    }
}

/// The principal `token` verified as for `purpose` in `tenant_id`, when it
/// is cached, of the current generation and not past its time.
pub fn get(tenant_id: &str, token: &str, purpose: Purpose) -> Option<Principal> {
    let entry = cache().entries.get(&key(token, purpose))?;
    let now = now_s()?;
    (entry.tenant_id == tenant_id
        && entry.generation == generation(tenant_id)
        && now < entry.until
        && !evicted_since(tenant_id, &entry.principal, entry.stamp))
    .then(|| entry.principal.clone())
}

/// Keep `principal`, which `token` verified as for `purpose` under
/// `ticket`, until `token_exp` (epoch seconds) or for [`MAX_TTL_S`],
/// whichever is sooner. Only a verification that succeeded may be kept.
pub fn insert(
    ticket: &Ticket,
    token: &str,
    purpose: Purpose,
    token_exp: i64,
    principal: Principal,
) {
    let Some(now) = now_s() else {
        return;
    };
    let until = token_exp.min(now.saturating_add(MAX_TTL_S));
    if until <= now
        || ticket.generation != generation(&ticket.tenant_id)
        || evicted_since(&ticket.tenant_id, &principal, ticket.stamp)
    {
        return;
    }
    cache().entries.insert(
        key(token, purpose),
        Arc::new(Entry {
            tenant_id: ticket.tenant_id.clone(),
            generation: ticket.generation,
            stamp: ticket.stamp,
            until,
            principal,
        }),
    );
}

/// Forget every token of `tenant_id` that authenticates `agent_id` (a
/// workload token or a Brutor token), including one whose verification is
/// running now.
pub fn invalidate_agent(tenant_id: &str, agent_id: &str) {
    cache()
        .agents
        .insert((tenant_id.to_string(), agent_id.to_string()), next_stamp());
}

/// Forget every token of `tenant_id` the identity provider `idp_server_id`
/// vouched for, including one whose verification is running now.
pub fn invalidate_issuer(tenant_id: &str, idp_server_id: &str) {
    cache().issuers.insert(
        (tenant_id.to_string(), idp_server_id.to_string()),
        next_stamp(),
    );
}

/// Forget every token of `tenant_id`.
pub fn invalidate_tenant(tenant_id: &str) {
    *cache().tenants.entry(tenant_id.to_string()).or_insert(0) += 1;
}

/// Forget every token.
pub fn invalidate_all() {
    cache().all.fetch_add(1, Ordering::AcqRel);
    cache().entries.invalidate_all();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent(id: &str) -> Principal {
        Principal::Workload {
            agent: ResolvedAgent {
                agent_id: id.into(),
                idp_server_id: "idp".into(),
                idp_subject: "sub".into(),
                software: None,
                token_lifetime_s: 600,
                identity_expires_at: None,
                name: "agent".into(),
                credential_binding: crate::models::auth::CredentialBinding::Any,
            },
            exp: now_s().unwrap() + 600,
            kind: WorkloadKind::GenericOidc,
        }
    }

    fn agent_id(p: Option<Principal>) -> Option<String> {
        match p? {
            Principal::Workload { agent, .. } => Some(agent.agent_id),
            Principal::Brutor { .. } => None,
        }
    }

    #[test]
    fn a_hit_is_of_its_tenant_and_purpose() {
        let tenant = format!("t-{}", uuid::Uuid::new_v4());
        let token = format!("tok-{tenant}");
        let far = now_s().unwrap() + 600;
        insert(&ticket(&tenant), &token, Purpose::Governed, far, agent("a"));
        assert_eq!(
            agent_id(get(&tenant, &token, Purpose::Governed)).as_deref(),
            Some("a")
        );
        assert!(
            get(&tenant, &token, Purpose::Exchange).is_none(),
            "purpose is in the key"
        );
        assert!(
            get("other", &token, Purpose::Governed).is_none(),
            "tenant is checked"
        );
        assert!(get(&tenant, "other-token", Purpose::Governed).is_none());
    }

    #[test]
    fn a_tenant_clear_misses_every_entry_and_an_entry_taken_before_it() {
        let tenant = format!("t-{}", uuid::Uuid::new_v4());
        let far = now_s().unwrap() + 600;
        insert(&ticket(&tenant), "t1", Purpose::Governed, far, agent("a"));
        let before = ticket(&tenant);
        invalidate_tenant(&tenant);
        assert!(get(&tenant, "t1", Purpose::Governed).is_none());
        // A verification that started before the clear caches nothing.
        insert(&before, "t2", Purpose::Governed, far, agent("a"));
        assert!(get(&tenant, "t2", Purpose::Governed).is_none());
        // One that starts after it does.
        insert(&ticket(&tenant), "t2", Purpose::Governed, far, agent("a"));
        assert!(get(&tenant, "t2", Purpose::Governed).is_some());
    }

    fn workload(id: &str, idp: &str) -> Principal {
        match agent(id) {
            Principal::Workload {
                mut agent,
                exp,
                kind,
            } => {
                agent.idp_server_id = idp.into();
                Principal::Workload { agent, exp, kind }
            }
            other => other,
        }
    }

    #[test]
    fn an_agent_eviction_misses_that_agent_only() {
        let tenant = format!("t-{}", uuid::Uuid::new_v4());
        let far = now_s().unwrap() + 600;
        insert(
            &ticket(&tenant),
            "a1",
            Purpose::Governed,
            far,
            workload("a", "idp-1"),
        );
        insert(
            &ticket(&tenant),
            "b1",
            Purpose::Governed,
            far,
            workload("b", "idp-1"),
        );
        insert(
            &ticket(&tenant),
            "a-other",
            Purpose::Governed,
            far,
            workload("a", "idp-1"),
        );
        // The same agent id in another tenant is another agent.
        let other = format!("t-{}", uuid::Uuid::new_v4());
        insert(
            &ticket(&other),
            "a2",
            Purpose::Governed,
            far,
            workload("a", "idp-1"),
        );
        invalidate_agent(&tenant, "a");
        assert!(get(&tenant, "a1", Purpose::Governed).is_none());
        assert!(get(&tenant, "a-other", Purpose::Governed).is_none());
        assert!(
            get(&tenant, "b1", Purpose::Governed).is_some(),
            "another agent stays"
        );
        assert!(
            get(&other, "a2", Purpose::Governed).is_some(),
            "another tenant stays"
        );
        // Verified again after the eviction, it is kept.
        insert(
            &ticket(&tenant),
            "a1",
            Purpose::Governed,
            far,
            workload("a", "idp-1"),
        );
        assert!(get(&tenant, "a1", Purpose::Governed).is_some());
    }

    #[test]
    fn an_issuer_eviction_misses_what_it_vouched_for_only() {
        let tenant = format!("t-{}", uuid::Uuid::new_v4());
        let far = now_s().unwrap() + 600;
        insert(
            &ticket(&tenant),
            "x",
            Purpose::Governed,
            far,
            workload("a", "idp-1"),
        );
        insert(
            &ticket(&tenant),
            "y",
            Purpose::Exchange,
            far,
            workload("b", "idp-1"),
        );
        insert(
            &ticket(&tenant),
            "z",
            Purpose::Governed,
            far,
            workload("c", "idp-2"),
        );
        invalidate_issuer(&tenant, "idp-1");
        assert!(get(&tenant, "x", Purpose::Governed).is_none());
        assert!(get(&tenant, "y", Purpose::Exchange).is_none());
        assert!(
            get(&tenant, "z", Purpose::Governed).is_some(),
            "another issuer stays"
        );
    }

    #[test]
    fn an_eviction_during_a_verification_keeps_nothing() {
        let tenant = format!("t-{}", uuid::Uuid::new_v4());
        let far = now_s().unwrap() + 600;
        // Started before the agent changed, finished after: its view of the
        // agent is older than the change.
        let started = ticket(&tenant);
        invalidate_agent(&tenant, "a");
        insert(
            &started,
            "t",
            Purpose::Governed,
            far,
            workload("a", "idp-1"),
        );
        assert!(get(&tenant, "t", Purpose::Governed).is_none());
        let started = ticket(&tenant);
        invalidate_issuer(&tenant, "idp-1");
        insert(
            &started,
            "u",
            Purpose::Governed,
            far,
            workload("b", "idp-1"),
        );
        assert!(get(&tenant, "u", Purpose::Governed).is_none());
        // Another agent's verification is not touched.
        let started = ticket(&tenant);
        invalidate_agent(&tenant, "zz");
        insert(
            &started,
            "v",
            Purpose::Governed,
            far,
            workload("b", "idp-1"),
        );
        assert!(get(&tenant, "v", Purpose::Governed).is_some());
    }

    /// How long after a lifetime test reads the clock its token expires: far
    /// enough that the second boundaries a loaded machine crosses before
    /// `insert` reads the clock cannot make it due (at 1 s, one crossed
    /// boundary dropped it: core-gateway/test, ci-local 20261213-164428).
    const SOON_S: i64 = 5;

    /// Move this thread's cache clock by `seconds` (no other test's).
    fn tick_this_thread(seconds: i64) {
        THREAD_CLOCK_OFFSET_S.with(|c| c.set(c.get() + seconds));
    }

    /// The lifetime checks, with the clock `insert` reads moved
    /// `tick_before_insert` seconds past the one the test read: a second
    /// boundary crossed between the two reads.
    fn an_entry_lives_no_longer_than_its_token_with(tick_before_insert: i64) {
        let tenant = format!("t-{}", uuid::Uuid::new_v4());
        let (past, soon, far) = (
            format!("past-{tenant}"),
            format!("soon-{tenant}"),
            format!("far-{tenant}"),
        );
        let now = now_s().unwrap();
        tick_this_thread(tick_before_insert);
        // A token already due is refused: nothing is kept.
        insert(&ticket(&tenant), &past, Purpose::Governed, now, agent("a"));
        assert!(
            cache()
                .entries
                .get(&key(&past, Purpose::Governed))
                .is_none()
        );
        assert!(get(&tenant, &past, Purpose::Governed).is_none());
        // A token due soon is kept until its own expiry, not longer.
        insert(
            &ticket(&tenant),
            &soon,
            Purpose::Governed,
            now + SOON_S,
            agent("a"),
        );
        let entry = cache()
            .entries
            .get(&key(&soon, Purpose::Governed))
            .expect("a token not yet due is kept");
        assert_eq!(entry.until, now + SOON_S);
        // A token due later is kept for MAX_TTL_S at most.
        insert(
            &ticket(&tenant),
            &far,
            Purpose::Governed,
            now + 3600,
            agent("a"),
        );
        let entry = cache().entries.get(&key(&far, Purpose::Governed)).unwrap();
        assert!(entry.until <= now_s().unwrap() + MAX_TTL_S);
        tick_this_thread(-tick_before_insert);
    }

    #[test]
    fn an_entry_lives_no_longer_than_its_token() {
        an_entry_lives_no_longer_than_its_token_with(0);
    }

    #[test]
    fn an_entry_lives_no_longer_than_its_token_when_a_second_passes_before_insert() {
        an_entry_lives_no_longer_than_its_token_with(1);
    }

    #[test]
    fn a_token_that_falls_due_before_insert_reads_the_clock_is_refused() {
        let tenant = format!("t-{}", uuid::Uuid::new_v4());
        let token = format!("due-{tenant}");
        let now = now_s().unwrap();
        tick_this_thread(1);
        insert(
            &ticket(&tenant),
            &token,
            Purpose::Governed,
            now + 1,
            agent("a"),
        );
        assert!(
            cache()
                .entries
                .get(&key(&token, Purpose::Governed))
                .is_none()
        );
        tick_this_thread(-1);
    }
}
