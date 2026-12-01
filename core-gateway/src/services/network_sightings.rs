// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Network and client sightings of credentials, aggregated off the request
//! path and written in batches.
//!
//! The audit writer hands every row that **landed** (the durable INSERT
//! returned) to [`observe`]: a credential on the ladder (`api_key`,
//! `workload_token`, `brutor_token`, `x509_svid`) with a client address,
//! refused calls included. One consumer task aggregates them per tenant,
//! sighting key and network (and per client label), and upserts
//! `credential_network_sightings` and `credential_client_sightings`, which
//! the control plane's identity detector reads to raise the network
//! findings. Nothing here is on the request path, and nothing here is ever
//! an enforcement input.
//!
//! * The hand-off is a bounded channel, `try_send`, so the audit writer never
//!   waits on detection. A sighting the channel has no room for is counted
//!   (`brutor_network_sightings_dropped_total`) and its row time noted as a
//!   gap, which the audit writer writes to `sighting_gaps` right after the
//!   rows landed (`sighting_gaps`). The control plane rescans the audit log
//!   for every gap before it decides, so a burst never hides a finding.
//! * A pair this process has not written yet (not in the seen-set, a bounded
//!   cache) is flushed on the next short tick (5 s), so a credential's first
//!   use from a new network reaches the table within seconds. A pair already
//!   written accumulates and is flushed on the long tick (60 s).
//! * A flush is one `INSERT … ON CONFLICT DO UPDATE` per table and chunk;
//!   upserting a pair twice is harmless, so a restart needs no warm-up read.
//!   A failed flush puts its pairs back and retries next tick; pairs beyond
//!   the pending bound are dropped and noted as gaps (`pending_full`).
//! * `noticed_at` (database time) is set when a pair is first recorded, and
//!   again when the credential is seen on it after 30 days or more of
//!   silence (`returned_at` then records the row time of that return).
//!
//! * The writer keeps a marker in `sighting_gaps` (`writer`, no tenant) over
//!   the row times it holds unwritten, in its pending set or still in the
//!   hand-off, renewed every short tick and removed when it stops with
//!   nothing unwritten. A row older than the marker's window is covered
//!   before it is handed over (the audit writer widens the marker first). A
//!   marker no longer renewed is a writer that died: the detector rescans its
//!   window for every tenant.
//!
//! Sightings are therefore never lost to load or to a crash, only delayed;
//! call counts are a detection aid, not a ledger.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use brutor_time::UtcDateTime;
use moka::sync::Cache;
use sqlx::PgPool;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::models::db::ProxyLogInsert;
use crate::services::sighting_gaps::{self, GapBook, Reason};
use crate::services::source_network;

/// Sightings waiting for the consumer.
pub const CHANNEL_CAPACITY: usize = 50_000;
/// How often new pairs are flushed.
pub const NEW_PAIR_FLUSH: Duration = Duration::from_secs(5);
/// How often every pending pair is flushed.
pub const KNOWN_PAIR_FLUSH: Duration = Duration::from_secs(60);
/// Pairs remembered as written, per dimension.
const SEEN_CAPACITY: u64 = 100_000;
/// How long a written pair is remembered.
const SEEN_TTL: Duration = Duration::from_secs(3600);
/// Pending pairs held across failed flushes, both dimensions together.
pub const PENDING_MAX: usize = 200_000;
/// Pairs per statement.
const CHUNK: usize = 1_000;

static DROPPED: AtomicU64 = AtomicU64::new(0);

/// One landed audit row, reduced to what detection reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sighting {
    pub tenant_id: String,
    pub key: String,
    pub source_network: String,
    pub network_class: &'static str,
    /// The label of the address (`aws:<region>`, `as<asn>:<CC>`), when the
    /// classification gave one.
    pub network_label: Option<Arc<str>>,
    pub client_label: String,
    pub at: UtcDateTime,
}

impl Sighting {
    /// The sighting of `log`, or `None` when the row is not sighted: no
    /// credential on the ladder, no reference, or no network stamped on it
    /// (no client address, one that does not parse). The network, class
    /// and label are the ones the writer stamped on the row, never computed
    /// again: the sighting and the row always agree.
    pub fn of(log: &ProxyLogInsert) -> Option<Self> {
        let key = source_network::sighting_key(
            log.credential_kind.as_deref()?,
            log.credential_ref.as_deref()?,
        )?;
        let facts = log.network.facts()?;
        Some(Self {
            tenant_id: log.tenant_id.clone(),
            key,
            source_network: facts.source_network.clone(),
            network_class: facts.network_class.as_str(),
            network_label: facts.network_label.clone(),
            client_label: source_network::client_label(log.user_agent.as_deref()),
            at: log.timestamp,
        })
    }
}

/// The micros of a time, for the atomics.
fn micros(at: UtcDateTime) -> i64 {
    at.unix_micros()
}

fn from_micros(m: i64) -> UtcDateTime {
    UtcDateTime::from_unix_micros(m).unwrap_or_else(UtcDateTime::now)
}

/// What the audit writer and the sightings writer share: the channel, the
/// gaps, and what is in flight between them.
#[derive(Clone)]
pub struct Handoff {
    tx: mpsc::Sender<Sighting>,
    pub gaps: Arc<GapBook>,
    flight: Arc<Flight>,
}

/// The batches handed over and not yet known to be taken by the sightings
/// writer, each with the earliest row time it holds and whether all of its
/// sends are done; and the window start the writer's marker holds in the
/// database. Several audit tasks hand over at once, so what is taken is
/// known only when the writer finds the hand-off empty after the batch's
/// sends were done.
struct Flight {
    next: AtomicU64,
    batches: Mutex<VecDeque<Batch>>,
    /// The marker's `window_from` as last written (micros; `i64::MAX` before
    /// the first renewal).
    durable_from: AtomicI64,
    /// The marker's id.
    marker: String,
}

impl Handoff {
    /// A hand-off of `capacity` sightings, and its receiving end.
    pub fn channel(capacity: usize) -> (Self, mpsc::Receiver<Sighting>) {
        let (tx, rx) = mpsc::channel(capacity.max(1));
        let handoff = Self {
            tx,
            gaps: Arc::new(GapBook::new()),
            flight: Arc::new(Flight {
                next: AtomicU64::new(0),
                batches: Mutex::new(VecDeque::new()),
                durable_from: AtomicI64::new(i64::MAX),
                marker: sighting_gaps::marker_id(),
            }),
        };
        (handoff, rx)
    }

    /// The id of this writer's marker in `sighting_gaps`.
    pub fn marker_id(&self) -> &str {
        &self.flight.marker
    }

    /// The batches whose sends are all done, by id.
    fn done_batches(&self) -> Vec<u64> {
        self.flight
            .batches
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .filter(|b| b.done)
            .map(|b| b.id)
            .collect()
    }

    /// The earliest row time handed over and not known to be taken. `taken`:
    /// batches whose sends were done before the hand-off was found empty
    /// (`done_batches` read first, then the emptiness), now in the writer.
    fn in_flight_from(&self, taken: &[u64]) -> Option<UtcDateTime> {
        let mut batches = self
            .flight
            .batches
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        batches.retain(|b| !taken.contains(&b.id));
        // Bounded while the hand-off is never found empty: the oldest done
        // batches merge into one, keeping the earliest time.
        while batches.len() > MAX_TRACKED_BATCHES {
            let (Some(a), Some(b)) = (batches.pop_front(), batches.pop_front()) else {
                break;
            };
            batches.push_front(Batch {
                id: a.id.min(b.id),
                earliest: a.earliest.min(b.earliest),
                done: a.done && b.done,
            });
        }
        batches.iter().map(|b| b.earliest).min().map(from_micros)
    }

    fn mark_done(&self, id: u64) {
        let mut batches = self
            .flight
            .batches
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(b) = batches.iter_mut().find(|b| b.id == id) {
            b.done = true;
        }
    }
}

/// Batches tracked in flight at most.
const MAX_TRACKED_BATCHES: usize = 4_096;

struct Batch {
    id: u64,
    earliest: i64,
    done: bool,
}

/// Hand the sightings of `rows` (rows that landed) to the sightings writer,
/// and make every one of them durable somewhere: written by the writer, or
/// covered by its marker, or noted as a gap and written before this returns.
/// Never waits on the writer.
pub async fn observe<'a>(
    db: &PgPool,
    handoff: &Handoff,
    rows: impl IntoIterator<Item = &'a ProxyLogInsert>,
) {
    let sightings: Vec<Sighting> = rows.into_iter().filter_map(Sighting::of).collect();
    let Some(earliest) = sightings.iter().map(|s| micros(s.at)).min() else {
        return;
    };
    let flight = &handoff.flight;
    // In flight before it is sent, so a renewal never moves the marker past it.
    let id = flight.next.fetch_add(1, Ordering::AcqRel);
    flight
        .batches
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .push_back(Batch {
            id,
            earliest,
            done: false,
        });
    // A row older than the marker's window (a spooled batch replayed, a
    // writer far behind) widens the marker before it is handed over: a crash
    // between the two must not leave it uncovered.
    if earliest < flight.durable_from.load(Ordering::Acquire) {
        widen_marker(db, handoff, from_micros(earliest)).await;
    }
    let mut lost = 0u64;
    for sighting in sightings {
        let (tenant, at) = (sighting.tenant_id.clone(), sighting.at);
        if handoff.tx.try_send(sighting).is_err() {
            // Full, or the writer is gone: noted, and written below.
            handoff.gaps.note(&tenant, Reason::ChannelFull, at, at, 1);
            lost += 1;
        }
    }
    handoff.mark_done(id);
    if lost > 0 {
        metrics::counter!("brutor_network_sightings_dropped_total").increment(lost);
        let before = DROPPED.fetch_add(lost, Ordering::Relaxed);
        if before == 0 || before / 10_000 != (before + lost) / 10_000 {
            tracing::warn!(
                "network sightings hand-off full; their windows are recorded for a rescan"
            );
        }
        handoff.gaps.write_logged(db).await;
    }
}

/// Lower the marker's window start to `from` (never raise it), before rows
/// that old are handed over.
async fn widen_marker(db: &PgPool, handoff: &Handoff, from: UtcDateTime) {
    let result: Result<UtcDateTime, sqlx::Error> = sqlx::query_scalar(
        "INSERT INTO sighting_gaps (id, tenant_id, reason, window_from, window_to, dropped) \
         VALUES ($1, NULL, 'writer', $2, $2, 0) \
         ON CONFLICT (id) DO UPDATE SET window_from = LEAST(sighting_gaps.window_from, EXCLUDED.window_from), \
           updated_at = now(), rescanned_at = NULL \
         RETURNING window_from",
    )
    .bind(handoff.marker_id())
    .bind(from)
    .fetch_one(db)
    .await;
    match result {
        Ok(at) => handoff
            .flight
            .durable_from
            .store(micros(at), Ordering::Release),
        Err(e) => tracing::error!(error = %e, "the sightings marker could not be widened"),
    }
}

/// Renew the writer's marker over what it holds unwritten: its pending set
/// (`pending_from`) and what is still in the hand-off. A start someone else
/// lowered since the last renewal is kept; the next renewal takes it in.
async fn renew_marker(
    db: &PgPool,
    handoff: &Handoff,
    pending_from: Option<UtcDateTime>,
    in_flight_from: Option<UtcDateTime>,
    now: UtcDateTime,
) {
    let flight = &handoff.flight;
    let from = [pending_from, in_flight_from, Some(now)]
        .into_iter()
        .flatten()
        .min()
        .unwrap_or(now);
    let previous = flight.durable_from.load(Ordering::Acquire);
    let result: Result<UtcDateTime, sqlx::Error> = sqlx::query_scalar(
        "INSERT INTO sighting_gaps (id, tenant_id, reason, window_from, window_to, dropped) \
         VALUES ($1, NULL, 'writer', $2, $3, 0) \
         ON CONFLICT (id) DO UPDATE SET \
           window_from = CASE WHEN sighting_gaps.window_from < $4 \
                              THEN LEAST(sighting_gaps.window_from, EXCLUDED.window_from) \
                              ELSE EXCLUDED.window_from END, \
           window_to = GREATEST(EXCLUDED.window_to, CASE WHEN sighting_gaps.window_from < $4 \
                              THEN sighting_gaps.window_to ELSE EXCLUDED.window_to END), \
           updated_at = now(), rescanned_at = NULL \
         RETURNING window_from",
    )
    .bind(handoff.marker_id())
    .bind(from)
    .bind(now.max(from))
    .bind(from_micros(if previous == i64::MAX {
        micros(from)
    } else {
        previous
    }))
    .fetch_one(db)
    .await;
    match result {
        Ok(at) => flight.durable_from.store(micros(at), Ordering::Release),
        Err(e) => {
            tracing::warn!(error = %e, "the sightings marker could not be renewed; will retry")
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct NetworkPair {
    tenant_id: String,
    key: String,
    network: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ClientPair {
    tenant_id: String,
    key: String,
    label: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
    first: UtcDateTime,
    last: UtcDateTime,
    calls: i64,
    /// The class and label of the latest address seen (network pairs only).
    class: &'static str,
    label: Option<Arc<str>>,
}

impl Seen {
    fn new(s: &Sighting) -> Self {
        Self {
            first: s.at,
            last: s.at,
            calls: 1,
            class: s.network_class,
            label: s.network_label.clone(),
        }
    }

    fn merge(&mut self, other: &Seen) {
        self.first = self.first.min(other.first);
        if other.last >= self.last {
            self.last = other.last;
            self.class = other.class;
            self.label = other.label.clone();
        }
        self.calls += other.calls;
    }
}

/// The consumer's state: what is pending, and what this process has
/// already written.
pub struct Aggregator {
    networks: HashMap<NetworkPair, Seen>,
    clients: HashMap<ClientPair, Seen>,
    seen_networks: Cache<NetworkPair, ()>,
    seen_clients: Cache<ClientPair, ()>,
    gaps: Arc<GapBook>,
    bound: usize,
}

/// Which pending pairs a flush takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Take {
    /// Only pairs this process has not written yet.
    New,
    /// Every pending pair.
    All,
}

impl Aggregator {
    /// An aggregator that notes what it must drop in `gaps`.
    pub fn new(gaps: Arc<GapBook>) -> Self {
        Self::with_bound(gaps, PENDING_MAX)
    }

    /// The same, holding at most `bound` pending pairs across failed flushes.
    pub fn with_bound(gaps: Arc<GapBook>, bound: usize) -> Self {
        Self {
            networks: HashMap::new(),
            clients: HashMap::new(),
            seen_networks: seen_set(),
            seen_clients: seen_set(),
            gaps,
            bound,
        }
    }

    /// The earliest row time of a pending pair.
    pub fn pending_from(&self) -> Option<UtcDateTime> {
        self.networks
            .values()
            .chain(self.clients.values())
            .map(|s| s.first)
            .min()
    }

    /// Count one sighting.
    pub fn add(&mut self, s: &Sighting) {
        let seen = Seen::new(s);
        let pair = NetworkPair {
            tenant_id: s.tenant_id.clone(),
            key: s.key.clone(),
            network: s.source_network.clone(),
        };
        self.networks
            .entry(pair)
            .and_modify(|v| v.merge(&seen))
            .or_insert_with(|| seen.clone());
        let pair = ClientPair {
            tenant_id: s.tenant_id.clone(),
            key: s.key.clone(),
            label: s.client_label.clone(),
        };
        self.clients
            .entry(pair)
            .and_modify(|v| v.merge(&seen))
            .or_insert(seen);
    }

    /// Pairs waiting to be written, both dimensions together.
    pub fn pending(&self) -> usize {
        self.networks.len() + self.clients.len()
    }

    /// Write the pending pairs `take` selects. On failure they are put back
    /// (up to the pending bound; beyond it they are dropped and counted) and
    /// the error is returned. Returns the pairs written.
    pub async fn flush(&mut self, db: &PgPool, take: Take) -> Result<usize, sqlx::Error> {
        let networks = take_pairs(&mut self.networks, &self.seen_networks, take);
        let clients = take_pairs(&mut self.clients, &self.seen_clients, take);
        if networks.is_empty() && clients.is_empty() {
            return Ok(0);
        }
        let mut written = 0;
        let mut failed: Option<sqlx::Error> = None;
        for chunk in networks.chunks(CHUNK) {
            match upsert_networks(db, chunk).await {
                Ok(()) => {
                    written += chunk.len();
                    for (pair, _) in chunk {
                        self.seen_networks.insert(pair.clone(), ());
                    }
                }
                Err(e) => {
                    restore(&mut self.networks, chunk);
                    failed = Some(e);
                }
            }
        }
        for chunk in clients.chunks(CHUNK) {
            match upsert_clients(db, chunk).await {
                Ok(()) => {
                    written += chunk.len();
                    for (pair, _) in chunk {
                        self.seen_clients.insert(pair.clone(), ());
                    }
                }
                Err(e) => {
                    restore(&mut self.clients, chunk);
                    failed = Some(e);
                }
            }
        }
        self.bound();
        match failed {
            Some(e) => Err(e),
            None => Ok(written),
        }
    }

    /// Drop pending pairs beyond the bound (a database that has been down
    /// for long): new sightings keep arriving, memory must not grow without
    /// limit. What is dropped is noted as a gap, per tenant, over the row
    /// times of the dropped pairs.
    fn bound(&mut self) {
        let over = self.pending().saturating_sub(self.bound);
        if over == 0 {
            return;
        }
        let from_clients = over.min(self.clients.len());
        for (pair, seen) in drop_some(&mut self.clients, from_clients) {
            self.gaps.note(
                &pair.tenant_id,
                Reason::PendingFull,
                seen.first,
                seen.last,
                seen.calls,
            );
        }
        for (pair, seen) in drop_some(&mut self.networks, over - from_clients) {
            self.gaps.note(
                &pair.tenant_id,
                Reason::PendingFull,
                seen.first,
                seen.last,
                seen.calls,
            );
        }
        metrics::counter!("brutor_network_sightings_dropped_total").increment(over as u64);
        tracing::error!(
            dropped = over,
            "network sightings could not be written and exceeded the pending bound; dropped"
        );
    }
}

fn seen_set<P: Eq + std::hash::Hash + Send + Sync + 'static>() -> Cache<P, ()> {
    Cache::builder()
        .max_capacity(SEEN_CAPACITY)
        .time_to_live(SEEN_TTL)
        .build()
}

fn take_pairs<P: Clone + Eq + std::hash::Hash + Send + Sync + 'static>(
    pending: &mut HashMap<P, Seen>,
    seen: &Cache<P, ()>,
    take: Take,
) -> Vec<(P, Seen)> {
    match take {
        Take::All => pending.drain().collect(),
        Take::New => {
            let new: Vec<P> = pending
                .keys()
                .filter(|p| !seen.contains_key(*p))
                .cloned()
                .collect();
            new.into_iter()
                .filter_map(|p| pending.remove_entry(&p))
                .collect()
        }
    }
}

fn restore<P: Clone + Eq + std::hash::Hash>(pending: &mut HashMap<P, Seen>, chunk: &[(P, Seen)]) {
    for (pair, seen) in chunk {
        pending
            .entry(pair.clone())
            .and_modify(|v| v.merge(seen))
            .or_insert_with(|| seen.clone());
    }
}

fn drop_some<P: Clone + Eq + std::hash::Hash>(
    pending: &mut HashMap<P, Seen>,
    n: usize,
) -> Vec<(P, Seen)> {
    let doomed: Vec<P> = pending.keys().take(n).cloned().collect();
    doomed
        .into_iter()
        .filter_map(|p| pending.remove_entry(&p))
        .collect()
}

/// The upsert both tables share after their identifying columns: the
/// earliest and latest times, the count, and the 30-day return rule.
const NETWORK_UPSERT: &str = "INSERT INTO credential_network_sightings AS s \
       (tenant_id, credential_ref, source_network, network_class, network_label, first_seen, \
        last_seen, calls) \
     SELECT v.t, v.k, v.n, v.c, v.lb, v.f, v.l, v.calls \
       FROM UNNEST($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], \
                   $6::timestamptz[], $7::timestamptz[], $8::bigint[]) AS v(t, k, n, c, lb, f, l, calls) \
      WHERE EXISTS (SELECT 1 FROM tenants WHERE id = v.t) \
     ON CONFLICT (tenant_id, credential_ref, source_network) DO UPDATE SET \
       last_seen = GREATEST(s.last_seen, EXCLUDED.last_seen), \
       first_seen = LEAST(s.first_seen, EXCLUDED.first_seen), \
       calls = s.calls + EXCLUDED.calls, \
       network_class = CASE WHEN EXCLUDED.last_seen >= s.last_seen \
                            THEN EXCLUDED.network_class ELSE s.network_class END, \
       network_label = CASE WHEN EXCLUDED.last_seen >= s.last_seen \
                            THEN EXCLUDED.network_label ELSE s.network_label END, \
       returned_at = CASE WHEN EXCLUDED.first_seen > s.last_seen + interval '30 days' \
                          THEN EXCLUDED.first_seen ELSE s.returned_at END, \
       noticed_at = CASE WHEN EXCLUDED.first_seen > s.last_seen + interval '30 days' \
                         THEN now() ELSE s.noticed_at END";

const CLIENT_UPSERT: &str = "INSERT INTO credential_client_sightings AS s \
       (tenant_id, credential_ref, client_label, first_seen, last_seen, calls) \
     SELECT v.t, v.k, v.c, v.f, v.l, v.calls \
       FROM UNNEST($1::text[], $2::text[], $3::text[], $4::timestamptz[], \
                   $5::timestamptz[], $6::bigint[]) AS v(t, k, c, f, l, calls) \
      WHERE EXISTS (SELECT 1 FROM tenants WHERE id = v.t) \
     ON CONFLICT (tenant_id, credential_ref, client_label) DO UPDATE SET \
       last_seen = GREATEST(s.last_seen, EXCLUDED.last_seen), \
       first_seen = LEAST(s.first_seen, EXCLUDED.first_seen), \
       calls = s.calls + EXCLUDED.calls, \
       noticed_at = CASE WHEN EXCLUDED.first_seen > s.last_seen + interval '30 days' \
                         THEN now() ELSE s.noticed_at END";

async fn upsert_networks(db: &PgPool, chunk: &[(NetworkPair, Seen)]) -> Result<(), sqlx::Error> {
    let (mut t, mut k, mut n, mut c) = (vec![], vec![], vec![], vec![]);
    let (mut lb, mut f, mut l, mut calls) = (vec![], vec![], vec![], vec![]);
    for (pair, seen) in chunk {
        t.push(pair.tenant_id.as_str());
        k.push(pair.key.as_str());
        n.push(pair.network.as_str());
        c.push(seen.class);
        lb.push(seen.label.as_deref());
        f.push(seen.first);
        l.push(seen.last);
        calls.push(seen.calls);
    }
    sqlx::query(NETWORK_UPSERT)
        .bind(&t)
        .bind(&k)
        .bind(&n)
        .bind(&c)
        .bind(&lb)
        .bind(&f)
        .bind(&l)
        .bind(&calls)
        .execute(db)
        .await
        .map(|_| ())
}

async fn upsert_clients(db: &PgPool, chunk: &[(ClientPair, Seen)]) -> Result<(), sqlx::Error> {
    let (mut t, mut k, mut c) = (vec![], vec![], vec![]);
    let (mut f, mut l, mut calls) = (vec![], vec![], vec![]);
    for (pair, seen) in chunk {
        t.push(pair.tenant_id.as_str());
        k.push(pair.key.as_str());
        c.push(pair.label.as_str());
        f.push(seen.first);
        l.push(seen.last);
        calls.push(seen.calls);
    }
    sqlx::query(CLIENT_UPSERT)
        .bind(&t)
        .bind(&k)
        .bind(&c)
        .bind(&f)
        .bind(&l)
        .bind(&calls)
        .execute(db)
        .await
        .map(|_| ())
}

/// The two flush intervals: new pairs, and every pair.
#[derive(Debug, Clone, Copy)]
pub struct Intervals {
    pub new_pairs: Duration,
    pub all_pairs: Duration,
}

impl Default for Intervals {
    fn default() -> Self {
        Self {
            new_pairs: NEW_PAIR_FLUSH,
            all_pairs: KNOWN_PAIR_FLUSH,
        }
    }
}

/// The consumer: aggregate what arrives, flush on the two ticks, write the
/// gaps and renew the marker on the short one, and flush everything once
/// more when `shutdown` fires (after the audit writer has landed its last
/// rows, so their sightings are in the channel). The marker is removed only
/// when nothing is left unwritten.
pub async fn consume(
    db: PgPool,
    shutdown: CancellationToken,
    mut rx: mpsc::Receiver<Sighting>,
    handoff: Handoff,
    intervals: Intervals,
) {
    let mut agg = Aggregator::new(handoff.gaps.clone());
    let mut short = tokio::time::interval(intervals.new_pairs);
    short.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut long = tokio::time::interval(intervals.all_pairs);
    long.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            got = rx.recv() => match got {
                Some(s) => agg.add(&s),
                None => break,
            },
            _ = short.tick() => {
                flush_logged(&mut agg, &db, Take::New).await;
                handoff.gaps.write_logged(&db).await;
                let done = handoff.done_batches();
                let taken = if rx.is_empty() { done } else { Vec::new() };
                let in_flight = handoff.in_flight_from(&taken);
                renew_marker(&db, &handoff, agg.pending_from(), in_flight, UtcDateTime::now()).await;
            }
            _ = long.tick() => flush_logged(&mut agg, &db, Take::All).await,
        }
    }
    let done = handoff.done_batches();
    while let Ok(s) = rx.try_recv() {
        agg.add(&s);
    }
    let taken = if rx.is_empty() { done } else { Vec::new() };
    let in_flight = handoff.in_flight_from(&taken);
    let flushed = match agg.flush(&db, Take::All).await {
        Ok(n) => {
            if n > 0 {
                tracing::info!(pairs = n, "network sightings flushed on shutdown");
            }
            true
        }
        Err(e) => {
            tracing::warn!(error = %e, "final network sightings flush failed");
            false
        }
    };
    let gaps_written = handoff.gaps.write(&db).await.is_ok();
    if flushed && gaps_written && agg.pending() == 0 && in_flight.is_none() {
        if let Err(e) = sighting_gaps::remove_marker(&db, handoff.marker_id()).await {
            tracing::warn!(error = %e, "the sightings marker could not be removed; it will be rescanned");
        }
    } else {
        // Left behind on purpose: the detector rescans its window once it is
        // no longer renewed.
        renew_marker(
            &db,
            &handoff,
            agg.pending_from(),
            in_flight,
            UtcDateTime::now(),
        )
        .await;
    }
}

async fn flush_logged(agg: &mut Aggregator, db: &PgPool, take: Take) {
    if let Err(e) = agg.flush(db, take).await {
        tracing::warn!(error = %e, pending = agg.pending(), "network sightings flush failed; will retry");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    fn sighting(key: &str, ip: &str, ua: &str, secs: i64) -> Sighting {
        let ip: IpAddr = ip.parse().unwrap();
        Sighting {
            tenant_id: "t".into(),
            key: key.into(),
            source_network: source_network::prefix(ip),
            network_class: source_network::classify(ip).as_str(),
            network_label: None,
            client_label: source_network::client_label(Some(ua)),
            at: UtcDateTime::from_unix(1_800_000_000 + secs, 0).unwrap(),
        }
    }

    fn key_row(ip: &str) -> ProxyLogInsert {
        let mut row = crate::services::proxy_logger::build_proxy_log(
            "mcp",
            &crate::models::auth::make_auth_context(crate::models::auth::AuthType::ApiKey, "t"),
            "POST",
            "/v1/proxy/mcp/s",
            None,
            None,
            200,
            1.0,
            true,
            None,
            "corr",
        );
        row.credential_kind = Some("api_key".into());
        row.credential_ref = Some("api_key:k".into());
        row.client_ip = Some(ip.into());
        row.user_agent = Some("curl/8.7.1".into());
        row
    }

    /// A sighting is what the writer stamped on the row, never a second
    /// classification: a cloud address carries the class and label of the
    /// snapshot the row was stamped under.
    #[test]
    fn a_sighting_reads_the_rows_stamp() {
        let mut row = key_row("198.51.100.7");
        row.network = source_network::NetworkStamp::Facts(source_network::NetworkFacts {
            source_network: "198.51.100.0/24".into(),
            network_class: source_network::NetworkClass::Cloud,
            network_label: Some(Arc::from("aws:eu-west-1")),
        });
        let seen = Sighting::of(&row).expect("a sighting");
        assert_eq!(
            (
                seen.source_network.as_str(),
                seen.network_class,
                seen.network_label.as_deref()
            ),
            ("198.51.100.0/24", "cloud", Some("aws:eu-west-1"))
        );
        assert_eq!(seen.client_label, "curl/8");
    }

    /// A row the writer has not stamped, or stamped with no network, is not
    /// sighted, whatever its client address says.
    #[test]
    fn a_row_without_a_stamped_network_is_not_sighted() {
        for stamp in [
            source_network::NetworkStamp::Unstamped,
            source_network::NetworkStamp::NoAddress,
        ] {
            let mut row = key_row("203.0.113.9");
            row.network = stamp.clone();
            assert_eq!(Sighting::of(&row), None, "{stamp:?}");
        }
    }

    #[test]
    fn calls_of_one_network_are_one_pair() {
        let mut agg = Aggregator::new(Arc::new(GapBook::new()));
        agg.add(&sighting("api_key:a", "203.0.113.1", "curl/8.1", 5));
        agg.add(&sighting("api_key:a", "203.0.113.200", "curl/8.2", 1));
        agg.add(&sighting("api_key:a", "198.51.100.7", "curl/8.2", 3));
        assert_eq!(agg.networks.len(), 2);
        assert_eq!(agg.clients.len(), 1);
        let pair = NetworkPair {
            tenant_id: "t".into(),
            key: "api_key:a".into(),
            network: "203.0.113.0/24".into(),
        };
        let seen = &agg.networks[&pair];
        assert_eq!(
            (
                seen.calls,
                seen.first.unix_seconds() - 1_800_000_000,
                seen.last.unix_seconds() - 1_800_000_000
            ),
            (2, 1, 5)
        );
    }

    #[test]
    fn the_class_is_the_latest_address_s() {
        let mut agg = Aggregator::new(Arc::new(GapBook::new()));
        let mut latest = sighting("api_key:a", "10.0.0.1", "x", 9);
        latest.network_label = Some(Arc::from("aws:eu-west-1"));
        agg.add(&latest);
        let mut late = sighting("api_key:a", "10.0.0.2", "x", 1);
        late.network_class = "other";
        late.network_label = Some(Arc::from("as64500"));
        agg.add(&late);
        let seen = agg.networks.values().next().unwrap();
        assert_eq!(
            (seen.class, seen.label.as_deref()),
            ("private", Some("aws:eu-west-1"))
        );
    }

    #[test]
    fn a_new_flush_takes_only_unwritten_pairs() {
        let mut agg = Aggregator::new(Arc::new(GapBook::new()));
        agg.add(&sighting("api_key:a", "203.0.113.1", "x", 1));
        agg.add(&sighting("api_key:b", "203.0.113.1", "x", 1));
        let written = NetworkPair {
            tenant_id: "t".into(),
            key: "api_key:a".into(),
            network: "203.0.113.0/24".into(),
        };
        agg.seen_networks.insert(written.clone(), ());
        let taken = take_pairs(&mut agg.networks, &agg.seen_networks, Take::New);
        assert_eq!(taken.len(), 1);
        assert_eq!(taken[0].0.key, "api_key:b");
        assert!(agg.networks.contains_key(&written));
        let rest = take_pairs(&mut agg.networks, &agg.seen_networks, Take::All);
        assert_eq!(rest.len(), 1);
        assert!(agg.networks.is_empty());
    }

    #[test]
    fn pairs_beyond_the_bound_are_dropped_as_noted_gaps() {
        let gaps = Arc::new(GapBook::new());
        // Two network pairs and two client pairs, room for one: three are
        // dropped, from both dimensions, and every one is noted.
        let mut agg = Aggregator::with_bound(gaps.clone(), 1);
        agg.add(&sighting("api_key:a", "203.0.113.1", "x", 1));
        agg.add(&sighting("api_key:b", "198.51.100.1", "y", 7));
        agg.bound();
        assert_eq!(agg.pending(), 1);
        assert!(agg.clients.is_empty(), "client pairs go first");
        let rows = gaps.unwritten();
        assert_eq!(rows.len(), 1);
        let gap = &rows[0];
        assert_eq!(
            (gap.tenant_id.as_str(), gap.reason),
            ("t", Reason::PendingFull)
        );
        assert_eq!(gap.dropped, 3, "two client pairs and one network pair");
        assert_eq!(
            (
                gap.from.unix_seconds() - 1_800_000_000,
                gap.to.unix_seconds() - 1_800_000_000
            ),
            (1, 7)
        );
    }

    #[test]
    fn a_batch_is_in_flight_until_its_sends_are_done_and_the_hand_off_found_empty() {
        let (handoff, _rx) = Handoff::channel(8);
        for (id, earliest) in [(0, 100), (1, 50)] {
            handoff.flight.batches.lock().unwrap().push_back(Batch {
                id,
                earliest,
                done: false,
            });
        }
        // Nothing done: both in flight, whatever the hand-off says.
        let done = handoff.done_batches();
        assert_eq!(handoff.in_flight_from(&done).map(micros), Some(50));
        handoff.mark_done(1);
        // Done, but the hand-off was not found empty: still in flight.
        assert_eq!(handoff.in_flight_from(&[]).map(micros), Some(50));
        // Done and found empty: taken.
        let done = handoff.done_batches();
        assert_eq!(done, vec![1]);
        assert_eq!(handoff.in_flight_from(&done).map(micros), Some(100));
    }

    #[test]
    fn restored_pairs_merge_with_what_arrived_since() {
        let mut agg = Aggregator::new(Arc::new(GapBook::new()));
        agg.add(&sighting("api_key:a", "203.0.113.1", "x", 1));
        let taken = take_pairs(&mut agg.networks, &agg.seen_networks, Take::All);
        agg.add(&sighting("api_key:a", "203.0.113.9", "x", 7));
        restore(&mut agg.networks, &taken);
        let seen = agg.networks.values().next().unwrap();
        assert_eq!(seen.calls, 2);
        assert_eq!(seen.first.unix_seconds() - 1_800_000_000, 1);
        assert_eq!(seen.last.unix_seconds() - 1_800_000_000, 7);
    }
}
