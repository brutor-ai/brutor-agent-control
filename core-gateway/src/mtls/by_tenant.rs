// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # The mTLS listener where every tenant has an address of its own
//!
//! In an installation whose tenants have addresses
//! (`services::address::TenantAddresses`), a connection of the mTLS listener
//! belongs to one tenant from its first bytes: the client names the address in
//! the handshake (SNI), the tenant is looked up **before** a certificate is
//! asked for, and the handshake is verified against that tenant's authorities
//! and no other's. This module holds what such a listener counts and holds;
//! `mtls::listener` drives it, `mtls::server_config` makes the configuration
//! of each tenant.
//!
//! * [`Unfinished`]: the handshakes in progress. When there is no room, one
//!   gives way to the newcomer, of whoever holds the most: a stranger who
//!   opens connections and falls silent stands in nobody's way but its own.
//! * [`Open`]: the connections a tenant has open in this process, and the most
//!   it may have. A [`Place`] is taken when a certificate of the tenant's has
//!   been proved, so that no stranger can use one up, and is given back when
//!   the connection is gone, however it ends.
//! * [`HeldStream`]: the connection's bytes, with the place, for as long as
//!   anybody reads or writes them: also after an upgrade to a WebSocket. When
//!   the tenant is stopped, what did not end by itself within
//!   [`CUT_AFTER`] is cut here.
//!
//! Where tenants have no addresses none of this is used.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::{IpAddr, Ipv6Addr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use serde_json::json;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::OwnedSemaphorePermit;
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};

use crate::services::SharedState;
use crate::services::address::TenantAddresses;
use crate::services::assurance_inbox::{SEV_WARNING, raise_item};
use crate::services::open_work::Hold;

/// How long a connection of a tenant that was stopped has to end by itself.
/// The stop is noticed within 6 seconds and has to be over within 30.
pub const CUT_AFTER: Duration = Duration::from_secs(15);
/// Of the handshakes in progress, one tenant has at most one in so many.
const TENANTS_PART: usize = 4;
/// How often a tenant is told again that connections of it were closed.
const TOLD_EVERY: Duration = Duration::from_secs(600);

/// Whose a connection is, before a certificate is asked for.
#[derive(Debug)]
pub struct OwnConnection {
    pub tenant_id: String,
    /// The host the connection was opened for. Every request on it has to be
    /// for the same.
    pub host: Arc<str>,
    /// How many connections the tenant may have open in this process.
    pub most: usize,
    /// Stopped when the tenant is.
    pub hold: Hold,
}

/// Why a connection is closed before a certificate is asked for. The client
/// is told nothing, in every case the same.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TurnedAway {
    /// It names no host.
    NoName,
    /// The host is nobody's.
    UnknownName,
    /// The tenant is stopped, or may have no such connection.
    NotServed,
    /// Whose the host is cannot be read now.
    Unavailable,
}

impl TurnedAway {
    /// As the metric labels it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoName => "no_name",
            Self::UnknownName => "unknown_name",
            Self::NotServed => "tenant_not_served",
            Self::Unavailable => "unavailable",
        }
    }
}

/// What the listener needs of an installation whose tenants have addresses.
pub(super) struct ByTenant {
    pub(super) addresses: Arc<dyn TenantAddresses>,
    pub(super) state: SharedState,
    pub(super) unfinished: Arc<Unfinished>,
    pub(super) open: Arc<Open>,
    told: Mutex<HashMap<String, Instant>>,
}

impl ByTenant {
    pub(super) fn new(
        addresses: Arc<dyn TenantAddresses>,
        state: SharedState,
        most_unfinished: usize,
    ) -> Self {
        Self {
            addresses,
            state,
            unfinished: Unfinished::new(most_unfinished),
            open: Arc::default(),
            told: Mutex::default(),
        }
    }

    /// A connection of the tenant's own agents was closed because it has as
    /// many as it may: said in the log and in the tenant's Assurance Inbox,
    /// once in [`TOLD_EVERY`].
    pub(super) async fn tell_full(&self, own: &OwnConnection) {
        {
            let mut told = self.told.lock().unwrap_or_else(PoisonError::into_inner);
            told.retain(|_, at| at.elapsed() < TOLD_EVERY);
            if told.contains_key(&own.tenant_id) {
                return;
            }
            told.insert(own.tenant_id.clone(), Instant::now());
        }
        tracing::info!(
            tenant_id = %own.tenant_id, most = own.most,
            "mTLS connection closed: the tenant has as many open as it may"
        );
        raise_item(
            &self.state.db,
            &own.tenant_id,
            None,
            super::bundle_signals::CATEGORY,
            SEV_WARNING,
            FULL_FINGERPRINT,
            &format!(
                "Mutual TLS connections were closed: the limit of {} open connections is reached",
                own.most
            ),
            json!({
                "limit": "max_mtls_connections",
                "maximum": own.most,
                "address": format!("https://{}", own.host),
                "counted": "open connections to the mutual TLS address, for each gateway instance",
                "what_to_do": "Let your agents keep fewer connections open and use them again, \
                               or ask for a higher limit.",
            }),
        )
        .await;
    }
}

/// The Inbox item of a tenant whose connections were closed for their number.
pub const FULL_FINGERPRINT: &str = "identity:mtls_connections_full";

// ── handshakes in progress ─────────────────────────────────────────────────

/// Where a connection comes from, as far as it can be told apart: one IPv4
/// address, or the 64 bits of an IPv6 network, of which a host has as many
/// addresses as it likes.
fn source(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(v6) => {
            let network = u128::from(v6) & !u128::from(u64::MAX);
            IpAddr::V6(Ipv6Addr::from(network))
        }
        v4 => v4,
    }
}

struct InProgress {
    source: IpAddr,
    /// Once the client has named the address.
    tenant_id: Option<String>,
    gives_way: CancellationToken,
}

/// The handshakes in progress of a listener.
pub struct Unfinished {
    most: usize,
    most_of_a_tenant: usize,
    /// In the order they came.
    now: Mutex<(u64, BTreeMap<u64, InProgress>)>,
}

/// One handshake in progress, until it is dropped.
pub struct Turn {
    of: Arc<Unfinished>,
    number: u64,
    gives_way: CancellationToken,
}

impl Unfinished {
    pub fn new(most: usize) -> Arc<Self> {
        let most = most.max(1);
        Arc::new(Self {
            most,
            most_of_a_tenant: (most / TENANTS_PART).max(1),
            now: Mutex::default(),
        })
    }

    /// A handshake begins. One that is in progress gives way if there is no
    /// room.
    pub fn begin(self: &Arc<Self>, from: IpAddr) -> Turn {
        let mut now = self.now.lock().unwrap_or_else(PoisonError::into_inner);
        let (next, held) = &mut *now;
        if held.len() >= self.most
            && let Some(number) = who_gives_way(held)
            && let Some(gone) = held.remove(&number)
        {
            gone.gives_way.cancel();
        }
        *next += 1;
        let gives_way = CancellationToken::new();
        held.insert(
            *next,
            InProgress {
                source: source(from),
                tenant_id: None,
                gives_way: gives_way.clone(),
            },
        );
        Turn {
            of: self.clone(),
            number: *next,
            gives_way,
        }
    }

    /// How many of them are at an address of `tenant_id`.
    pub fn count(&self, tenant_id: &str) -> usize {
        let now = self.now.lock().unwrap_or_else(PoisonError::into_inner);
        let of_it = |each: &&InProgress| each.tenant_id.as_deref() == Some(tenant_id);
        now.1.values().filter(of_it).count()
    }

    /// How many are in progress.
    pub fn len(&self) -> usize {
        let now = self.now.lock().unwrap_or_else(PoisonError::into_inner);
        now.1.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Of those who hold the most: the tenants, and all whose tenant is not known
/// yet as one more, then the source that holds the most of these, and of its
/// handshakes the oldest.
fn who_gives_way(held: &BTreeMap<u64, InProgress>) -> Option<u64> {
    let mut of: HashMap<Option<&str>, usize> = HashMap::new();
    for each in held.values() {
        *of.entry(each.tenant_id.as_deref()).or_default() += 1;
    }
    let most = of.values().copied().max()?;
    // A tie goes against those nobody knows yet.
    let party = match of.get(&None) {
        Some(n) if *n == most => None,
        _ => of
            .iter()
            .find(|(_, n)| **n == most)
            .map(|(party, _)| *party)?,
    };
    oldest_of_the_heaviest(held, party)
}

fn oldest_of_the_heaviest(held: &BTreeMap<u64, InProgress>, party: Option<&str>) -> Option<u64> {
    // Each source with its oldest and how many it has.
    let mut of: HashMap<IpAddr, (u64, usize)> = HashMap::new();
    for (number, each) in held {
        if each.tenant_id.as_deref() == party {
            of.entry(each.source).or_insert((*number, 0)).1 += 1;
        }
    }
    of.into_values()
        .max_by_key(|(oldest, n)| (*n, std::cmp::Reverse(*oldest)))
        .map(|(oldest, _)| oldest)
}

impl Turn {
    /// The client has named an address of `tenant_id`. If the tenant has more
    /// than its part, one of its own gives way: it may be this one.
    pub fn is_for(&self, tenant_id: &str) {
        let mut now = self.of.now.lock().unwrap_or_else(PoisonError::into_inner);
        let held = &mut now.1;
        let Some(this) = held.get_mut(&self.number) else {
            return;
        };
        this.tenant_id = Some(tenant_id.to_string());
        let of_it = |each: &&InProgress| each.tenant_id.as_deref() == Some(tenant_id);
        if held.values().filter(of_it).count() > self.of.most_of_a_tenant
            && let Some(number) = oldest_of_the_heaviest(held, Some(tenant_id))
            && let Some(gone) = held.remove(&number)
        {
            gone.gives_way.cancel();
        }
    }

    /// Resolves when this handshake has to give way.
    pub async fn gives_way(&self) {
        self.gives_way.cancelled().await;
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        let mut now = self.of.now.lock().unwrap_or_else(PoisonError::into_inner);
        now.1.remove(&self.number);
    }
}

// ── connections that are open ──────────────────────────────────────────────

/// The connections each tenant has open in this process.
#[derive(Debug, Default)]
pub struct Open {
    of: Mutex<HashMap<String, usize>>,
}

/// One open connection of a tenant, until it is dropped.
#[derive(Debug)]
pub struct Place {
    open: Arc<Open>,
    tenant_id: String,
}

impl Open {
    /// A place among the `most` of `tenant_id`; `None` if all are taken. After
    /// `most` went down, those open above it stay and no new one is let in.
    pub fn take(self: &Arc<Self>, tenant_id: &str, most: usize) -> Option<Place> {
        let mut of = self.of.lock().unwrap_or_else(PoisonError::into_inner);
        let now = of.get(tenant_id).copied().unwrap_or(0);
        if now >= most {
            return None;
        }
        of.insert(tenant_id.to_string(), now + 1);
        Some(Place {
            open: self.clone(),
            tenant_id: tenant_id.to_string(),
        })
    }

    /// How many `tenant_id` has open.
    pub fn count(&self, tenant_id: &str) -> usize {
        let of = self.of.lock().unwrap_or_else(PoisonError::into_inner);
        of.get(tenant_id).copied().unwrap_or(0)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut of = self.open.of.lock().unwrap_or_else(PoisonError::into_inner);
        match of.get_mut(&self.tenant_id) {
            Some(now) if *now > 1 => *now -= 1,
            _ => {
                of.remove(&self.tenant_id);
            }
        }
    }
}

/// What an open connection holds until the last of its bytes.
pub(super) struct Held {
    _place: Place,
    _slot: OwnedSemaphorePermit,
    /// Closes, and then cuts, the connection of a tenant that is stopped.
    ends: tokio::task::JoinHandle<()>,
}

impl Drop for Held {
    fn drop(&mut self) {
        self.ends.abort();
    }
}

/// A connection's stream with what it holds.
pub(super) struct HeldStream<S> {
    stream: S,
    // Two, for a stream that was split is read and written by two tasks, and
    // both have to wake.
    reading: Pin<Box<WaitForCancellationFutureOwned>>,
    writing: Pin<Box<WaitForCancellationFutureOwned>>,
    _held: Held,
}

impl<S> HeldStream<S> {
    /// `closes`: ask the connection to end after its current responses.
    /// `cut_after`: [`CUT_AFTER`].
    pub(super) fn new(
        stream: S,
        place: Place,
        slot: OwnedSemaphorePermit,
        hold: Hold,
        cut_after: Duration,
        closes: impl FnOnce() + Send + 'static,
    ) -> Self {
        let cut = CancellationToken::new();
        let ends = {
            let cut = cut.clone();
            tokio::spawn(async move {
                hold.stopped().await;
                closes();
                tokio::time::sleep(cut_after).await;
                cut.cancel();
            })
        };
        Self {
            stream,
            reading: Box::pin(cut.clone().cancelled_owned()),
            writing: Box::pin(cut.cancelled_owned()),
            _held: Held {
                _place: place,
                _slot: slot,
                ends,
            },
        }
    }
}

fn is_cut(cut: &mut Pin<Box<WaitForCancellationFutureOwned>>, cx: &mut Context<'_>) -> bool {
    // A future that has answered must not be asked again: a new one of the
    // same token answers at once.
    cut.as_mut().poll(cx).is_ready()
}

fn was_cut() -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        "the tenant of this connection was stopped",
    )
}

impl<S: AsyncRead + Unpin> AsyncRead for HeldStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if is_cut(&mut self.reading, cx) {
            return Poll::Ready(Err(was_cut()));
        }
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for HeldStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if is_cut(&mut self.writing, cx) {
            return Poll::Ready(Err(was_cut()));
        }
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if is_cut(&mut self.writing, cx) {
            return Poll::Ready(Err(was_cut()));
        }
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if is_cut(&mut self.writing, cx) {
            return Poll::Ready(Err(was_cut()));
        }
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if is_cut(&mut self.writing, cx) {
            return Poll::Ready(Err(was_cut()));
        }
        Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(text: &str) -> IpAddr {
        text.parse().expect("an address")
    }

    fn has_to_go(turn: &Turn) -> bool {
        turn.gives_way.is_cancelled()
    }

    #[test]
    fn a_place_comes_back_and_is_the_tenants_own() {
        let open = Arc::new(Open::default());
        let first = open.take("a", 2).expect("a place");
        let second = open.take("a", 2).expect("a place");
        assert!(open.take("a", 2).is_none());
        let of_b = open.take("b", 1).expect("b has its own");
        assert_eq!((open.count("a"), open.count("b")), (2, 1));
        assert!(open.take("a", 1).is_none(), "a lower number closes nothing");
        drop(first);
        assert!(open.take("a", 1).is_none());
        drop((second, of_b));
        assert!(open.of.lock().expect("a lock").is_empty());
        assert!(open.take("a", 0).is_none(), "no number is none");
    }

    #[test]
    fn who_holds_the_most_gives_way() {
        let all = Unfinished::new(8);
        // A tenant's two, then a stranger's from one address.
        let of_b: Vec<Turn> = (0..2).map(|_| all.begin(at("192.0.2.1"))).collect();
        of_b.iter().for_each(|turn| turn.is_for("b"));
        let silent: Vec<Turn> = (0..6).map(|_| all.begin(at("198.51.100.9"))).collect();
        assert_eq!(all.len(), 8);
        let newcomer = all.begin(at("192.0.2.7"));
        assert!(has_to_go(&silent[0]), "the oldest of who holds the most");
        assert!(!silent[1..].iter().any(has_to_go) && !of_b.iter().any(has_to_go));
        assert!(!has_to_go(&newcomer));
        assert_eq!(all.len(), 8, "never more than there may be");
        drop((silent, of_b, newcomer));
        assert!(all.is_empty());
    }

    #[test]
    fn strangers_from_many_addresses_do_not_push_a_tenant_out() {
        let all = Unfinished::new(8);
        let of_b: Vec<Turn> = (0..2).map(|_| all.begin(at("192.0.2.1"))).collect();
        of_b.iter().for_each(|turn| turn.is_for("b"));
        let silent: Vec<Turn> = (0..40u8)
            .map(|n| all.begin(IpAddr::from([198, 51, 100, n])))
            .collect();
        assert!(!of_b.iter().any(has_to_go));
        assert_eq!(silent.iter().filter(|turn| has_to_go(turn)).count(), 34);
    }

    #[test]
    fn a_tenant_has_a_part_and_what_is_over_it_is_its_own_loss() {
        let all = Unfinished::new(8);
        let of_b = all.begin(at("192.0.2.1"));
        of_b.is_for("b");
        let of_a: Vec<Turn> = (0..5)
            .map(|n| {
                let turn = all.begin(at(if n == 0 { "192.0.2.5" } else { "192.0.2.6" }));
                turn.is_for("a");
                turn
            })
            .collect();
        let gone: Vec<bool> = of_a.iter().map(has_to_go).collect();
        assert_eq!(
            gone,
            [false, true, true, true, false],
            "the address with one keeps it"
        );
        assert!(!has_to_go(&of_b));
        assert_eq!(all.len(), 3);
    }

    /// A stream that nobody ends, as an agent leaves one that was upgraded or
    /// a request that never comes whole.
    #[tokio::test]
    async fn what_does_not_end_with_its_tenant_is_cut_and_its_place_comes_back() {
        use crate::services::open_work::OpenWork;
        use crate::services::tenant_gate::TenantBlock;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        const CUT: Duration = Duration::from_millis(300);
        let (work, open) = (OpenWork::default(), Arc::new(Open::default()));
        let slots = Arc::new(tokio::sync::Semaphore::new(2));
        let stream = |tenant: &str| {
            let (ours, theirs) = tokio::io::duplex(64);
            let place = open.take(tenant, 1).expect("a place");
            let slot = slots.clone().try_acquire_owned().expect("a slot");
            let closing = CancellationToken::new();
            let said = closing.clone();
            let hold = work.hold(true, tenant);
            let held = HeldStream::new(ours, place, slot, hold, CUT, move || said.cancel());
            (held, theirs, closing)
        };
        let (a, _a_client, a_closing) = stream("a");
        let (mut b, mut b_client, b_closing) = stream("b");
        let (mut reads, mut writes) = tokio::io::split(a);
        let began = Instant::now();
        let reading = tokio::spawn(async move { reads.read_u8().await.map_err(|e| e.kind()) });
        let writing = tokio::spawn(async move {
            // More than the other side takes.
            writes.write_all(&[0; 256]).await.map_err(|e| e.kind())
        });
        tokio::task::yield_now().await;
        let why = TenantBlock {
            code: "tenant_suspended",
            message: "This account is suspended.".into(),
            to_strangers: false,
            retry_after_secs: None,
        };
        work.stop("a", why);
        a_closing.cancelled().await;
        assert!(began.elapsed() < CUT, "asked to end at once");
        tokio::time::sleep(CUT / 3).await;
        assert_eq!((open.count("a"), slots.available_permits()), (1, 0));
        let cut = Err(io::ErrorKind::ConnectionAborted);
        assert_eq!(reading.await.expect("the reader"), cut.map(|()| 0));
        assert_eq!(writing.await.expect("the writer"), cut);
        assert!(began.elapsed() >= CUT, "and not cut before its time");
        assert_eq!((open.count("a"), work.open("a")), (0, 0));

        b_client.write_u8(7).await.expect("b goes on");
        assert_eq!(b.read_u8().await.expect("b goes on"), 7);
        assert!(!b_closing.is_cancelled());
        drop(b);
        assert_eq!((open.count("b"), slots.available_permits()), (0, 2));
    }

    #[test]
    fn an_ipv6_network_is_one_source() {
        assert_eq!(source(at("2001:db8::1")), source(at("2001:db8::ffff:1")));
        assert_ne!(source(at("2001:db8::1")), source(at("2001:db8:0:1::1")));
        assert_eq!(source(at("::ffff:192.0.2.1")), at("192.0.2.1"));
    }
}
