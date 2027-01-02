// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The installation's list of allowed addresses: private destinations that the
//! administrator allows while the installation runs ("Allowed addresses" in
//! the Admin Console), besides what `BRUTOR_OUTBOUND_ALLOW_HOSTS` allows from
//! the start.
//!
//! The Control Plane writes the table `outbound_allowed_addresses`
//! (`app/services/allowed_addresses.py`) and judges by it as this module does.
//! Every copy of every service reads it itself, every [`READ_EVERY`], and uses
//! what it read for [`HOLDS`] at most: a change holds everywhere within about
//! five seconds, with nothing to restart and no message to miss, and a list
//! that cannot be read allows nothing.
//!
//! An entry opens less than one of the setting. Never:
//!
//! * what the outbound policy always refuses (the caller judges that first);
//! * a service of the installation's own: the hosts of this service's own
//!   connection settings, those in `BRUTOR_OUTBOUND_OWN_SERVICES`, where the
//!   database says it is, and this machine. They are resolved again with every
//!   read, and an address is judged where a connection is made, so a name that
//!   is pointed at one of ours after it was allowed opens nothing;
//! * what is outside `BRUTOR_OUTBOUND_LIST_LIMITS`, also when that was set
//!   after the entry was made.
//!
//! Not recognised as ours unless `BRUTOR_OUTBOUND_OWN_SERVICES` says so: what
//! only another service connects to, a replica or a pod behind an address of
//! ours, and a port of ours that the host publishes on another address.
//!
//! Where every tenant has a list of its own nobody reads this one.
//!
//! This file is the same in the Core Gateway, KB Connector Sync and the MCP
//! Registry (they share no crate). Change it in all of them.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use sqlx::PgPool;
use tokio::time::Instant;

/// How often the list is read.
pub const READ_EVERY: Duration = Duration::from_secs(2);
/// How long what was read is used while it cannot be read again.
pub const HOLDS: Duration = Duration::from_secs(5);
const ANSWER_WITHIN: Duration = Duration::from_secs(2);
const RESOLVE_WITHIN: Duration = Duration::from_secs(1);
/// When a name that has never had an address is asked for again.
const ASK_AGAIN: Duration = Duration::from_secs(10);

/// One entry of a list: a host name, `*.domain`, or an address or network.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Entry {
    Host(String),
    Domain(String),
    Net(IpAddr, u8),
}

impl Entry {
    fn parse(raw: &str) -> Option<Self> {
        let raw = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        let (addr, prefix) = match raw.split_once('/') {
            Some((addr, prefix)) => (addr, Some(prefix)),
            None => (raw.as_str(), None),
        };
        let addr = addr.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = addr.parse::<IpAddr>() {
            let most = if ip.is_ipv4() { 32 } else { 128 };
            let prefix = match prefix {
                None => most,
                Some(p) if p.bytes().all(|b| b.is_ascii_digit()) => p.parse().ok()?,
                Some(_) => return None,
            };
            if prefix > most {
                return None;
            }
            let (ip, prefix) = as_ipv4(ip, prefix)?;
            return Some(Self::Net(ip, prefix));
        }
        let (domain, name) = match raw.strip_prefix("*.") {
            Some(name) => (true, name),
            None => (false, raw.as_str()),
        };
        let readable = !name.is_empty()
            && !name.starts_with('.')
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
        let make = if domain { Self::Domain } else { Self::Host };
        readable.then(|| make(name.to_string()))
    }

    /// Whether the entry names `host` (lower case, no dot at the end).
    fn names(&self, host: &str) -> bool {
        match self {
            Self::Host(name) => host == name,
            Self::Domain(name) => {
                host == name
                    || host
                        .strip_suffix(name.as_str())
                        .is_some_and(|rest| rest.ends_with('.'))
            }
            Self::Net(..) => false,
        }
    }

    fn holds(&self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::Net(IpAddr::V4(net), prefix), IpAddr::V4(ip)) => {
                let left = 32_u32.saturating_sub((*prefix).into());
                let mask = u32::MAX.checked_shl(left).unwrap_or(0);
                u32::from(*net) & mask == u32::from(ip) & mask
            }
            (Self::Net(IpAddr::V6(net), prefix), IpAddr::V6(ip)) => {
                let left = 128_u32.saturating_sub((*prefix).into());
                let mask = u128::MAX.checked_shl(left).unwrap_or(0);
                u128::from(*net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }

    /// Whether everything the entry names is inside `limit`.
    fn within(&self, limit: &Self) -> bool {
        match (self, limit) {
            (Self::Host(name), limit) => limit.names(name),
            (Self::Domain(name), Self::Domain(_)) => limit.names(name),
            (Self::Net(net, prefix), Self::Net(_, wide)) => prefix >= wide && limit.holds(*net),
            _ => false,
        }
    }
}

/// The IPv4 address that an IPv6 one carries: mapped, compatible, translated,
/// NAT64 (also the local-use prefix in the same layout) or 6to4.
fn carried(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    let seg = v6.segments();
    let of = |a: u16, b: u16| Ipv4Addr::from((u32::from(a) << 16) | u32::from(b));
    match seg {
        [0, 0, 0, 0, 0, 0, 0, 0 | 1] => None,
        [0, 0, 0, 0, 0, 0 | 0xffff, a, b]
        | [0, 0, 0, 0, 0xffff, 0, a, b]
        | [0x64, 0xff9b, 0 | 1, 0, 0, 0, a, b]
        | [0x2002, a, b, ..] => Some(of(a, b)),
        _ => None,
    }
}

/// An entry that is an IPv4 address or range written as IPv6, as the IPv4 one:
/// a single address in every form that carries one, a range in the mapped form.
/// `None`: a range of another form, or one that begins before the IPv4 address
/// does. What it covers is not certain, and it is refused.
fn as_ipv4(ip: IpAddr, prefix: u8) -> Option<(IpAddr, u8)> {
    let IpAddr::V6(v6) = ip else {
        return Some((ip, prefix));
    };
    let Some(v4) = carried(v6) else {
        return Some((ip, prefix));
    };
    if prefix == 128 || (v6.segments()[0] == 0x2002 && prefix >= 48) {
        return Some((v4.into(), 32));
    }
    if v6.to_ipv4_mapped().is_some() {
        return Some((v4.into(), prefix.checked_sub(96)?));
    }
    let local_nat64 = v6.segments() == [0x64, 0xff9b, 1, 0, 0, 0, 0, 0];
    (local_nat64 && prefix < 96).then_some((ip, prefix))
}

/// What an entry of the list does for a destination that is refused by
/// default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Opens {
    No,
    Yes,
    /// An entry names it, and it is a service of the installation's own.
    OneOfOurs,
}

/// The entries in force, and what is ours.
#[derive(Debug, PartialEq, Eq, Hash)]
pub struct Listed {
    entries: Vec<Entry>,
    ours: Vec<Entry>,
}

impl Listed {
    /// For an address in every reading of it (as it is, and any IPv4 address
    /// it carries), reached as `host` when a name led to it.
    pub fn opens(&self, host: Option<&str>, readings: &[IpAddr]) -> Opens {
        let host = host.map(|h| h.trim_end_matches('.').to_ascii_lowercase());
        let names = |list: &[Entry]| {
            let host = host.as_deref();
            host.is_some_and(|host| list.iter().any(|entry| entry.names(host)))
        };
        let holds = |list: &[Entry]| {
            let mut every = readings.iter();
            every.any(|ip| list.iter().any(|entry| entry.holds(*ip)))
        };
        if !names(&self.entries) && !holds(&self.entries) {
            Opens::No
        } else if names(&self.ours) || holds(&self.ours) {
            Opens::OneOfOurs
        } else {
            Opens::Yes
        }
    }
}

/// What the operator's settings say of the list.
#[derive(Debug, Clone, Default)]
pub struct Settings {
    ours: Vec<Entry>,
    /// Empty: no limit.
    limits: Vec<Entry>,
    /// A test's: its servers are on this machine.
    without_this_machine: bool,
}

impl Settings {
    /// `connections`: the URLs of this service's own settings that lead to a
    /// service of the installation. `own`: `BRUTOR_OUTBOUND_OWN_SERVICES`.
    /// `limits`: `BRUTOR_OUTBOUND_LIST_LIMITS`. `None`: an entry of one of the
    /// two cannot be read, and the service must not start.
    pub fn read<S: AsRef<str>>(connections: &[S], own: &[S], limits: &[S]) -> Option<Self> {
        let all = |list: &[S]| -> Option<Vec<Entry>> {
            list.iter().map(|e| Entry::parse(e.as_ref())).collect()
        };
        let mut ours: Vec<Entry> = all(own)?;
        let hosts = connections.iter().flat_map(|url| hosts_in(url.as_ref()));
        ours.extend(hosts.filter_map(|host| Entry::parse(&host)));
        Some(Self {
            ours,
            limits: all(limits)?,
            without_this_machine: false,
        })
    }

    /// The addresses of this machine are not ours: a test's, whose servers have them.
    #[cfg(any(test, feature = "db-tests"))]
    pub fn without_this_machine(mut self) -> Self {
        self.without_this_machine = true;
        self
    }
}

/// The hosts a connection URL names: one, or several with commas between (a
/// database with replicas), also those a database URL has in `host=` and
/// `hostaddr=`. A Unix socket is none.
fn hosts_in(url: &str) -> Vec<String> {
    let Some((_, rest)) = url.trim().split_once("://") else {
        return Vec::new();
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, rest) = rest.split_at(end);
    let authority = authority.rsplit('@').next().unwrap_or_default();
    let mut listed: Vec<String> = authority.split(',').map(String::from).collect();
    let query = rest.split_once('?').map_or("", |(_, query)| query);
    for pair in query.split('#').next().unwrap_or_default().split('&') {
        if let Some(("host" | "hostaddr", hosts)) = pair.split_once('=') {
            listed.extend(hosts.split(',').map(String::from));
        }
    }
    let bare = |one: String| {
        let one = one.trim().to_ascii_lowercase();
        let host = match one.strip_prefix('[') {
            Some(v6) => v6.split(']').next().unwrap_or_default(),
            None if one.matches(':').count() > 1 => one.as_str(),
            None => one.split(':').next().unwrap_or_default(),
        };
        host.to_string()
    };
    let named = |host: &String| !(host.is_empty() || host.starts_with(['/', '%']));
    listed.into_iter().map(bare).filter(named).collect()
}

/// The address this machine uses towards `ip`. Nothing is sent.
fn towards(ip: IpAddr) -> Option<IpAddr> {
    let any: IpAddr = match ip {
        IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    let socket = UdpSocket::bind(SocketAddr::new(any, 0)).ok()?;
    socket.connect(SocketAddr::new(ip, 9)).ok()?;
    Some(socket.local_addr().ok()?.ip())
}

fn alone(ip: IpAddr) -> Entry {
    let ip = ip.to_canonical();
    Entry::Net(ip, if ip.is_ipv4() { 32 } else { 128 })
}

/// Reads the list, and remembers the addresses the names of ours had.
struct Reader {
    settings: Settings,
    known: HashMap<String, (Instant, Vec<IpAddr>)>,
}

impl Reader {
    async fn read(&mut self, pool: &PgPool) -> Result<Option<Listed>, String> {
        let asked = sqlx::query_as::<_, (String, Option<String>)>(
            "SELECT address, host(inet_server_addr()) FROM outbound_allowed_addresses \
             WHERE expires_at IS NULL OR expires_at > now() ORDER BY address",
        )
        .fetch_all(pool);
        let rows = tokio::time::timeout(ANSWER_WITHIN, asked)
            .await
            .map_err(|_| "no answer in time".to_string())?
            .map_err(|e| e.to_string())?;
        let limits = &self.settings.limits;
        let entries: Vec<Entry> = rows
            .iter()
            .filter_map(|(address, _)| Entry::parse(address))
            .filter(|entry| limits.is_empty() || limits.iter().any(|limit| entry.within(limit)))
            .collect();
        if entries.is_empty() {
            return Ok(None);
        }
        let database = rows.iter().find_map(|(_, at)| at.as_ref()?.parse().ok());
        let ours = self.ours(database).await;
        Ok(Some(Listed { entries, ours }))
    }

    async fn ours(&mut self, database: Option<IpAddr>) -> Vec<Entry> {
        self.look_up().await;
        let mut ours = self.settings.ours.clone();
        ours.push(Entry::Net(Ipv4Addr::LOCALHOST.into(), 8));
        ours.push(Entry::Net(Ipv6Addr::LOCALHOST.into(), 128));
        let mut addresses: Vec<IpAddr> = database.into_iter().collect();
        for entry in &self.settings.ours {
            match entry {
                Entry::Host(name) => {
                    addresses.extend(self.known.get(name).into_iter().flat_map(|(_, a)| a))
                }
                Entry::Net(ip, 32 | 128) => addresses.push(*ip),
                _ => {}
            }
        }
        addresses.sort_unstable();
        addresses.dedup();
        ours.extend(addresses.iter().copied().map(alone));
        if self.settings.without_this_machine {
            return ours;
        }
        let mut mine: Vec<IpAddr> = addresses.into_iter().filter_map(towards).collect();
        mine.sort_unstable();
        mine.dedup();
        ours.extend(mine.into_iter().map(alone));
        ours
    }

    /// Ask for the addresses of the names of ours. One that has none now keeps
    /// those it had.
    async fn look_up(&mut self) {
        let mut asked = tokio::task::JoinSet::new();
        for entry in &self.settings.ours {
            let Entry::Host(name) = entry else { continue };
            let waits = self
                .known
                .get(name)
                .is_some_and(|(at, addresses)| addresses.is_empty() && at.elapsed() < ASK_AGAIN);
            if waits {
                continue;
            }
            let name = name.clone();
            asked.spawn(async move {
                let look = tokio::net::lookup_host((name.as_str(), 0));
                let found = match tokio::time::timeout(RESOLVE_WITHIN, look).await {
                    Ok(Ok(found)) => found.map(|a| a.ip()).collect(),
                    _ => Vec::new(),
                };
                (name, found)
            });
        }
        while let Some(answer) = asked.join_next().await {
            let Ok((name, mut found)) = answer else {
                continue;
            };
            found.sort_unstable();
            let known = self
                .known
                .entry(name)
                .or_insert_with(|| (Instant::now(), Vec::new()));
            known.0 = Instant::now();
            if !found.is_empty() {
                known.1 = found;
            }
        }
    }
}

/// The list as it was last read.
pub struct List {
    held: RwLock<Option<(Instant, Arc<Listed>)>>,
}

impl Default for List {
    fn default() -> Self {
        Self::new()
    }
}

impl List {
    pub const fn new() -> Self {
        Self {
            held: RwLock::new(None),
        }
    }

    /// What is in force now; `None`: no entry is, or the list has not been
    /// read for [`HOLDS`].
    pub fn now(&self) -> Option<Arc<Listed>> {
        let held = self.held.read().unwrap_or_else(PoisonError::into_inner);
        let (read_at, listed) = held.as_ref()?;
        (read_at.elapsed() < HOLDS).then(|| listed.clone())
    }

    /// Hold `listed`, read at `read_at`. What has not changed stays the same
    /// `Arc`.
    fn hold(&self, read_at: Instant, listed: Option<Listed>) {
        let mut held = self.held.write().unwrap_or_else(PoisonError::into_inner);
        let before = held.take().map(|(_, before)| before);
        let now = listed.map(|listed| match before.as_ref() {
            Some(before) if **before == listed => before.clone(),
            _ => Arc::new(listed),
        });
        if now != before {
            let entries = now.as_deref().map_or(0, |l| l.entries.len());
            tracing::info!(
                entries,
                "the installation's list of allowed addresses changed"
            );
        }
        *held = now.map(|listed| (read_at, listed));
    }

    /// Read the list once, and from then on for as long as the process runs.
    pub async fn begin(&'static self, pool: PgPool, settings: Settings) {
        let known = HashMap::new();
        let mut reader = Reader { settings, known };
        let mut failed = false;
        let mut began = self.read_with(&mut reader, &pool, &mut failed).await;
        tokio::spawn(async move {
            loop {
                tokio::time::sleep_until(began + READ_EVERY).await;
                began = self.read_with(&mut reader, &pool, &mut failed).await;
            }
        });
    }

    /// One read; when it began.
    async fn read_with(&self, reader: &mut Reader, pool: &PgPool, failed: &mut bool) -> Instant {
        let began = Instant::now();
        match reader.read(pool).await {
            Ok(listed) => {
                self.hold(began, listed);
                *failed = false;
            }
            Err(error) => {
                if !*failed {
                    tracing::warn!(%error, "the installation's list of allowed addresses cannot be read: it allows nothing until it can");
                }
                *failed = true;
            }
        }
        began
    }

    /// Hold `entries` from now on, with `ours`: a test's.
    #[cfg(any(test, feature = "db-tests"))]
    pub fn hold_for_tests(&self, entries: &[&str], ours: &[&str]) {
        let parse = |list: &[&str]| list.iter().filter_map(|e| Entry::parse(e)).collect();
        let (entries, ours): (Vec<Entry>, Vec<Entry>) = (parse(entries), parse(ours));
        let listed = (!entries.is_empty()).then_some(Listed { entries, ours });
        self.hold(Instant::now(), listed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listed(entries: &[&str], ours: &[&str]) -> Listed {
        let parse = |list: &[&str]| list.iter().map(|e| Entry::parse(e).unwrap()).collect();
        Listed {
            entries: parse(entries),
            ours: parse(ours),
        }
    }

    fn ip(ip: &str) -> IpAddr {
        ip.parse().unwrap()
    }

    #[test]
    fn an_entry_opens_what_it_names_and_nothing_of_ours() {
        let list = listed(
            &["10.20.0.0/16", "mcp.corp.example", "*.lab.example"],
            &["10.20.0.5", "db.lab.example", "10.99.0.0/16"],
        );
        let asked = |host: Option<&str>, at: &str| list.opens(host, &[ip(at)]);
        assert_eq!(asked(None, "10.20.0.7"), Opens::Yes);
        assert_eq!(asked(None, "10.21.0.7"), Opens::No);
        assert_eq!(asked(Some("MCP.corp.example."), "192.168.1.1"), Opens::Yes);
        assert_eq!(asked(Some("a.lab.example"), "192.168.1.1"), Opens::Yes);
        assert_eq!(asked(Some("alab.example"), "192.168.1.1"), Opens::No);
        for (host, at) in [
            (None, "10.20.0.5"),
            (Some("mcp.corp.example"), "10.20.0.5"),
            (Some("mcp.corp.example"), "10.99.7.7"),
            (Some("db.lab.example"), "192.168.1.1"),
        ] {
            assert_eq!(asked(host, at), Opens::OneOfOurs, "{host:?} {at}");
        }
        // An IPv6 address is asked for in both its readings.
        let both = [ip("::ffff:10.20.0.5"), ip("10.20.0.5")];
        assert_eq!(list.opens(None, &both), Opens::OneOfOurs);
    }

    /// `BRUTOR_OUTBOUND_OWN_SERVICES` may write an address of ours as IPv6: it
    /// is closed all the same, and an entry like that is that address alone.
    #[test]
    fn an_ipv4_entry_written_as_ipv6_is_that_address_and_no_other() {
        for entry in [
            "::ffff:10.50.0.5",
            "::10.50.0.5",
            "::ffff:0:10.50.0.5/128",
            "64:ff9b::10.50.0.5",
            "64:ff9b:1::10.50.0.5/128",
            "2002:a32:5::1",
            "2002:a32:5::/48",
        ] {
            let covers = |at| Entry::parse(entry).unwrap().holds(ip(at));
            assert!(covers("10.50.0.5"), "{entry}");
            for other in ["10.50.0.6", "192.168.1.1", "127.0.0.1"] {
                assert!(!covers(other), "{entry} {other}");
            }
            let list = listed(&["10.50.0.0/16"], &[entry]);
            assert_eq!(list.opens(None, &[ip("10.50.0.5")]), Opens::OneOfOurs);
        }
        let range = Entry::parse("::ffff:10.50.0.0/112").unwrap();
        assert!(range.holds(ip("10.50.7.7")) && !range.holds(ip("10.51.0.1")));
        for entry in [
            "::ffff:10.50.0.0/95",
            "64:ff9b::/96",
            "2002::/16",
            "::10.50.0.0/112",
        ] {
            assert!(Entry::parse(entry).is_none(), "{entry}");
        }
        assert!(Entry::parse("::1").unwrap().holds(ip("::1")));
        assert!(Entry::parse("fd12::/48").unwrap().holds(ip("fd12::7")));
    }

    #[test]
    fn a_limit_has_room_for_what_is_inside_it() {
        let within = |entry: &str, limit: &str| {
            Entry::parse(entry)
                .unwrap()
                .within(&Entry::parse(limit).unwrap())
        };
        for (entry, limit) in [
            ("10.20.3.0/24", "10.20.0.0/16"),
            ("10.20.0.0/16", "10.20.0.0/16"),
            ("a.corp.example", "*.corp.example"),
            ("*.b.corp.example", "*.corp.example"),
            ("a.corp.example", "a.corp.example"),
        ] {
            assert!(within(entry, limit), "{entry} {limit}");
        }
        for (entry, limit) in [
            ("10.0.0.0/8", "10.20.0.0/16"),
            ("10.21.0.1", "10.20.0.0/16"),
            ("*.example", "*.corp.example"),
            ("*.corp.example", "a.corp.example"),
            ("a.corp.example", "10.20.0.0/16"),
            ("10.20.0.1", "*.corp.example"),
            ("fd00::1", "10.20.0.0/16"),
        ] {
            assert!(!within(entry, limit), "{entry} {limit}");
        }
    }

    #[test]
    fn the_hosts_of_a_connection_url() {
        let of = |url: &str| hosts_in(url).join(" ");
        for (url, hosts) in [
            ("postgresql://u:p%40x@db:5432/x", "db"),
            (
                "postgresql://u:p@one:5432,two:5432/x?sslmode=require",
                "one two",
            ),
            ("postgresql://u@/x?host=/var/run/postgresql", ""),
            (
                "postgresql:///x?host=three&hostaddr=10.0.0.9",
                "three 10.0.0.9",
            ),
            ("rediss://u:p@[fd12::1]:6379/0", "fd12::1"),
            ("http://core:8100", "core"),
            ("nothing", ""),
        ] {
            assert_eq!(of(url), hosts, "{url}");
        }
        assert!(Settings::read(&["http://core:8100"], &["10.0.0.0/8"], &[]).is_some());
        assert!(Settings::read(&[], &["http://x"], &[]).is_none());
        assert!(Settings::read(&[], &[], &["10.0.0.0/40"]).is_none());
    }

    #[test]
    fn what_was_read_is_used_for_five_seconds() {
        let list = List::new();
        assert!(list.now().is_none());
        let read = || Some(listed(&["10.20.0.7"], &[]));
        let ago = |seconds| Instant::now() - Duration::from_secs(seconds);
        list.hold(ago(4), read());
        let first = list.now().expect("read four seconds ago");
        // The same again is the same: what was made under it stays in use.
        list.hold(ago(0), read());
        assert!(Arc::ptr_eq(&first, &list.now().expect("held")));
        list.hold(ago(5), read());
        assert!(list.now().is_none(), "too old");
        list.hold(ago(0), read());
        list.hold(ago(0), None);
        assert!(list.now().is_none(), "taken back");
    }
}
