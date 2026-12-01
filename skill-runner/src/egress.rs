// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The egress allow-list and the per-execution egress proxy.
//!
//! A script runs in a network namespace of its own whose only interface is
//! loopback. The one thing it can reach there is this proxy, which listens on
//! `127.0.0.1:3128` inside the namespace (the listening socket is created in
//! the namespace and handed to the runner, which serves it from its own
//! network). `HTTPS_PROXY` and `HTTP_PROXY` point at it. The proxy:
//!
//! * accepts `CONNECT host:port` and plain-HTTP absolute-URI requests, and
//!   allows one only when (host, port) matches a rule of the version's
//!   verified manifest: a host rule by name (`*.example.com` is every name
//!   strictly below `example.com`), a network rule by IP literal;
//! * resolves the name itself and connects only to the addresses it checked,
//!   so a name that resolves to something else a moment later (DNS
//!   rebinding) cannot redirect the connection;
//! * checks every address a name resolves to, not the name: an address that
//!   is not globally routable (private, shared, link-local, the cloud
//!   metadata services, unique-local, documentation, ...) is refused unless
//!   the operator opened a network that covers it and, for a connection to
//!   a name, declared that name too
//!   (`BRUTOR_SKILL_RUNNER_EGRESS_PRIVATE_NETWORKS`, [`OperatorNetworks`]),
//!   whatever a skill's rules say; a metadata address only when the
//!   operator names that very address. Loopback, unspecified, multicast and
//!   broadcast addresses, the runner's own addresses and the addresses the
//!   Core Gateway called it from are refused always;
//! * answers anything else with `403` and records it.
//!
//! The record (at most [`MAX_REPORT_ENTRIES`] allowed and as many denied
//! connections, with a `truncated` flag) is the `egress` report of the run.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::manifest::is_ip_literal;

/// Port the proxy listens on inside every sandbox's network namespace.
pub const PROXY_PORT: u16 = 3128;
/// Entries kept per list in a run's egress report.
pub const MAX_REPORT_ENTRIES: usize = 100;
/// Connections one sandbox may hold open through the proxy at once.
const MAX_CONNECTIONS: usize = 64;
/// Largest request head the proxy reads.
const MAX_HEAD_BYTES: usize = 16 * 1024;
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HEAD_TIMEOUT: Duration = Duration::from_secs(30);

// ============================================================================
// Rules
// ============================================================================

/// Where a rule allows connections to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Destination {
    /// A DNS name, lowercase ASCII.
    Host(String),
    /// Every name strictly below this one (`*.example.com` → `example.com`).
    Wildcard(String),
    /// A network.
    Cidr { network: IpAddr, prefix: u8 },
}

fn valid_label(l: &str) -> bool {
    !l.is_empty()
        && l.len() <= 63
        && !l.starts_with('-')
        && !l.ends_with('-')
        && l.bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

impl Destination {
    /// A host rule as the Control Plane stores it.
    pub fn parse_host(s: &str) -> Result<Self, String> {
        if s.len() > 253 {
            return Err("a host longer than 253 characters".into());
        }
        if is_ip_literal(s.trim_matches(|c| c == '[' || c == ']')) {
            return Err("a host rule names an IP address".into());
        }
        let (wildcard, named) = match s.strip_prefix("*.") {
            Some(rest) => (true, rest),
            None => (false, s),
        };
        let labels: Vec<&str> = named.split('.').collect();
        if !labels.iter().all(|l| valid_label(l)) {
            return Err(format!("{s:?} is not a lowercase DNS name"));
        }
        if labels.len() < 2 {
            return Err(format!("{s:?} has fewer than two labels"));
        }
        if labels.last() == Some(&"localhost") {
            return Err(format!("{s:?} is a localhost name"));
        }
        Ok(if wildcard {
            Destination::Wildcard(named.to_string())
        } else {
            Destination::Host(named.to_string())
        })
    }

    /// A network rule as the Control Plane stores it: compressed, host bits
    /// clear, never `/0`, never covering an address nothing opens
    /// ([`NEVER_V4`], [`NEVER_V6`]), and covering a cloud metadata address
    /// only as that very address (a /32 or /128). Whether an address of it
    /// that is not public is reached is the operator's ([`OperatorNetworks`]),
    /// decided at connect time.
    pub fn parse_cidr(s: &str) -> Result<Self, String> {
        let (addr, prefix) = s.split_once('/').ok_or("a network without a prefix")?;
        let network: IpAddr = addr
            .parse()
            .map_err(|_| format!("{addr:?} is not an address"))?;
        let valid_prefix = !prefix.is_empty()
            && prefix.bytes().all(|b| b.is_ascii_digit())
            && (prefix == "0" || !prefix.starts_with('0'));
        let prefix: u8 = if valid_prefix {
            prefix.parse().map_err(|_| "not a prefix length")?
        } else {
            return Err(format!("{prefix:?} is not a prefix length"));
        };
        let max = if network.is_ipv4() { 32 } else { 128 };
        if prefix == 0 || prefix > max {
            return Err(format!("/{prefix} is not an allowed prefix"));
        }
        if network.to_string() != addr {
            return Err(format!("{addr:?} is not in compressed form"));
        }
        if masked(network, prefix) != network {
            return Err(format!("{s:?} has host bits set"));
        }
        if overlaps_never(network, prefix) {
            return Err(format!(
                "{s:?} covers loopback, unspecified, multicast or broadcast addresses, which nothing opens"
            ));
        }
        if prefix != max && overlaps_metadata(network, prefix) {
            return Err(format!(
                "{s:?} covers a cloud metadata address: a rule names one only as that very address"
            ));
        }
        Ok(Destination::Cidr { network, prefix })
    }

    fn covers_ip(&self, ip: IpAddr) -> bool {
        match self {
            Destination::Cidr { network, prefix } => {
                let ip = canonical_ip(ip);
                ip.is_ipv4() == network.is_ipv4() && masked(ip, *prefix) == *network
            }
            _ => false,
        }
    }

    fn matches_name(&self, name: &str) -> bool {
        match self {
            Destination::Host(h) => h == name,
            Destination::Wildcard(base) => name
                .strip_suffix(base.as_str())
                .is_some_and(|head| head.len() > 1 && head.ends_with('.')),
            Destination::Cidr { .. } => false,
        }
    }
}

fn masked(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let m = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix as u32)
            };
            IpAddr::V4(Ipv4Addr::from(u32::from(v4) & m))
        }
        IpAddr::V6(v6) => {
            let m = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix as u32)
            };
            IpAddr::V6(Ipv6Addr::from(u128::from(v6) & m))
        }
    }
}

/// Networks no setting opens, not even the operator's: what
/// [`is_never_allowed`] refuses address by address (0.0.0.0/8, loopback,
/// multicast, broadcast; IPv6 unspecified, loopback, multicast). A network
/// that overlaps one is refused as a skill's rule and as an operator's entry,
/// so neither appears to open what stays closed.
pub const NEVER_V4: [([u8; 4], u8); 4] = [
    ([0, 0, 0, 0], 8),
    ([127, 0, 0, 0], 8),
    ([224, 0, 0, 0], 4),
    ([255, 255, 255, 255], 32),
];
pub const NEVER_V6: [(&str, u8); 3] = [("::", 128), ("::1", 128), ("ff00::", 8)];

fn overlaps(a: IpAddr, a_prefix: u8, b: IpAddr, b_prefix: u8) -> bool {
    let p = a_prefix.min(b_prefix);
    a.is_ipv4() == b.is_ipv4() && masked(a, p) == masked(b, p)
}

/// Does the network overlap one nothing opens ([`NEVER_V4`], [`NEVER_V6`])?
fn overlaps_never(network: IpAddr, prefix: u8) -> bool {
    NEVER_V4
        .iter()
        .any(|(n, p)| overlaps(network, prefix, IpAddr::V4(Ipv4Addr::from(*n)), *p))
        || NEVER_V6.iter().any(|(n, p)| {
            let n: Ipv6Addr = n.parse().expect("a literal network");
            overlaps(network, prefix, IpAddr::V6(n), *p)
        })
}

/// Does the network overlap a cloud metadata address itself ([`is_metadata`]
/// without the IPv6 forms that carry one, which are judged per address)?
fn overlaps_metadata(network: IpAddr, prefix: u8) -> bool {
    let v4 = [
        [169, 254, 169, 254],
        [168, 63, 129, 16],
        [100, 100, 100, 200],
    ];
    let ec2: Ipv6Addr = "fd00:ec2::".parse().expect("a literal network");
    v4.iter()
        .any(|m| overlaps(network, prefix, IpAddr::V4(Ipv4Addr::from(*m)), 32))
        || overlaps(network, prefix, IpAddr::V6(ec2), 32)
}

/// One rule of the allow-list: a destination and its ports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressRule {
    pub destination: Destination,
    pub ports: Vec<u16>,
}

// ============================================================================
// Addresses
// ============================================================================

/// An IPv4-mapped IPv6 address as the IPv4 address it is.
fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// The IPv4 addresses an IPv6 address carries in a transition form:
/// IPv4-compatible `::a.b.c.d` (not `::` or `::1`), IPv4-translated
/// `::ffff:0:a.b.c.d`, NAT64 `64:ff9b::/96` and local-use NAT64
/// `64:ff9b:1::/96`, 6to4 `2002:AABB:CCDD::/48`, and Teredo
/// `2001:0:SSSS:SSSS:flags:port:CCCC:CCCC` (the server, and the
/// client stored inverted). The mapped form is [`canonical_ip`]'s.
fn carried_ipv4(v6: Ipv6Addr) -> Vec<Ipv4Addr> {
    let s = v6.segments();
    let v4 = |a: u16, b: u16| Ipv4Addr::new((a >> 8) as u8, a as u8, (b >> 8) as u8, b as u8);
    let low = v4(s[6], s[7]);
    if (s[..6] == [0; 6] && !(s[6] == 0 && s[7] <= 1))
        || s[..6] == [0, 0, 0, 0, 0xffff, 0]
        || s[..6] == [0x64, 0xff9b, 0, 0, 0, 0]
        || s[..6] == [0x64, 0xff9b, 1, 0, 0, 0]
    {
        vec![low]
    } else if s[0] == 0x2002 {
        vec![v4(s[1], s[2])]
    } else if s[..2] == [0x2001, 0] {
        vec![v4(s[2], s[3]), v4(!s[6], !s[7])]
    } else {
        Vec::new()
    }
}

fn in_v4(ip: Ipv4Addr, net: [u8; 4], prefix: u8) -> bool {
    masked(IpAddr::V4(ip), prefix) == IpAddr::V4(Ipv4Addr::from(net))
}

fn in_v6(ip: Ipv6Addr, net: &str, prefix: u8) -> bool {
    let net: Ipv6Addr = net.parse().expect("a literal network");
    masked(IpAddr::V6(ip), prefix) == IpAddr::V6(net)
}

/// Is `ip` globally routable? Everything the IANA special-purpose registries
/// mark not global is not: private, shared (CGNAT), loopback, link-local,
/// documentation, benchmarking, reserved, multicast, unique-local, the
/// translation and tunnelling prefixes.
///
/// A cloud metadata address ([`is_metadata`]) is never public, wherever it
/// lies: only the operator opens one, by naming it exactly.
pub fn is_public(ip: IpAddr) -> bool {
    if is_metadata(ip) {
        return false;
    }
    match canonical_ip(ip) {
        IpAddr::V4(v4) => {
            let not_global: [([u8; 4], u8); 15] = [
                ([0, 0, 0, 0], 8),
                ([10, 0, 0, 0], 8),
                ([100, 64, 0, 0], 10),
                ([127, 0, 0, 0], 8),
                ([169, 254, 0, 0], 16),
                ([172, 16, 0, 0], 12),
                ([192, 0, 0, 0], 24),
                ([192, 0, 2, 0], 24),
                ([192, 88, 99, 0], 24),
                ([192, 168, 0, 0], 16),
                ([198, 18, 0, 0], 15),
                ([198, 51, 100, 0], 24),
                ([203, 0, 113, 0], 24),
                ([224, 0, 0, 0], 4),
                ([240, 0, 0, 0], 4),
            ];
            !not_global.iter().any(|(net, p)| in_v4(v4, *net, *p))
        }
        IpAddr::V6(v6) => {
            // NAT64 (well-known prefix): as public as the IPv4 address in it.
            if in_v6(v6, "64:ff9b::", 96) {
                let o = v6.octets();
                return is_public(IpAddr::V4(Ipv4Addr::new(o[12], o[13], o[14], o[15])));
            }
            // Only global unicast (2000::/3) can be public, less the special
            // ranges inside it.
            if !in_v6(v6, "2000::", 3) {
                return false;
            }
            let not_global: [(&str, u8); 5] = [
                ("2001::", 23),     // IETF protocol assignments (Teredo among them)
                ("2001:db8::", 32), // documentation
                ("2002::", 16),     // 6to4: an embedded IPv4 address
                ("3fff::", 20),     // documentation
                ("2001:20::", 28),  // ORCHIDv2
            ];
            !not_global.iter().any(|(net, p)| in_v6(v6, net, *p))
        }
    }
}

/// An address nothing can allow, not even the operator: loopback (in the
/// proxy's network it is the runner itself), unspecified, multicast,
/// broadcast, 0.0.0.0/8, and any IPv6 form that carries one of those
/// ([`carried_ipv4`]).
pub fn is_never_allowed(ip: IpAddr) -> bool {
    never_allowed_itself(ip)
        || matches!(canonical_ip(ip), IpAddr::V6(v6)
            if carried_ipv4(v6).into_iter().any(|v4| never_allowed_itself(IpAddr::V4(v4))))
}

/// [`is_never_allowed`] for the address itself, not what it carries: the
/// addresses of [`NEVER_V4`] and [`NEVER_V6`].
fn never_allowed_itself(ip: IpAddr) -> bool {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.octets()[0] == 0
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified() || v6.is_multicast(),
    }
}

/// The cloud metadata services, the Core Gateway's set
/// (`outbound_policy.rs`): AWS, GCP, Azure and most others at
/// 169.254.169.254, the Azure WireServer, Alibaba Cloud's, and the AWS IPv6
/// platform range `fd00:ec2::/32` (metadata at `::254`, DNS, time), also in
/// any IPv6 form that carries one of the IPv4 ones ([`carried_ipv4`]).
pub fn is_metadata(ip: IpAddr) -> bool {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => {
            v4 == Ipv4Addr::new(169, 254, 169, 254)
                || v4 == Ipv4Addr::new(168, 63, 129, 16)
                || v4 == Ipv4Addr::new(100, 100, 100, 200)
        }
        IpAddr::V6(v6) => {
            in_v6(v6, "fd00:ec2::", 32)
                || carried_ipv4(v6)
                    .into_iter()
                    .any(|v4| is_metadata(IpAddr::V4(v4)))
        }
    }
}

/// The private destinations the operator lets skills reach
/// (`BRUTOR_SKILL_RUNNER_EGRESS_PRIVATE_NETWORKS`): networks, and names.
/// Empty by default: then no skill reaches any address that is not public,
/// whatever its rules say. Only the operator sets it; no skill, version or
/// tenant setting reaches it. The Control Plane reads the same setting, with
/// the same parse (the shared cases of
/// `tests/vectors/egress_private_destinations.json`), and saves a skill's
/// rule for a private destination only inside it.
///
/// An address that is not public is reached only when a network of the
/// setting covers it (a metadata address only by an entry that is exactly
/// that address) and, when the connection is to a name, that name is one of
/// the setting's names (`db.corp.example`, or `*.svc.cluster.local` for every
/// name strictly below). A name alone opens nothing: what it resolves to must
/// still lie inside a declared network. So a public name that a skill's
/// author points at an internal address gets nowhere, and an IP literal
/// reaches a declared network only through a skill's network rule.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OperatorNetworks {
    networks: Vec<(IpAddr, u8)>,
    names: Vec<Destination>,
    /// Every entry in its canonical form, in the order configured.
    entries: Vec<String>,
}

impl OperatorNetworks {
    /// The operator's list. An entry with a `/` is a network,
    /// `<address>/<prefix>` (decimal prefix, host bits clear); refused: a
    /// prefix of 0, an IPv4 network written as IPv6, and a network that
    /// overlaps one nothing may reach ([`NEVER_V4`], [`NEVER_V6`]), so the
    /// setting never appears to open what stays closed. Any other entry is a
    /// name as a skill's host rule writes it, case aside: at least two
    /// labels, `*.` only as the whole first label, no IP literal, no
    /// `localhost` name. An entry listed twice is refused.
    pub fn parse(entries: &[String]) -> Result<Self, String> {
        let mut me = Self::default();
        for entry in entries {
            let canonical = if entry.contains('/') {
                let (network, prefix) = Self::parse_network(entry)?;
                me.networks.push((network, prefix));
                format!("{network}/{prefix}")
            } else {
                let name = Self::parse_name(entry)?;
                let canonical = match &name {
                    Destination::Wildcard(base) => format!("*.{base}"),
                    Destination::Host(host) => host.clone(),
                    Destination::Cidr { .. } => unreachable!("a name"),
                };
                me.names.push(name);
                canonical
            };
            if me.entries.contains(&canonical) {
                return Err(format!("{entry:?} is listed twice"));
            }
            me.entries.push(canonical);
        }
        Ok(me)
    }

    fn parse_network(entry: &str) -> Result<(IpAddr, u8), String> {
        let (addr, prefix) = entry
            .split_once('/')
            .ok_or_else(|| format!("{entry:?} is not a network (<address>/<prefix>)"))?;
        let network: IpAddr = addr
            .parse()
            .map_err(|_| format!("{entry:?}: {addr:?} is not an IP address"))?;
        let decimal = !prefix.is_empty()
            && prefix.bytes().all(|b| b.is_ascii_digit())
            && (prefix == "0" || !prefix.starts_with('0'));
        let prefix: u8 = match prefix.parse() {
            Ok(p) if decimal => p,
            _ => return Err(format!("{entry:?}: {prefix:?} is not a prefix length")),
        };
        let max = if network.is_ipv4() { 32 } else { 128 };
        if prefix == 0 || prefix > max {
            return Err(format!("{entry:?}: /{prefix} is not allowed"));
        }
        if let IpAddr::V6(v6) = network
            && v6.to_ipv4_mapped().is_some()
        {
            return Err(format!("{entry:?}: write an IPv4 network as IPv4"));
        }
        if masked(network, prefix) != network {
            return Err(format!("{entry:?} has host bits set"));
        }
        if overlaps_never(network, prefix) {
            return Err(format!(
                "{entry:?} covers loopback, unspecified, multicast or broadcast addresses, which no \
                 setting opens"
            ));
        }
        Ok((network, prefix))
    }

    fn parse_name(entry: &str) -> Result<Destination, String> {
        if !entry.is_ascii() {
            return Err(format!(
                "{entry:?} is not ASCII: give an internationalised name in its xn-- form"
            ));
        }
        let name = entry.to_ascii_lowercase();
        Destination::parse_host(&name)
            .map_err(|e| format!("{entry:?} is not a name a skill may reach: {e}"))
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Every entry, canonical, in the order configured.
    pub fn to_strings(&self) -> Vec<String> {
        self.entries.clone()
    }

    /// Does the setting declare networks? Names alone reach no private address.
    pub fn has_networks(&self) -> bool {
        !self.networks.is_empty()
    }

    /// Does the operator open `ip`? A metadata address only by an entry that
    /// is exactly that address (a /32 or /128), never by a wider network.
    pub fn covers(&self, ip: IpAddr) -> bool {
        let ip = canonical_ip(ip);
        let full = if ip.is_ipv4() { 32 } else { 128 };
        let metadata = is_metadata(ip);
        self.networks.iter().any(|(network, prefix)| {
            ip.is_ipv4() == network.is_ipv4()
                && masked(ip, *prefix) == *network
                && (!metadata || *prefix == full)
        })
    }

    /// Is `name` one of the operator's names (equal, or strictly below a
    /// `*.` entry)?
    pub fn covers_name(&self, name: &str) -> bool {
        self.names.iter().any(|d| d.matches_name(name))
    }
}

/// Addresses the proxy never connects to whatever a rule says: the runner's
/// own and the Core Gateway's (as it is seen calling the runner).
#[derive(Debug, Default)]
pub struct ProtectedAddresses {
    addresses: RwLock<BTreeSet<IpAddr>>,
}

impl ProtectedAddresses {
    /// The runner's interface addresses.
    pub fn of_this_host() -> Self {
        let me = Self::default();
        for ip in crate::sandbox::interface_addresses() {
            me.add(ip);
        }
        me
    }

    pub fn add(&self, ip: IpAddr) {
        let ip = canonical_ip(ip);
        let mut set = self.addresses.write().unwrap_or_else(|e| e.into_inner());
        set.insert(ip);
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let set = self.addresses.read().unwrap_or_else(|e| e.into_inner());
        set.contains(&canonical_ip(ip))
    }

    pub fn all(&self) -> Vec<IpAddr> {
        let set = self.addresses.read().unwrap_or_else(|e| e.into_inner());
        set.iter().copied().collect()
    }
}

// ============================================================================
// Decisions
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DenyReason {
    NotAllowed,
    NonPublicAddress,
    ResolutionFailed,
}

impl DenyReason {
    pub fn as_str(self) -> &'static str {
        match self {
            DenyReason::NotAllowed => "not_allowed",
            DenyReason::NonPublicAddress => "non_public_address",
            DenyReason::ResolutionFailed => "resolution_failed",
        }
    }
}

/// The allow-list of one run and the addresses it may never reach.
#[derive(Debug, Clone)]
pub struct Policy {
    pub rules: Arc<Vec<EgressRule>>,
    pub protected: Arc<ProtectedAddresses>,
    /// The non-public networks the operator opened.
    pub operator: Arc<OperatorNetworks>,
}

impl Policy {
    /// Does a rule allow `host` (a lowercase name or an IP literal) on `port`?
    pub fn allows(&self, host: &str, port: u16) -> bool {
        match host.parse::<IpAddr>() {
            Ok(ip) => self
                .rules
                .iter()
                .any(|r| r.ports.contains(&port) && r.destination.covers_ip(ip)),
            Err(_) => self
                .rules
                .iter()
                .any(|r| r.ports.contains(&port) && r.destination.matches_name(host)),
        }
    }

    /// May the proxy connect to `ip` for a destination a rule allowed
    /// ([`Policy::allows`]), reached by `name` (None: by an IP literal)? A
    /// public address yes; one that is not, only inside a network the
    /// operator opened and, reached by a name, only when the operator
    /// declared that name ([`OperatorNetworks`]); never loopback and the
    /// like, the runner's own or the Core Gateway's.
    pub fn address_allowed(&self, ip: IpAddr, name: Option<&str>) -> bool {
        if is_never_allowed(ip) || self.protected.contains(ip) {
            return false;
        }
        is_public(ip)
            || (self.operator.covers(ip) && name.is_none_or(|n| self.operator.covers_name(n)))
    }

    /// The addresses of `candidates` (what a name resolved to, or the
    /// literal) the proxy may connect to. Each is checked: a name that also,
    /// or later, resolves to a private address does not take the
    /// connection there.
    pub fn connectable(
        &self,
        name: Option<&str>,
        candidates: Vec<SocketAddr>,
    ) -> Result<Vec<SocketAddr>, DenyReason> {
        if candidates.is_empty() {
            return Err(DenyReason::ResolutionFailed);
        }
        let allowed: Vec<SocketAddr> = candidates
            .into_iter()
            .filter(|a| self.address_allowed(a.ip(), name))
            .collect();
        if allowed.is_empty() {
            Err(DenyReason::NonPublicAddress)
        } else {
            Ok(allowed)
        }
    }

    /// The addresses to connect to for `host:port`, or why there are none.
    pub async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, DenyReason> {
        if !self.allows(host, port) {
            return Err(DenyReason::NotAllowed);
        }
        let (name, candidates): (Option<&str>, Vec<SocketAddr>) = match host.parse::<IpAddr>() {
            Ok(ip) => (None, vec![SocketAddr::new(ip, port)]),
            Err(_) => {
                match tokio::time::timeout(RESOLVE_TIMEOUT, tokio::net::lookup_host((host, port)))
                    .await
                {
                    Ok(Ok(addrs)) => (Some(host), addrs.collect()),
                    _ => return Err(DenyReason::ResolutionFailed),
                }
            }
        };
        self.connectable(name, candidates)
    }
}

// ============================================================================
// Report
// ============================================================================

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AllowedEntry {
    pub host: String,
    pub port: u16,
    pub bytes_up: u64,
    pub bytes_down: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DeniedEntry {
    pub host: String,
    pub port: u16,
    pub reason: &'static str,
}

/// What a run's scripts reached on the network.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct EgressReport {
    pub allowed: Vec<AllowedEntry>,
    pub denied: Vec<DeniedEntry>,
    pub truncated: bool,
}

impl EgressReport {
    /// Append `other` (a later script's report), keeping the caps.
    pub fn extend(&mut self, other: EgressReport) {
        self.truncated |= other.truncated;
        for a in other.allowed {
            if self.allowed.len() < MAX_REPORT_ENTRIES {
                self.allowed.push(a);
            } else {
                self.truncated = true;
            }
        }
        for d in other.denied {
            if self.denied.len() < MAX_REPORT_ENTRIES {
                self.denied.push(d);
            } else {
                self.truncated = true;
            }
        }
    }
}

struct LiveAllowed {
    host: String,
    port: u16,
    up: Arc<AtomicU64>,
    down: Arc<AtomicU64>,
}

#[derive(Default)]
struct Recorder {
    allowed: Vec<LiveAllowed>,
    denied: Vec<DeniedEntry>,
    truncated: bool,
}

/// The record one sandbox's proxy keeps.
#[derive(Clone, Default)]
pub struct EgressLog(Arc<Mutex<Recorder>>);

impl EgressLog {
    fn deny(&self, host: &str, port: u16, reason: DenyReason) {
        tracing::info!(host, port, reason = reason.as_str(), "egress refused");
        let mut r = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if r.denied.len() < MAX_REPORT_ENTRIES {
            r.denied.push(DeniedEntry {
                host: host.to_string(),
                port,
                reason: reason.as_str(),
            });
        } else {
            r.truncated = true;
        }
    }

    fn allow(&self, host: &str, port: u16) -> (Arc<AtomicU64>, Arc<AtomicU64>) {
        let up = Arc::new(AtomicU64::new(0));
        let down = Arc::new(AtomicU64::new(0));
        let mut r = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if r.allowed.len() < MAX_REPORT_ENTRIES {
            r.allowed.push(LiveAllowed {
                host: host.to_string(),
                port,
                up: up.clone(),
                down: down.clone(),
            });
        } else {
            r.truncated = true;
        }
        (up, down)
    }

    /// The report as it stands.
    pub fn report(&self) -> EgressReport {
        let r = self.0.lock().unwrap_or_else(|e| e.into_inner());
        EgressReport {
            allowed: r
                .allowed
                .iter()
                .map(|a| AllowedEntry {
                    host: a.host.clone(),
                    port: a.port,
                    bytes_up: a.up.load(Ordering::Relaxed),
                    bytes_down: a.down.load(Ordering::Relaxed),
                })
                .collect(),
            denied: r.denied.clone(),
            truncated: r.truncated,
        }
    }
}

// ============================================================================
// The proxy
// ============================================================================

/// Serve one sandbox's proxy on `listener` until the returned task is
/// aborted (when the sandbox ends).
pub fn serve(listener: TcpListener, policy: Policy, log: EgressLog) -> tokio::task::JoinHandle<()> {
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { continue };
                    let Ok(permit) = slots.clone().try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    let policy = policy.clone();
                    let log = log.clone();
                    connections.spawn(async move {
                        let _permit = permit;
                        handle(stream, &policy, &log).await;
                    });
                }
                Some(_) = connections.join_next(), if !connections.is_empty() => {}
            }
        }
    })
}

/// A parsed request head: where to, and what to send upstream first.
#[derive(Debug, PartialEq, Eq)]
pub struct Target {
    pub host: String,
    pub port: u16,
    /// `None` for CONNECT; the rewritten head for plain HTTP.
    pub forward_head: Option<Vec<u8>>,
}

/// Split `host[:port]` (IPv6 in brackets) into a lowercase host and a port.
fn authority(s: &str, default_port: Option<u16>) -> Option<(String, u16)> {
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        let (h, after) = rest.split_once(']')?;
        h.parse::<Ipv6Addr>().ok()?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None if after.is_empty() => default_port?,
            None => return None,
        };
        (h.to_string(), port)
    } else {
        match s.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse().ok()?),
            None => (s.to_string(), default_port?),
        }
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || port == 0 || !host.is_ascii() {
        return None;
    }
    Some((host, port))
}

/// Parse a request head (up to and including the blank line).
pub fn parse_head(head: &[u8]) -> Option<Target> {
    let text = std::str::from_utf8(head).ok()?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next()?;
    let mut parts = request_line.split(' ');
    let (method, target, version) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || !version.starts_with("HTTP/1.") {
        return None;
    }
    if method == "CONNECT" {
        let (host, port) = authority(target, None)?;
        return Some(Target {
            host,
            port,
            forward_head: None,
        });
    }
    let rest = target.strip_prefix("http://")?;
    let (auth, path) = match rest.find(['/', '?']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if auth.contains('@') {
        return None;
    }
    let (host, port) = authority(auth, Some(80))?;
    let path = if path.starts_with('?') {
        format!("/{path}")
    } else {
        path.to_string()
    };
    let mut out = format!("{method} {path} {version}\r\n");
    for line in lines {
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("proxy-") {
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    // `text` ends with the blank line, so `out` does too.
    let out = out.trim_end_matches("\r\n").to_string() + "\r\n\r\n";
    Some(Target {
        host,
        port,
        forward_head: Some(out.into_bytes()),
    })
}

async fn read_head(stream: &mut TcpStream) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    loop {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = buf.split_off(end + 4);
            return Some((buf, rest));
        }
        if buf.len() > MAX_HEAD_BYTES {
            return None;
        }
    }
}

async fn refuse(stream: &mut TcpStream, status: &str, text: &str) {
    let body = format!("brutor skill egress: {text}\n");
    let msg = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(msg.as_bytes()).await;
    let _ = stream.shutdown().await;
}

async fn handle(mut client: TcpStream, policy: &Policy, log: &EgressLog) {
    let Ok(Some((head, early))) = tokio::time::timeout(HEAD_TIMEOUT, read_head(&mut client)).await
    else {
        return;
    };
    let Some(target) = parse_head(&head) else {
        log.deny("", 0, DenyReason::NotAllowed);
        refuse(&mut client, "400 Bad Request", "not a proxy request").await;
        return;
    };
    let addrs = match policy.resolve(&target.host, target.port).await {
        Ok(a) => a,
        Err(reason) => {
            log.deny(&target.host, target.port, reason);
            refuse(
                &mut client,
                "403 Forbidden",
                &format!("{} {}:{}", reason.as_str(), target.host, target.port),
            )
            .await;
            return;
        }
    };
    let mut upstream = None;
    for addr in addrs {
        if let Ok(Ok(s)) = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
            upstream = Some(s);
            break;
        }
    }
    let Some(mut upstream) = upstream else {
        tracing::info!(host = %target.host, port = target.port, "egress: no address answered");
        refuse(
            &mut client,
            "502 Bad Gateway",
            "the destination did not answer",
        )
        .await;
        return;
    };
    let (up, down) = log.allow(&target.host, target.port);
    match &target.forward_head {
        None => {
            if client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .is_err()
            {
                return;
            }
        }
        Some(h) => {
            if upstream.write_all(h).await.is_err() {
                return;
            }
            up.fetch_add(h.len() as u64, Ordering::Relaxed);
        }
    }
    if !early.is_empty() {
        if upstream.write_all(&early).await.is_err() {
            return;
        }
        up.fetch_add(early.len() as u64, Ordering::Relaxed);
    }
    let (mut cr, mut cw) = client.split();
    let (mut ur, mut uw) = upstream.split();
    let a = copy_counted(&mut cr, &mut uw, &up);
    let b = copy_counted(&mut ur, &mut cw, &down);
    let _ = tokio::join!(a, b);
}

async fn copy_counted<R, W>(r: &mut R, w: &mut W, counter: &AtomicU64)
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut buf = [0u8; 16 * 1024];
    loop {
        match r.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if w.write_all(&buf[..n]).await.is_err() {
                    break;
                }
                counter.fetch_add(n as u64, Ordering::Relaxed);
            }
        }
    }
    let _ = w.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(rules: &[(&str, &[u16])]) -> Policy {
        let rules = rules
            .iter()
            .map(|(d, ports)| EgressRule {
                destination: if d.contains('/') {
                    Destination::parse_cidr(d).unwrap()
                } else {
                    Destination::parse_host(d).unwrap()
                },
                ports: ports.to_vec(),
            })
            .collect();
        Policy {
            rules: Arc::new(rules),
            protected: Arc::new(ProtectedAddresses::default()),
            operator: Arc::new(OperatorNetworks::default()),
        }
    }

    fn operator(networks: &[&str]) -> Arc<OperatorNetworks> {
        let list: Vec<String> = networks.iter().map(|n| n.to_string()).collect();
        Arc::new(OperatorNetworks::parse(&list).unwrap())
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn host_and_wildcard_rules_match_as_documented() {
        let p = policy(&[("api.example.com", &[443]), ("*.example.org", &[443, 8443])]);
        assert!(p.allows("api.example.com", 443));
        assert!(!p.allows("api.example.com", 80));
        assert!(!p.allows("x.api.example.com", 443));
        assert!(!p.allows("example.com", 443));
        assert!(p.allows("a.example.org", 8443));
        assert!(p.allows("a.b.example.org", 443));
        assert!(
            !p.allows("example.org", 443),
            "a wildcard is strictly below"
        );
        assert!(!p.allows("evilexample.org", 443));
        assert!(
            !p.allows("203.0.113.5", 443),
            "a host rule never matches an IP literal"
        );
    }

    #[test]
    fn network_rules_match_ip_literals() {
        let p = policy(&[("10.20.0.0/16", &[5432]), ("2001:db8::/32", &[443])]);
        assert!(p.allows("10.20.3.4", 5432));
        assert!(!p.allows("10.21.0.1", 5432));
        assert!(!p.allows("10.20.3.4", 5433));
        assert!(p.allows("2001:db8::1", 443));
    }

    /// Every class of address that is not public, in each of its written
    /// forms, is refused by default even when the skill's own rule covers
    /// it: only the operator opens one.
    #[test]
    fn a_skill_rule_alone_opens_no_address_that_is_not_public() {
        let p = policy(&[("api.example.com", &[443, 80])]);
        for addr in [
            "10.0.0.1",         // RFC 1918
            "172.16.5.4",       // RFC 1918
            "192.168.1.1",      // RFC 1918
            "100.64.0.1",       // shared (CGNAT)
            "127.0.0.1",        // loopback
            "127.1.2.3",        // loopback
            "169.254.169.254",  // metadata
            "169.254.170.2",    // link-local
            "0.0.0.0",          // unspecified
            "198.18.0.1",       // benchmarking
            "203.0.113.7",      // documentation
            "224.0.0.1",        // multicast
            "255.255.255.255",  // broadcast
            "::1",              // loopback
            "::",               // unspecified
            "fe80::1",          // link-local
            "fc00::1",          // unique-local
            "fd00::1",          // unique-local
            "fd00:ec2::254",    // metadata
            "::ffff:10.0.0.1",  // IPv4-mapped
            "::ffff:127.0.0.1", // IPv4-mapped loopback
            "::ffff:169.254.169.254",
            "::ffff:a9fe:a9fe",   // the same, in hex
            "64:ff9b::a9fe:a9fe", // NAT64 of the metadata address
            "64:ff9b::a00:1",     // NAT64 of 10.0.0.1
            "2001:db8::1",        // documentation
            "2002:a00:1::1",      // 6to4 of 10.0.0.1
            "ff02::1",            // multicast
        ] {
            assert!(!p.address_allowed(ip(addr), None), "{addr}");
        }
        let with_rules = policy(&[
            ("10.0.0.0/8", &[80]),
            ("172.16.0.0/12", &[80]),
            ("192.168.0.0/16", &[80]),
            ("100.64.0.0/16", &[80]),
            ("fd12::/16", &[80]),
        ]);
        for addr in [
            "10.1.2.3",
            "172.18.0.5",
            "192.168.0.10",
            "100.64.1.1",
            "fd12::1",
            "::ffff:10.1.2.3",
        ] {
            assert!(
                with_rules.allows(addr, 80) || addr.starts_with("::ffff"),
                "{addr}"
            );
            assert!(!with_rules.address_allowed(ip(addr), None), "{addr}");
        }
        for addr in [
            "1.1.1.1",
            "8.8.8.8",
            "2606:4700:4700::1111",
            "64:ff9b::808:808",
        ] {
            assert!(p.address_allowed(ip(addr), None), "{addr}");
        }
    }

    /// The IPv6 transition forms that carry an IPv4 address (RFC 6890, the
    /// IANA special-purpose registry) are not public, whatever they carry:
    /// Teredo (`2001::/32`), IPv4-translated (`::ffff:0:0/96`), local-use
    /// NAT64 (`64:ff9b:1::/48`), 6to4, IPv4-compatible. The table the Core
    /// Gateway, the Control Plane, KB Connector Sync and the MCP Registry
    /// share, plus the public neighbours they judge public too.
    #[test]
    fn transition_forms_carrying_ipv4_are_not_public() {
        for addr in [
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            "2001:0:4136:e378::1",
            "2001:0:4136:e378:8000:63bf:f5ff:fffa",
            "2001:0:4136:e378::5601:5601",
            "2001:0:a9fe:a9fe::1",
            "2001:0:4136:e378::f7f7:f7f7",
            "::ffff:0:a00:5",
            "::ffff:0:808:808",
            "::ffff:0:a9fe:a9fe",
            "64:ff9b:1::808:808",
            "64:ff9b:1:ab::1",
            "2002:808:808::1",
            "::808:808",
        ] {
            assert!(!is_public(ip(addr)), "{addr}");
        }
        for addr in ["2001:4860:4860::8888", "2001:200::1", "64:ff9b::808:808"] {
            assert!(is_public(ip(addr)), "{addr}");
        }
    }

    #[test]
    fn the_operator_opens_exactly_the_networks_it_names() {
        let mut p = policy(&[("10.20.0.0/16", &[5432])]);
        p.operator = operator(&["10.20.0.0/16", "fd12:3456::/32", "169.254.170.0/24"]);
        assert!(p.address_allowed(ip("10.20.3.4"), None));
        assert!(
            p.address_allowed(ip("::ffff:10.20.3.4"), None),
            "the mapped form is the same address"
        );
        assert!(!p.address_allowed(ip("10.21.0.1"), None));
        assert!(p.address_allowed(ip("fd12:3456::7"), None));
        assert!(!p.address_allowed(ip("fd12:3457::7"), None));
        assert!(
            p.address_allowed(ip("169.254.170.2"), None),
            "ECS-style task metadata"
        );
        // Never: loopback, the runner's own and the Core Gateway's addresses.
        p.operator = operator(&["10.0.0.0/8", "fe80::/10"]);
        p.protected.add(ip("10.0.0.9"));
        assert!(
            !p.address_allowed(ip("10.0.0.9"), None),
            "the core's address"
        );
        assert!(!p.address_allowed(ip("::ffff:10.0.0.9"), None));
        assert!(p.address_allowed(ip("fe80::1"), None));
        for refused in [
            "127.0.0.0/8",
            "::1/128",
            "0.0.0.0/0",
            "224.0.0.0/4",
            "ff00::/8",
        ] {
            assert!(
                OperatorNetworks::parse(&[refused.to_string()]).is_err(),
                "{refused}"
            );
        }
        for malformed in [
            "10.0.0.1",
            "10.0.0.1/8",
            "10.0.0.0/33",
            "x/8",
            "::ffff:10.0.0.0/104",
        ] {
            assert!(
                OperatorNetworks::parse(&[malformed.to_string()]).is_err(),
                "{malformed}"
            );
        }
    }

    #[test]
    fn a_metadata_address_opens_only_when_named_exactly() {
        let mut p = policy(&[]);
        p.operator = operator(&["169.254.0.0/16", "fd00::/8", "100.64.0.0/10"]);
        for metadata in [
            "169.254.169.254",
            "::ffff:169.254.169.254",
            "64:ff9b::a9fe:a9fe",
            "fd00:ec2::254",
            "100.100.100.200",
        ] {
            assert!(!p.address_allowed(ip(metadata), None), "{metadata}");
        }
        assert!(p.address_allowed(ip("169.254.170.2"), None));
        p.operator = operator(&["169.254.169.254/32", "fd00:ec2::254/128"]);
        assert!(p.address_allowed(ip("169.254.169.254"), None));
        assert!(p.address_allowed(ip("::ffff:169.254.169.254"), None));
        assert!(p.address_allowed(ip("fd00:ec2::254"), None));
        assert!(!p.address_allowed(ip("169.254.169.253"), None));
    }

    /// The metadata set is the Core Gateway's (`outbound_policy.rs`): the
    /// instance metadata address, the Azure WireServer, the Alibaba Cloud
    /// metadata service and the AWS IPv6 platform range, in every IPv6 form
    /// that carries an IPv4 address (mapped, compatible, IPv4-translated,
    /// NAT64, local-use NAT64, 6to4, Teredo server or client). Each opens
    /// only by an operator entry that is exactly that address; loopback in
    /// any of those forms never opens.
    #[test]
    fn the_metadata_set_is_the_core_gateways_in_every_carried_form() {
        let metadata = [
            "169.254.169.254",
            "168.63.129.16",
            "100.100.100.200",
            "fd00:ec2::254",
            "fd00:ec2::23",
            "fd00:ec2::123",
            "::ffff:168.63.129.16",
            "::a9fe:a9fe",
            "::ffff:0:a9fe:a9fe",
            "64:ff9b::a83f:8110",
            "64:ff9b:1::a9fe:a9fe",
            "64:ff9b:1::6464:64c8",
            "2002:a83f:8110::1",
            "2001:0:4136:e378::5601:5601",
            "2001:0:a9fe:a9fe::1",
            "2001:0:4136:e378::57c0:7eef",
        ];
        for m in metadata {
            assert!(is_metadata(ip(m)), "{m} is a metadata address");
        }
        for not in [
            "168.63.129.17",
            "100.100.100.201",
            "fd00:ec3::1",
            "169.254.170.2",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
        ] {
            assert!(!is_metadata(ip(not)), "{not}");
        }
        let mut p = policy(&[]);
        p.operator = operator(&[
            "169.254.0.0/16",
            "168.63.0.0/16",
            "100.64.0.0/10",
            "fd00::/8",
            "2002::/16",
            "2001::/32",
            "64:ff9b:1::/48",
            "::ffff:0:0:0/96",
            "::a00:0/104",
        ]);
        for m in metadata {
            assert!(!p.address_allowed(ip(m), None), "{m} opens only when named");
        }
        assert!(p.address_allowed(ip("169.254.170.2"), None));
        assert!(
            p.address_allowed(ip("2002:a00:5::1"), None),
            "6to4 of 10.0.0.5"
        );
        for m in metadata {
            // The mapped form is written as the IPv4 address it is.
            let exact = match canonical_ip(ip(m)) {
                IpAddr::V4(v4) => format!("{v4}/32"),
                IpAddr::V6(v6) => format!("{v6}/128"),
            };
            p.operator = operator(&[&exact]);
            assert!(
                p.address_allowed(ip(m), None),
                "{m} opens when named exactly"
            );
        }
        // Loopback, in any form, never.
        p.operator = operator(&[
            "2002::/16",
            "2001::/32",
            "64:ff9b:1::/48",
            "::ffff:0:0:0/96",
        ]);
        for lo in [
            "2002:7f00:1::1",
            "2001:0:4136:e378::80ff:fffe",
            "64:ff9b:1::7f00:1",
            "::ffff:0:7f00:1",
            "::7f00:1",
        ] {
            assert!(is_never_allowed(ip(lo)), "{lo}");
            assert!(!p.address_allowed(ip(lo), None), "{lo}");
        }
    }

    /// DNS rebinding: what a name resolves to is checked, address by
    /// address, at connection time; an allowed name gets no private address,
    /// not even one inside the operator's networks, unless the operator
    /// declared that name too.
    #[test]
    fn every_resolved_address_is_checked_not_the_name() {
        let p = policy(&[("*.example.com", &[443])]);
        let sa = |s: &str| SocketAddr::new(ip(s), 443);
        let name = Some("api.example.com");
        assert_eq!(
            p.connectable(name, vec![sa("10.0.0.5")]),
            Err(DenyReason::NonPublicAddress)
        );
        assert_eq!(
            p.connectable(name, vec![sa("169.254.169.254"), sa("::ffff:127.0.0.1")]),
            Err(DenyReason::NonPublicAddress)
        );
        assert_eq!(
            p.connectable(name, vec![sa("10.0.0.5"), sa("1.1.1.1"), sa("fd00::1")]),
            Ok(vec![sa("1.1.1.1")]),
            "only the public answer is connected to"
        );
        assert_eq!(
            p.connectable(name, vec![]),
            Err(DenyReason::ResolutionFailed)
        );
        let mut p = p;
        p.operator = operator(&["10.0.0.0/8"]);
        assert_eq!(
            p.connectable(name, vec![sa("10.0.0.5")]),
            Err(DenyReason::NonPublicAddress),
            "the network is declared, the name is not"
        );
        assert_eq!(
            p.connectable(None, vec![sa("10.0.0.5")]),
            Ok(vec![sa("10.0.0.5")]),
            "an IP literal inside the declared network"
        );
        p.operator = operator(&["10.0.0.0/8", "*.example.com"]);
        assert_eq!(
            p.connectable(name, vec![sa("10.0.0.5"), sa("192.168.0.5")]),
            Ok(vec![sa("10.0.0.5")]),
            "a declared name reaches only the declared networks"
        );
        p.operator = operator(&["*.example.com"]);
        assert_eq!(
            p.connectable(name, vec![sa("10.0.0.5")]),
            Err(DenyReason::NonPublicAddress),
            "a name alone opens nothing"
        );
    }

    /// The cases both readers of the operator's setting share with the
    /// Control Plane (`app/services/agent_skill_egress.py`,
    /// `tests/test_skill_egress_operator_only.py`): the same parse, the
    /// stored form of every rule it saves accepted here, and the runner's
    /// decision per connection.
    #[test]
    fn the_shared_cases_of_the_operator_setting_hold() {
        let cases: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/vectors/egress_private_destinations.json"
        ))
        .unwrap();
        let items = |value: &str| -> Vec<String> {
            value
                .split(',')
                .map(|i| i.trim().to_string())
                .filter(|i| !i.is_empty())
                .collect()
        };
        let setting = |value: &str| OperatorNetworks::parse(&items(value)).unwrap();
        let mut n = 0;
        for case in cases["settings"].as_array().unwrap() {
            let value = case["value"].as_str().unwrap();
            let parsed = OperatorNetworks::parse(&items(value));
            if case["refused"].as_bool() == Some(true) {
                assert!(parsed.is_err(), "{value:?} is refused: {parsed:?}");
            } else {
                let want: Vec<String> = case["destinations"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|d| d.as_str().unwrap().to_string())
                    .collect();
                assert_eq!(parsed.unwrap().to_strings(), want, "{value:?}");
            }
            n += 1;
        }
        for group in cases["rules"].as_array().unwrap() {
            setting(group["setting"].as_str().unwrap());
            for case in group["cases"].as_array().unwrap() {
                let (rule, saved) = (&case[0], case[1].as_bool().unwrap());
                if !saved {
                    continue;
                }
                let parsed = match (rule["cidr"].as_str(), rule["host"].as_str()) {
                    (Some(cidr), None) => Destination::parse_cidr(cidr),
                    (None, Some(host)) => Destination::parse_host(host),
                    _ => panic!("{rule}"),
                };
                assert!(parsed.is_ok(), "a saved rule parses: {rule}: {parsed:?}");
                n += 1;
            }
        }
        for group in cases["connections"].as_array().unwrap() {
            let mut p = policy(&[]);
            p.operator = Arc::new(setting(group["setting"].as_str().unwrap()));
            for case in group["cases"].as_array().unwrap() {
                let (name, addr) = (case[0].as_str(), case[1].as_str().unwrap());
                let want = case[2].as_bool().unwrap();
                assert_eq!(
                    p.address_allowed(ip(addr), name),
                    want,
                    "{name:?} -> {addr} under {}",
                    group["setting"]
                );
                n += 1;
            }
        }
        assert!(n > 120, "{n} cases");
    }

    #[tokio::test]
    async fn a_name_that_resolves_to_a_private_address_is_refused() {
        // `localhost` resolves to loopback: what a rebinding name does.
        let mut p = policy(&[]);
        p.rules = Arc::new(vec![EgressRule {
            destination: Destination::Host("localhost".into()),
            ports: vec![80],
        }]);
        assert_eq!(
            p.resolve("localhost", 80).await,
            Err(DenyReason::NonPublicAddress)
        );
        assert_eq!(
            p.resolve("localhost", 81).await,
            Err(DenyReason::NotAllowed)
        );
        let p = policy(&[("no-such-name.invalid", &[80])]);
        assert_eq!(
            p.resolve("no-such-name.invalid", 80).await,
            Err(DenyReason::ResolutionFailed)
        );
    }

    #[test]
    fn request_heads_parse() {
        let t = parse_head(b"CONNECT api.example.com:443 HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        assert_eq!(
            (t.host.as_str(), t.port, t.forward_head),
            ("api.example.com", 443, None)
        );
        let t = parse_head(b"CONNECT [2001:db8::1]:443 HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!((t.host.as_str(), t.port), ("2001:db8::1", 443));
        let t = parse_head(b"CONNECT API.Example.COM.:443 HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!(t.host, "api.example.com");
        let t = parse_head(
            b"GET http://api.example.com/v1?q=1 HTTP/1.1\r\nHost: api.example.com\r\nProxy-Authorization: x\r\nAccept: */*\r\n\r\n",
        )
        .unwrap();
        assert_eq!((t.host.as_str(), t.port), ("api.example.com", 80));
        assert_eq!(
            String::from_utf8(t.forward_head.unwrap()).unwrap(),
            "GET /v1?q=1 HTTP/1.1\r\nHost: api.example.com\r\nAccept: */*\r\n\r\n"
        );
        for bad in [
            &b"GET /relative HTTP/1.1\r\n\r\n"[..],
            b"GET https://a.example.com/ HTTP/1.1\r\n\r\n",
            b"GET http://user@a.example.com/ HTTP/1.1\r\n\r\n",
            b"CONNECT a.example.com HTTP/1.1\r\n\r\n",
            b"CONNECT a.example.com:0 HTTP/1.1\r\n\r\n",
            b"CONNECT a.example.com:443 SPDY/3\r\n\r\n",
        ] {
            assert!(
                parse_head(bad).is_none(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn the_report_keeps_its_caps() {
        let log = EgressLog::default();
        for i in 0..(MAX_REPORT_ENTRIES + 5) {
            log.deny(&format!("h{i}.example.com"), 443, DenyReason::NotAllowed);
        }
        let r = log.report();
        assert_eq!(r.denied.len(), MAX_REPORT_ENTRIES);
        assert!(r.truncated);
        let mut total = EgressReport::default();
        total.extend(r.clone());
        total.extend(r);
        assert_eq!(total.denied.len(), MAX_REPORT_ENTRIES);
        assert!(total.truncated);
    }

    /// The proxy end to end on loopback: a request no rule allows, and one
    /// for an address no rule may allow, get 403 and are recorded. (The
    /// allowed path is exercised by the Linux sandbox tests.)
    #[tokio::test]
    async fn a_refused_request_gets_403_and_is_recorded() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let log = EgressLog::default();
        let task = serve(
            listener,
            policy(&[("api.example.com", &[443])]),
            log.clone(),
        );
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(b"CONNECT evil.example.net:443 HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        let mut answer = String::new();
        s.read_to_string(&mut answer).await.unwrap();
        assert!(answer.starts_with("HTTP/1.1 403"), "{answer}");
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(b"CONNECT 127.0.0.1:443 HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        let mut answer = String::new();
        s.read_to_string(&mut answer).await.unwrap();
        assert!(answer.starts_with("HTTP/1.1 403"), "{answer}");
        task.abort();
        let r = log.report();
        assert_eq!(
            r.denied,
            vec![
                DeniedEntry {
                    host: "evil.example.net".into(),
                    port: 443,
                    reason: "not_allowed"
                },
                DeniedEntry {
                    host: "127.0.0.1".into(),
                    port: 443,
                    reason: "not_allowed"
                },
            ]
        );
        assert!(r.allowed.is_empty());
    }

    /// A redirect is the client's next request, and the proxy checks it as
    /// any other: an allowed site that answers `302 Location:
    /// http://169.254.169.254/` or points at a private address gets the
    /// script nowhere, whether the follow-up is plain HTTP or CONNECT, even
    /// with a rule for the private network.
    #[tokio::test]
    async fn a_redirect_to_a_private_or_metadata_address_is_refused() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let log = EgressLog::default();
        let task = serve(
            listener,
            policy(&[("api.example.com", &[80, 443]), ("10.0.0.0/8", &[80, 443])]),
            log.clone(),
        );
        for request in [
            "GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n",
            "GET http://10.0.0.5/admin HTTP/1.1\r\nHost: 10.0.0.5\r\n\r\n",
            "CONNECT 10.0.0.5:443 HTTP/1.1\r\n\r\n",
            "CONNECT [::ffff:10.0.0.5]:443 HTTP/1.1\r\n\r\n",
        ] {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(request.as_bytes()).await.unwrap();
            let mut answer = String::new();
            s.read_to_string(&mut answer).await.unwrap();
            assert!(answer.starts_with("HTTP/1.1 403"), "{request}: {answer}");
        }
        task.abort();
        let reasons: Vec<(String, &str)> = log
            .report()
            .denied
            .into_iter()
            .map(|d| (d.host, d.reason))
            .collect();
        assert_eq!(
            reasons,
            vec![
                ("169.254.169.254".to_string(), "not_allowed"),
                ("10.0.0.5".to_string(), "non_public_address"),
                ("10.0.0.5".to_string(), "non_public_address"),
                ("::ffff:10.0.0.5".to_string(), "non_public_address"),
            ]
        );
    }
}
