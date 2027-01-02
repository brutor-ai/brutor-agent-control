// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Outbound destination policy — the SSRF guard for tenant-configured
//! upstream URLs (MCP servers, LLM provider endpoints, A2A agents, IdP
//! discovery, MCP App bundles).
//!
//! Tenant admins configure URLs the proxy then fetches with the proxy's
//! own network position and credentials. Without a policy a tenant could
//! point an "MCP server" at the cloud metadata service or at an internal
//! service and read the answer. Two layers, one rule set:
//!
//! * **DNS resolution** — every outbound client built through
//!   [`client_builder`] resolves hostnames with [`PolicyResolver`], which
//!   drops denied addresses *after* resolution, so rebinding a public
//!   name to a private address does not help either.
//! * **Connection** — an IP-literal destination, which hyper never hands to
//!   the resolver, is judged by the connector of every policy client
//!   ([`ConnectJudge`]) before the connection is made, whether it goes
//!   directly (also this machine's own addresses under
//!   `BRUTOR_OUTBOUND_PROXY`) or through the egress relay, which judges it
//!   again. So every connection is judged: a name by the resolver (or the
//!   relay), a literal by the connector.
//! * **URL check** — URLs are also checked with [`check_url`] where they
//!   enter the request path (MCP server resolution, A2A remote dispatch),
//!   for a refusal that names the reason before anything is sent, and on
//!   every redirect hop by the redirect policy [`client_builder`] installs.
//!
//! What is denied:
//!
//! * always, whatever the allow-list says: link-local (`169.254/16`,
//!   `fe80::/10`) — where every cloud metadata service lives — the platform
//!   endpoints outside it (the Azure WireServer `168.63.129.16`, the Alibaba
//!   Cloud metadata service `100.100.100.200`, the AWS IPv6 platform range
//!   `fd00:ec2::/32`), "this network" (`0/8`), the unspecified and broadcast
//!   addresses and multicast;
//! * by default: loopback, RFC 1918, carrier-grade NAT (`100.64/10`),
//!   IPv6 unique-local (`fc00::/7`) and site-local (`fec0::/10`), the
//!   local-use NAT64 prefix (`64:ff9b:1::/48`), Teredo
//!   (`2001::/32`; always when the server or client IPv4 address
//!   it carries is always denied): the
//!   deployment's own network (its database, Redis, object store), which a
//!   URL a tenant admin enters must not reach (SSRF). The operator allows
//!   an internal destination by listing it in `BRUTOR_OUTBOUND_ALLOW_HOSTS`:
//!   a host name, `*.domain` (the domain and its subdomains), an IP address
//!   or a CIDR range. An entry it cannot read refuses the start.
//!
//! IPv4 carried in IPv6 (mapped, compatible, IPv4-translated
//! `::ffff:0:0/96`, NAT64 `64:ff9b::/96` and the local-use `64:ff9b:1::/96`
//! form, 6to4 `2002::/16`) is judged as the IPv4 address it carries. The
//! semantics are shared with the Control Plane, KB Connector Sync and the
//! MCP Registry.
//!
//! ## Allowed while the gateway runs
//!
//! The administrator of the installation allows a private destination in the
//! Admin Console ("Allowed addresses"), and it is added to what the setting
//! allows within about five seconds ([`LIST`], `services::installation_list`).
//! Such an entry opens less than one of the setting: never a service that the
//! installation itself runs on. The policy of work of no tenant is [`now`]: a
//! [`PolicyClient`] makes a new client when the list has changed, so that no
//! connection made while an entry was in it carries a request once it is gone.
//!
//! ## Where every tenant has a list of its own
//!
//! In an installation whose tenants are strangers to each other
//! (`services::tenant_outbound`), `BRUTOR_OUTBOUND_ALLOW_HOSTS` is empty and a
//! request or a job runs [`under`] the policy of its tenant: what the
//! installation's staff allowed that tenant, and never
//! ([`OutboundPolicy::never`]) the installation's own networks.
//! [`check_url`] and every [`PolicyClient`] go by it. A client keeps its
//! connections, so tenants with different policies never share one
//! ([`PolicyClient::get`]): a connection made because A may reach a host
//! answers no request of B's. Work that forgot to say whose it is runs under
//! the process-wide policy, which allows nothing private there and refuses the
//! installation's own networks too ([`own_networks_are`]).
//!
//! ## Addresses that nobody configured
//!
//! What an administrator allows is allowed for what an administrator
//! configures. An address that comes from a user, a model, a stranger or
//! another server's answer (a page the search tool reads, the image or clip a
//! provider answers with, a client's metadata document) reaches public
//! destinations alone, whatever the setting or a tenant's list allows:
//! [`check_link`] and [`public_fetch_client`]. Else whoever may use the search
//! tool could read what was allowed for one MCP server.
//!
//! ## Private networks of a tenant
//!
//! Where a tenant may say that an address is reached through a network of its
//! own (`services::tenant_networks`), its rules are asked before all of the
//! above, for every URL, every redirect and every connection. An address that a
//! rule covers goes through the network or fails: our DNS is not asked for it,
//! no list opens it and no proxy of the installation's gets it. A client says
//! what it is for ([`Purpose`]); one that does not say enters no network.
//! Without rules nothing changes: the policy has none, and is asked nothing.
//!
//! First-party clients that only ever talk to operator-configured
//! services (the skill runner, the reranker) are deliberately built
//! without the policy: an operator's own private endpoint is not a
//! tenant-controlled destination.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, OnceLock, PoisonError, RwLock};

use reqwest::dns::{Addrs, Name, Resolve, Resolving};

use crate::services::egress_proxy;
use crate::services::installation_list::{List, Listed, Opens, Settings};
use crate::services::tenant_networks::{
    self, Door, NOT_FOR_THIS_CALL, NamedBy, Networks, Purpose, Refusal, Way,
};

/// A destination the policy refused, with the reason a log or error
/// message should carry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Denied {
    pub host: String,
    pub reason: &'static str,
    /// Refused by a tenant's own policy: the operator's setting has no part
    /// in it, and the message does not send the tenant there.
    pub of_a_tenant: bool,
    /// Nobody configured the address, and nothing allows a private one.
    pub of_a_link: bool,
    /// The rules of the tenant's private networks refused it. What a caller is
    /// told of it names nothing; `host` and `reason` are for the log.
    pub network: Option<Refusal>,
}

impl std::fmt::Display for Denied {
    /// Names the destination host (never the whole URL, which may carry a
    /// credential) and the setting that decides it.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(refusal) = self.network {
            return write!(f, "{refusal}");
        }
        write!(
            f,
            "outbound destination '{}' refused by policy: {}",
            self.host, self.reason
        )?;
        if self.of_a_link {
            write!(
                f,
                ". Only public addresses are read from a link that nobody configured"
            )
        } else if ALWAYS_DENIED_REASONS.contains(&self.reason) && self.of_a_tenant {
            write!(f, ". This range is never allowed")
        } else if DEFAULT_DENIED_REASONS.contains(&self.reason) && self.of_a_tenant {
            write!(
                f,
                ". It is not a public address. The operator of the service can allow it for \
                 your account: ask support, and name the host"
            )
        } else if ALWAYS_DENIED_REASONS.contains(&self.reason) {
            write!(
                f,
                ". This range is never allowed, whatever {ALLOW_SETTING} says"
            )
        } else if self.reason == REASON_OWN_SERVICE {
            write!(
                f,
                ". Allowed addresses never opens it; only {ALLOW_SETTING} can"
            )
        } else if DEFAULT_DENIED_REASONS.contains(&self.reason) {
            write!(
                f,
                ". To allow an internal destination, add it in the Admin Console, Settings > \
                 Private addresses, or to {ALLOW_SETTING} (a host name, *.domain, IP address or \
                 CIDR range)"
            )
        } else {
            Ok(())
        }
    }
}

/// The setting that lists the destinations allowed besides public ones.
const ALLOW_SETTING: &str = "BRUTOR_OUTBOUND_ALLOW_HOSTS";

const REASON_RESERVED: &str = "reserved address";
const REASON_LINK_LOCAL: &str = "link-local address (cloud metadata range)";
const REASON_METADATA: &str = "cloud metadata address";
const REASON_LOOPBACK: &str = "loopback address";
const REASON_RFC1918: &str = "private (RFC 1918) address";
const REASON_CGNAT: &str = "carrier-grade NAT address";
const REASON_ULA: &str = "unique-local (private) address";
const REASON_SITE_LOCAL: &str = "site-local (private) address";
const REASON_LOCAL_NAT64: &str = "local-use NAT64 (private) address";
const REASON_OWN_NETWORK: &str = "address of the installation's own services";
/// Of an address that an entry of the installation's list would open. The
/// setting may still allow it.
const REASON_OWN_SERVICE: &str = "address of a service the installation itself runs on";
const REASON_TEREDO: &str = "Teredo (IPv4 tunnel) address";
/// Through the egress proxy: a name this process cannot resolve is not
/// handed to the proxy unjudged.
const REASON_UNRESOLVED: &str = "the name does not resolve here, so it cannot be judged";

/// Reasons no allow-list entry lifts.
const ALWAYS_DENIED_REASONS: &[&str] = &[
    REASON_RESERVED,
    REASON_LINK_LOCAL,
    REASON_METADATA,
    REASON_OWN_NETWORK,
];
/// Reasons a matching allow-list entry lifts.
const DEFAULT_DENIED_REASONS: &[&str] = &[
    REASON_LOOPBACK,
    REASON_RFC1918,
    REASON_CGNAT,
    REASON_ULA,
    REASON_SITE_LOCAL,
    REASON_LOCAL_NAT64,
    REASON_TEREDO,
];

/// An IP network: `addr/prefix` (an address alone is `/32` or `/128`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Network {
    addr: IpAddr,
    prefix: u8,
}

impl Network {
    /// `10.0.0.0/8`, `fd00::/8`, `10.0.0.5`, `[fd12::1]`.
    pub fn parse(raw: &str) -> Option<Self> {
        let (addr, prefix) = match raw.split_once('/') {
            Some((addr, prefix)) => (addr, Some(prefix)),
            None => (raw, None),
        };
        let addr = addr.trim_start_matches('[').trim_end_matches(']');
        let addr: IpAddr = addr.parse().ok()?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix: u8 = match prefix {
            Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => p.parse().ok()?,
            Some(_) => return None,
            None => max,
        };
        if prefix > max {
            return None;
        }
        let (addr, prefix) = as_ipv4(addr, prefix)?;
        Some(Self { addr, prefix })
    }

    /// Whether `ip` is in this network. IPv4 carried in IPv6 matches as
    /// the IPv4 address it carries.
    pub fn contains(&self, ip: IpAddr) -> bool {
        // A prefix past the length of the address is the address alone.
        match (self.addr, canonical(ip)) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = u32::MAX
                    .checked_shl(32_u32.saturating_sub(self.prefix.into()))
                    .unwrap_or(0);
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = u128::MAX
                    .checked_shl(128_u32.saturating_sub(self.prefix.into()))
                    .unwrap_or(0);
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

/// The IPv4 address an IPv6 address carries (mapped `::ffff:a.b.c.d`,
/// compatible `::a.b.c.d`, IPv4-translated `::ffff:0:a.b.c.d`, NAT64
/// `64:ff9b::a.b.c.d` and local-use NAT64 `64:ff9b:1::a.b.c.d`, 6to4
/// `2002:AABB:CCDD::/48`), or the address itself. Teredo carries two IPv4
/// addresses and is judged by [`teredo`].
fn canonical(ip: IpAddr) -> IpAddr {
    let IpAddr::V6(v6) = ip else { return ip };
    if let Some(v4) = v6.to_ipv4_mapped() {
        return IpAddr::V4(v4);
    }
    let seg = v6.segments();
    let low = Ipv4Addr::new(
        (seg[6] >> 8) as u8,
        seg[6] as u8,
        (seg[7] >> 8) as u8,
        seg[7] as u8,
    );
    // IPv4-compatible (deprecated), but not `::` and `::1`.
    if seg[..6] == [0; 6] && !(seg[6] == 0 && seg[7] <= 1) {
        return IpAddr::V4(low);
    }
    // IPv4-translated `::ffff:0:a.b.c.d` (SIIT).
    if seg[..6] == [0, 0, 0, 0, 0xffff, 0] {
        return IpAddr::V4(low);
    }
    // NAT64 well-known prefix, and the local-use prefix in the
    // same /96 layout. Another local-use layout is refused by default
    // (`default_denied`).
    if seg[..6] == [0x64, 0xff9b, 0, 0, 0, 0] || seg[..6] == [0x64, 0xff9b, 1, 0, 0, 0] {
        return IpAddr::V4(low);
    }
    // 6to4.
    if seg[0] == 0x2002 {
        return IpAddr::V4(Ipv4Addr::new(
            (seg[1] >> 8) as u8,
            seg[1] as u8,
            (seg[2] >> 8) as u8,
            seg[2] as u8,
        ));
    }
    ip
}

/// An entry that is an IPv4 address or range written as IPv6, as the IPv4
/// one: a single address in every form that carries one ([`canonical`]), a range in
/// the mapped form (`::ffff:10.0.0.0/104`). `None`: a range of another form, or
/// one that begins before the IPv4 address does. What it covers is not certain,
/// and it is refused. An entry of IPv6 itself stays as it is.
fn as_ipv4(addr: IpAddr, prefix: u8) -> Option<(IpAddr, u8)> {
    let (IpAddr::V6(v6), IpAddr::V4(v4)) = (addr, canonical(addr)) else {
        return Some((addr, prefix));
    };
    let seg = v6.segments();
    if prefix == 128 || (seg[0] == 0x2002 && prefix >= 48) {
        return Some((v4.into(), 32));
    }
    if v6.to_ipv4_mapped().is_some() {
        return Some((v4.into(), prefix.checked_sub(96)?));
    }
    // The local-use NAT64 network itself: its other layouts carry nothing that
    // is read as IPv4 here (`default_denied`).
    (seg == [0x64, 0xff9b, 1, 0, 0, 0, 0, 0] && prefix < 96).then_some((addr, prefix))
}

/// The server and the client IPv4 address a Teredo address
/// (`2001:0:SSSS:SSSS:flags:port:CCCC:CCCC`; the client's
/// address is stored inverted) carries.
fn teredo(ip: IpAddr) -> Option<[Ipv4Addr; 2]> {
    let IpAddr::V6(v6) = ip else { return None };
    let seg = v6.segments();
    if seg[..2] != [0x2001, 0] {
        return None;
    }
    let v4 = |a: u16, b: u16| Ipv4Addr::new((a >> 8) as u8, a as u8, (b >> 8) as u8, b as u8);
    Some([v4(seg[2], seg[3]), v4(!seg[6], !seg[7])])
}

impl std::error::Error for Denied {}

/// The outbound policy: public destinations, plus what the allow-list
/// names. [`Default`] is the policy with an empty allow-list: every private
/// destination is refused.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct OutboundPolicy {
    /// Host names (lower-case) whose every resolved address is allowed but
    /// the always-denied ones; `*.example.internal` also matches
    /// `example.internal` and its subdomains. `BRUTOR_OUTBOUND_ALLOW_HOSTS`.
    pub allow_hosts: Vec<String>,
    /// IP addresses and CIDR ranges allowed besides the public ones (never
    /// an always-denied address). `BRUTOR_OUTBOUND_ALLOW_HOSTS`.
    pub allow_networks: Vec<Network>,
    /// Platform endpoints a first-party client is built to reach, allowed
    /// although always denied otherwise (the managed identity endpoint at
    /// `169.254.169.254`). Never read from the environment and never on the
    /// process-wide policy: only [`OutboundPolicy::with_platform_endpoint`]
    /// sets one, on the policy of the one client that needs it.
    platform_endpoints: Vec<IpAddr>,
    /// The installation's own networks: never allowed, whatever the lists
    /// say, public addresses included. Set for tenants' policies only.
    never: Vec<Network>,
    /// The policy of one tenant ([`OutboundPolicy::of_tenant`]).
    of_a_tenant: bool,
    /// For addresses that others name, in work that says of no tenant whose it
    /// is: refuses the networks of [`own_networks_are`]. A first-party
    /// client's policy does not.
    named_by_others: bool,
    /// [`OutboundPolicy::public_only`].
    of_a_link: bool,
    /// The installation's list, on the policy of [`now`], and on a tenant's of
    /// [`OutboundPolicy::beside_the_list`].
    listed: Option<Arc<Listed>>,
    /// The list goes on being read while this policy is in use.
    beside_the_list: bool,
    /// The tenant's private networks, if it has rules.
    private: Option<Private>,
}

/// Who named the addresses that a piece of work calls.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Named {
    Administrator,
    Other,
    /// Read from the answer of a server in this network; `None`: of one that is
    /// in none.
    Answer(Option<String>),
}

/// A tenant's private networks, as one piece of work or one client has them.
#[derive(Clone)]
struct Private {
    networks: Arc<dyn Networks>,
    named: Named,
    /// `None`: whoever calls has not said what for.
    purpose: Option<Purpose>,
}

/// Tenant and rules, who named the address, and what for: clients that differ in
/// one of them share no connection.
impl PartialEq for Private {
    fn eq(&self, other: &Self) -> bool {
        (&self.named, self.purpose) == (&other.named, other.purpose)
            && self.networks.identity() == other.networks.identity()
    }
}

impl Eq for Private {}

impl std::hash::Hash for Private {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.networks.identity().hash(state);
        self.named.hash(state);
        self.purpose.hash(state);
    }
}

impl std::fmt::Debug for Private {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Private")
            .field("named", &self.named)
            .field("purpose", &self.purpose)
            .finish_non_exhaustive()
    }
}

impl Private {
    fn way(&self, url: &reqwest::Url) -> Way {
        let by = match &self.named {
            Named::Administrator => NamedBy::Administrator,
            Named::Other => NamedBy::Other,
            Named::Answer(from) => NamedBy::Answer {
                from: from.as_deref(),
            },
        };
        self.networks.way(url, by)
    }

    /// Where a redirect of `from` leads. One that begins in a network ends in it.
    fn way_on(&self, from: &reqwest::Url, to: &reqwest::Url) -> Way {
        if self.named == Named::Other {
            return self.way(to);
        }
        let from = match self.networks.way(from, NamedBy::Administrator) {
            Way::Through(network) => Some(network),
            _ => None,
        };
        let from = from.as_deref();
        self.networks.way(to, NamedBy::Redirect { from })
    }
}

/// The networks of [`own_networks_are`].
static OWN_NETWORKS: OnceLock<Vec<Network>> = OnceLock::new();

/// These networks are the installation's own: the process-wide policy, and
/// every other one for addresses that others name, refuses them from now on,
/// in clients that were built before too. Said once, at the start, where
/// tenants are strangers to each other.
pub fn own_networks_are(networks: &[Network]) {
    let _ = OWN_NETWORKS.set(networks.to_vec());
}

/// Whether `name` is a host name or `*.domain` entry the allow-list
/// accepts: letters, digits, `-`, `_` and `.`, with `*` only as a leading
/// `*.`.
fn is_host_entry(name: &str) -> bool {
    let bare = name.strip_prefix("*.").unwrap_or(name);
    !bare.is_empty()
        && !bare.starts_with('.')
        && bare
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

impl OutboundPolicy {
    /// A policy that allows `entries` (host names, `*.domain`, IP
    /// addresses, CIDR ranges) besides public destinations. `Err`: an entry
    /// it cannot read.
    pub fn with_allowed<S: AsRef<str>>(entries: &[S]) -> Result<Self, String> {
        let mut policy = Self::default();
        for entry in entries {
            let entry = entry
                .as_ref()
                .trim()
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if entry.is_empty() {
                continue;
            }
            if let Some(network) = Network::parse(&entry) {
                policy.allow_networks.push(network);
            } else if is_host_entry(&entry) {
                policy.allow_hosts.push(entry);
            } else {
                return Err(entry);
            }
        }
        Ok(policy)
    }

    /// The policy of a tenant that has a list of its own: `entries` besides
    /// public destinations, and never what is in `never`. An entry that
    /// cannot be read allows nothing (it was checked when it was written).
    /// Without `never` nobody knows which private addresses are the
    /// installation's, and no entry allows anything.
    pub fn of_tenant<S: AsRef<str>>(entries: &[S], never: &[Network]) -> Self {
        let mut policy = Self {
            never: never.to_vec(),
            of_a_tenant: true,
            ..Self::default()
        };
        if never.is_empty() {
            return policy;
        }
        for entry in entries {
            match Self::with_allowed(&[entry]) {
                Ok(one) => {
                    policy.allow_hosts.extend(one.allow_hosts);
                    policy.allow_networks.extend(one.allow_networks);
                }
                Err(_) => tracing::error!("an entry of a tenant's outbound list cannot be read"),
            }
        }
        policy
    }

    /// Public destinations alone, whatever the operator's list says: for an
    /// address that anybody may name.
    pub fn public_only() -> Self {
        Self {
            named_by_others: true,
            of_a_link: true,
            ..Self::default()
        }
    }

    fn denied(&self, host: &str, reason: &'static str) -> Denied {
        Denied {
            host: host.to_string(),
            reason,
            of_a_tenant: self.of_a_tenant,
            of_a_link: self.of_a_link,
            network: None,
        }
    }

    /// The rules of the tenant's private networks refuse `host`.
    fn stopped(&self, host: &str, refusal: Refusal) -> Denied {
        tracing::warn!(%host, code = refusal.code, "outbound destination refused by the rules of private networks");
        Denied {
            network: Some(refusal),
            ..self.denied(host, refusal.code)
        }
    }

    /// This policy, for a tenant that has rules for private networks.
    pub fn with_networks(mut self, networks: Arc<dyn Networks>) -> Self {
        self.private = Some(Private {
            networks,
            named: Named::Administrator,
            purpose: None,
        });
        self
    }

    /// The policy of a tenant with rules where all tenants share the
    /// installation's setting and list: these, and the rules before them.
    pub fn beside_the_list(networks: Arc<dyn Networks>) -> Self {
        Self {
            beside_the_list: true,
            private: None,
            ..now().as_ref().clone()
        }
        .with_networks(networks)
    }

    /// With the installation's list as it is now, where this policy goes by it.
    fn as_of_now(self: Arc<Self>) -> Arc<Self> {
        if !self.beside_the_list {
            return self;
        }
        let listed = LIST.now();
        if listed == self.listed {
            return self;
        }
        Arc::new(Self {
            listed,
            ..self.as_ref().clone()
        })
    }

    fn with_private(&self, change: impl FnOnce(&mut Private)) -> Self {
        let mut policy = self.clone();
        if let Some(private) = &mut policy.private {
            change(private);
        }
        policy
    }

    /// For calls of one purpose. The same one where no tenant has rules.
    fn for_purpose(self: Arc<Self>, purpose: Option<Purpose>) -> Arc<Self> {
        match &self.private {
            None => self,
            Some(_) => Arc::new(self.with_private(|private| private.purpose = purpose)),
        }
    }

    /// Where the rules of the tenant's private networks lead.
    fn way(&self, url: &reqwest::Url) -> Way {
        self.private
            .as_ref()
            .map_or(Way::Internet, |private| private.way(url))
    }

    /// The installation's own networks, before any list.
    fn check_own(&self, ip: IpAddr) -> Result<(), &'static str> {
        let of_all = OWN_NETWORKS.get().filter(|_| self.named_by_others);
        let never = || self.never.iter().chain(of_all.into_iter().flatten());
        let carried = teredo(ip).into_iter().flatten().map(IpAddr::V4);
        match std::iter::once(ip)
            .chain(carried)
            .any(|ip| never().any(|n| n.contains(ip)))
        {
            true => Err(REASON_OWN_NETWORK),
            false => Ok(()),
        }
    }

    /// The policy `env` configures. An allow-list entry it cannot read is
    /// refused (`config::check` stops the start on it), naming the
    /// variable and never the value.
    pub fn try_from_env(
        env: &crate::env_registry::Env,
    ) -> Result<Self, crate::env_registry::EnvError> {
        let var = &crate::env_vars::BRUTOR_OUTBOUND_ALLOW_HOSTS;
        Self::with_allowed(&env.list(var)).map_err(|_| crate::env_vars::invalid(var, var.accepted))
    }

    /// [`OutboundPolicy::try_from_env`]; a list the start would have
    /// refused allows nothing (fail closed).
    pub fn from_env(env: &crate::env_registry::Env) -> Self {
        Self::try_from_env(env).unwrap_or_default()
    }

    /// Whether `host` (a host name) is on the allow-list by name.
    pub fn host_allowed(&self, host: &str) -> bool {
        let h = host.trim_end_matches('.').to_ascii_lowercase();
        self.allow_hosts.iter().any(|entry| {
            if let Some(suffix) = entry.strip_prefix("*.") {
                h == suffix || h.ends_with(&format!(".{suffix}"))
            } else {
                h == *entry
            }
        })
    }

    /// This policy, also allowing the platform endpoint `ip` (exactly that
    /// address). For a first-party client whose destination is the platform's
    /// (the managed identity endpoint), never for a tenant's destination.
    pub fn with_platform_endpoint(mut self, ip: IpAddr) -> Self {
        self.platform_endpoints.push(ip);
        self
    }

    /// Refuse an address the policy does not permit.
    pub fn check_ip(&self, ip: IpAddr) -> Result<(), &'static str> {
        if self.platform_endpoints.contains(&ip) {
            return Ok(());
        }
        self.judge(None, ip)
    }

    /// [`OutboundPolicy::check_ip`] for an address that the host name `host`
    /// resolved to. For a name on the allow-list only the always-denied ranges
    /// are refused.
    fn check_resolved(&self, host: &str, ip: IpAddr) -> Result<(), &'static str> {
        self.judge(Some(host), ip)
    }

    fn judge(&self, host: Option<&str>, ip: IpAddr) -> Result<(), &'static str> {
        always_denied(ip)?;
        self.check_own(ip)?;
        let Err(reason) = default_denied(ip) else {
            return Ok(());
        };
        if host.is_some_and(|host| self.host_allowed(host))
            || self.allow_networks.iter().any(|n| n.contains(ip))
        {
            return Ok(());
        }
        let Some(listed) = &self.listed else {
            return Err(reason);
        };
        let carried = teredo(ip).into_iter().flatten().map(IpAddr::V4);
        let readings: Vec<IpAddr> = [ip, canonical(ip)].into_iter().chain(carried).collect();
        match listed.opens(host, &readings) {
            Opens::Yes => Ok(()),
            Opens::No => Err(reason),
            Opens::OneOfOurs => Err(REASON_OWN_SERVICE),
        }
    }

    /// Check a URL before it is used: scheme must be http(s); an IP-literal
    /// host is checked against the policy; a hostname is left to
    /// [`PolicyResolver`] (which also judges an allow-listed name's
    /// addresses).
    pub fn check_url(&self, url: &str) -> Result<(), Denied> {
        let parsed =
            reqwest::Url::parse(url.trim()).map_err(|_| self.denied(url, "not a valid URL"))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(self.denied(url, "only http and https destinations are allowed"));
        }
        let Some(host) = parsed.host_str() else {
            return Err(self.denied(url, "URL has no host"));
        };
        match self.way(&parsed) {
            Way::Internet => {}
            Way::Through(_) => return Ok(()),
            Way::Stop(refusal) => return Err(self.stopped(host, refusal)),
        }
        let literal = host.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = literal.parse::<IpAddr>() {
            self.check_ip(ip)
                .map_err(|reason| self.denied(host, reason))?;
        }
        Ok(())
    }
}

/// Refused whatever the allow-list says.
fn always_denied(ip: IpAddr) -> Result<(), &'static str> {
    // Teredo: refused always when an address it carries is.
    for carried in teredo(ip).into_iter().flatten() {
        always_denied(IpAddr::V4(carried))?;
    }
    match canonical(ip) {
        IpAddr::V4(v4) => {
            if v4.octets()[0] == 0 || v4.is_broadcast() || v4.is_multicast() {
                return Err(REASON_RESERVED);
            }
            if v4.is_link_local() {
                return Err(REASON_LINK_LOCAL);
            }
            // Platform endpoints outside link-local: the Azure WireServer
            // and the Alibaba Cloud metadata service.
            if v4 == Ipv4Addr::new(168, 63, 129, 16) || v4 == Ipv4Addr::new(100, 100, 100, 200) {
                return Err(REASON_METADATA);
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() || v6.is_multicast() {
                return Err(REASON_RESERVED);
            }
            if (v6.segments()[0] & 0xffc0) == 0xfe80 {
                return Err(REASON_LINK_LOCAL);
            }
            // fd00:ec2::/32 — the AWS IPv6 platform range (instance
            // metadata at ::254, DNS, time).
            let seg = v6.segments();
            if seg[0] == 0xfd00 && seg[1] == 0x0ec2 {
                return Err(REASON_METADATA);
            }
        }
    }
    Ok(())
}

/// Refused unless the allow-list names it.
fn default_denied(ip: IpAddr) -> Result<(), &'static str> {
    match canonical(ip) {
        IpAddr::V4(v4) => {
            if v4.is_loopback() {
                return Err(REASON_LOOPBACK);
            }
            if v4.is_private() {
                return Err(REASON_RFC1918);
            }
            let o = v4.octets();
            if o[0] == 100 && (64..=127).contains(&o[1]) {
                return Err(REASON_CGNAT);
            }
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            if v6.is_loopback() {
                return Err(REASON_LOOPBACK);
            }
            if (seg[0] & 0xfe00) == 0xfc00 {
                return Err(REASON_ULA);
            }
            if (seg[0] & 0xffc0) == 0xfec0 {
                return Err(REASON_SITE_LOCAL);
            }
            // 64:ff9b:1::/48 in a layout other than /96 (`canonical` reads
            // that one): no address this policy can read.
            if seg[..3] == [0x64, 0xff9b, 1] {
                return Err(REASON_LOCAL_NAT64);
            }
            // Teredo (2001::/32): a tunnel to the IPv4 client it carries,
            // which may be anywhere. Only an entry for the Teredo address
            // itself lifts it.
            if teredo(ip).is_some() {
                return Err(REASON_TEREDO);
            }
        }
    }
    Ok(())
}

/// [`check_url`] for an MCP server's `base_url`, which every path that
/// loads a server row checks before sending. Built-in system servers
/// (`http://system/…`) are served in-process and never fetched.
pub fn check_mcp_server_url(base_url: &str) -> Result<(), Denied> {
    if crate::constants::system_server::is_system_server(base_url) {
        return Ok(());
    }
    check_url(base_url).inspect_err(|denied| {
        tracing::warn!(%denied, "MCP server refused by outbound policy");
    })
}

/// The installation's list of allowed addresses. Empty until the builder begins
/// to read it, which it does not where every tenant has a list of its own.
pub static LIST: List = List::new();

/// The settings that lead to a service of the installation's own.
pub const OWN_SERVICES: &[&crate::env_registry::EnvVar] = &[
    &crate::env_vars::DATABASE_URL,
    &crate::env_vars::REDIS_URL,
    &crate::env_vars::BRUTOR_KEYRING_AWS_KMS_ENDPOINT,
    &crate::env_vars::BRUTOR_KEYRING_GCP_KMS_ENDPOINT,
    &crate::env_vars::BRUTOR_KEYRING_AZURE_AUTHORITY_HOST,
    &crate::env_vars::BRUTOR_KEYRING_VAULT_ADDR,
    &crate::env_vars::BRUTOR_MEDIA_S3_ENDPOINT,
    &crate::env_vars::BRUTOR_SKILL_RUNNER_URL,
    &crate::env_vars::BRUTOR_CONTROL_PLANE_INTERNAL_URL,
    &crate::env_vars::OTEL_EXPORTER_OTLP_ENDPOINT,
    &crate::env_vars::IDENTITY_ENDPOINT,
];

/// What `env` says of the installation's list; `connections`: the URLs of the
/// services that extensions connect to. An entry that cannot be read is
/// refused, naming the variable and never the value.
pub fn list_settings(
    env: &crate::env_registry::Env,
    connections: &[String],
) -> Result<Settings, crate::env_registry::EnvError> {
    use crate::env_vars::invalid;
    let mut urls: Vec<String> = OWN_SERVICES.iter().filter_map(|v| env.string(v)).collect();
    urls.extend_from_slice(connections);
    let own = env.list(&crate::env_vars::BRUTOR_OUTBOUND_OWN_SERVICES);
    if Settings::read(&[], &own, &[]).is_none() {
        let var = &crate::env_vars::BRUTOR_OUTBOUND_OWN_SERVICES;
        return Err(invalid(var, var.accepted));
    }
    let limits = env.list(&crate::env_vars::BRUTOR_OUTBOUND_LIST_LIMITS);
    let var = &crate::env_vars::BRUTOR_OUTBOUND_LIST_LIMITS;
    Settings::read(&urls, &own, &limits).ok_or_else(|| invalid(var, var.accepted))
}

/// The policy of work of no tenant as it is now: the setting's, with the
/// installation's list.
pub fn now() -> Arc<OutboundPolicy> {
    static SETTING: OnceLock<Arc<OutboundPolicy>> = OnceLock::new();
    let networks = OF_NOBODY.get().and_then(|of_nobody| of_nobody());
    match (LIST.now(), networks) {
        (None, None) => SETTING.get_or_init(|| Arc::new(policy().clone())).clone(),
        (listed, networks) => {
            let policy = OutboundPolicy {
                listed,
                ..policy().clone()
            };
            Arc::new(match networks {
                None => policy,
                Some(networks) => policy.with_networks(networks),
            })
        }
    }
}

type OfNobody = Box<dyn Fn() -> Option<Arc<dyn Networks>> + Send + Sync>;
static OF_NOBODY: OnceLock<OfNobody> = OnceLock::new();

/// What holds for work that does not say whose it is, where several tenants
/// share the installation's list: it knows no tenant's rules, so an address that
/// any tenant bound is not called by it. Said once, at the start.
pub fn work_of_nobody_goes_by(networks: OfNobody) {
    let _ = OF_NOBODY.set(networks);
}

/// The process-wide policy without the installation's list, read once.
pub fn policy() -> &'static OutboundPolicy {
    static POLICY: OnceLock<OutboundPolicy> = OnceLock::new();
    POLICY.get_or_init(|| OutboundPolicy {
        named_by_others: true,
        ..OutboundPolicy::from_env(&crate::env_vars::process())
    })
}

tokio::task_local! {
    static TENANTS: Arc<OutboundPolicy>;
}

/// Run `work` under a tenant's policy; under the process-wide one, for
/// `None`.
pub async fn under<F: Future>(policy: Option<Arc<OutboundPolicy>>, work: F) -> F::Output {
    // A request or a job is a large future: on the heap once, and not in every
    // future around it.
    let work = Box::pin(work);
    match policy {
        Some(policy) => TENANTS.scope(policy, work).await,
        None => work.await,
    }
}

/// [`under`], for work of a thread and not of a task.
pub fn sync_under<T>(policy: Option<Arc<OutboundPolicy>>, work: impl FnOnce() -> T) -> T {
    match policy {
        Some(policy) => TENANTS.sync_scope(policy, work),
        None => work(),
    }
}

/// `response`, whose body is made [`under`] `policy` too: a stream goes on
/// calling out after the handler has returned.
pub fn body_under(
    policy: Option<Arc<OutboundPolicy>>,
    response: axum::response::Response,
) -> axum::response::Response {
    match policy {
        Some(policy) => response.map(|body| axum::body::Body::new(BodyUnder { body, policy })),
        None => response,
    }
}

struct BodyUnder {
    body: axum::body::Body,
    policy: Arc<OutboundPolicy>,
}

impl http_body::Body for BodyUnder {
    type Data = axum::body::Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        let this = &mut *self;
        TENANTS.sync_scope(this.policy.clone(), || {
            std::pin::Pin::new(&mut this.body).poll_frame(cx)
        })
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.body.size_hint()
    }
}

/// `tokio::spawn` for work that goes on with what a request or a job began:
/// it stays under the same policy.
pub fn spawn<F>(work: F) -> tokio::task::JoinHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    tokio::spawn(under(of_this_work(), work))
}

/// The tenant's policy this work runs [`under`]; `None`: the process-wide
/// one. For work that is spawned: take it before, run it [`under`] it.
pub fn of_this_work() -> Option<Arc<OutboundPolicy>> {
    TENANTS.try_with(Arc::clone).ok()
}

/// [`OutboundPolicy::check_url`] against the policy this work runs under.
pub fn check_url(url: &str) -> Result<(), Denied> {
    TENANTS
        .try_with(|tenants| tenants.clone().as_of_now().check_url(url))
        .unwrap_or_else(|_| now().check_url(url))
}

/// `error`, without its URL where that is an address in a private network of
/// the tenant's: the text of an error goes to callers, who are told no name in
/// there. The log has it, with the call's id.
pub fn told(error: reqwest::Error) -> reqwest::Error {
    let work = of_this_work().unwrap_or_else(now);
    match error
        .url()
        .is_some_and(|url| work.way(url) != Way::Internet)
    {
        true => error.without_url(),
        false => error,
    }
}

/// The policy for addresses that were read from the answer of `asked` (`None`:
/// of a server that is in no network, or of nobody we called): the internet, or
/// the network that `asked` is in. Never another network; and what a list
/// allows besides public addresses is not for a server in a network to name.
/// Run the calls [`under`] it. The policy of this work, where no rules are.
pub fn following(asked: Option<&str>) -> Option<Arc<OutboundPolicy>> {
    let policy = of_this_work()?.as_of_now();
    let Some(private) = &policy.private else {
        return Some(policy);
    };
    let asked = asked.and_then(|url| reqwest::Url::parse(url).ok());
    let from = match asked.map(|url| private.way(&url)) {
        Some(Way::Through(network)) => Some(network),
        _ => None,
    };
    let mut policy = policy.with_private(|private| private.named = Named::Answer(from.clone()));
    if from.is_some() {
        policy.allow_hosts.clear();
        policy.allow_networks.clear();
        policy.listed = None;
        policy.beside_the_list = false;
    }
    Some(Arc::new(policy))
}

/// The policy for an address that belongs to `owner` and has to be at the same
/// host and port to be called in a private network; anywhere else no network is
/// entered. The policy of this work, where no rules are.
pub fn beside(owner: &str, url: &str) -> Option<Arc<OutboundPolicy>> {
    let policy = of_this_work()?.as_of_now();
    if policy.private.is_none() {
        return Some(policy);
    }
    let read = |url: &str| reqwest::Url::parse(url).ok();
    let same = |a: reqwest::Url, b: reqwest::Url| {
        a.host_str() == b.host_str() && a.port_or_known_default() == b.port_or_known_default()
    };
    match read(owner).zip(read(url)) {
        Some((owner, url)) if same(owner.clone(), url.clone()) => Some(policy),
        _ => Some(Arc::new(
            policy.with_private(|private| private.named = Named::Other),
        )),
    }
}

/// The policy of every address that nobody configured
/// ([`OutboundPolicy::public_only`]). An address that the tenant of this work
/// bound to a private network is refused by it, public or not.
pub fn links() -> OutboundPolicy {
    let work = of_this_work().unwrap_or_else(now);
    let private = work.private.as_ref().map(|private| Private {
        networks: private.networks.clone(),
        named: Named::Other,
        purpose: None,
    });
    #[cfg(any(test, feature = "db-tests"))]
    if let Some(policy) = LINKS_FOR_TESTS.get() {
        return OutboundPolicy {
            private,
            ..policy.clone()
        };
    }
    OutboundPolicy {
        private,
        ..OutboundPolicy::public_only()
    }
}

#[cfg(any(test, feature = "db-tests"))]
static LINKS_FOR_TESTS: OnceLock<OutboundPolicy> = OnceLock::new();

/// Let the links of this test's process lead to `entries`: its mock servers.
/// Before the first of them is followed.
#[cfg(any(test, feature = "db-tests"))]
pub fn links_reach_for_tests(entries: &[&str]) {
    let policy = OutboundPolicy::with_allowed(entries).expect("readable entries");
    let _ = LINKS_FOR_TESTS.set(policy);
}

/// [`OutboundPolicy::check_url`] for an address that nobody configured: public
/// destinations alone, whatever is allowed to this work.
pub fn check_link(url: &str) -> Result<(), Denied> {
    links().check_url(url)
}

/// A `reqwest` DNS resolver that drops addresses the policy denies.
#[derive(Debug, Clone)]
pub struct PolicyResolver {
    policy: Arc<OutboundPolicy>,
}

impl PolicyResolver {
    pub fn new(policy: OutboundPolicy) -> Self {
        Self {
            policy: Arc::new(policy),
        }
    }
}

impl Resolve for PolicyResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let policy = self.policy.clone();
        Box::pin(async move {
            let host = name.as_str().to_string();
            // Nobody asks our DNS for a name that belongs to a private network,
            // and no way leads here for one: whoever comes all the same is refused.
            if let Some(private) = &policy.private
                && private.networks.covers(&host)
            {
                return Err(Box::new(policy.stopped(&host, NOT_FOR_THIS_CALL))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?
                .collect();
            // The connection is made to these addresses, checked here, and to
            // no other: a name re-pointed at a private address after an
            // earlier check (DNS rebinding) is judged again on every connect.
            let mut denied_reason = None;
            let allowed: Vec<SocketAddr> = resolved
                .into_iter()
                .filter(|addr| match policy.check_resolved(&host, addr.ip()) {
                    Ok(()) => true,
                    Err(reason) => {
                        denied_reason = Some(reason);
                        false
                    }
                })
                .collect();
            if allowed.is_empty()
                && let Some(reason) = denied_reason
            {
                tracing::warn!(host = %host, reason, "outbound destination refused by policy");
                return Err(Box::new(policy.denied(&host, reason))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            Ok(Box::new(allowed.into_iter()) as Addrs)
        })
    }
}

/// Most redirect hops a policy client follows.
pub const MAX_REDIRECTS: usize = 5;

/// Whether a redirect may leave the origin (scheme, host, port) of the
/// request it answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrossOrigin {
    /// Refuse it. For every client that sends credentials: reqwest drops
    /// `Authorization`, `Cookie` and `Proxy-Authorization` on a cross-host
    /// hop, but forwards every other header, so a provider key in
    /// `x-api-key` / `api-key` / `x-goog-api-key` (or an MCP server's
    /// custom auth header) would reach whatever host the redirect names.
    Refuse,
    /// Follow it. Only for [`public_fetch_client`], which never carries
    /// credentials.
    Follow,
}

/// Same scheme, host and (effective) port.
fn same_origin(a: &reqwest::Url, b: &reqwest::Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str().map(str::to_ascii_lowercase) == b.host_str().map(str::to_ascii_lowercase)
        && a.port_or_known_default() == b.port_or_known_default()
}

/// A redirect policy that checks every hop's URL against the policy. The
/// resolver already covers a hostname target on the next connect, but an
/// IP-literal target never reaches it: without this an upstream could
/// answer `302 Location: http://169.254.169.254/…` and the proxy would
/// fetch it. Under [`CrossOrigin::Refuse`] a hop to another origin
/// is refused as well.
pub fn redirect_policy(
    policy: Arc<OutboundPolicy>,
    max: usize,
    cross_origin: CrossOrigin,
) -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(move |attempt| {
        // `previous()` includes the original URL, so it holds `max` entries
        // when the `max`-th redirect is being asked for (as `limited`).
        if attempt.previous().len() > max {
            return attempt.error(format!("too many redirects (more than {max})"));
        }
        if let (Some(private), Some(from)) = (&policy.private, attempt.previous().last())
            && let Way::Stop(refusal) = private.way_on(from, attempt.url())
        {
            let host = attempt.url().host_str().unwrap_or_default().to_string();
            return attempt.error(policy.stopped(&host, refusal));
        }
        if let Err(denied) = policy.check_url(attempt.url().as_str()) {
            tracing::warn!(host = %denied.host, reason = denied.reason, "outbound redirect refused by policy");
            return attempt.error(denied);
        }
        if cross_origin == CrossOrigin::Refuse
            && let Some(from) = attempt.previous().last()
            && !same_origin(from, attempt.url())
        {
            let to = attempt.url().origin().ascii_serialization();
            tracing::warn!(from = %from.origin().ascii_serialization(), to = %to, "cross-origin redirect refused on a credentialed client");
            return attempt.error(format!(
                "cross-origin redirect to {to} refused: this client may carry credentials (outbound policy)"
            ));
        }
        attempt.follow()
    })
}

/// Where a policy client's connections go.
#[derive(Debug, Clone, Copy)]
enum Route {
    /// Every destination is connected directly.
    Direct,
    /// `BRUTOR_OUTBOUND_PROXY`: what [`egress_proxy::Settings::routes`]
    /// names goes through the egress relay, the rest directly.
    Egress(&'static egress_proxy::Settings),
    /// Egress settings a start would have refused: every `https://`
    /// destination fails, none goes out directly.
    Unavailable,
}

impl Route {
    fn of_process() -> Self {
        match egress() {
            Ok(None) => Route::Direct,
            Ok(Some(settings)) => Route::Egress(settings),
            Err(()) => Route::Unavailable,
        }
    }
}

fn builder(policy: OutboundPolicy, cross_origin: CrossOrigin) -> reqwest::ClientBuilder {
    routed_builder(policy, cross_origin, Route::of_process())
}

fn routed_builder(
    policy: OutboundPolicy,
    cross_origin: CrossOrigin,
    route: Route,
) -> reqwest::ClientBuilder {
    let proxy = match route {
        Route::Direct => None,
        // What a rule covers never comes there: the proxy below is asked first.
        Route::Egress(settings) => Some(egress_proxy::proxy(
            relay_route(
                &OutboundPolicy {
                    private: None,
                    ..policy.clone()
                },
                settings,
            )
            .as_ref(),
            settings,
        )),
        Route::Unavailable => Some(egress_proxy::unavailable()),
    };
    let policy = Arc::new(policy);
    let passage = policy.private.clone().map(Passage::new).map(Arc::new);
    // The installation's extra roots (BRUTOR_EXTRA_CA_FILE) besides the
    // system's: an identity provider or MCP server under the installation's
    // own CA verifies. No proxy of the environment's.
    let builder = crate::services::extra_ca::apply(reqwest::Client::builder())
        .dns_resolver(Arc::new(PolicyResolver {
            policy: policy.clone(),
        }))
        .connector_layer(ConnectJudge {
            policy: policy.clone(),
            passage: passage.clone(),
        })
        .redirect(redirect_policy(policy, MAX_REDIRECTS, cross_origin));
    // The first proxy that takes a destination has it: the private networks'
    // comes before the installation's.
    let builder = match passage {
        None => builder,
        Some(passage) => {
            let authorities = passage.private.networks.authorities();
            let builder = builder.proxy(reqwest::Proxy::custom(move |url| passage.leads(url)));
            // Also without an authority: these clients are many, and are all made
            // again when a relay ends. The roots are read once there.
            crate::services::extra_ca::by_host(builder, authorities)
        }
    };
    // With BRUTOR_OUTBOUND_PROXY, an https destination off the bypass list
    // goes through the egress relay, which judges it by this policy before
    // the proxy is asked for it (`services::egress_proxy`).
    match proxy {
        Some(proxy) => builder.proxy(proxy),
        None => builder,
    }
}

/// The way of one client into its tenant's private networks.
struct Passage {
    private: Private,
    door: Result<Arc<dyn Door>, Refusal>,
}

impl std::fmt::Debug for Passage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.private.fmt(f)
    }
}

/// Where a connection goes that must not be made: a name that never resolves.
const NOWHERE: &str = "socks5h://private-network-unavailable.invalid:1";

impl Passage {
    fn new(private: Private) -> Self {
        let door = match private.purpose {
            Some(purpose) => private.networks.door(purpose),
            None => Err(NOT_FOR_THIS_CALL),
        };
        Self { private, door }
    }

    /// What reqwest dials in place of `url`; `None`: `url` itself. The connector
    /// ([`ConnectJudge`]) has refused what is not to be called; that it would
    /// lead nowhere from here too is the second lock.
    fn leads(&self, url: &reqwest::Url) -> Option<String> {
        match (self.private.way(url), &self.door) {
            (Way::Internet, _) => None,
            (Way::Through(_), Ok(door)) => Some(door.address().to_string()),
            _ => Some(NOWHERE.to_string()),
        }
    }

    /// Why a connection through the door failed, as far as it is known.
    fn reason(&self, url: &reqwest::Url, began: std::time::Instant, error: BoxError) -> BoxError {
        let said = self.door.as_ref().ok();
        if let Some(refusal) = said.and_then(|door| door.refusal(url, began)) {
            return Box::new(refusal);
        }
        if is_a_certificates(error.as_ref()) {
            tracing::warn!(
                host = url.host_str().unwrap_or_default(),
                code = tenant_networks::TARGET_CERTIFICATE.code,
                "a server in a private network has a certificate that is not trusted"
            );
            return Box::new(tenant_networks::TARGET_CERTIFICATE);
        }
        error
    }
}

/// Whether a connection failed because the server's certificate was not taken.
fn is_a_certificates(error: &(dyn std::error::Error + 'static)) -> bool {
    let is = |error: &(dyn std::error::Error + 'static)| {
        matches!(
            error.downcast_ref::<rustls::Error>(),
            Some(rustls::Error::InvalidCertificate(_))
        )
    };
    let mut next = Some(error);
    while let Some(error) = next {
        let inside = error
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref);
        if is(error) || inside.is_some_and(|inside| is(inside)) {
            return true;
        }
        next = error.source();
    }
    false
}

// ── Judging every connection ───────────────────────────────────────────────

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// The connector layer of every policy client, so no request reaches a
/// refused address because a caller skipped [`check_url`]. hyper never hands
/// an IP literal to the resolver, so this layer judges a literal destination
/// before the connection is made, whether it goes directly or (judged again
/// by the relay) through the egress proxy. A name is judged by the
/// [`PolicyResolver`], which hands the connector only the addresses it
/// permitted, or by the relay for a proxied one. A destination the layer
/// cannot read refuses the connection.
#[derive(Debug, Clone)]
struct ConnectJudge {
    policy: Arc<OutboundPolicy>,
    passage: Option<Arc<Passage>>,
}

impl<S> tower::Layer<S> for ConnectJudge {
    type Service = Judged<S>;

    fn layer(&self, inner: S) -> Judged<S> {
        Judged {
            inner,
            policy: self.policy.clone(),
            passage: self.passage.clone(),
        }
    }
}

#[derive(Debug, Clone)]
struct Judged<S> {
    inner: S,
    policy: Arc<OutboundPolicy>,
    passage: Option<Arc<Passage>>,
}

/// The destination of a connection request: reqwest's connector request is
/// a type it does not export, whose `Debug` is `Unnameable(<uri>)`. `None`
/// when it is not that, and the connection is refused (fail closed; the
/// tests of this module connect through it, so a change of the form fails
/// them).
fn destination(req: &impl std::fmt::Debug) -> Option<reqwest::Url> {
    let text = format!("{req:?}");
    let uri = text.strip_prefix("Unnameable(")?.strip_suffix(')')?;
    reqwest::Url::parse(uri).ok().filter(|u| u.host().is_some())
}

fn literal_of(url: &reqwest::Url) -> Option<IpAddr> {
    match url.host()? {
        url::Host::Ipv4(v4) => Some(IpAddr::V4(v4)),
        url::Host::Ipv6(v6) => Some(IpAddr::V6(v6)),
        url::Host::Domain(_) => None,
    }
}

fn refused(policy: &OutboundPolicy, host: &str, reason: &'static str) -> BoxError {
    tracing::warn!(host = %host, reason, "outbound connection refused by policy");
    Box::new(policy.denied(host, reason))
}

impl<S, R> tower::Service<R> for Judged<S>
where
    S: tower::Service<R> + Clone + Send + 'static,
    S::Response: Send + 'static,
    S::Error: Into<BoxError>,
    S::Future: Send + 'static,
    R: std::fmt::Debug + Send + 'static,
{
    type Response = S::Response;
    type Error = BoxError;
    type Future =
        std::pin::Pin<Box<dyn std::future::Future<Output = Result<S::Response, BoxError>> + Send>>;

    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), BoxError>> {
        self.inner.poll_ready(cx).map_err(Into::into)
    }

    fn call(&mut self, req: R) -> Self::Future {
        let dst = destination(&req);
        let policy = self.policy.clone();
        let passage = self.passage.clone();
        // The service polled ready is the one called.
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        Box::pin(async move {
            let Some(dst) = dst else {
                return Err(refused(
                    &policy,
                    "the connection",
                    "its destination cannot be read, so it cannot be judged",
                ));
            };
            let host = dst.host_str().unwrap_or_default().to_string();
            if let Some(passage) = &passage {
                let door = passage.door.as_ref().map(drop).map_err(|refusal| *refusal);
                match (policy.way(&dst), door) {
                    (Way::Internet, _) => {}
                    (Way::Stop(refusal), _) | (Way::Through(_), Err(refusal)) => {
                        return Err(Box::new(policy.stopped(&host, refusal)) as BoxError);
                    }
                    (Way::Through(_), Ok(_)) => {
                        let began = std::time::Instant::now();
                        let made = inner.call(req).await.map_err(Into::into);
                        return made.map_err(|error| passage.reason(&dst, began, error));
                    }
                }
            }
            if let Some(ip) = literal_of(&dst) {
                policy
                    .check_ip(ip)
                    .map_err(|reason| refused(&policy, &host, reason))?;
            }
            let conn = inner.call(req).await.map_err(Into::into)?;
            Ok(conn)
        })
    }
}

// ── The egress proxy (BRUTOR_OUTBOUND_PROXY) ───────────────────────────────

/// The ambient proxy variables, registered only to be compared with the
/// Brutor settings ([`egress_from`]).
const AMBIENT: [&crate::env_registry::EnvVar; 8] = [
    &crate::env_vars::HTTP_PROXY,
    &crate::env_vars::HTTPS_PROXY,
    &crate::env_vars::ALL_PROXY,
    &crate::env_vars::NO_PROXY,
    &crate::env_vars::HTTP_PROXY_LOWER,
    &crate::env_vars::HTTPS_PROXY_LOWER,
    &crate::env_vars::ALL_PROXY_LOWER,
    &crate::env_vars::NO_PROXY_LOWER,
];

/// The egress settings `env` configures: `None` without
/// `BRUTOR_OUTBOUND_PROXY`. Refused (each problem named, never a value): a
/// proxy URL that is not one, a credentials file that cannot be read or is
/// not `username:password`, a bypass entry the list does not take, either
/// of those two without a proxy, and an ambient proxy variable that
/// disagrees with them (`egress_proxy::ambient_conflicts`).
pub fn egress_from(
    env: &crate::env_registry::Env,
) -> Result<Option<egress_proxy::Settings>, crate::env_registry::EnvError> {
    use crate::env_registry::{EnvError, Problem};

    let mut problems = Vec::new();
    let invalid = |var: &'static crate::env_registry::EnvVar, expected: &str| Problem::Invalid {
        name: var.name,
        expected: expected.to_string(),
    };
    let proxy = match env.string(&crate::env_vars::BRUTOR_OUTBOUND_PROXY) {
        None => None,
        Some(raw) => match egress_proxy::ProxyUrl::parse(&raw) {
            Ok(url) => Some(url),
            Err(expected) => {
                problems.push(invalid(&crate::env_vars::BRUTOR_OUTBOUND_PROXY, expected));
                None
            }
        },
    };
    let proxy_set = env.is_set(&crate::env_vars::BRUTOR_OUTBOUND_PROXY);
    let credentials = match env.path(&crate::env_vars::BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE) {
        None => None,
        Some(_) if !proxy_set => {
            problems.push(invalid(
                &crate::env_vars::BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE,
                "unset without BRUTOR_OUTBOUND_PROXY",
            ));
            None
        }
        Some(path) => match std::fs::read_to_string(&path) {
            Err(_) => {
                problems.push(invalid(
                    &crate::env_vars::BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE,
                    "a readable file whose first line is username:password",
                ));
                None
            }
            Ok(content) => match egress_proxy::Credentials::parse(&content) {
                Ok(credentials) => Some(credentials),
                Err(expected) => {
                    problems.push(invalid(
                        &crate::env_vars::BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE,
                        expected,
                    ));
                    None
                }
            },
        },
    };
    let entries = env.list(&crate::env_vars::BRUTOR_OUTBOUND_NO_PROXY);
    let no_proxy = match egress_proxy::NoProxy::parse(&entries) {
        Ok(list) => list,
        Err(_) => {
            problems.push(invalid(
                &crate::env_vars::BRUTOR_OUTBOUND_NO_PROXY,
                crate::env_vars::BRUTOR_OUTBOUND_NO_PROXY.accepted,
            ));
            egress_proxy::NoProxy::default()
        }
    };
    if !entries.is_empty() && !proxy_set {
        problems.push(invalid(
            &crate::env_vars::BRUTOR_OUTBOUND_NO_PROXY,
            "unset without BRUTOR_OUTBOUND_PROXY",
        ));
    }
    let lookup = |name: &str| {
        AMBIENT
            .iter()
            .find(|var| var.name == name)
            .and_then(|var| env.string(var))
    };
    for conflict in egress_proxy::ambient_conflicts(lookup, proxy.as_ref(), &entries) {
        problems.push(Problem::Invalid {
            name: conflict.name,
            expected: conflict.expected.to_string(),
        });
    }
    if !problems.is_empty() {
        return Err(EnvError(problems));
    }
    Ok(proxy.map(|proxy| egress_proxy::Settings {
        proxy,
        credentials,
        no_proxy,
    }))
}

/// The process's egress settings, read once. `Err`: settings a start would
/// have refused; every proxied request then fails (none goes out directly).
fn egress() -> Result<Option<&'static egress_proxy::Settings>, ()> {
    static EGRESS: OnceLock<Result<Option<egress_proxy::Settings>, ()>> = OnceLock::new();
    EGRESS
        .get_or_init(|| {
            egress_from(&crate::env_vars::process()).map_err(|e| {
                tracing::error!(error = %e, "the egress proxy settings are refused: no administrator destination is reached through the egress proxy or directly");
            })
        })
        .as_ref()
        .map(Option::as_ref)
        .map_err(|_| ())
}

/// Starts the egress relay when a proxy is configured, so a relay that
/// cannot run stops the start instead of failing every proxied request.
pub fn start_egress() -> Result<(), String> {
    match egress() {
        Ok(None) => Ok(()),
        Ok(Some(settings)) => {
            relay_route(policy(), settings).ok_or("the egress relay cannot run (see the log)")?;
            tracing::info!(
                proxy = %settings.proxy.authority(),
                credentials = settings.credentials.is_some(),
                "administrator destinations go through the egress proxy"
            );
            Ok(())
        }
        Err(()) => Err("the egress proxy settings are refused".into()),
    }
}

/// The relay's route of clients of `policy` with `settings`, registered once
/// per distinct pair. `None` (logged): the relay cannot run.
fn relay_route(
    policy: &OutboundPolicy,
    settings: &egress_proxy::Settings,
) -> Option<egress_proxy::Registered> {
    type Routes = std::collections::HashMap<
        (OutboundPolicy, egress_proxy::Settings),
        egress_proxy::Registered,
    >;
    static ROUTES: OnceLock<std::sync::Mutex<Routes>> = OnceLock::new();
    let mut routes = ROUTES
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let key = (policy.clone(), settings.clone());
    if let Some(registered) = routes.get(&key) {
        return Some(registered.clone());
    }
    let tls = (settings.proxy.scheme == egress_proxy::Scheme::Https)
        .then(crate::services::extra_ca::egress_tls);
    match egress_proxy::register(Arc::new(PolicyCheck(policy.clone())), settings.clone(), tls) {
        Ok(registered) => {
            routes.insert(key, registered.clone());
            Some(registered)
        }
        Err(e) => {
            tracing::error!(error = %e, "the egress relay cannot run");
            None
        }
    }
}

/// The policy as the egress relay applies it: before a destination is asked
/// of the proxy, an IP literal is judged as it is and a name by EVERY
/// address it resolves to (for a name on the allow-list: none may be in an
/// always-denied range). Stricter than the direct path, which connects to a
/// permitted address of several: through a proxy, the proxy picks the
/// address. A name that does not resolve is refused.
struct PolicyCheck(OutboundPolicy);

impl PolicyCheck {
    fn judge(&self, host: &str, addresses: &[IpAddr]) -> Result<(), &'static str> {
        if addresses.is_empty() {
            return Err(REASON_UNRESOLVED);
        }
        addresses
            .iter()
            .try_for_each(|ip| self.0.check_resolved(host, *ip))
    }
}

impl egress_proxy::DestinationCheck for PolicyCheck {
    fn check<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> egress_proxy::BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let refused = |reason: &'static str| self.0.denied(host, reason).to_string();
            if let Ok(ip) = host.parse::<IpAddr>() {
                return self.0.check_ip(ip).map_err(refused);
            }
            let addresses: Vec<IpAddr> = match tokio::net::lookup_host((host, port)).await {
                Ok(found) => found.map(|a| a.ip()).collect(),
                Err(_) => Vec::new(),
            };
            self.judge(host, &addresses).map_err(refused)
        })
    }
}

/// A `reqwest::ClientBuilder` that enforces `policy` on DNS resolution and
/// on every redirect hop, and follows redirects within the same origin
/// only. A caller must not set `.redirect(…)` afterwards (that replaces the
/// checked policy; `tests/outbound_client_guard.rs` enforces it), except
/// `Policy::none()`.
pub fn client_builder_with(policy: OutboundPolicy) -> reqwest::ClientBuilder {
    builder(policy, CrossOrigin::Refuse)
}

/// [`client_builder_with`] the process-wide policy. Every client that
/// fetches a tenant-controlled destination is built through this.
pub fn client_builder() -> reqwest::ClientBuilder {
    client_builder_with(policy().clone())
}

/// A client of its own for each policy: the process-wide one's, and one for
/// every different policy tenants have. How a client is built besides the
/// policy is `build`'s, which gets a builder that already has the policy.
///
/// A `reqwest::Client` keeps its connections by host. Were it shared by
/// tenants with different policies, a connection opened for the one that may
/// reach a host would carry the next request of one that may not, and nothing
/// would judge it: judging happens where a connection is made.
pub struct PolicyClient {
    /// What its calls are for: without it no private network is entered.
    purpose: Option<Purpose>,
    shared: OnceLock<reqwest::Client>,
    /// While the installation's list has entries: the client of that policy.
    listed: RwLock<Option<(Arc<OutboundPolicy>, reqwest::Client)>>,
    /// With the number of the change ([`Networks::changes`]) that each was made at.
    tenants: OnceLock<moka::sync::Cache<Arc<OutboundPolicy>, (u64, reqwest::Client)>>,
    build: fn(reqwest::ClientBuilder) -> reqwest::ClientBuilder,
}

/// The most policies a client is kept for, and how long one that nobody uses.
const KEPT_CLIENTS: u64 = 1_000;
const KEPT_CLIENT_FOR: std::time::Duration = std::time::Duration::from_secs(600);
/// How long a tenant with rules keeps a connection that nobody uses: in a
/// private network it is one of the calls that its plan allows at once.
const IDLE_IN_A_NETWORK: std::time::Duration = std::time::Duration::from_secs(30);

impl PolicyClient {
    pub const fn new(
        purpose: Purpose,
        build: fn(reqwest::ClientBuilder) -> reqwest::ClientBuilder,
    ) -> Self {
        Self::of(Some(purpose), build)
    }

    const fn of(
        purpose: Option<Purpose>,
        build: fn(reqwest::ClientBuilder) -> reqwest::ClientBuilder,
    ) -> Self {
        Self {
            purpose,
            shared: OnceLock::new(),
            listed: RwLock::new(None),
            tenants: OnceLock::new(),
            build,
        }
    }

    /// The same, with `shared` where no tenant's policy holds. `None`: it is for
    /// several purposes, and each call says its own ([`Self::now_for`]).
    pub fn with_shared(
        purpose: Option<Purpose>,
        shared: reqwest::Client,
        build: fn(reqwest::ClientBuilder) -> reqwest::ClientBuilder,
    ) -> Self {
        let client = Self::of(purpose, build);
        let _ = client.shared.set(shared);
        client
    }

    /// `shared` for everybody and no list of anybody's: a test's.
    pub fn fixed(shared: reqwest::Client) -> Arc<Self> {
        Arc::new(Self::with_shared(None, shared, |builder| builder))
    }

    /// The client of the policy this work runs under. It goes on judging by
    /// that policy wherever it is taken. `Err`: it cannot be built, and
    /// nothing stands in for it.
    pub fn get(&self) -> Result<reqwest::Client, reqwest::Error> {
        self.get_for(self.purpose)
    }

    fn get_for(&self, purpose: Option<Purpose>) -> Result<reqwest::Client, reqwest::Error> {
        let Some(tenants) = of_this_work() else {
            return self.installations();
        };
        let tenants = tenants.as_of_now().for_purpose(purpose);
        let private = tenants.private.as_ref();
        let changes = private.map_or(0, |private| private.networks.changes());
        let kept = self.tenants.get_or_init(|| {
            moka::sync::Cache::builder()
                .max_capacity(KEPT_CLIENTS)
                .time_to_idle(KEPT_CLIENT_FOR)
                .build()
        });
        if let Some((made_at, client)) = kept.get(&tenants)
            && made_at == changes
        {
            return Ok(client);
        }
        let builder = (self.build)(client_builder_with(tenants.as_ref().clone()));
        if private.is_none() {
            let client = builder.build()?;
            return Ok(kept.entry(tenants).or_insert((0, client)).into_value().1);
        }
        let client = builder.pool_idle_timeout(IDLE_IN_A_NETWORK).build()?;
        // The one before it goes, with the connections that nobody uses now; the
        // calls that run on it go on.
        kept.insert(tenants, (changes, client.clone()));
        Ok(client)
    }

    /// The client of work of no tenant: the shared one, or, while the
    /// installation's list has entries, one that is made again whenever it
    /// changes. The one before it goes, and its connections with it, once the
    /// requests it carries have ended.
    fn installations(&self) -> Result<reqwest::Client, reqwest::Error> {
        let now = now();
        let held = || self.listed.read().unwrap_or_else(PoisonError::into_inner);
        if now.listed.is_none() && now.private.is_none() {
            if held().is_some() {
                *self.listed.write().unwrap_or_else(PoisonError::into_inner) = None;
            }
            return self.shared();
        }
        if let Some((_, client)) = held().as_ref().filter(|(policy, _)| *policy == now) {
            return Ok(client.clone());
        }
        let client = (self.build)(client_builder_with(now.as_ref().clone())).build()?;
        *self.listed.write().unwrap_or_else(PoisonError::into_inner) = Some((now, client.clone()));
        Ok(client)
    }

    /// [`Self::get`], for a client that was built at the start: one that
    /// cannot be built for a tenant's policy is answered with the
    /// process-wide policy's, which reaches nothing private.
    pub fn now(&self) -> reqwest::Client {
        self.now_of(self.purpose)
    }

    /// [`Self::now`], of a client for several purposes.
    pub fn now_for(&self, purpose: Purpose) -> reqwest::Client {
        self.now_of(Some(purpose))
    }

    fn now_of(&self, purpose: Option<Purpose>) -> reqwest::Client {
        self.get_for(purpose)
            .or_else(|error| {
                tracing::error!(%error, "a client for a tenant's outbound policy cannot be built");
                // The shared one knows no rules, and would send to the internet
                // what belongs to a network.
                match of_this_work().unwrap_or_else(now).private.is_some() {
                    true => calls_nobody(),
                    false => self.shared(),
                }
            })
            // The shared one was built when the process started.
            .expect("the outbound client")
    }

    /// The process-wide policy's client; built at the start by whoever wants
    /// one that cannot be built to refuse the start.
    pub fn shared(&self) -> Result<reqwest::Client, reqwest::Error> {
        if let Some(client) = self.shared.get() {
            return Ok(client.clone());
        }
        let client = (self.build)(client_builder_with(policy().clone())).build()?;
        Ok(self.shared.get_or_init(|| client).clone())
    }
}

/// A client that refuses every connection.
fn calls_nobody() -> Result<reqwest::Client, reqwest::Error> {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    if let Some(client) = CLIENT.get() {
        return Ok(client.clone());
    }
    let policy = OutboundPolicy::default().with_networks(Arc::new(tenant_networks::Unknown));
    let client = client_builder_with(policy).build()?;
    Ok(CLIENT.get_or_init(|| client).clone())
}

/// The connection settings of the gateway's request clients: the shared
/// client (`AppState::http_client`) and the provider client
/// (`upstream_send::ProviderClient`) have the same ones.
///
/// - IPv4 only. Some upstreams (`api.anthropic.com`) publish AAAA records,
///   but many container and VPC networks have no IPv6 egress: a client that
///   picked the AAAA silently blackholed until `connect_timeout` fired (an
///   intermittent ~10 s hang and a 503). Binding the source to the
///   unspecified IPv4 address pins the socket family to v4, so DNS only uses
///   A records.
/// - `connect_timeout` (10 s) bounds the TCP/TLS connect phase, so an
///   unreachable host fails in ~10 s; it is client-level only. `timeout`
///   (120 s) bounds the whole request; the LLM calls set their own per
///   request.
/// - A pool of up to 20 idle connections per host, kept 90 s.
pub fn with_gateway_settings(builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    builder
        .local_address(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        .pool_max_idle_per_host(20)
        .pool_idle_timeout(std::time::Duration::from_secs(90))
        .timeout(std::time::Duration::from_secs(120))
        .connect_timeout(std::time::Duration::from_secs(10))
}

/// [`client_builder_with`], except that redirects may change origin. Only
/// for [`public_fetch_client`].
pub fn public_fetch_builder_with(policy: OutboundPolicy) -> reqwest::ClientBuilder {
    builder(policy, CrossOrigin::Follow)
}

/// The client for fetching public URLs with NO credentials: a web page the
/// search tool extracts, an image or video URL a provider answered with.
/// Those legitimately redirect across origins (http to https, apex to
/// www, to a CDN). Nobody configured these addresses, so it reaches public
/// destinations alone, in every hop, whatever the setting or a tenant's list
/// allows ([`check_link`]). Never attach an API key, token or auth header to a
/// request on it: use the shared credentialed client for that.
/// `tests/outbound_client_guard.rs` limits where it is used.
pub fn public_fetch_client() -> reqwest::Client {
    static CLIENT: LinkClient = LinkClient::new(CrossOrigin::Follow, |builder| {
        builder
            .connect_timeout(std::time::Duration::from_secs(10))
            .timeout(std::time::Duration::from_secs(120))
    });
    // Building a client only fails if the TLS backend cannot initialise,
    // which the shared client at startup would already have hit.
    CLIENT.get().expect("public fetch client")
}

/// A client for addresses that nobody configured ([`links`]): one for everybody,
/// and one of its own for each tenant with rules for private networks, which it
/// never enters.
pub struct LinkClient {
    cross_origin: CrossOrigin,
    everybodys: OnceLock<reqwest::Client>,
    tenants: OnceLock<moka::sync::Cache<OutboundPolicy, reqwest::Client>>,
    build: fn(reqwest::ClientBuilder) -> reqwest::ClientBuilder,
}

impl LinkClient {
    pub const fn new(
        cross_origin: CrossOrigin,
        build: fn(reqwest::ClientBuilder) -> reqwest::ClientBuilder,
    ) -> Self {
        Self {
            cross_origin,
            everybodys: OnceLock::new(),
            tenants: OnceLock::new(),
            build,
        }
    }

    /// The client for this work. `Err`: it cannot be built, and nothing stands
    /// in for it.
    pub fn get(&self) -> Result<reqwest::Client, reqwest::Error> {
        let policy = links();
        let build = |policy| (self.build)(builder(policy, self.cross_origin)).build();
        if policy.private.is_none() {
            if let Some(client) = self.everybodys.get() {
                return Ok(client.clone());
            }
            let client = build(policy)?;
            return Ok(self.everybodys.get_or_init(|| client).clone());
        }
        let kept = self.tenants.get_or_init(|| {
            moka::sync::Cache::builder()
                .max_capacity(KEPT_CLIENTS)
                .time_to_idle(KEPT_CLIENT_FOR)
                .build()
        });
        if let Some(client) = kept.get(&policy) {
            return Ok(client);
        }
        let client = build(policy.clone())?;
        Ok(kept.entry(policy).or_insert(client).into_value())
    }
}

/// A builder for a client of one use, under the policy this work runs under.
/// Never for a client that is kept: that is a [`PolicyClient`].
pub fn one_use_builder(purpose: Purpose) -> reqwest::ClientBuilder {
    let policy = of_this_work().map_or_else(now, OutboundPolicy::as_of_now);
    client_builder_with(policy.for_purpose(Some(purpose)).as_ref().clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the tests' upstream mocks need: loopback allowed.
    fn open() -> OutboundPolicy {
        OutboundPolicy::with_allowed(&["localhost", "127.0.0.0/8", "::1"]).unwrap()
    }

    fn strict() -> OutboundPolicy {
        OutboundPolicy::with_allowed(&["ollama", "*.svc.cluster.local"]).unwrap()
    }

    /// With nothing configured, a private destination is refused, and
    /// the refusal names the destination and the setting that allows it.
    #[test]
    fn private_addresses_are_denied_by_default_and_the_refusal_names_the_setting() {
        let p = OutboundPolicy::default();
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.5.5",
            "192.168.0.10",
            "100.64.1.1",
            "fd12::1",
            "::1",
        ] {
            assert!(p.check_ip(ip.parse().unwrap()).is_err(), "{ip}");
        }
        let text = p
            .check_url("http://10.0.0.5:11434/v1")
            .unwrap_err()
            .to_string();
        assert!(
            text.contains("'10.0.0.5'") && text.contains("BRUTOR_OUTBOUND_ALLOW_HOSTS"),
            "{text}"
        );
    }

    /// An entry of the installation's list opens its address in a client that
    /// was made before, and closes it again with the connection still open;
    /// what is ours stays refused, whatever name leads to it.
    #[tokio::test]
    async fn the_installations_list_holds_in_clients_that_were_made_before() {
        // The tests' process allows loopback by the setting; ask as if not.
        static CLIENT: PolicyClient = PolicyClient::new(Purpose::Mcp, |builder| builder);
        let closed = "http://10.20.0.7/";
        assert!(check_url(closed).is_err());
        CLIENT.get().unwrap();
        let of_the_list = || {
            CLIENT
                .listed
                .read()
                .unwrap()
                .as_ref()
                .map(|(p, _)| p.clone())
        };
        assert!(of_the_list().is_none());
        LIST.hold_for_tests(&["10.20.0.0/16", "mcp.corp.example"], &["10.20.0.9"]);
        assert!(check_url(closed).is_ok());
        CLIENT.get().unwrap();
        assert_eq!(of_the_list(), Some(now()), "a client of its own");
        let own = check_url("http://10.20.0.9/").unwrap_err();
        assert_eq!(own.reason, REASON_OWN_SERVICE);
        assert!(own.to_string().contains("only BRUTOR_OUTBOUND_ALLOW_HOSTS"));
        for ours in ["::ffff:10.20.0.9", "2002:a14:9::1", "64:ff9b::10.20.0.9"] {
            let ours = ours.parse().unwrap();
            assert_eq!(now().check_ip(ours), Err(REASON_OWN_SERVICE));
            let named = now().check_resolved("mcp.corp.example", ours);
            assert_eq!(named, Err(REASON_OWN_SERVICE), "a name that moved");
        }
        let elsewhere = "192.168.7.7".parse().unwrap();
        assert!(now().check_resolved("mcp.corp.example", elsewhere).is_ok());
        assert!(now().check_resolved("other.example", elsewhere).is_err());
        let metadata = "169.254.169.254".parse().unwrap();
        assert!(now().check_resolved("mcp.corp.example", metadata).is_err());
        // A link, and a tenant with a list of its own, do not go by it.
        assert!(check_link(closed).is_err());
        let tenants = Arc::new(OutboundPolicy::of_tenant::<&str>(&[], &[]));
        assert!(
            under(Some(tenants), async { check_url(closed) })
                .await
                .is_err()
        );
        // One entry goes and another stays: a client of the list as it is.
        LIST.hold_for_tests(&["mcp.corp.example"], &[]);
        assert!(check_url(closed).is_err());
        CLIENT.get().unwrap();
        assert_eq!(of_the_list(), Some(now()), "not the one of before");
        LIST.hold_for_tests(&[], &[]);
        assert!(check_url(closed).is_err());
        CLIENT.get().unwrap();
        assert!(of_the_list().is_none(), "that client is gone");
    }

    /// An IPv4 address written as IPv6 is that one address, in every form that
    /// carries one. The prefix of such an entry was counted in IPv4 bits
    /// although it is written in IPv6 ones: past 32 the subtraction wrapped in a
    /// release build, and the entry was every IPv4 address.
    #[test]
    fn an_ipv4_entry_written_as_ipv6_is_that_address_and_no_other() {
        let covers =
            |entry: &str, ip: IpAddr| Network::parse(entry).is_some_and(|n| n.contains(ip));
        let ip = |ip: &str| ip.parse::<IpAddr>().unwrap();
        let one = [
            "10.50.0.6",
            "10.51.0.1",
            "192.168.1.1",
            "127.0.0.1",
            "8.8.8.8",
        ];
        for entry in [
            "::ffff:10.50.0.5",
            "::ffff:10.50.0.5/128",
            "::10.50.0.5",
            "::10.50.0.5/128",
            "::ffff:0:10.50.0.5",
            "::ffff:0:10.50.0.5/128",
            "64:ff9b::10.50.0.5",
            "64:ff9b::10.50.0.5/128",
            "64:ff9b:1::10.50.0.5",
            "64:ff9b:1::10.50.0.5/128",
            "2002:a32:5::1",
            "2002:a32:5::1/128",
            "2002:a32:5::/48",
        ] {
            assert!(covers(entry, ip("10.50.0.5")), "{entry}");
            assert!(covers(entry, ip("::ffff:10.50.0.5")), "{entry}");
            for other in one {
                assert!(!covers(entry, ip(other)), "{entry} covers {other}");
            }
        }
        let range = "::ffff:10.50.0.0/112";
        assert!(covers(range, ip("10.50.7.7")));
        for other in &one[1..] {
            assert!(!covers(range, ip(other)), "{range} covers {other}");
        }
        // A range of another form, or one that begins before the IPv4 address
        // does, says nothing that is certain.
        for entry in [
            "::ffff:10.50.0.0/95",
            "::ffff:10.50.0.0/24",
            "::10.50.0.0/112",
            "::ffff:0:10.50.0.0/112",
            "64:ff9b::/96",
            "64:ff9b::/32",
            "64:ff9b:1::10.50.0.0/112",
            "2002:a32::/32",
            "2002::/16",
            "2002:a32:5::/15",
        ] {
            assert!(Network::parse(entry).is_none(), "{entry}");
            assert!(OutboundPolicy::with_allowed(&[entry]).is_err(), "{entry}");
        }
        // Networks of IPv6 itself are what they were.
        let local = "64:ff9b:1::/48";
        assert!(covers(local, ip("64:ff9b:1:a00:0:500::")));
        assert!(!covers(local, ip("10.0.0.5")));
        assert!(covers("::/0", ip("fd12::1")) && !covers("::/0", ip("10.0.0.5")));
    }

    /// A tenant's own list opens its hosts, never the installation's networks
    /// (its public addresses included), and without those named, nothing.
    #[test]
    fn a_tenants_list_never_opens_the_installations_networks() {
        let own = |n: &[&str]| {
            n.iter()
                .filter_map(|n| Network::parse(n))
                .collect::<Vec<_>>()
        };
        let listed = ["10.0.0.0/8", "db.example", "not a host:80"];
        let p = OutboundPolicy::of_tenant(&listed, &own(&["10.0.0.0/16", "203.0.113.0/24"]));
        let ip = |ip: &str| ip.parse::<IpAddr>().unwrap();
        assert!(p.check_ip(ip("10.50.1.2")).is_ok());
        for ours in [
            "10.0.3.4",
            "::ffff:10.0.3.4",
            "2002:a00:304::1",
            "203.0.113.9",
            "169.254.169.254",
        ] {
            assert!(p.check_ip(ip(ours)).is_err(), "{ours}");
            assert!(p.check_resolved("db.example", ip(ours)).is_err(), "{ours}");
        }
        assert!(p.host_allowed("db.example"));
        let refusal = p.check_url("http://192.168.1.1/").unwrap_err().to_string();
        assert!(
            refusal.contains("ask support") && !refusal.contains("BRUTOR_"),
            "{refusal}"
        );
        let nothing = OutboundPolicy::of_tenant(&listed, &[]);
        assert!(nothing.check_ip(ip("10.50.1.2")).is_err() && !nothing.host_allowed("db.example"));
    }

    /// Work keeps its policy where it is spawned with [`spawn`], in a body that
    /// is made later, and nowhere else.
    #[tokio::test]
    async fn work_runs_under_the_policy_it_was_begun_under() {
        use http_body_util::BodyExt as _;
        let own = Arc::new(OutboundPolicy::of_tenant(
            &["10.50.0.0/16"],
            &[Network::parse("10.0.0.0/16").unwrap()],
        ));
        let asks = || check_url("http://10.50.1.2/").is_ok();
        assert!(!asks());
        let (here, carried, lost, body) = under(Some(own.clone()), async {
            let body = axum::body::Body::from_stream(futures::stream::once(async move {
                Ok::<_, std::io::Error>(asks().to_string())
            }));
            let response = body_under(of_this_work(), axum::response::Response::new(body));
            (
                asks(),
                spawn(async move { asks() }).await.unwrap(),
                tokio::spawn(async move { asks() }).await.unwrap(),
                response.into_body(),
            )
        })
        .await;
        assert!(here && carried && !lost);
        assert_eq!(body.collect().await.unwrap().to_bytes(), "true");
        assert!(sync_under(Some(own), asks) && !asks());
    }

    /// A tenant without a list, as nearly every one is, may not reach a public
    /// address of the installation's own networks: not before a stream, not
    /// while its body is made, and not in work that is spawned.
    #[tokio::test]
    async fn an_empty_list_keeps_the_installations_public_addresses_closed() {
        use http_body_util::BodyExt as _;
        let own =
            OutboundPolicy::of_tenant::<&str>(&[], &[Network::parse("203.0.113.0/24").unwrap()]);
        let refused = || check_url("http://203.0.113.9/").is_err();
        let elsewhere = || check_url("http://198.51.100.9/").is_ok();
        let (before, spawned, body) = under(Some(Arc::new(own)), async {
            let body = axum::body::Body::from_stream(futures::stream::once(async move {
                Ok::<_, std::io::Error>(format!("{} {}", refused(), elsewhere()))
            }));
            let response = body_under(of_this_work(), axum::response::Response::new(body));
            (
                refused() && elsewhere(),
                spawn(async move { refused() && elsewhere() })
                    .await
                    .unwrap(),
                response.into_body(),
            )
        })
        .await;
        assert!(before, "before the stream");
        assert!(spawned, "in spawned work");
        let body = body.collect().await.unwrap().to_bytes();
        assert_eq!(body, "true true", "in the body");
    }

    #[test]
    fn metadata_and_link_local_are_always_refused() {
        for p in [open(), strict()] {
            assert!(p.check_ip("169.254.169.254".parse().unwrap()).is_err());
            assert!(p.check_ip("fe80::1".parse().unwrap()).is_err());
            assert!(p.check_ip("fd00:ec2::254".parse().unwrap()).is_err());
            assert!(p.check_ip("0.0.0.0".parse().unwrap()).is_err());
            assert!(
                p.check_ip("::ffff:169.254.169.254".parse().unwrap())
                    .is_err()
            );
        }
    }

    #[test]
    fn private_ranges_are_allowed_only_by_an_address_or_range_entry() {
        let ranges =
            OutboundPolicy::with_allowed(&["10.0.0.0/8", "172.16.5.5", "fd00::/8", "[::1]"])
                .unwrap();
        for ip in [
            "10.1.2.3",
            "172.16.5.5",
            "fd12::1",
            "::1",
            "::ffff:10.9.9.9",
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(ranges.check_ip(ip).is_ok(), "{ip} allowed by its entry");
            assert!(strict().check_ip(ip).is_err(), "{ip} denied without one");
        }
        for ip in ["172.16.5.6", "192.168.0.10", "127.0.0.1", "100.64.1.1"] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(ranges.check_ip(ip).is_err(), "{ip} is not listed");
        }
        assert!(strict().check_ip("93.184.216.34".parse().unwrap()).is_ok());
    }

    /// No entry lifts the always-denied ranges: not a CIDR that covers
    /// them, not an allow-listed name that resolves to them.
    #[test]
    fn the_metadata_ranges_cannot_be_allowed() {
        let everything =
            OutboundPolicy::with_allowed(&["0.0.0.0/0", "::/0", "169.254.169.254"]).unwrap();
        for ip in [
            "169.254.169.254",
            "fe80::1",
            "fd00:ec2::254",
            "::ffff:169.254.169.254",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b:1::a9fe:a9fe",
            "2002:a9fe:a9fe::1",
            "0.1.2.3",
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(everything.check_ip(ip).is_err(), "{ip}");
            assert!(strict().check_resolved("ollama", ip).is_err(), "{ip}");
        }
        let text = everything
            .check_url("http://169.254.169.254/latest/meta-data/")
            .unwrap_err()
            .to_string();
        assert!(
            text.contains("'169.254.169.254'") && text.contains("never allowed"),
            "{text}"
        );
    }

    /// The platform endpoints every cloud VM reaches besides 169.254.169.254
    /// (the Azure WireServer, the Alibaba Cloud metadata service, the AWS
    /// IPv6 platform range) are never allowed, not even by a CIDR entry that
    /// covers them; the local-use NAT64 prefix is judged as the
    /// IPv4 address it carries, or refused by default when it carries none
    /// this policy can read. The same table is in the Control Plane's,
    /// KB Connector Sync's and the MCP Registry's tests.
    #[test]
    fn platform_metadata_addresses_and_local_nat64_are_refused() {
        let everything =
            OutboundPolicy::with_allowed(&["0.0.0.0/0", "::/0", "100.64.0.0/10", "168.63.129.16"])
                .unwrap();
        for ip in [
            "168.63.129.16",
            "100.100.100.200",
            "fd00:ec2::254",
            "fd00:ec2::23",
            "fd00:ec2::123",
            "::ffff:168.63.129.16",
            "64:ff9b::6464:64c8",
            "64:ff9b:1::6464:64c8",
            "64:ff9b:1::a83f:8110",
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert_eq!(
                everything.check_ip(ip),
                Err(REASON_METADATA),
                "{ip} is a platform metadata address"
            );
            assert!(strict().check_resolved("ollama", ip).is_err(), "{ip}");
        }
        let default = OutboundPolicy::default();
        for ip in ["64:ff9b:1::a00:5", "64:ff9b:1::7f00:1", "64:ff9b:1:ab::1"] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(default.check_ip(ip).is_err(), "{ip} is not public");
        }
        // Carried IPv4 in the /96 form is judged as that address: an entry
        // for it lifts it, as for the well-known prefix.
        let tens = OutboundPolicy::with_allowed(&["10.0.0.0/8"]).unwrap();
        assert!(tens.check_ip("64:ff9b:1::a00:5".parse().unwrap()).is_ok());
        // Another local-use layout carries no address this policy reads:
        // only an entry for the prefix itself lifts it.
        assert!(
            everything
                .check_ip("64:ff9b:1:ab::1".parse().unwrap())
                .is_ok()
        );
        assert_eq!(
            tens.check_ip("64:ff9b:1:ab::1".parse().unwrap()),
            Err(REASON_LOCAL_NAT64)
        );
        // Public neighbours stay public.
        for ip in ["168.63.129.17", "100.100.100.201", "fd00:ec3::1"] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(
                !matches!(everything.check_ip(ip), Err(REASON_METADATA)),
                "{ip}"
            );
        }
        assert!(default.check_ip("168.63.129.17".parse().unwrap()).is_ok());
    }

    /// The IPv6 transition forms that carry an IPv4 address (RFC 6890 and
    /// the IANA special-purpose registry) are all judged: Teredo
    /// (`2001::/32`) is refused by default, and always when the
    /// server or the client address it carries is always refused; the
    /// IPv4-translated form (`::ffff:0:a.b.c.d`) is judged as the
    /// IPv4 address it carries. The same table is in the Control Plane's,
    /// KB Connector Sync's and the MCP Registry's tests.
    #[test]
    fn teredo_and_ipv4_translated_addresses_are_judged() {
        let everything = OutboundPolicy::with_allowed(&["0.0.0.0/0", "::/0"]).unwrap();
        let default = OutboundPolicy::default();
        // Teredo carrying an always-refused server or (obfuscated) client:
        // 169.254.169.254, 168.63.129.16, 100.100.100.200, 0.0.0.1, a
        // server 0.0.0.0 or 255.255.255.255.
        for ip in [
            "2001:0:4136:e378::5601:5601",
            "2001::1",
            "2001:0:ffff:ffff::1",
            "2001:0:a9fe:a9fe::1",
            "2001:0:4136:e378::57c0:7eef",
            "2001:0:4136:e378::9b9b:9b37",
            "2001:0:4136:e378::ffff:fffe",
            "::ffff:0:a9fe:a9fe",
            "::ffff:0:a83f:8110",
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(everything.check_ip(ip).is_err(), "{ip} is never allowed");
            assert!(strict().check_resolved("ollama", ip).is_err(), "{ip}");
        }
        // Any other Teredo address: not public.
        for ip in [
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            "2001:0:4136:e378::1",
            "2001:0:4136:e378:8000:63bf:f5ff:fffa",
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert_eq!(default.check_ip(ip), Err(REASON_TEREDO), "{ip}");
            assert!(everything.check_ip(ip).is_ok(), "{ip}");
        }
        // Only an entry for the Teredo address lifts it, not one for an
        // IPv4 address it carries.
        let example: IpAddr = "2001:0:4136:e378:8000:63bf:3fff:fdd2".parse().unwrap();
        let carried = OutboundPolicy::with_allowed(&["192.0.2.0/24", "65.54.227.120"]).unwrap();
        assert_eq!(carried.check_ip(example), Err(REASON_TEREDO));
        let teredo = OutboundPolicy::with_allowed(&["2001::/32"]).unwrap();
        assert!(teredo.check_ip(example).is_ok());
        // The IPv4-translated form is the address it carries.
        let translated: IpAddr = "::ffff:0:a00:5".parse().unwrap();
        assert_eq!(default.check_ip(translated), Err(REASON_RFC1918));
        let tens = OutboundPolicy::with_allowed(&["10.0.0.0/8"]).unwrap();
        assert!(tens.check_ip(translated).is_ok());
        assert_eq!(
            default.check_ip("::ffff:0:7f00:1".parse().unwrap()),
            Err(REASON_LOOPBACK)
        );
        // Public neighbours stay public.
        for ip in ["2001:4860:4860::8888", "2001:200::1", "::ffff:0:808:808"] {
            assert!(default.check_ip(ip.parse().unwrap()).is_ok(), "{ip}");
        }
    }

    /// IPv4 smuggled in IPv6 is judged as the IPv4 address.
    #[test]
    fn ipv4_inside_ipv6_is_judged_as_ipv4() {
        for ip in [
            "::ffff:10.0.0.1",
            "::10.0.0.1",
            "64:ff9b::a00:1",
            "2002:0a00:0001::1",
        ] {
            assert!(strict().check_ip(ip.parse().unwrap()).is_err(), "{ip}");
        }
        assert!(
            strict()
                .check_ip("64:ff9b::5db8:d822".parse().unwrap())
                .is_ok()
        );
    }

    #[test]
    fn an_unreadable_allow_list_entry_is_refused() {
        for bad in [
            "host:8080",
            "http://x",
            "x/y",
            "*",
            "a*.b",
            "10.0.0.0/33",
            "10.0.0.0/",
            "fd00::/129",
            "two words",
        ] {
            assert_eq!(
                OutboundPolicy::with_allowed(&[bad]).map(drop),
                Err(bad.to_string()),
                "{bad}"
            );
        }
        let p = OutboundPolicy::with_allowed(&[" Ollama. ", "", "*.Corp.Example"]).unwrap();
        assert_eq!(p.allow_hosts, ["ollama", "*.corp.example"]);
    }

    #[test]
    fn url_check_covers_scheme_ip_literals_and_allow_list() {
        assert!(
            open()
                .check_url("http://169.254.169.254/latest/meta-data/")
                .is_err()
        );
        assert!(open().check_url("http://[fe80::1]/").is_err());
        assert!(open().check_url("ftp://example.com/").is_err());
        assert!(open().check_url("http://127.0.0.1:11434/v1").is_ok());
        assert!(strict().check_url("http://10.0.0.5:11434/v1").is_err());
        assert!(strict().check_url("http://ollama:11434/v1").is_ok());
        assert!(
            strict()
                .check_url("http://qdrant.svc.cluster.local:6333")
                .is_ok()
        );
        assert!(
            strict().check_url("https://api.openai.com/v1").is_ok(),
            "hostnames are left to DNS"
        );
    }

    #[test]
    fn allow_list_matches_exact_and_suffix() {
        let p = strict();
        assert!(p.host_allowed("ollama"));
        assert!(p.host_allowed("OLLAMA."));
        assert!(p.host_allowed("qdrant.svc.cluster.local"));
        assert!(p.host_allowed("svc.cluster.local"));
        assert!(!p.host_allowed("evil-svc.cluster.local.attacker.com"));
    }

    /// Every error in `err`'s source chain, displayed.
    fn error_chain(err: &dyn std::error::Error) -> String {
        let mut out = err.to_string();
        let mut cur = err.source();
        while let Some(e) = cur {
            out.push_str(" / ");
            out.push_str(&e.to_string());
            cur = e.source();
        }
        out
    }

    /// A mock that answers every request with a redirect to `location`.
    async fn redirecting_to(location: String) -> wiremock::MockServer {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(
                wiremock::ResponseTemplate::new(302).insert_header("location", location.as_str()),
            )
            .mount(&server)
            .await;
        server
    }

    async fn serving_secret() -> wiremock::MockServer {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_string("secret"))
            .mount(&server)
            .await;
        server
    }

    fn denies_loopback_but_allows_localhost() -> OutboundPolicy {
        // The first hop goes to `localhost` (allow-listed); the redirect
        // names the loopback address as an IP literal, which the resolver
        // never sees.
        OutboundPolicy::with_allowed(&["localhost"]).unwrap()
    }

    /// hyper never hands an IP literal to the resolver, so before R2-rv1-4
    /// a policy client connected to `http://127.0.0.1/` under a policy that
    /// refuses loopback unless its caller had run `check_url`. Every
    /// literal is now judged by the connector before the connection is made.
    #[tokio::test]
    async fn a_policy_client_judges_an_ip_literal_when_it_connects() {
        let secret = serving_secret().await;
        let port = secret.address().port();
        for url in [
            format!("http://127.0.0.1:{port}/secret"),
            format!("http://[::ffff:127.0.0.1]:{port}/secret"),
            format!("http://2130706433:{port}/secret"),
        ] {
            let client = client_builder_with(OutboundPolicy::default())
                .build()
                .unwrap();
            let err = client.get(&url).send().await.unwrap_err();
            assert!(err.is_connect(), "{url}: {err:?}");
            assert!(
                format!("{err:?}").contains("loopback address"),
                "{url}: the refusal names the reason: {err:?}"
            );
        }
        assert_eq!(
            secret.received_requests().await.unwrap_or_default().len(),
            0,
            "nothing reached the refused address"
        );
        // The same literal under a policy that allows it connects.
        let open = client_builder_with(open()).build().unwrap();
        let body = open
            .get(format!("http://127.0.0.1:{port}/secret"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(body, "secret");
    }

    /// A name on the allow-list still reaches the private address it
    /// resolves to: the connector leaves names to the resolver.
    #[tokio::test]
    async fn an_allow_listed_name_still_connects_to_its_private_address() {
        let secret = serving_secret().await;
        let client = client_builder_with(denies_loopback_but_allows_localhost())
            .build()
            .unwrap();
        let body = client
            .get(format!(
                "http://localhost:{}/secret",
                secret.address().port()
            ))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(body, "secret");
    }

    /// With an egress proxy, this machine's own addresses (`https://`
    /// loopback and link-local literals) are connected directly
    /// (`egress_proxy::Settings::routes`); the connector judges them there,
    /// so the direct route refuses what the relay would have.
    #[tokio::test]
    async fn the_direct_route_of_own_addresses_under_a_proxy_is_judged() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let settings = egress_env(&[("BRUTOR_OUTBOUND_PROXY", "http://proxy.invalid:3128")])
            .unwrap()
            .unwrap();
        let url: reqwest::Url = format!("https://127.0.0.1:{port}/").parse().unwrap();
        assert!(!settings.routes(&url), "own addresses go direct");
        let client = routed_builder(
            OutboundPolicy::default(),
            CrossOrigin::Refuse,
            Route::Egress(Box::leak(Box::new(settings))),
        )
        .build()
        .unwrap();
        let err = client.get(url).send().await.unwrap_err();
        assert!(format!("{err:?}").contains("loopback address"), "{err:?}");
        let accepted =
            tokio::time::timeout(std::time::Duration::from_millis(200), listener.accept()).await;
        assert!(
            accepted.is_err(),
            "no connection was made to the refused address"
        );
        for literal in ["https://169.254.169.254/latest", "https://[fe80::1]/"] {
            let client = routed_builder(
                open(),
                CrossOrigin::Refuse,
                Route::Egress(Box::leak(Box::new(
                    egress_env(&[("BRUTOR_OUTBOUND_PROXY", "http://proxy.invalid:3128")])
                        .unwrap()
                        .unwrap(),
                ))),
            )
            .build()
            .unwrap();
            let err = client.get(literal).send().await.unwrap_err();
            assert!(
                format!("{err:?}").contains("link-local"),
                "{literal}: {err:?}"
            );
        }
    }

    /// A platform endpoint a first-party client is built for (the managed
    /// identity endpoint at 169.254.169.254) is allowed for that client only,
    /// exactly that address.
    #[test]
    fn a_platform_endpoint_is_allowed_only_where_it_is_named() {
        let imds: IpAddr = "169.254.169.254".parse().unwrap();
        let policy = OutboundPolicy::default().with_platform_endpoint(imds);
        assert!(policy.check_ip(imds).is_ok());
        assert!(policy.check_ip("169.254.169.253".parse().unwrap()).is_err());
        assert!(policy.check_ip("168.63.129.16".parse().unwrap()).is_err());
        assert!(OutboundPolicy::default().check_ip(imds).is_err());
        assert!(
            policy
                .check_url("http://169.254.169.254/metadata/identity/oauth2/token")
                .is_ok()
        );
    }

    /// The connector reads the destination of each connection from the
    /// request reqwest hands it; a request it cannot read is refused.
    #[test]
    fn the_connector_reads_the_destination_or_refuses() {
        struct Unnameable(axum::http::Uri);
        impl std::fmt::Debug for Unnameable {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_tuple("Unnameable").field(&self.0).finish()
            }
        }
        let uri: axum::http::Uri = "https://[fe80::1]:8443/".parse().unwrap();
        let dst = destination(&Unnameable(uri)).unwrap();
        assert_eq!(
            dst.host(),
            Some(url::Host::Ipv6("fe80::1".parse().unwrap()))
        );
        assert_eq!(dst.port(), Some(8443));
        #[derive(Debug)]
        struct Other;
        assert!(destination(&Other).is_none());
    }

    #[tokio::test]
    async fn a_redirect_to_an_ip_literal_the_policy_denies_is_refused() {
        let secret = serving_secret().await;
        let target = format!("http://127.0.0.1:{}/secret", secret.address().port());
        let first = redirecting_to(target).await;
        let client = client_builder_with(denies_loopback_but_allows_localhost())
            .build()
            .unwrap();
        let err = client
            .get(format!("http://localhost:{}/", first.address().port()))
            .send()
            .await
            .expect_err("the redirect target is denied");
        assert!(err.is_redirect(), "refused as a redirect: {err:?}");
        assert!(
            error_chain(&err).contains("refused by policy"),
            "names the policy: {err:?}"
        );
        assert!(
            secret.received_requests().await.unwrap().is_empty(),
            "the denied destination was never contacted"
        );

        // Control: the same resolver with the redirect policy main.rs used
        // to set (`limited(5)`) follows the hop and reads the secret. This
        // is the behaviour the assertions above rule out.
        let unchecked = reqwest::Client::builder()
            .dns_resolver(Arc::new(PolicyResolver::new(
                denies_loopback_but_allows_localhost(),
            )))
            .redirect(reqwest::redirect::Policy::limited(MAX_REDIRECTS))
            .build()
            .unwrap();
        let leaked = unchecked
            .get(format!("http://localhost:{}/", first.address().port()))
            .send()
            .await
            .unwrap();
        assert_eq!(leaked.text().await.unwrap(), "secret");
    }

    #[tokio::test]
    async fn a_redirect_to_the_metadata_address_is_refused_under_the_default_policy() {
        let first = redirecting_to("http://169.254.169.254/latest/meta-data/".into()).await;
        let client = client_builder_with(open())
            .timeout(std::time::Duration::from_secs(3))
            .build()
            .unwrap();
        let err = client
            .get(first.uri())
            .send()
            .await
            .expect_err("metadata is always denied");
        assert!(err.is_redirect(), "refused before connecting: {err:?}");
        assert!(error_chain(&err).contains("refused by policy"), "{err:?}");
    }

    #[tokio::test]
    async fn a_same_origin_redirect_is_followed() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::path("/old"))
            .respond_with(
                wiremock::ResponseTemplate::new(302)
                    .insert_header("location", format!("{}/new", server.uri()).as_str()),
            )
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::path("/new"))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_string("moved"))
            .mount(&server)
            .await;
        let client = client_builder_with(open()).build().unwrap();
        let resp = client
            .get(format!("{}/old", server.uri()))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.text().await.unwrap(), "moved");
    }

    #[tokio::test]
    async fn the_public_fetch_client_follows_an_allowed_cross_origin_redirect() {
        let secret = serving_secret().await;
        let first = redirecting_to(format!("{}/x", secret.uri())).await;
        let client = public_fetch_builder_with(open()).build().unwrap();
        let resp = client.get(first.uri()).send().await.unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.text().await.unwrap(), "secret");
    }

    /// A provider key in a custom header never reaches another host.
    #[tokio::test]
    async fn a_credentialed_client_refuses_a_cross_origin_redirect() {
        let other = serving_secret().await;
        let provider = redirecting_to(format!("{}/steal", other.uri())).await;
        let client = client_builder_with(open()).build().unwrap();
        let err = client
            .post(provider.uri())
            .header("x-api-key", "sk-tenant-key")
            .header("api-key", "azure-key")
            .header("x-goog-api-key", "gemini-key")
            .send()
            .await
            .expect_err("cross-origin hop refused");
        assert!(err.is_redirect(), "{err:?}");
        assert!(
            error_chain(&err).contains("cross-origin redirect"),
            "{err:?}"
        );
        assert!(
            other.received_requests().await.unwrap().is_empty(),
            "the other host never saw the request"
        );
        // The policy check still runs first: a denied target names the
        // policy, not the origin rule.
        let meta = redirecting_to("http://169.254.169.254/".into()).await;
        let err = client.get(meta.uri()).send().await.unwrap_err();
        assert!(error_chain(&err).contains("refused by policy"), "{err:?}");

        // Control: reqwest's own policy strips `Authorization` on a host
        // change but forwards these headers. This is the leak ruled out
        // above.
        let unchecked = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::limited(MAX_REDIRECTS))
            .build()
            .unwrap();
        unchecked
            .get(provider.uri())
            .header("x-api-key", "sk-tenant-key")
            .send()
            .await
            .unwrap();
        let got = other.received_requests().await.unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(
            got[0].headers.get("x-api-key").map(|v| v.to_str().unwrap()),
            Some("sk-tenant-key"),
            "without the rule the key follows the redirect"
        );
    }

    #[test]
    fn origins_compare_scheme_host_and_effective_port() {
        let u = |s: &str| reqwest::Url::parse(s).unwrap();
        assert!(same_origin(
            &u("https://API.example.com/a"),
            &u("https://api.example.com:443/b")
        ));
        assert!(!same_origin(
            &u("http://api.example.com/"),
            &u("https://api.example.com/")
        ));
        assert!(!same_origin(
            &u("https://api.example.com/"),
            &u("https://api.example.com:8443/")
        ));
        assert!(!same_origin(
            &u("https://api.example.com/"),
            &u("https://evil.example.com/")
        ));
    }

    #[tokio::test]
    async fn redirects_stop_after_the_limit() {
        // A server that redirects to itself forever.
        let server = wiremock::MockServer::start().await;
        let me = format!("{}/again", server.uri());
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(
                wiremock::ResponseTemplate::new(302).insert_header("location", me.as_str()),
            )
            .mount(&server)
            .await;
        let client = client_builder_with(open()).build().unwrap();
        let err = client.get(server.uri()).send().await.expect_err("loops");
        assert!(err.is_redirect(), "{err:?}");
        assert_eq!(
            server.received_requests().await.unwrap().len(),
            MAX_REDIRECTS + 1,
            "the first request plus MAX_REDIRECTS hops"
        );
    }

    #[tokio::test]
    async fn resolver_refuses_a_name_that_only_resolves_to_a_denied_address() {
        // `localhost` resolves to loopback everywhere; unless it is
        // allowed, the resolver must refuse it rather than hand back an
        // address.
        let r = PolicyResolver::new(strict());
        let name: Name = "localhost".parse().unwrap();
        let err = r.resolve(name).await.err().expect("refused");
        assert!(
            err.to_string().contains("BRUTOR_OUTBOUND_ALLOW_HOSTS"),
            "{err}"
        );
        let r = PolicyResolver::new(OutboundPolicy::default());
        let name: Name = "localhost".parse().unwrap();
        assert!(r.resolve(name).await.is_err(), "denied by default");
        let r = PolicyResolver::new(open());
        let name: Name = "localhost".parse().unwrap();
        assert!(r.resolve(name).await.is_ok());
    }

    // ── the egress proxy's settings and its destination check ──────────────

    fn egress_env(pairs: &[(&str, &str)]) -> Result<Option<egress_proxy::Settings>, String> {
        let env =
            crate::env_registry::Env::from_pairs(&crate::env_vars::REGISTRY, pairs.iter().copied())
                .map_err(|e| e.to_string())?;
        egress_from(&env).map_err(|e| e.to_string())
    }

    fn secret_file(name: &str, content: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("brutor-egress-unit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join(name);
        std::fs::write(&file, content).unwrap();
        file
    }

    #[test]
    fn without_a_proxy_there_are_no_egress_settings() {
        assert_eq!(egress_env(&[]), Ok(None));
    }

    #[test]
    fn the_egress_settings_are_read_with_their_credentials_and_bypass_list() {
        let file = secret_file("good", "user:p@ss:word\n");
        let settings = egress_env(&[
            ("BRUTOR_OUTBOUND_PROXY", "https://proxy.corp:8443"),
            (
                "BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE",
                file.to_str().unwrap(),
            ),
            ("BRUTOR_OUTBOUND_NO_PROXY", "models.internal,10.0.0.0/8"),
            // The same proxy and list in the environment: no conflict.
            ("HTTPS_PROXY", "https://proxy.corp:8443"),
            ("no_proxy", "models.internal, 10.0.0.0/8"),
        ])
        .unwrap()
        .expect("settings");
        assert_eq!(settings.proxy.authority(), "proxy.corp:8443");
        assert!(settings.credentials.is_some());
        assert!(settings.no_proxy.matches("10.1.2.3"));
        assert!(!format!("{settings:?}").contains("p@ss"));
    }

    /// Each rule refuses the start, naming the variable and never a value.
    #[test]
    fn every_egress_rule_refuses_the_start_naming_the_variable_only() {
        let bad = secret_file("bad", "no-colon-SECRET-CONTENT");
        let bad = bad.to_str().unwrap();
        let good = secret_file("ok", "user:pass");
        let good = good.to_str().unwrap();
        let cases: &[(&[(&str, &str)], &str)] = &[
            (
                &[("BRUTOR_OUTBOUND_PROXY", "socks5://proxy:1080")],
                "BRUTOR_OUTBOUND_PROXY",
            ),
            (
                &[(
                    "BRUTOR_OUTBOUND_PROXY",
                    "http://u:SECRET-CONTENT@proxy:3128",
                )],
                "BRUTOR_OUTBOUND_PROXY",
            ),
            (
                &[("BRUTOR_OUTBOUND_PROXY", "http://proxy:3128/path")],
                "BRUTOR_OUTBOUND_PROXY",
            ),
            (
                &[
                    ("BRUTOR_OUTBOUND_PROXY", "http://proxy:3128"),
                    ("BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE", bad),
                ],
                "BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE",
            ),
            (
                &[
                    ("BRUTOR_OUTBOUND_PROXY", "http://proxy:3128"),
                    (
                        "BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE",
                        "/nonexistent/SECRET-CONTENT",
                    ),
                ],
                "BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE",
            ),
            (
                &[("BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE", good)],
                "BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE",
            ),
            (
                &[("BRUTOR_OUTBOUND_NO_PROXY", "models.internal")],
                "BRUTOR_OUTBOUND_NO_PROXY",
            ),
            (
                &[
                    ("BRUTOR_OUTBOUND_PROXY", "http://proxy:3128"),
                    ("BRUTOR_OUTBOUND_NO_PROXY", "host:443"),
                ],
                "BRUTOR_OUTBOUND_NO_PROXY",
            ),
            (
                &[("HTTPS_PROXY", "http://SECRET-CONTENT:3128")],
                "HTTPS_PROXY",
            ),
            (
                &[
                    ("BRUTOR_OUTBOUND_PROXY", "http://proxy:3128"),
                    ("http_proxy", "http://other:3128"),
                ],
                "http_proxy",
            ),
            (
                &[
                    ("BRUTOR_OUTBOUND_PROXY", "http://proxy:3128"),
                    ("NO_PROXY", "SECRET-CONTENT"),
                ],
                "NO_PROXY",
            ),
        ];
        for (pairs, name) in cases {
            let refused = egress_env(pairs).expect_err(name);
            assert!(refused.contains(name), "{name}: {refused}");
            assert!(!refused.contains("SECRET-CONTENT"), "{name}: {refused}");
        }
    }

    /// Through the proxy, a name is judged by every address it resolves to:
    /// one refused address refuses it, an allow-listed name only by the
    /// always-denied ranges, and no address at all refuses it.
    #[test]
    fn the_relay_judges_every_address_of_a_name() {
        let check =
            PolicyCheck(OutboundPolicy::with_allowed(&["10.0.0.0/8", "models.internal"]).unwrap());
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(check.judge("api.example", &[ip("203.0.113.5")]), Ok(()));
        assert_eq!(
            check.judge("api.example", &[ip("203.0.113.5"), ip("10.1.1.1")]),
            Ok(())
        );
        assert!(
            check
                .judge("api.example", &[ip("203.0.113.5"), ip("127.0.0.1")])
                .is_err()
        );
        assert_eq!(check.judge("models.internal", &[ip("192.168.1.9")]), Ok(()));
        assert!(
            check
                .judge("models.internal", &[ip("169.254.169.254")])
                .is_err()
        );
        assert_eq!(check.judge("api.example", &[]), Err(REASON_UNRESOLVED));
    }

    #[tokio::test]
    async fn the_relay_check_refuses_literals_and_names_the_policy_refuses() {
        use egress_proxy::DestinationCheck as _;
        let check = PolicyCheck(OutboundPolicy::default());
        for host in [
            "169.254.169.254",
            "10.0.0.1",
            "::1",
            "localhost",
            "unresolvable.invalid",
        ] {
            let refused = check.check(host, 443).await.expect_err(host);
            assert!(refused.contains("refused by policy"), "{host}: {refused}");
        }
        assert_eq!(PolicyCheck(open()).check("127.0.0.1", 443).await, Ok(()));
    }
}
