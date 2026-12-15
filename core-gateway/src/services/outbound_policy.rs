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
//! First-party clients that only ever talk to operator-configured
//! services (the skill runner, the reranker) are deliberately built
//! without the policy: an operator's own private endpoint is not a
//! tenant-controlled destination.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, OnceLock};

use reqwest::dns::{Addrs, Name, Resolve, Resolving};

use crate::services::egress_proxy;

/// A destination the policy refused, with the reason a log or error
/// message should carry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Denied {
    pub host: String,
    pub reason: &'static str,
}

impl std::fmt::Display for Denied {
    /// Names the destination host (never the whole URL, which may carry a
    /// credential) and the setting that decides it.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "outbound destination '{}' refused by policy: {}",
            self.host, self.reason
        )?;
        if ALWAYS_DENIED_REASONS.contains(&self.reason) {
            write!(
                f,
                ". This range is never allowed, whatever {ALLOW_SETTING} says"
            )
        } else if DEFAULT_DENIED_REASONS.contains(&self.reason) {
            write!(
                f,
                ". To allow an internal destination, add it to {ALLOW_SETTING} (a host name, \
                 *.domain, IP address or CIDR range)"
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
const REASON_TEREDO: &str = "Teredo (IPv4 tunnel) address";
/// Through the egress proxy: a name this process cannot resolve is not
/// handed to the proxy unjudged.
const REASON_UNRESOLVED: &str = "the name does not resolve here, so it cannot be judged";

/// Reasons no allow-list entry lifts.
const ALWAYS_DENIED_REASONS: &[&str] = &[REASON_RESERVED, REASON_LINK_LOCAL, REASON_METADATA];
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
        let prefix = match prefix {
            Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => p.parse().ok()?,
            Some(_) => return None,
            None => max,
        };
        (prefix <= max).then_some(Self { addr, prefix })
    }

    /// Whether `ip` is in this network. IPv4 carried in IPv6 matches as
    /// the IPv4 address it carries.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = canonical(ip);
        match (canonical(self.addr), ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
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
        always_denied(ip)?;
        match default_denied(ip) {
            Err(reason) if !self.allow_networks.iter().any(|n| n.contains(ip)) => Err(reason),
            _ => Ok(()),
        }
    }

    /// [`OutboundPolicy::check_ip`] for an address a host name on the
    /// allow-list resolved to: only the always-denied ranges are refused.
    fn check_ip_of_allowed_host(&self, ip: IpAddr) -> Result<(), &'static str> {
        always_denied(ip)
    }

    /// Check a URL before it is used: scheme must be http(s); an IP-literal
    /// host is checked against the policy; a hostname is left to
    /// [`PolicyResolver`] (which also judges an allow-listed name's
    /// addresses).
    pub fn check_url(&self, url: &str) -> Result<(), Denied> {
        let parsed = reqwest::Url::parse(url.trim()).map_err(|_| Denied {
            host: url.to_string(),
            reason: "not a valid URL",
        })?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(Denied {
                host: url.to_string(),
                reason: "only http and https destinations are allowed",
            });
        }
        let Some(host) = parsed.host_str() else {
            return Err(Denied {
                host: url.to_string(),
                reason: "URL has no host",
            });
        };
        let literal = host.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = literal.parse::<IpAddr>() {
            self.check_ip(ip).map_err(|reason| Denied {
                host: host.to_string(),
                reason,
            })?;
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

/// The process-wide policy, read once.
pub fn policy() -> &'static OutboundPolicy {
    static POLICY: OnceLock<OutboundPolicy> = OnceLock::new();
    POLICY.get_or_init(|| OutboundPolicy::from_env(&crate::env_vars::process()))
}

/// [`OutboundPolicy::check_url`] against the process-wide policy.
pub fn check_url(url: &str) -> Result<(), Denied> {
    policy().check_url(url)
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
            let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?
                .collect();
            // The connection is made to these addresses, checked here, and to
            // no other: a name re-pointed at a private address after an
            // earlier check (DNS rebinding) is judged again on every connect.
            let by_name = policy.host_allowed(&host);
            let mut denied_reason = None;
            let allowed: Vec<SocketAddr> = resolved
                .into_iter()
                .filter(|addr| {
                    let verdict = if by_name {
                        policy.check_ip_of_allowed_host(addr.ip())
                    } else {
                        policy.check_ip(addr.ip())
                    };
                    match verdict {
                        Ok(()) => true,
                        Err(reason) => {
                            denied_reason = Some(reason);
                            false
                        }
                    }
                })
                .collect();
            if allowed.is_empty()
                && let Some(reason) = denied_reason
            {
                tracing::warn!(host = %host, reason, "outbound destination refused by policy");
                return Err(
                    Box::new(Denied { host, reason }) as Box<dyn std::error::Error + Send + Sync>
                );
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
        Route::Egress(settings) => Some(egress_proxy::proxy(
            relay_route(&policy, settings).as_ref(),
            settings,
        )),
        Route::Unavailable => Some(egress_proxy::unavailable()),
    };
    let policy = Arc::new(policy);
    // The installation's extra roots (BRUTOR_EXTRA_CA_FILE) besides the
    // system's: an identity provider or MCP server under the installation's
    // own CA verifies. No proxy of the environment's.
    let builder = crate::services::extra_ca::apply(reqwest::Client::builder())
        .dns_resolver(Arc::new(PolicyResolver {
            policy: policy.clone(),
        }))
        .connector_layer(ConnectJudge {
            policy: policy.clone(),
        })
        .redirect(redirect_policy(policy, MAX_REDIRECTS, cross_origin));
    // With BRUTOR_OUTBOUND_PROXY, an https destination off the bypass list
    // goes through the egress relay, which judges it by this policy before
    // the proxy is asked for it (`services::egress_proxy`).
    match proxy {
        Some(proxy) => builder.proxy(proxy),
        None => builder,
    }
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
}

impl<S> tower::Layer<S> for ConnectJudge {
    type Service = Judged<S>;

    fn layer(&self, inner: S) -> Judged<S> {
        Judged {
            inner,
            policy: self.policy.clone(),
        }
    }
}

#[derive(Debug, Clone)]
struct Judged<S> {
    inner: S,
    policy: Arc<OutboundPolicy>,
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

fn refused(host: &str, reason: &'static str) -> BoxError {
    tracing::warn!(host = %host, reason, "outbound connection refused by policy");
    Box::new(Denied {
        host: host.to_string(),
        reason,
    })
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
        // The service polled ready is the one called.
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        Box::pin(async move {
            let Some(dst) = dst else {
                return Err(refused(
                    "the connection",
                    "its destination cannot be read, so it cannot be judged",
                ));
            };
            let host = dst.host_str().unwrap_or_default().to_string();
            if let Some(ip) = literal_of(&dst) {
                policy
                    .check_ip(ip)
                    .map_err(|reason| refused(&host, reason))?;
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
        let by_name = self.0.host_allowed(host);
        addresses.iter().try_for_each(|ip| {
            if by_name {
                self.0.check_ip_of_allowed_host(*ip)
            } else {
                self.0.check_ip(*ip)
            }
        })
    }
}

impl egress_proxy::DestinationCheck for PolicyCheck {
    fn check<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> egress_proxy::BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let refused = |reason: &'static str| {
                Denied {
                    host: host.to_string(),
                    reason,
                }
                .to_string()
            };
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
/// www, to a CDN). Never attach an API key, token or auth header to a
/// request on it: use the shared credentialed client for that.
/// `tests/outbound_client_guard.rs` limits where it is used.
pub fn public_fetch_client() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        public_fetch_builder_with(policy().clone())
            .connect_timeout(std::time::Duration::from_secs(10))
            .timeout(std::time::Duration::from_secs(120))
            .build()
            // Building a client only fails if the TLS backend cannot
            // initialise, which the shared client at startup would
            // already have hit.
            .expect("public fetch client")
    })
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
            assert!(strict().check_ip_of_allowed_host(ip).is_err(), "{ip}");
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
            assert!(strict().check_ip_of_allowed_host(ip).is_err(), "{ip}");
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
            assert!(strict().check_ip_of_allowed_host(ip).is_err(), "{ip}");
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
