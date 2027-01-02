// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The egress proxy: administrator destinations through the deployment's
//! forward proxy (`BRUTOR_OUTBOUND_PROXY`), with the outbound policy judging
//! every destination before the proxy is asked for it.
//!
//! **Which requests.** Only the clients of administrator destinations (the
//! outbound-policy clients), only `https://` destinations (the proxy would
//! see an `http://` one in plain text; it is connected directly, under the
//! policy, as without a proxy) and only a host that
//! `BRUTOR_OUTBOUND_NO_PROXY` does not name (one it names is connected
//! directly, under the policy). This machine's own addresses (`localhost`,
//! loopback, link-local such as the instance metadata service) are always
//! connected directly: a proxy asked for them would reach its own. The
//! installation's own services never go through it.
//!
//! **How.** reqwest hands a proxy the destination's name and never resolves
//! it, so the policy's resolver, which judges every address a name resolves
//! to, would never see it. Each policy client therefore routes its proxied
//! requests to a relay in this process ([`register`]): a `CONNECT`-only
//! listener on a loopback port, on a thread and runtime of its own, that
//! takes a tunnel only with the per-client secret it was registered with.
//! For each `CONNECT host:port` the relay
//!
//! 1. judges the destination with the client's own policy
//!    ([`DestinationCheck`]): an IP literal as it is, a name by every address
//!    it resolves to (each must be permitted: the proxy, not this process,
//!    picks the address it connects to). A refused destination is answered
//!    `403` and logged with the policy's reason; the proxy is never
//!    contacted;
//! 2. connects to the proxy (TLS first for an `https://` proxy, verified by
//!    the component's trust builder against the proxy's host name:
//!    [`ProxyTls`]) and asks it for `CONNECT host:port`, by name so the
//!    proxy's own rules apply, with `Proxy-Authorization` when credentials
//!    are configured;
//! 3. relays bytes. The client's TLS runs end to end to the destination
//!    inside the tunnel, verified by the component's trust builder against
//!    the destination's name: neither the relay nor the proxy sees plain
//!    text, and a server at another address than the one judged (the proxy
//!    resolves the name itself) cannot present the destination's
//!    certificate.
//!
//! Every redirect hop to another origin is a new connection, judged again.
//!
//! **Never logged:** the credentials (their type's `Debug` hides them), the
//! `Proxy-Authorization` values, the relay's secrets.
//!
//! The ambient variables (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`,
//! `NO_PROXY`, either case) route nothing: every client is built with the
//! environment's proxies off. Since a service that silently ignored them
//! would surprise whoever set them, [`ambient_conflicts`] names each one that
//! disagrees with the Brutor settings, for the start to refuse.
//!
//! The same file in the Core Gateway, the KB Connector Sync and the MCP
//! Registry, byte for byte after the licence header (their copies tests
//! hold them together). It names nothing of the crate it is compiled into:
//! the crate gives it the policy check and the TLS to the proxy.

use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

use base64::Engine as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

/// The proxy variables of the environment the services never read to route
/// anything ([`ambient_conflicts`]).
pub const AMBIENT_PROXY: [&str; 6] = [
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
];
/// The environment's bypass lists, likewise.
pub const AMBIENT_NO_PROXY: [&str; 2] = ["NO_PROXY", "no_proxy"];

/// How long the relay waits for a request head, a connection to the proxy
/// and the proxy's answer.
const HEAD_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// The largest request or answer head the relay reads.
const MAX_HEAD: usize = 16 * 1024;
/// The user name a client presents to the relay.
const RELAY_USER: &str = "brutor-egress";

/// The proxy's scheme: what the connection to the proxy itself is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scheme {
    Http,
    Https,
}

/// `BRUTOR_OUTBOUND_PROXY`: the proxy's scheme, host and port.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ProxyUrl {
    pub scheme: Scheme,
    /// Lower-case; an IPv6 address without its brackets.
    pub host: String,
    pub port: u16,
}

impl ProxyUrl {
    /// `http://host[:port]` or `https://host[:port]`, and nothing else: no
    /// credentials (they are read from a file), no path but `/`, no query or
    /// fragment. `Err`: what the value must be.
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        const WHAT: &str = "an http:// or https:// URL of the egress proxy: scheme, host and \
                            optional port only";
        let url = reqwest::Url::parse(raw.trim()).map_err(|_| WHAT)?;
        if !url.username().is_empty() || url.password().is_some() {
            return Err("a URL without credentials: they are read from \
                        BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE");
        }
        if !matches!(url.path(), "" | "/") || url.query().is_some() || url.fragment().is_some() {
            return Err(WHAT);
        }
        Self::from_url(&url).ok_or(WHAT)
    }

    fn from_url(url: &reqwest::Url) -> Option<Self> {
        let scheme = match url.scheme() {
            "http" => Scheme::Http,
            "https" => Scheme::Https,
            _ => return None,
        };
        let host = url
            .host_str()?
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        if host.is_empty() {
            return None;
        }
        Some(Self {
            scheme,
            host,
            port: url.port_or_known_default()?,
        })
    }

    /// An ambient variable's proxy, read as curl reads one: a value without
    /// a scheme is `http://`; credentials and a path are not compared.
    fn ambient(raw: &str) -> Option<Self> {
        let raw = raw.trim();
        let url = if raw.contains("://") {
            reqwest::Url::parse(raw)
        } else {
            reqwest::Url::parse(&format!("http://{raw}"))
        };
        Self::from_url(&url.ok()?)
    }

    /// `host:port`, an IPv6 address in brackets.
    pub fn authority(&self) -> String {
        authority(&self.host, self.port)
    }
}

fn authority(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// The proxy's credentials (`BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE`).
/// Their `Debug` shows neither part.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Credentials {
    username: String,
    password: String,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Credentials(<redacted>)")
    }
}

impl Credentials {
    /// The file's first line, `username:password` (split at the first `:`;
    /// a trailing CR/LF is no part of it). `Err`: what the file must hold,
    /// never what it holds.
    pub fn parse(content: &str) -> Result<Self, &'static str> {
        const WHAT: &str = "a file whose first line is username:password";
        let line = content.split('\n').next().unwrap_or_default();
        let line = line.strip_suffix('\r').unwrap_or(line);
        let (username, password) = line.split_once(':').ok_or(WHAT)?;
        if username.is_empty() {
            return Err(WHAT);
        }
        Ok(Self {
            username: username.to_string(),
            password: password.to_string(),
        })
    }

    /// The `Proxy-Authorization` value.
    fn header(&self) -> String {
        basic(&self.username, &self.password)
    }
}

fn basic(username: &str, password: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"))
    )
}

/// `BRUTOR_OUTBOUND_NO_PROXY`: the hosts connected directly although a
/// proxy is set. The grammar of `BRUTOR_OUTBOUND_ALLOW_HOSTS`: a host name
/// (exactly it), `*.domain` (the domain and its subdomains), an IP address,
/// a CIDR range. Matched against a URL's host as written; a name is not
/// resolved for it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct NoProxy {
    hosts: Vec<String>,
    suffixes: Vec<String>,
    networks: Vec<(IpAddr, u8)>,
}

impl NoProxy {
    /// `Err`: the first entry that is none of those (a port, a scheme, `*`).
    pub fn parse<S: AsRef<str>>(entries: &[S]) -> Result<Self, String> {
        let mut list = Self::default();
        for entry in entries {
            let entry = normal_entry(entry.as_ref());
            if entry.is_empty() {
                continue;
            }
            if let Some(network) = network(&entry) {
                list.networks.push(network);
            } else if let Some(suffix) = entry.strip_prefix("*.") {
                if !is_host_name(suffix) {
                    return Err(entry);
                }
                list.suffixes.push(suffix.to_string());
            } else if is_host_name(&entry) {
                list.hosts.push(entry);
            } else {
                return Err(entry);
            }
        }
        Ok(list)
    }

    /// Whether `host` (a URL's host, an IPv6 address with or without its
    /// brackets) is on the list.
    pub fn matches(&self, host: &str) -> bool {
        let host = normal_entry(host.trim_start_matches('[').trim_end_matches(']'));
        if let Ok(ip) = host.parse::<IpAddr>() {
            let ip = canonical(ip);
            return self
                .networks
                .iter()
                .any(|(net, prefix)| in_network(ip, *net, *prefix));
        }
        self.hosts.contains(&host)
            || self
                .suffixes
                .iter()
                .any(|s| host == *s || host.ends_with(&format!(".{s}")))
    }
}

/// Trimmed, lower-case, without a trailing dot.
fn normal_entry(entry: &str) -> String {
    entry.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn is_host_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// An address or a CIDR range, its address masked to the prefix.
fn network(entry: &str) -> Option<(IpAddr, u8)> {
    let (address, prefix) = match entry.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix)),
        None => (entry, None),
    };
    let written = address.parse::<IpAddr>().ok()?;
    let max = if written.is_ipv4() { 32 } else { 128 };
    let prefix: u8 = match prefix {
        Some(p) if p.bytes().all(|b| b.is_ascii_digit()) && !p.is_empty() => p.parse().ok()?,
        Some(_) => return None,
        None => max,
    };
    if prefix > max {
        return None;
    }
    // An IPv4 range written as IPv6 has its prefix in IPv6 bits. One that
    // begins before the IPv4 address does is refused.
    let (ip, prefix) = match canonical(written) {
        ip if ip.is_ipv4() && written.is_ipv6() => (ip, prefix.checked_sub(96)?),
        ip => (ip, prefix),
    };
    Some((mask(ip, prefix), prefix))
}

/// IPv4 carried in IPv6 (mapped) as the IPv4 address.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

fn mask(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            let kept = if prefix == 0 {
                0
            } else {
                bits & (u32::MAX << 32_u32.saturating_sub(prefix.into()))
            };
            IpAddr::V4(kept.into())
        }
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let kept = if prefix == 0 {
                0
            } else {
                bits & (u128::MAX << 128_u32.saturating_sub(prefix.into()))
            };
            IpAddr::V6(kept.into())
        }
    }
}

fn in_network(ip: IpAddr, net: IpAddr, prefix: u8) -> bool {
    ip.is_ipv4() == net.is_ipv4() && mask(ip, prefix) == net
}

/// The egress settings of a component: the proxy, its credentials, the
/// hosts connected directly.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Settings {
    pub proxy: ProxyUrl,
    pub credentials: Option<Credentials>,
    pub no_proxy: NoProxy,
}

impl Settings {
    /// Whether a request to `url` goes through the proxy: an `https://`
    /// destination whose host the bypass list does not name and that is not
    /// this machine's own ([`own_address`]).
    pub fn routes(&self, url: &reqwest::Url) -> bool {
        url.scheme() == "https"
            && !own_address(url)
            && url
                .host_str()
                .is_some_and(|host| !self.no_proxy.matches(host))
    }
}

/// Whether `url` names this machine's own addresses: `localhost`, a
/// loopback address, or a link-local one (the instance metadata service).
/// A forward proxy asked for one would connect to its own, so they are
/// always connected directly, under the policy (whose resolver judges a
/// name and whose URL check judges a literal, as for any direct request).
fn own_address(url: &reqwest::Url) -> bool {
    use std::net::IpAddr;
    let own_ip = |ip: IpAddr| match ip.to_canonical() {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unicast_link_local(),
    };
    match url.host() {
        Some(url::Host::Domain(name)) => {
            name.trim_end_matches('.').eq_ignore_ascii_case("localhost")
        }
        Some(url::Host::Ipv4(v4)) => own_ip(IpAddr::V4(v4)),
        Some(url::Host::Ipv6(v6)) => own_ip(IpAddr::V6(v6)),
        None => false,
    }
}

/// An ambient variable that disagrees with the Brutor settings, and what it
/// must be instead (for the start's refusal: a name, never a value).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conflict {
    pub name: &'static str,
    pub expected: &'static str,
}

/// Each ambient proxy variable `lookup` finds set that disagrees with
/// `proxy` (`BRUTOR_OUTBOUND_PROXY`, read) and `no_proxy`
/// (`BRUTOR_OUTBOUND_NO_PROXY`'s entries):
///
/// * `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` (either case) unless it names
///   the same proxy: scheme, host and port;
/// * `NO_PROXY` (either case) unless its entries are the same (a leading
///   `.` read as `*.`).
pub fn ambient_conflicts(
    lookup: impl Fn(&str) -> Option<String>,
    proxy: Option<&ProxyUrl>,
    no_proxy: &[String],
) -> Vec<Conflict> {
    let mut found = Vec::new();
    for name in AMBIENT_PROXY {
        let Some(value) = lookup(name).filter(|v| !v.trim().is_empty()) else {
            continue;
        };
        if proxy.is_none() || ProxyUrl::ambient(&value).as_ref() != proxy {
            found.push(Conflict {
                name,
                expected: "unset, or the same proxy (scheme, host and port) as \
                           BRUTOR_OUTBOUND_PROXY: the service reads only \
                           BRUTOR_OUTBOUND_PROXY and BRUTOR_OUTBOUND_NO_PROXY",
            });
        }
    }
    let ours = bypass_set(no_proxy.iter().map(String::as_str));
    for name in AMBIENT_NO_PROXY {
        let Some(value) = lookup(name).filter(|v| !v.trim().is_empty()) else {
            continue;
        };
        if bypass_set(value.split(',')) != ours {
            found.push(Conflict {
                name,
                expected: "unset, or the same entries as BRUTOR_OUTBOUND_NO_PROXY: the \
                           service reads only BRUTOR_OUTBOUND_PROXY and \
                           BRUTOR_OUTBOUND_NO_PROXY",
            });
        }
    }
    found
}

fn bypass_set<'a>(entries: impl Iterator<Item = &'a str>) -> BTreeSet<String> {
    entries
        .map(normal_entry)
        .filter(|e| !e.is_empty())
        .map(|e| match e.strip_prefix('.') {
            Some(rest) => format!("*.{rest}"),
            None => e,
        })
        .collect()
}

/// A boxed future.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The component's outbound policy, judging a destination before the proxy
/// is asked for it.
pub trait DestinationCheck: Send + Sync + 'static {
    /// `Ok`, or why `host` is refused (the policy's own words, for a log
    /// line). An IP literal is judged as it is; a name by every address it
    /// resolves to, each of which must be permitted.
    fn check<'a>(&'a self, host: &'a str, port: u16) -> BoxFuture<'a, Result<(), String>>;
}

/// A byte stream.
pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// TLS to an `https://` proxy, verified by the component's trust builder
/// against `server_name`.
pub trait ProxyTls: Send + Sync + 'static {
    fn connect(
        &self,
        tcp: TcpStream,
        server_name: String,
    ) -> BoxFuture<'static, std::io::Result<Box<dyn Io>>>;
}

/// What a client of one policy needs to know of the relay.
#[derive(Clone)]
pub struct Registered {
    /// `http://127.0.0.1:<port>`.
    url: String,
    /// The `Proxy-Authorization` value the relay takes for this client.
    header: String,
}

impl std::fmt::Debug for Registered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registered")
            .field("url", &self.url)
            .finish_non_exhaustive()
    }
}

struct Route {
    check: Arc<dyn DestinationCheck>,
    settings: Settings,
    tls: Option<Arc<dyn ProxyTls>>,
}

struct Relay {
    addr: SocketAddr,
    routes: RwLock<HashMap<String, Arc<Route>>>,
}

fn relay() -> Result<&'static Relay, String> {
    static RELAY: OnceLock<Result<Relay, String>> = OnceLock::new();
    RELAY
        .get_or_init(|| {
            let listener = std::net::TcpListener::bind("127.0.0.1:0")
                .and_then(|l| l.set_nonblocking(true).map(|()| l))
                .map_err(|e| format!("the egress relay cannot listen on loopback: {e}"))?;
            let addr = listener
                .local_addr()
                .map_err(|e| format!("the egress relay has no address: {e}"))?;
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_name("brutor-egress")
                .enable_all()
                .build()
                .map_err(|e| format!("the egress relay's runtime: {e}"))?;
            std::thread::Builder::new()
                .name("brutor-egress".into())
                .spawn(move || runtime.block_on(accept(listener)))
                .map_err(|e| format!("the egress relay's thread: {e}"))?;
            Ok(Relay {
                addr,
                routes: RwLock::new(HashMap::new()),
            })
        })
        .as_ref()
        .map_err(Clone::clone)
}

/// A fresh secret: 32 bytes from the TLS provider's secure random source.
fn secret() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    rustls::crypto::aws_lc_rs::default_provider()
        .secure_random
        .fill(&mut bytes)
        .map_err(|_| "no secure random source for the egress relay".to_string())?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// Starts the relay (once per process) and registers a client of `check`'s
/// policy with `settings`: the relay takes a tunnel with the returned secret
/// only, and judges it with `check`. `tls` is required for an `https://`
/// proxy. `Err`: the relay cannot run, or an `https://` proxy without `tls`.
pub fn register(
    check: Arc<dyn DestinationCheck>,
    settings: Settings,
    tls: Option<Arc<dyn ProxyTls>>,
) -> Result<Registered, String> {
    if settings.proxy.scheme == Scheme::Https && tls.is_none() {
        return Err("an https:// egress proxy needs the component's TLS".into());
    }
    let relay = relay()?;
    let header = basic(RELAY_USER, &secret()?);
    relay
        .routes
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(
            header.clone(),
            Arc::new(Route {
                check,
                settings,
                tls,
            }),
        );
    Ok(Registered {
        url: format!("http://{}", relay.addr),
        header,
    })
}

/// The proxy a policy client takes: its proxied requests (see
/// [`Settings::routes`]) to the relay, every other one direct. With no
/// `registered` (the relay could not run), the proxied requests go to a name
/// that never resolves, so they fail and none goes out directly.
pub fn proxy(registered: Option<&Registered>, settings: &Settings) -> reqwest::Proxy {
    let Some(registered) = registered else {
        let routing = settings.clone();
        return reqwest::Proxy::custom(move |url| routing.routes(url).then_some(UNAVAILABLE));
    };
    let routing = settings.clone();
    let target = registered.url.clone();
    let proxy = reqwest::Proxy::custom(move |url| routing.routes(url).then(|| target.clone()));
    match reqwest::header::HeaderValue::from_str(&registered.header) {
        Ok(mut value) => {
            value.set_sensitive(true);
            proxy.custom_http_auth(value)
        }
        Err(_) => reqwest::Proxy::custom(|_| Some(UNAVAILABLE)),
    }
}

/// The proxy of a client whose egress settings could not be read (a start
/// would have refused them): every `https://` request goes to a name that
/// never resolves, so none goes out directly.
pub fn unavailable() -> reqwest::Proxy {
    reqwest::Proxy::custom(|url| (url.scheme() == "https").then_some(UNAVAILABLE))
}

/// Where a request goes that must not go out: a name that never resolves
/// (`.invalid`), which says why in the client's error.
const UNAVAILABLE: &str = "http://egress-relay-unavailable.invalid";

async fn accept(listener: std::net::TcpListener) {
    let listener = match tokio::net::TcpListener::from_std(listener) {
        Ok(listener) => listener,
        Err(e) => {
            tracing::error!(error = %e, "the egress relay cannot accept connections");
            return;
        }
    };
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                tokio::spawn(tunnel(stream));
            }
            Err(e) => {
                tracing::warn!(error = %e, "the egress relay could not accept a connection");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

/// A request or answer head (to the blank line) and what came after it.
async fn read_head<S: AsyncRead + Unpin>(stream: &mut S) -> std::io::Result<(String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = buf.split_off(at + 4);
            return Ok((String::from_utf8_lossy(&buf).into_owned(), rest));
        }
        if buf.len() > MAX_HEAD {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
    }
}

/// The value of header `name` in `head`.
fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.split("\r\n").skip(1).find_map(|line| {
        let (n, value) = line.split_once(':')?;
        n.trim().eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

/// `host` and `port` of a `CONNECT` request line's authority.
fn connect_target(head: &str) -> Option<(String, u16)> {
    let line = head.split("\r\n").next()?;
    let mut parts = line.split_whitespace();
    if parts.next()? != "CONNECT" {
        return None;
    }
    let target = parts.next()?;
    let (host, port) = target.rsplit_once(':')?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() {
        return None;
    }
    Some((host.to_ascii_lowercase(), port.parse().ok()?))
}

async fn answer<S: AsyncWrite + Unpin>(stream: &mut S, status: &str) {
    let _ = stream
        .write_all(format!("HTTP/1.1 {status}\r\ncontent-length: 0\r\n\r\n").as_bytes())
        .await;
}

async fn tunnel(mut client: TcpStream) {
    let Ok(Ok((head, early))) = tokio::time::timeout(HEAD_TIMEOUT, read_head(&mut client)).await
    else {
        return;
    };
    let route = header(&head, "proxy-authorization").and_then(|presented| {
        relay().ok().and_then(|relay| {
            relay
                .routes
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(presented)
                .cloned()
        })
    });
    let Some(route) = route else {
        answer(&mut client, "407 Proxy Authentication Required").await;
        return;
    };
    let Some((host, port)) = connect_target(&head) else {
        answer(&mut client, "405 Method Not Allowed").await;
        return;
    };
    if let Err(reason) = route.check.check(&host, port).await {
        tracing::warn!(host = %host, reason = %reason, "outbound destination refused by policy before the egress proxy");
        answer(&mut client, "403 Forbidden").await;
        return;
    }
    let proxy = &route.settings.proxy;
    let mut upstream = match tokio::time::timeout(CONNECT_TIMEOUT, open(&route)).await {
        Ok(Ok(upstream)) => upstream,
        Ok(Err(e)) => {
            tracing::warn!(proxy = %proxy.authority(), error = %e, "the egress proxy cannot be reached");
            answer(&mut client, "502 Bad Gateway").await;
            return;
        }
        Err(_) => {
            tracing::warn!(proxy = %proxy.authority(), "the egress proxy did not answer in time");
            answer(&mut client, "504 Gateway Timeout").await;
            return;
        }
    };
    let target = authority(&host, port);
    let mut request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
    if let Some(credentials) = &route.settings.credentials {
        request.push_str(&format!(
            "Proxy-Authorization: {}\r\n",
            credentials.header()
        ));
    }
    request.push_str("\r\n");
    if upstream.write_all(request.as_bytes()).await.is_err() {
        answer(&mut client, "502 Bad Gateway").await;
        return;
    }
    let (status, late) = match tokio::time::timeout(CONNECT_TIMEOUT, read_head(&mut upstream)).await
    {
        Ok(Ok((head, late))) => (status_of(&head), late),
        _ => {
            tracing::warn!(proxy = %proxy.authority(), host = %host, "the egress proxy gave no answer to CONNECT");
            answer(&mut client, "502 Bad Gateway").await;
            return;
        }
    };
    if status != Some(200) {
        tracing::warn!(proxy = %proxy.authority(), host = %host, status = ?status, "the egress proxy refused the tunnel");
        let to_client = if status == Some(407) {
            "407 Proxy Authentication Required"
        } else {
            "502 Bad Gateway"
        };
        answer(&mut client, to_client).await;
        return;
    }
    if client
        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .await
        .is_err()
    {
        return;
    }
    if (!early.is_empty() && upstream.write_all(&early).await.is_err())
        || (!late.is_empty() && client.write_all(&late).await.is_err())
    {
        return;
    }
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
}

/// The status code of an answer head.
fn status_of(head: &str) -> Option<u16> {
    let line = head.split("\r\n").next()?;
    let mut parts = line.split_whitespace();
    parts.next().filter(|v| v.starts_with("HTTP/1."))?;
    parts.next()?.parse().ok()
}

/// A connection to the proxy: TCP, then TLS for an `https://` proxy.
async fn open(route: &Route) -> std::io::Result<Box<dyn Io>> {
    let proxy = &route.settings.proxy;
    let tcp = TcpStream::connect((proxy.host.as_str(), proxy.port)).await?;
    match (proxy.scheme, &route.tls) {
        (Scheme::Http, _) => Ok(Box::new(tcp)),
        (Scheme::Https, Some(tls)) => tls.connect(tcp, proxy.host.clone()).await,
        (Scheme::Https, None) => Err(std::io::Error::other("no TLS for an https:// proxy")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A mapped entry is what it maps, with its prefix counted in IPv6 bits:
    /// `::ffff:10.50.0.0/24` was read as `10.50.0.0/24`.
    #[test]
    fn a_bypass_entry_written_as_ipv6_is_the_ipv4_one_it_maps() {
        let list = |entry: &str| NoProxy::parse(&[entry]);
        for (entry, inside, outside) in [
            ("::ffff:10.50.0.5", "10.50.0.5", "10.50.0.6"),
            ("::ffff:10.50.0.5/128", "10.50.0.5", "10.50.0.6"),
            ("::ffff:10.50.0.0/112", "10.50.7.7", "10.51.0.1"),
        ] {
            let list = list(entry).unwrap();
            assert!(list.matches(inside), "{entry} {inside}");
            assert!(list.matches(&format!("[::ffff:{inside}]")), "{entry}");
            assert!(!list.matches(outside), "{entry} {outside}");
            assert!(!list.matches("192.168.1.1"), "{entry}");
        }
        for entry in ["::ffff:10.50.0.0/24", "::ffff:10.50.0.0/95"] {
            assert!(list(entry).is_err(), "{entry}");
        }
        // Another form names addresses of that form alone.
        let nat64 = list("64:ff9b::/96").unwrap();
        assert!(!nat64.matches("10.50.0.5") && nat64.matches("64:ff9b::10.50.0.5"));
    }

    #[test]
    fn a_proxy_url_is_a_scheme_a_host_and_a_port_and_nothing_else() {
        let plain = ProxyUrl::parse("http://Proxy.Corp.Example:3128").unwrap();
        assert_eq!(
            plain,
            ProxyUrl {
                scheme: Scheme::Http,
                host: "proxy.corp.example".into(),
                port: 3128
            }
        );
        assert_eq!(ProxyUrl::parse("https://proxy/").unwrap().port, 443);
        assert_eq!(ProxyUrl::parse("http://proxy").unwrap().port, 80);
        let v6 = ProxyUrl::parse("http://[fd00::1]:8080").unwrap();
        assert_eq!(
            (v6.host.as_str(), v6.authority()),
            ("fd00::1", "[fd00::1]:8080".into())
        );
        for refused in [
            "socks5://proxy:1080",
            "proxy:3128",
            "http://proxy:3128/path",
            "http://proxy:3128/?a=b",
            "http://proxy:3128/#f",
            "ftp://proxy",
            "",
        ] {
            assert!(ProxyUrl::parse(refused).is_err(), "{refused}");
        }
        let with_credentials = ProxyUrl::parse("http://user:pass@proxy:3128").unwrap_err();
        assert!(with_credentials.contains("BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE"));
        assert!(!with_credentials.contains("pass"));
    }

    #[test]
    fn credentials_are_the_first_line_split_at_the_first_colon_and_never_shown() {
        let c = Credentials::parse("user:pa:ss\r\nignored\n").unwrap();
        assert_eq!(
            (c.username.as_str(), c.password.as_str()),
            ("user", "pa:ss")
        );
        assert_eq!(Credentials::parse("user:\n").unwrap().password, "");
        assert_eq!(format!("{c:?}"), "Credentials(<redacted>)");
        assert_eq!(c.header(), "Basic dXNlcjpwYTpzcw==");
        for refused in ["", "no-colon", ":password", "\nuser:pass"] {
            assert!(Credentials::parse(refused).is_err(), "{refused:?}");
        }
    }

    #[test]
    fn the_bypass_list_matches_names_suffixes_addresses_and_ranges() {
        let list = NoProxy::parse(&[
            "models.internal",
            "*.corp.example",
            "10.0.0.0/8",
            "2001:db8::/32",
            "192.0.2.7",
            " ",
        ])
        .unwrap();
        for direct in [
            "models.internal",
            "MODELS.INTERNAL.",
            "corp.example",
            "a.b.corp.example",
            "10.200.1.1",
            "[2001:db8::5]",
            "::ffff:10.0.0.1",
            "192.0.2.7",
        ] {
            assert!(list.matches(direct), "{direct}");
        }
        for proxied in [
            "api.openai.com",
            "evilcorp.example",
            "corp.example.attacker.com",
            "11.0.0.1",
            "192.0.2.8",
            "sub.models.internal",
        ] {
            assert!(!list.matches(proxied), "{proxied}");
        }
        for refused in ["*", "host:443", "http://host", "10.0.0.0/33", "*.", "a b"] {
            assert!(NoProxy::parse(&[refused]).is_err(), "{refused}");
        }
    }

    #[test]
    fn only_https_destinations_off_the_bypass_list_are_routed() {
        let settings = Settings {
            proxy: ProxyUrl::parse("http://proxy:3128").unwrap(),
            credentials: None,
            no_proxy: NoProxy::parse(&["direct.example"]).unwrap(),
        };
        let routes = |u: &str| settings.routes(&reqwest::Url::parse(u).unwrap());
        assert!(routes("https://api.example/v1"));
        assert!(!routes("http://api.example/v1"));
        assert!(!routes("https://direct.example/"));
    }

    /// A forward proxy cannot reach this machine's loopback or its
    /// link-local (instance metadata) addresses: asked for them, it would
    /// connect to its own. They are connected directly, under the policy,
    /// whatever the bypass list says.
    #[test]
    fn this_machines_own_addresses_are_never_routed() {
        let settings = Settings {
            proxy: ProxyUrl::parse("http://proxy:3128").unwrap(),
            credentials: None,
            no_proxy: NoProxy::parse::<&str>(&[]).unwrap(),
        };
        let routes = |u: &str| settings.routes(&reqwest::Url::parse(u).unwrap());
        for own in [
            "https://localhost:8443/msi/token",
            "https://LOCALHOST./x",
            "https://127.0.0.1:41000/msi/token",
            "https://127.9.9.9/",
            "https://[::1]:8443/",
            "https://169.254.169.254/metadata/identity/oauth2/token",
            "https://[fe80::1]/",
            "https://[::ffff:127.0.0.1]/",
        ] {
            assert!(!routes(own), "{own}");
        }
        for remote in [
            "https://login.microsoftonline.com/",
            "https://localhost.example/",
            "https://10.0.0.1/",
            "https://[2001:db8::1]/",
        ] {
            assert!(routes(remote), "{remote}");
        }
    }

    #[test]
    fn an_ambient_variable_that_disagrees_is_a_conflict_named_without_its_value() {
        let proxy = ProxyUrl::parse("http://proxy.corp:3128").unwrap();
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |name: &str| {
                pairs
                    .iter()
                    .find(|(n, _)| *n == name)
                    .map(|(_, v)| v.to_string())
            }
        };
        let names = |c: Vec<Conflict>| c.into_iter().map(|c| c.name).collect::<Vec<_>>();
        // The same proxy, spelled otherwise, with credentials: no conflict.
        assert!(
            ambient_conflicts(
                env(&[
                    ("HTTPS_PROXY", "http://u:p@PROXY.corp:3128/"),
                    ("http_proxy", "proxy.corp:3128"),
                    ("NO_PROXY", ".svc, 10.0.0.0/8"),
                    ("ALL_PROXY", " ")
                ]),
                Some(&proxy),
                &["*.svc".into(), "10.0.0.0/8".into()],
            )
            .is_empty()
        );
        assert_eq!(
            names(ambient_conflicts(
                env(&[
                    ("HTTPS_PROXY", "http://other:3128"),
                    ("all_proxy", "socks5://proxy.corp:3128"),
                    ("HTTP_PROXY", "https://proxy.corp:3128"),
                    ("no_proxy", "localhost")
                ]),
                Some(&proxy),
                &[],
            )),
            vec!["HTTP_PROXY", "HTTPS_PROXY", "all_proxy", "no_proxy"]
        );
        // Any proxy variable without BRUTOR_OUTBOUND_PROXY.
        let conflicts =
            ambient_conflicts(env(&[("https_proxy", "http://proxy.corp:3128")]), None, &[]);
        assert_eq!(conflicts.len(), 1);
        assert!(!conflicts[0].expected.contains("proxy.corp"));
    }

    #[test]
    fn a_connect_line_names_its_host_and_port() {
        assert_eq!(
            connect_target("CONNECT api.example:443 HTTP/1.1\r\nHost: x\r\n\r\n"),
            Some(("api.example".into(), 443))
        );
        assert_eq!(
            connect_target("CONNECT [2001:db8::1]:8443 HTTP/1.1\r\n\r\n"),
            Some(("2001:db8::1".into(), 8443))
        );
        assert_eq!(connect_target("GET http://x/ HTTP/1.1\r\n\r\n"), None);
        assert_eq!(connect_target("CONNECT host HTTP/1.1\r\n\r\n"), None);
        assert_eq!(
            status_of("HTTP/1.1 200 Connection established\r\n\r\n"),
            Some(200)
        );
        assert_eq!(status_of("HTTP/1.0 407 Auth\r\n\r\n"), Some(407));
        assert_eq!(status_of("garbage"), None);
    }
}
