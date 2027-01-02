// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Whose forwarded headers the gateway believes (`BRUTOR_TRUSTED_PROXIES`).
//!
//! The same variable and the same rules as the Control Plane
//! (`app/middleware/trusted_proxies.py`):
//!
//! * the value is comma-separated IP addresses and CIDR ranges; whitespace
//!   and empty entries are ignored; anything else refuses the start (the
//!   name is reported, never the value); a range with host bits set is its
//!   network. Unset or empty: no forwarded header is believed;
//! * a request's client IP is the TCP peer's address unless the peer is a
//!   trusted proxy; then every `X-Forwarded-For` header, in order, is
//!   joined, split on `,`, trimmed, empty entries dropped, a port
//!   (`1.2.3.4:80`, `[2001:db8::1]:80`) removed, and the entries are walked
//!   from the right: a trusted proxy is skipped, the first address that is
//!   not one is the client, an entry that is not an address stops the walk
//!   (the client is the peer), and when every entry is a trusted proxy the
//!   left-most is the client;
//! * an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) is the IPv4 address,
//!   both in the list and in the request; the client IP is written in
//!   canonical form;
//! * `Forwarded` (RFC 7239), `X-Real-IP`, `True-Client-IP` and
//!   `CF-Connecting-IP` are never read.
//!
//! **A proxy missing from the list.** Behind a proxy that is not listed,
//! every caller has the proxy's address, in the evidence and in the network
//! checks of bound keys. So a request that carries a forwarded header
//! ([`FORWARDED_HEADERS`]: the ones above, and `X-Forwarded-Client-Cert`)
//! from a peer that is not a trusted proxy is detected
//! ([`TrustedProxies::untrusted_forwarding`]) wherever the caller's address
//! is taken (`routes::request::Caller`): it is counted in
//! `brutor_forwarded_headers_untrusted_peer_total` by header, logged at WARN,
//! and raised as an `identity` item of the request's tenant in the Assurance
//! Inbox ([`report_untrusted`], at most once per tenant every
//! [`INBOX_INTERVAL`] per process). With `BRUTOR_TRUSTED_PROXIES_STRICT_ENABLED` the
//! request is refused instead ([`TrustedProxies::is_strict`]).
//!
//! The Control Plane also takes `X-Forwarded-Proto` / `X-Forwarded-Host`
//! from a trusted proxy to build absolute URLs. The gateway builds none from
//! a request: every URL it advertises comes from `BRUTOR_GATEWAY_PUBLIC_URL`,
//! so it reads neither header.
//!
//! This is the only module that names a forwarded header, and
//! `routes::request::Caller` the only reader of the peer address
//! (`tests/trusted_proxies_guard.rs`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use axum::http::HeaderMap;

/// What the variable accepts (its registry entry says the same).
pub const ACCEPTED: &str = "comma-separated IP addresses and CIDR ranges (no host names, no *)";

use std::time::{Duration, Instant};

const X_FORWARDED_FOR: &str = "x-forwarded-for";

/// The headers a proxy sets to say who the caller is (an address, or a
/// client certificate), as HTTP names them (lower case). From a peer that is
/// not a trusted proxy, any of them means a proxy that is not listed, or a
/// caller writing its own.
pub const FORWARDED_HEADERS: &[&str] = &[
    X_FORWARDED_FOR,
    "forwarded",
    "x-real-ip",
    "true-client-ip",
    "cf-connecting-ip",
    "x-forwarded-client-cert",
];

/// Takes `X-Forwarded-Host` off a request. No peer's word for the host is
/// ever taken, a trusted proxy's included; where the host decides whose
/// request it is, the header is gone before anything can read it.
pub fn drop_forwarded_host(headers: &mut HeaderMap) {
    headers.remove("x-forwarded-host");
}

/// The least time between two Assurance Inbox raises for one tenant, per
/// process (the item counts its occurrences; the metric counts each one).
pub const INBOX_INTERVAL: Duration = Duration::from_secs(300);

/// The least time between two WARN lines, per process.
const LOG_INTERVAL: Duration = Duration::from_secs(60);

/// The `brutor_code` of a request refused in strict mode.
pub const UNTRUSTED_FORWARDING_CODE: &str = "forwarded_header_from_untrusted_peer";

/// A forwarded header that came from a peer that is not a trusted proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UntrustedForwarding {
    /// The first of [`FORWARDED_HEADERS`] the request carried.
    pub header: &'static str,
    /// The peer, in canonical form.
    pub peer: IpAddr,
}

/// One network: an address and a prefix length. The trusted-proxy list and
/// an API key's allowed networks (`api_keys.allowed_cidrs`) are read with
/// this one type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

impl Cidr {
    /// `10.0.0.0/8`, `fd00::/8`, `10.0.0.5` (a host route),
    /// `::ffff:10.0.0.0/104` (the IPv4 range it maps). Host bits set are
    /// cleared. `None` for anything else.
    pub fn parse(entry: &str) -> Option<Self> {
        let (addr, prefix) = match entry.split_once('/') {
            Some((addr, prefix)) => (addr, Some(prefix)),
            None => (entry, None),
        };
        let addr: IpAddr = addr.parse().ok()?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            None => max,
            Some(p) if !p.is_empty() && p.len() <= 3 && p.bytes().all(|b| b.is_ascii_digit()) => {
                p.parse().ok()?
            }
            Some(_) => return None,
        };
        if prefix > max {
            return None;
        }
        // An IPv4-mapped range is the IPv4 range it maps.
        if let IpAddr::V6(v6) = addr
            && prefix >= 96
            && let Some(v4) = v6.to_ipv4_mapped()
        {
            return Some(Self::masked(IpAddr::V4(v4), prefix - 96));
        }
        Some(Self::masked(addr, prefix))
    }

    /// The network of `addr/prefix` (host bits cleared).
    fn masked(addr: IpAddr, prefix: u8) -> Self {
        let addr = match addr {
            IpAddr::V4(a) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
                IpAddr::V4(Ipv4Addr::from(u32::from(a) & mask))
            }
            IpAddr::V6(a) => {
                let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
                IpAddr::V6(Ipv6Addr::from(u128::from(a) & mask))
            }
        };
        Self { addr, prefix }
    }

    /// Whether `ip` is in this network. An IPv4-mapped IPv6 address is
    /// compared as the IPv4 address.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = canonical(ip);
        self.addr == Self::masked(ip, self.prefix).addr && self.addr.is_ipv4() == ip.is_ipv4()
    }

    /// The prefix length.
    pub fn prefix_len(&self) -> u8 {
        self.prefix
    }

    /// Whether this is an IPv4 network.
    pub fn is_ipv4(&self) -> bool {
        self.addr.is_ipv4()
    }
}

/// An IPv4-mapped IPv6 address as the IPv4 address; any other as itself.
pub fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// An `X-Forwarded-For` entry's address, without a port: `1.2.3.4`,
/// `1.2.3.4:80`, `2001:db8::1`, `[2001:db8::1]`, `[2001:db8::1]:80`.
fn entry_address(entry: &str) -> Option<IpAddr> {
    let entry = entry.trim();
    let text = if let Some(rest) = entry.strip_prefix('[') {
        &rest[..rest.find(']')?]
    } else if entry.matches(':').count() == 1 {
        entry.split(':').next().unwrap_or(entry)
    } else {
        entry
    };
    text.parse().ok().map(canonical)
}

/// A value of `BRUTOR_TRUSTED_PROXIES` with an entry that is neither an
/// address nor a CIDR range. Holds nothing of the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidTrustedProxies;

impl std::fmt::Display for InvalidTrustedProxies {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "BRUTOR_TRUSTED_PROXIES is not valid: it must be {ACCEPTED}"
        )
    }
}

impl std::error::Error for InvalidTrustedProxies {}

/// The proxies whose `X-Forwarded-For` is believed. [`Default`] is the empty
/// list: no forwarded header is believed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustedProxies {
    networks: Vec<Cidr>,
    /// `BRUTOR_TRUSTED_PROXIES_STRICT_ENABLED`: refuse a request whose forwarded
    /// header came from a peer that is not a trusted proxy.
    strict: bool,
}

impl TrustedProxies {
    /// The list a value of `BRUTOR_TRUSTED_PROXIES` names, or `Err` when an
    /// entry is not an address or a CIDR range (the error holds no value).
    pub fn parse(raw: &str) -> Result<Self, InvalidTrustedProxies> {
        let mut networks = Vec::new();
        for entry in raw.split(',').map(str::trim).filter(|e| !e.is_empty()) {
            networks.push(Cidr::parse(entry).ok_or(InvalidTrustedProxies)?);
        }
        Ok(Self {
            networks,
            strict: false,
        })
    }

    /// This list, refusing (`true`) or serving a request whose forwarded
    /// header came from a peer that is not on it.
    pub fn with_strict(mut self, strict: bool) -> Self {
        self.strict = strict;
        self
    }

    /// Whether a request whose forwarded header came from a peer that is not
    /// a trusted proxy is refused.
    pub fn is_strict(&self) -> bool {
        self.strict
    }

    /// Whether no proxy is trusted.
    pub fn is_empty(&self) -> bool {
        self.networks.is_empty()
    }

    /// The forwarded header a request from `peer` carries when `peer` is not
    /// a trusted proxy: `None` from a trusted proxy, and for a request with
    /// none of [`FORWARDED_HEADERS`].
    pub fn untrusted_forwarding(
        &self,
        headers: &HeaderMap,
        peer: IpAddr,
    ) -> Option<UntrustedForwarding> {
        let peer = canonical(peer);
        if self.trusts(peer) {
            return None;
        }
        FORWARDED_HEADERS
            .iter()
            .find(|name| headers.contains_key(**name))
            .map(|header| UntrustedForwarding { header, peer })
    }

    /// Whether `ip` is a trusted proxy.
    pub fn trusts(&self, ip: IpAddr) -> bool {
        let ip = canonical(ip);
        self.networks.iter().any(|n| n.contains(ip))
    }

    /// The client IP of a request from `peer` with `headers`, in canonical
    /// form. The rules are the module's.
    pub fn client_ip(&self, headers: &HeaderMap, peer: IpAddr) -> IpAddr {
        let peer = canonical(peer);
        if !self.trusts(peer) {
            return peer;
        }
        let entries: Vec<&str> = headers
            .get_all(X_FORWARDED_FOR)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .map(str::trim)
            .filter(|e| !e.is_empty())
            .collect();
        let mut walked = None;
        for entry in entries.iter().rev() {
            let Some(address) = entry_address(entry) else {
                // Not an address: nothing left of it is believed.
                return peer;
            };
            walked = Some(address);
            if !self.trusts(address) {
                break;
            }
        }
        walked.unwrap_or(peer)
    }
}

/// Count, log and raise `found` (the module's rule): the metric every time,
/// the WARN line at most once a minute, the Inbox item of `tenant_id` at
/// most once per [`INBOX_INTERVAL`] per tenant. Never blocks on I/O: the
/// Inbox write is spawned, and an emitter never fails its caller.
pub fn report_untrusted(db: &sqlx::PgPool, tenant_id: Option<&str>, found: &UntrustedForwarding) {
    metrics::counter!("brutor_forwarded_headers_untrusted_peer_total", "header" => found.header)
        .increment(1);
    if Reporter::process().due_log(Instant::now()) {
        tracing::warn!(
            peer = %found.peer,
            header = found.header,
            "a request carried a forwarded header from a peer that is not in \
             BRUTOR_TRUSTED_PROXIES: the header is not believed and the caller is recorded as \
             the peer. If a proxy sits in front of the gateway, list it in BRUTOR_TRUSTED_PROXIES. \
             Reported at most once a minute."
        );
    }
    let Some(tenant_id) = tenant_id else {
        return;
    };
    if !Reporter::process().due_inbox(tenant_id, Instant::now()) {
        return;
    }
    let db = db.clone();
    let tenant_id = tenant_id.to_owned();
    let found = *found;
    tokio::spawn(async move {
        crate::services::assurance_inbox::raise_item(
            &db,
            &tenant_id,
            None,
            INBOX_CATEGORY,
            crate::services::assurance_inbox::SEV_WARNING,
            INBOX_FINGERPRINT,
            INBOX_TITLE,
            serde_json::json!({
                "peer": found.peer.to_string(),
                "header": found.header,
                "setting": "BRUTOR_TRUSTED_PROXIES",
            }),
        )
        .await;
    });
}

/// The Inbox category of the finding.
pub const INBOX_CATEGORY: &str = "identity";
/// Its fingerprint: one open item per tenant, however many peers.
pub const INBOX_FINGERPRINT: &str = "forwarded_header_from_untrusted_peer";
const INBOX_TITLE: &str = "Forwarded headers arrive from a peer that is not a trusted proxy: \
                           callers may be recorded with the address of a reverse proxy";

/// When this process last wrote the WARN line and each tenant's Inbox item.
#[derive(Default)]
struct Reporter {
    last_log: std::sync::Mutex<Option<Instant>>,
    last_inbox: dashmap::DashMap<String, Instant>,
}

/// The most tenants whose last raise is remembered; past it the table is
/// cleared (a tenant may then be raised once more early, never less often).
const MAX_REMEMBERED_TENANTS: usize = 10_000;

impl Reporter {
    fn process() -> &'static Reporter {
        static REPORTER: std::sync::OnceLock<Reporter> = std::sync::OnceLock::new();
        REPORTER.get_or_init(Reporter::default)
    }

    fn due_log(&self, now: Instant) -> bool {
        let mut last = self.last_log.lock().unwrap_or_else(|p| p.into_inner());
        if last.is_some_and(|at| now.duration_since(at) < LOG_INTERVAL) {
            return false;
        }
        *last = Some(now);
        true
    }

    fn due_inbox(&self, tenant_id: &str, now: Instant) -> bool {
        if self.last_inbox.len() >= MAX_REMEMBERED_TENANTS {
            self.last_inbox.clear();
        }
        let mut due = false;
        self.last_inbox
            .entry(tenant_id.to_owned())
            .and_modify(|at| {
                if now.duration_since(*at) >= INBOX_INTERVAL {
                    *at = now;
                    due = true;
                }
            })
            .or_insert_with(|| {
                due = true;
                now
            });
        due
    }
}

// ---------------------------------------------------------------------------
// Forwarded client certificates (Envoy `X-Forwarded-Client-Cert`)
// ---------------------------------------------------------------------------

use crate::config::tls::ForwardedClientCert;

/// The header an Envoy proxy forwards its client's certificate in.
pub const XFCC_HEADER: &str = "x-forwarded-client-cert";

/// The prefix of the AWS Application Load Balancer's mutual-TLS headers.
/// No forwarded mode reads them (an ALB cannot authenticate its hop to the
/// gateway); their presence is only noticed, to say why they are ignored.
const ALB_HEADER_PREFIX: &str = "x-amzn-mtls-clientcert";

/// The largest forwarded header value, in bytes (inclusive).
pub const MAX_FORWARDED_VALUE_BYTES: usize = 32 * 1024;

/// Why a forwarded header was not read (logged once per process per
/// reason, never the value). The request goes on as one without a
/// certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ForwardedIgnored {
    /// `BRUTOR_FORWARDED_CLIENT_CERT` is `off`.
    ModeOff,
    /// The request arrived on the mTLS listener: its TLS peer is the client.
    MtlsListener,
    /// The request did not come over an authenticated proxy hop: the plain
    /// listener, or a pinned proxy whose TCP address is not in
    /// `BRUTOR_TRUSTED_PROXIES`.
    PeerNotTrusted,
    /// Only a header family the mode does not name.
    HeaderFamilyNotEnabled,
}

impl ForwardedIgnored {
    pub const fn code(self) -> &'static str {
        match self {
            Self::ModeOff => "forwarded_mode_off",
            Self::MtlsListener => "mtls_listener",
            Self::PeerNotTrusted => "peer_not_trusted",
            Self::HeaderFamilyNotEnabled => "header_family_not_enabled",
        }
    }
}

/// Why a forwarded header that is read is refused (401
/// `invalid_client_certificate`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardedRefusal {
    /// It cannot be read as one certificate chain.
    Malformed,
    /// It names more than one client, or a key twice.
    Ambiguous,
    /// Its parts contradict each other.
    Inconsistent,
}

impl ForwardedRefusal {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Malformed => "forwarded_certificate_malformed",
            Self::Ambiguous => "forwarded_certificate_ambiguous",
            Self::Inconsistent => "forwarded_certificate_inconsistent",
        }
    }
}

/// What the forwarded headers of a request say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Forwarded {
    /// No forwarded certificate header.
    Absent,
    /// Present and not read.
    Ignored(ForwardedIgnored),
    /// Read: the chain, DER, leaf first (nothing in it is trusted yet).
    Chain(Vec<Vec<u8>>),
    /// Read and refused.
    Refused(ForwardedRefusal),
    /// Present on an authenticated hop that the self-test has not proven:
    /// 503 `FORWARDED_CERTIFICATE_UNAVAILABLE` (never served as if it
    /// carried no certificate).
    Unproven,
}

/// The hop a request arrived over, as far as the forwarded rule asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hop {
    pub listener: crate::mtls::Listener,
    /// On the proxy listener: the TCP address of the pinned TLS peer.
    pub proxy_tcp_peer: Option<IpAddr>,
}

/// Whether a request carries a forwarded client-certificate header of any
/// family (Envoy's or an ALB's).
pub fn carries_forwarded_certificate(headers: &HeaderMap) -> bool {
    headers.contains_key(XFCC_HEADER) || carries_alb_header(headers)
}

fn carries_alb_header(headers: &HeaderMap) -> bool {
    headers
        .keys()
        .any(|name| name.as_str().starts_with(ALB_HEADER_PREFIX))
}

/// The rule, in its order: judged only when a forwarded certificate header
/// is present; the mode, the listener, the hop (a pinned proxy, from an
/// address in the list), the header family, the self-test; then the header
/// itself. `uri_sans` reads a DER leaf's URI SANs (`None`: the leaf does
/// not parse).
pub fn forwarded_certificate(
    headers: &HeaderMap,
    hop: Hop,
    trusted: &TrustedProxies,
    mode: ForwardedClientCert,
    self_test_passed: bool,
    uri_sans: &dyn Fn(&[u8]) -> Option<Vec<String>>,
) -> Forwarded {
    use crate::mtls::Listener;
    if !carries_forwarded_certificate(headers) {
        return Forwarded::Absent;
    }
    let ignored = match (mode, hop.listener) {
        (ForwardedClientCert::Off, _) => Some(ForwardedIgnored::ModeOff),
        (_, Listener::Mtls) => Some(ForwardedIgnored::MtlsListener),
        (_, Listener::Plain) => Some(ForwardedIgnored::PeerNotTrusted),
        (ForwardedClientCert::Envoy, Listener::Proxy) => {
            if !hop.proxy_tcp_peer.is_some_and(|peer| trusted.trusts(peer)) {
                Some(ForwardedIgnored::PeerNotTrusted)
            } else if !headers.contains_key(XFCC_HEADER) {
                Some(ForwardedIgnored::HeaderFamilyNotEnabled)
            } else {
                None
            }
        }
    };
    if let Some(why) = ignored {
        report_ignored(why);
        return Forwarded::Ignored(why);
    }
    if !self_test_passed {
        return Forwarded::Unproven;
    }
    let fields: Vec<&[u8]> = headers
        .get_all(XFCC_HEADER)
        .iter()
        .map(|v| v.as_bytes())
        .collect();
    match parse_xfcc(&fields, uri_sans) {
        Ok(chain) => Forwarded::Chain(chain),
        Err(refusal) => Forwarded::Refused(refusal),
    }
}

/// Log once per process per reason that a forwarded header was ignored, and
/// count it.
fn report_ignored(why: ForwardedIgnored) {
    metrics::counter!("brutor_forwarded_certificates_ignored_total", "reason" => why.code())
        .increment(1);
    static LOGGED: std::sync::OnceLock<dashmap::DashSet<ForwardedIgnored>> =
        std::sync::OnceLock::new();
    if LOGGED.get_or_init(dashmap::DashSet::new).insert(why) {
        tracing::warn!(
            reason = why.code(),
            "a forwarded client certificate header was ignored: forwarded certificates are read \
             only on the gateway's proxy listener, from a pinned proxy whose address is in \
             BRUTOR_TRUSTED_PROXIES, in the header family BRUTOR_FORWARDED_CLIENT_CERT names. \
             Logged once per reason."
        );
    }
}

/// Split `text` on `sep` outside double quotes (a backslash inside quotes
/// escapes the next character). `None`: a quote is not closed.
fn split_outside_quotes(text: &str, sep: u8) -> Option<Vec<&str>> {
    let bytes = text.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0;
    let mut quoted = false;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if quoted => i += 1,
            b'"' => quoted = !quoted,
            b if b == sep && !quoted => {
                parts.push(&text[start..i]);
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    if quoted {
        return None;
    }
    parts.push(&text[start..]);
    Some(parts)
}

/// A value fully quoted (unescaped) or holding no `"`.
fn unquote(value: &str) -> Option<String> {
    if let Some(inner) = value.strip_prefix('"') {
        let inner = inner.strip_suffix('"')?;
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            match c {
                '\\' => out.push(chars.next()?),
                '"' => return None,
                c => out.push(c),
            }
        }
        return Some(out);
    }
    (!value.contains('"')).then(|| value.to_string())
}

fn is_key(key: &str) -> bool {
    let mut bytes = key.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Strict percent-decoding: hex in either case, `+` a literal plus, the
/// result ASCII. `None` for an invalid or truncated escape.
pub fn percent_decode_strict(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = bytes.get(i + 1..i + 3)?;
            if !hex.iter().all(u8::is_ascii_hexdigit) {
                return None;
            }
            let text = std::str::from_utf8(hex).ok()?;
            out.push(u8::from_str_radix(text, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    if !out.is_ascii() {
        return None;
    }
    String::from_utf8(out).ok()
}

/// The URI SANs of a DER certificate, in order (the XFCC `URI=` element is
/// held to them): `None` when it does not parse as a certificate or its
/// subjectAltName does not decode (the forwarded value is then
/// inconsistent; the chain's own verification would refuse it anyway).
pub fn leaf_uri_sans(der: &[u8]) -> Option<Vec<String>> {
    use x509_cert::der::Decode;
    use x509_cert::ext::pkix::SubjectAltName;
    use x509_cert::ext::pkix::name::GeneralName;
    let certificate = x509_cert::Certificate::from_der(der).ok()?;
    let san = certificate.tbs_certificate.get::<SubjectAltName>().ok()?;
    Some(
        san.iter()
            .flat_map(|(_, names)| names.0.iter())
            .filter_map(|name| match name {
                GeneralName::UniformResourceIdentifier(uri) => Some(uri.as_str().to_owned()),
                _ => None,
            })
            .collect(),
    )
}

/// The DER certificates of a PEM text holding only `CERTIFICATE` blocks and
/// whitespace between them (strict). `None`: anything else, or no block.
pub fn pem_certificates(text: &str) -> Option<Vec<Vec<u8>>> {
    use base64::Engine as _;
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut out = Vec::new();
    let mut rest = text;
    loop {
        let trimmed = rest.trim_start();
        if trimmed.is_empty() {
            break;
        }
        let body = trimmed.strip_prefix(BEGIN)?;
        let (inner, after) = body.split_once(END)?;
        let compact: String = inner.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        if compact.is_empty() || compact.contains('-') {
            return None;
        }
        out.push(
            base64::engine::general_purpose::STANDARD
                .decode(compact.as_bytes())
                .ok()?,
        );
        rest = after;
    }
    (!out.is_empty()).then_some(out)
}

/// Envoy's `X-Forwarded-Client-Cert`, as `SANITIZE_SET` with `cert`,
/// `chain` and `uri` writes it, read strictly: one header field of at most
/// [`MAX_FORWARDED_VALUE_BYTES`], one element, keys at most once
/// (case-insensitive), pairs judged left to right; `Chain` (percent-decoded
/// PEM, leaf first) or else `Cert` (one certificate); both present → the
/// same leaf; `Hash` → lowercase hex SHA-256 of the leaf; `URI` → the
/// leaf's only URI SAN. `By`, `Subject`, `DNS` and unknown keys are
/// ignored. Never panics; linear in the input.
pub fn parse_xfcc(
    fields: &[&[u8]],
    uri_sans: &dyn Fn(&[u8]) -> Option<Vec<String>>,
) -> Result<Vec<Vec<u8>>, ForwardedRefusal> {
    use ForwardedRefusal::*;
    let field = match fields {
        [one] => *one,
        _ => return Err(Ambiguous),
    };
    if field.len() > MAX_FORWARDED_VALUE_BYTES {
        return Err(Malformed);
    }
    let value = std::str::from_utf8(field).map_err(|_| Malformed)?;
    let elements = split_outside_quotes(value, b',').ok_or(Malformed)?;
    let [element] = elements.as_slice() else {
        return Err(Ambiguous);
    };
    let pairs = split_outside_quotes(element, b';').ok_or(Malformed)?;
    let mut seen: Vec<String> = Vec::new();
    let (mut cert, mut chain, mut hash, mut uri) = (None, None, None, None);
    for pair in pairs {
        let (key, raw) = pair.split_once('=').ok_or(Malformed)?;
        if !is_key(key) {
            return Err(Malformed);
        }
        let value = unquote(raw).ok_or(Malformed)?;
        let lower = key.to_ascii_lowercase();
        if seen.contains(&lower) {
            return Err(Ambiguous);
        }
        seen.push(lower.clone());
        match lower.as_str() {
            "cert" => cert = Some(value),
            "chain" => chain = Some(value),
            "hash" => hash = Some(value),
            "uri" => uri = Some(value),
            _ => {}
        }
    }
    let decode = |v: &str| percent_decode_strict(v).and_then(|pem| pem_certificates(&pem));
    let cert = match cert {
        Some(v) => {
            let certs = decode(&v).ok_or(Malformed)?;
            let [one] = <[Vec<u8>; 1]>::try_from(certs).map_err(|_| Malformed)?;
            Some(one)
        }
        None => None,
    };
    let chain_ders = match chain {
        Some(v) => Some(decode(&v).ok_or(Malformed)?),
        None => None,
    };
    let chain_ders = match (chain_ders, cert) {
        (Some(chain), Some(cert)) => {
            if chain.first() != Some(&cert) {
                return Err(Inconsistent);
            }
            chain
        }
        (Some(chain), None) => chain,
        (None, Some(cert)) => vec![cert],
        (None, None) => return Err(Malformed),
    };
    let leaf = &chain_ders[0];
    if let Some(hash) = hash {
        use sha2::Digest as _;
        if hash != hex::encode(sha2::Sha256::digest(leaf)) {
            return Err(Inconsistent);
        }
    }
    // `URI` names the leaf's one URI SAN. A leaf whose URI SANs cannot be
    // read does not show it to be its own: inconsistent too.
    if let Some(uri) = uri {
        match uri_sans(leaf).as_deref() {
            Some([only]) if *only == uri => {}
            _ => return Err(Inconsistent),
        }
    }
    Ok(chain_ders)
}

/// The canary of the forwarded-certificate self-test for the challenge `c`
/// (base64url of 32 random bytes): one XFCC field that names no `Cert`,
/// `Chain` or `URI`, so even delivered intact it can never parse as a
/// certificate. The only place it is built.
pub fn canary_value(challenge_bytes: &[u8]) -> String {
    use sha2::Digest as _;
    format!(
        "By=spiffe://canary.invalid/brutor-forwarded-certificate-self-test;Hash={}",
        hex::encode(sha2::Sha256::digest(challenge_bytes))
    )
}

/// What the canary route found in a request's forwarded header for the
/// challenge whose bytes are `challenge_bytes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanaryVerdict {
    /// The canary's `Hash` survives in a forwarded field (any field, any
    /// element, any case): the proxy passed a client's forged header through,
    /// untouched (`FORWARD_ONLY`) or with its own element appended
    /// (`APPEND_FORWARD`).
    Intact,
    /// An XFCC field present and different: the proxy replaced it.
    Replaced,
    /// None: the proxy removed it.
    Absent,
}

impl CanaryVerdict {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Intact => "intact",
            Self::Replaced => "replaced",
            Self::Absent => "absent",
        }
    }
}

/// The canary route's reading of a request's XFCC fields.
pub fn canary_verdict(headers: &HeaderMap, challenge_bytes: &[u8]) -> CanaryVerdict {
    use sha2::Digest as _;
    let hash = hex::encode(sha2::Sha256::digest(challenge_bytes));
    let mut fields = headers.get_all(XFCC_HEADER).iter().peekable();
    if fields.peek().is_none() {
        return CanaryVerdict::Absent;
    }
    // The hash is 64 hex digits of a fresh random challenge: anywhere in a
    // field, it is the client's header that came through.
    let survives = fields.any(|field| {
        field
            .as_bytes()
            .to_ascii_lowercase()
            .windows(hash.len())
            .any(|w| w == hash.as_bytes())
    });
    if survives {
        CanaryVerdict::Intact
    } else {
        CanaryVerdict::Replaced
    }
}

/// The most forwarded `Hash` values the canary route reports.
pub const MAX_REPORTED_HASHES: usize = 8;

/// The `Hash` of every element of every forwarded field, lower case, in
/// order (at most [`MAX_REPORTED_HASHES`]): what the self-test compares with
/// its own certificate's. A field it cannot split reports nothing of itself.
pub fn xfcc_hashes(headers: &HeaderMap) -> Vec<String> {
    let mut hashes = Vec::new();
    for field in headers.get_all(XFCC_HEADER) {
        let Ok(value) = field.to_str() else { continue };
        if value.len() > MAX_FORWARDED_VALUE_BYTES {
            continue;
        }
        let Some(elements) = split_outside_quotes(value, b',') else {
            continue;
        };
        for element in elements {
            let Some(pairs) = split_outside_quotes(element, b';') else {
                continue;
            };
            for pair in pairs {
                if let Some((key, raw)) = pair.split_once('=')
                    && key.trim().eq_ignore_ascii_case("hash")
                    && let Some(hash) = unquote(raw.trim())
                {
                    if hashes.len() == MAX_REPORTED_HASHES {
                        return hashes;
                    }
                    hashes.push(hash.to_ascii_lowercase());
                }
            }
        }
    }
    hashes
}

/// The header the self-test's request carries: the canary for its challenge.
pub fn canary_header(challenge_bytes: &[u8]) -> (&'static str, String) {
    (XFCC_HEADER, canary_value(challenge_bytes))
}

/// Whether the hop of a request is authenticated for forwarded headers: the
/// proxy listener (its TLS peer pinned at the handshake) and a TCP peer in
/// the list.
pub fn hop_authenticated(hop: Hop, trusted: &TrustedProxies) -> bool {
    hop.listener == crate::mtls::Listener::Proxy
        && hop.proxy_tcp_peer.is_some_and(|peer| trusted.trusts(peer))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn xfcc(values: &[&str]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for v in values {
            h.append(XFCC_HEADER, HeaderValue::from_str(v).expect("value"));
        }
        h
    }

    /// `URI` beside a leaf: consistent only when the leaf's URI SANs are
    /// read and are exactly that one URI. A leaf whose SANs cannot be read
    /// (the reader answers `None`) is inconsistent, never let past.
    #[test]
    fn a_uri_is_consistent_only_with_a_leaf_read_to_name_it() {
        use base64::Engine as _;
        let der = b"leaf bytes".to_vec();
        let body = base64::engine::general_purpose::STANDARD.encode(&der);
        let pem = format!("-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n");
        let cert: String = pem
            .bytes()
            .map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                    (b as char).to_string()
                }
                _ => format!("%{b:02X}"),
            })
            .collect();
        let field = format!("Cert=\"{cert}\";URI=spiffe://td/a");
        let fields: [&[u8]; 1] = [field.as_bytes()];
        fn reads(names: Option<Vec<&'static str>>) -> impl Fn(&[u8]) -> Option<Vec<String>> {
            move |_: &[u8]| {
                names
                    .clone()
                    .map(|n| n.into_iter().map(String::from).collect())
            }
        }
        assert_eq!(
            parse_xfcc(&fields, &reads(Some(vec!["spiffe://td/a"]))),
            Ok(vec![der.clone()])
        );
        for (what, names) in [
            ("unreadable", None),
            ("none", Some(vec![])),
            ("another", Some(vec!["spiffe://td/b"])),
            ("two", Some(vec!["spiffe://td/a", "spiffe://td/b"])),
        ] {
            assert_eq!(
                parse_xfcc(&fields, &reads(names)),
                Err(ForwardedRefusal::Inconsistent),
                "{what}"
            );
        }
    }

    /// The forged canary survives the proxy whenever any element of any
    /// forwarded field still carries its `Hash`: passed through untouched
    /// (FORWARD_ONLY), with the proxy's own element appended
    /// (APPEND_FORWARD), in another case, or as a second field. Only a
    /// header that no longer names it is `replaced`.
    #[test]
    fn the_canary_is_intact_wherever_its_hash_survives() {
        let c = [9u8; 32];
        let canary = canary_value(&c);
        let hash = canary.rsplit_once("Hash=").expect("hash").1.to_string();
        let ours = "By=spiffe://gw;Hash=00aa;Cert=\"x\"";
        for (name, headers) in [
            ("forwarded untouched", xfcc(&[&canary])),
            ("appended to", xfcc(&[&format!("{canary},{ours}")])),
            (
                "upper case",
                xfcc(&[&canary.replace(&hash, &hash.to_uppercase())]),
            ),
            ("a second field", xfcc(&[ours, &canary])),
        ] {
            assert_eq!(
                canary_verdict(&headers, &c),
                CanaryVerdict::Intact,
                "{name}"
            );
        }
        assert_eq!(canary_verdict(&xfcc(&[ours]), &c), CanaryVerdict::Replaced);
        assert_eq!(canary_verdict(&HeaderMap::new(), &c), CanaryVerdict::Absent);
    }

    /// The `Hash` of every forwarded element, lower case, in order: what the
    /// self-test compares with its own certificate's.
    #[test]
    fn the_forwarded_hashes_are_read_from_every_element() {
        assert_eq!(
            xfcc_hashes(&xfcc(&[
                "By=a;Hash=ABcd;URI=spiffe://x,Hash=\"ef01\";By=b",
                "Hash=99"
            ])),
            vec!["abcd".to_string(), "ef01".to_string(), "99".to_string()]
        );
        assert!(xfcc_hashes(&xfcc(&["By=a;Cert=\"x\""])).is_empty());
        assert!(xfcc_hashes(&HeaderMap::new()).is_empty());
    }

    /// A forwarded header from a peer that is not a trusted proxy is
    /// detected whatever the list holds (empty, or missing that proxy);
    /// never from a trusted proxy, never without such a header.
    #[test]
    fn a_forwarded_header_from_an_unlisted_peer_is_detected() {
        let none = TrustedProxies::default();
        let listed = trusted("10.0.0.0/8");
        // The list is empty, or does not name the proxy in front.
        for list in [&none, &listed] {
            assert_eq!(
                list.untrusted_forwarding(&xff(&["203.0.113.7"]), ip("192.0.2.10")),
                Some(UntrustedForwarding {
                    header: "x-forwarded-for",
                    peer: ip("192.0.2.10")
                })
            );
            assert_eq!(
                list.untrusted_forwarding(&HeaderMap::new(), ip("192.0.2.10")),
                None
            );
        }
        // From a listed proxy: believed as the rules say, not reported.
        assert_eq!(
            listed.untrusted_forwarding(&xff(&["203.0.113.7"]), ip("10.0.0.2")),
            None
        );
        // Every header a proxy names the caller with, the client certificate
        // included; the peer in canonical form.
        for name in FORWARDED_HEADERS {
            let mut h = HeaderMap::new();
            h.insert(*name, HeaderValue::from_static("x"));
            assert_eq!(
                listed
                    .untrusted_forwarding(&h, ip("::ffff:192.0.2.10"))
                    .map(|f| (f.header, f.peer)),
                Some((*name, ip("192.0.2.10"))),
                "{name}"
            );
        }
        // Headers that name no caller are not forwarding.
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-proto", HeaderValue::from_static("https"));
        h.insert("via", HeaderValue::from_static("1.1 proxy"));
        assert_eq!(listed.untrusted_forwarding(&h, ip("192.0.2.10")), None);
    }

    #[test]
    fn strict_is_off_unless_asked_for() {
        assert!(!trusted("10.0.0.0/8").is_strict());
        assert!(trusted("10.0.0.0/8").with_strict(true).is_strict());
    }

    /// The Inbox is raised once per tenant per interval, the log once a
    /// minute: a storm is one item with a count, not a flood.
    #[test]
    fn the_reports_are_bounded_in_time() {
        let reporter = Reporter::default();
        let t0 = Instant::now();
        assert!(reporter.due_inbox("t1", t0));
        assert!(!reporter.due_inbox("t1", t0 + Duration::from_secs(10)));
        assert!(
            reporter.due_inbox("t2", t0 + Duration::from_secs(10)),
            "per tenant"
        );
        assert!(reporter.due_inbox("t1", t0 + INBOX_INTERVAL));
        assert!(reporter.due_log(t0));
        assert!(!reporter.due_log(t0 + Duration::from_secs(1)));
        assert!(reporter.due_log(t0 + LOG_INTERVAL));
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn xff(values: &[&str]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for v in values {
            h.append(X_FORWARDED_FOR, HeaderValue::from_str(v).unwrap());
        }
        h
    }

    fn trusted(raw: &str) -> TrustedProxies {
        TrustedProxies::parse(raw).unwrap()
    }

    fn client(list: &str, peer: &str, values: &[&str]) -> String {
        trusted(list).client_ip(&xff(values), ip(peer)).to_string()
    }

    #[test]
    fn the_value_is_addresses_and_ranges_and_nothing_else() {
        assert!(trusted("").is_empty());
        assert!(trusted(" , ,").is_empty());
        let t = trusted(" 10.0.0.0/8 , 192.168.1.10,fd00::/8,, 2001:db8::1 ");
        assert_eq!(t.networks.len(), 4);
        for bad in [
            "*",
            "proxy.internal",
            "10.0.0.0/33",
            "fd00::/129",
            "10.0.0.0/",
            "10.0.0.0/x",
            "10.0.0.0/-1",
            "[fd00::1]",
            "10.0.0.1:80",
            "10.0.0.0/8,localhost",
            "0.0.0.0/8 junk",
        ] {
            assert_eq!(
                TrustedProxies::parse(bad),
                Err(InvalidTrustedProxies),
                "{bad}"
            );
        }
        // host bits set: accepted as its network
        assert_eq!(trusted("10.0.0.1/8"), trusted("10.0.0.0/8"));
    }

    #[test]
    fn an_untrusted_peer_is_the_client_whatever_the_headers_say() {
        assert_eq!(client("", "203.0.113.7", &["10.9.9.9"]), "203.0.113.7");
        assert_eq!(
            client("10.0.0.0/8", "203.0.113.7", &["10.9.9.9"]),
            "203.0.113.7"
        );
        // X-Real-IP and Forwarded are never read, even from a trusted proxy
        let mut h = HeaderMap::new();
        h.insert("x-real-ip", HeaderValue::from_static("1.1.1.1"));
        h.insert("forwarded", HeaderValue::from_static("for=1.1.1.1"));
        assert_eq!(
            trusted("10.0.0.0/8").client_ip(&h, ip("10.0.0.2")),
            ip("10.0.0.2")
        );
    }

    #[test]
    fn behind_trusted_proxies_the_client_is_the_right_most_untrusted_entry() {
        let list = "10.0.0.0/8";
        // a forged left-most entry is not believed
        assert_eq!(
            client(list, "10.0.0.2", &["6.6.6.6, 198.51.100.4, 10.0.0.3"]),
            "198.51.100.4"
        );
        // headers joined in order
        assert_eq!(
            client(
                list,
                "10.0.0.2",
                &["6.6.6.6", "198.51.100.4,10.0.0.3", " , "]
            ),
            "198.51.100.4"
        );
        // no header, or only empty entries: the peer
        assert_eq!(client(list, "10.0.0.2", &[]), "10.0.0.2");
        assert_eq!(client(list, "10.0.0.2", &[" , ,"]), "10.0.0.2");
        // every entry trusted: the left-most
        assert_eq!(
            client(list, "10.0.0.2", &["10.1.1.1, 10.2.2.2"]),
            "10.1.1.1"
        );
        // a non-address stops the walk: the peer
        assert_eq!(
            client(list, "10.0.0.2", &["198.51.100.4, unknown, 10.0.0.3"]),
            "10.0.0.2"
        );
        assert_eq!(client(list, "10.0.0.2", &["proxy.example"]), "10.0.0.2");
        // ... but entries right of it are walked first
        assert_eq!(
            client(list, "10.0.0.2", &["unknown, 198.51.100.4"]),
            "198.51.100.4"
        );
    }

    #[test]
    fn ports_are_removed_and_addresses_are_canonical() {
        let list = "10.0.0.0/8,fd00::/8";
        assert_eq!(
            client(list, "10.0.0.2", &["198.51.100.4:5678"]),
            "198.51.100.4"
        );
        assert_eq!(
            client(list, "10.0.0.2", &["[2001:db8::1]:5678"]),
            "2001:db8::1"
        );
        assert_eq!(client(list, "10.0.0.2", &["[2001:db8::1]"]), "2001:db8::1");
        assert_eq!(client(list, "10.0.0.2", &["2001:DB8::1"]), "2001:db8::1");
        assert_eq!(client(list, "fd00::5", &["2001:db8::1"]), "2001:db8::1");
        // a trusted entry with a port is still trusted
        assert_eq!(
            client(list, "10.0.0.2", &["198.51.100.4, 10.0.0.3:443"]),
            "198.51.100.4"
        );
        // malformed brackets: not an address
        assert_eq!(client(list, "10.0.0.2", &["[2001:db8::1"]), "10.0.0.2");
    }

    #[test]
    fn ipv4_mapped_addresses_are_compared_and_written_as_ipv4() {
        // a mapped peer against an IPv4 list
        assert_eq!(
            client("10.0.0.0/8", "::ffff:10.0.0.2", &["198.51.100.4"]),
            "198.51.100.4"
        );
        // an untrusted mapped peer is written as IPv4
        assert_eq!(client("", "::ffff:203.0.113.7", &[]), "203.0.113.7");
        // a mapped entry, trusted and not
        assert_eq!(
            client(
                "10.0.0.0/8",
                "10.0.0.2",
                &["::ffff:198.51.100.4, ::ffff:10.0.0.3"]
            ),
            "198.51.100.4"
        );
        // a mapped range in the list is the IPv4 range
        assert_eq!(
            client("::ffff:10.0.0.0/104", "10.0.0.2", &["198.51.100.4"]),
            "198.51.100.4"
        );
        // an IPv4 range never contains a non-mapped IPv6 address
        assert_eq!(
            client("0.0.0.0/0", "2001:db8::9", &["198.51.100.4"]),
            "2001:db8::9"
        );
    }
}
