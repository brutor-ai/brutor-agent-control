// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # The proxy listener's client verifier: a pinned terminating proxy
//!
//! The proxy listener is the only place a forwarded client certificate is
//! ever read, so its TLS peer must be the proxy the operator named. A
//! handshake passes when the proxy's certificate
//!
//! 1. is within the listener's chain limits;
//! 2. chains, for client authentication, to a CA of
//!    `BRUTOR_GATEWAY_PROXY_CLIENT_CA_FILE` (reloaded when the file
//!    changes; a reload that fails keeps the previous set);
//! 3. matches at least one pin of `BRUTOR_GATEWAY_PROXY_CLIENT_IDS_FILE`: a
//!    URI SAN (`uri:`), a DNS SAN (`dns:`) or the leaf's SHA-256 thumbprint
//!    (`x5t#S256:`). The file is re-read when it changes (looked at every
//!    60 s); a change that parses swaps the pins, one that does not keeps
//!    the current set.
//!
//! A certificate that chains but matches no pin fails the handshake
//! (`proxy_peer_not_pinned`). An open connection whose proxy is no longer
//! pinned has its next request refused and is closed after that response
//! ([`ProxyClientVerifier::peer_of`], asked on every request). The proxy's
//! certificate authenticates no agent: it is the hop a forwarded
//! certificate may come over.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use arc_swap::ArcSwap;
use base64::Engine as _;
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName};
use sha2::{Digest, Sha256};
use x509_cert::Certificate;
use x509_cert::der::Decode;
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::ext::pkix::name::GeneralName;

use super::authority::Authority;
use super::client_verifier::{HandshakeRefusal, refused, webpki_verifier};
use super::svid::crypto_provider;
use super::{HandshakeLimits, ProxyPeer, ProxyPin};

/// Why a pin line of `BRUTOR_GATEWAY_PROXY_CLIENT_IDS_FILE` is not a pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidPin;

/// What a pin entry may be, for the registry and the refusal.
pub const PIN_FORMS: &str = "uri:<URI SAN>, dns:<DNS SAN, lower case> or \
                             x5t#S256:<base64url SHA-256 of the terminating proxy's leaf certificate>";

/// The most pins a pins file may hold.
pub const MAX_PINS: usize = 256;

/// The largest pins file read (256 pins of the longest form fit easily).
pub const MAX_PINS_FILE_BYTES: u64 = 256 * 1024;

/// Why a pins file was refused. Never carries a line's content: a refusal
/// names the variable and, for a malformed line, its number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinsFileError {
    /// The file cannot be read, is not UTF-8 or is larger than
    /// [`MAX_PINS_FILE_BYTES`].
    Unreadable,
    /// No pin (only blank lines and comments).
    Empty,
    /// More than [`MAX_PINS`] pins.
    TooMany,
    /// This line (1-based) is none of the three forms.
    Line(usize),
}

impl PinsFileError {
    /// What is wrong, for the start refusal and the reload log: the line
    /// number at most, never its text.
    pub fn problem(self) -> String {
        match self {
            Self::Unreadable => format!(
                "a readable UTF-8 file of at most {MAX_PINS_FILE_BYTES} bytes, one pin per line"
            ),
            Self::Empty => format!("at least one pin line ({PIN_FORMS})"),
            Self::TooMany => format!("at most {MAX_PINS} pins"),
            Self::Line(line) => format!("line {line} is not a pin ({PIN_FORMS})"),
        }
    }
}

/// Read a pins file's text: one pin per line (`uri:`, `dns:` or
/// `x5t#S256:`), surrounding whitespace ignored, blank lines and lines whose
/// first non-blank character is `#` ignored; 1 to [`MAX_PINS`] pins. A pin
/// listed twice counts once. The first malformed line refuses the whole
/// file.
pub fn parse_pins(text: &str) -> Result<Vec<ProxyPin>, PinsFileError> {
    let mut pins: Vec<ProxyPin> = Vec::new();
    for (at, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let pin = ProxyPin::parse(line).map_err(|_| PinsFileError::Line(at + 1))?;
        if !pins.contains(&pin) {
            if pins.len() == MAX_PINS {
                return Err(PinsFileError::TooMany);
            }
            pins.push(pin);
        }
    }
    if pins.is_empty() {
        return Err(PinsFileError::Empty);
    }
    Ok(pins)
}

/// Read the pins file at `path` ([`parse_pins`]).
pub fn load_pins(path: &std::path::Path) -> Result<Vec<ProxyPin>, PinsFileError> {
    let metadata = std::fs::metadata(path).map_err(|_| PinsFileError::Unreadable)?;
    if !metadata.is_file() || metadata.len() > MAX_PINS_FILE_BYTES {
        return Err(PinsFileError::Unreadable);
    }
    let bytes = std::fs::read(path).map_err(|_| PinsFileError::Unreadable)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_PINS_FILE_BYTES {
        return Err(PinsFileError::Unreadable);
    }
    let text = String::from_utf8(bytes).map_err(|_| PinsFileError::Unreadable)?;
    parse_pins(&text)
}

impl ProxyPin {
    /// Parse one entry: `uri:…`, `dns:…` (lower case) or `x5t#S256:…` (43
    /// base64url characters).
    pub fn parse(entry: &str) -> Result<Self, InvalidPin> {
        let entry = entry.trim();
        if let Some(uri) = entry.strip_prefix("uri:") {
            let valid = !uri.is_empty()
                && uri.bytes().all(|b| b.is_ascii_graphic())
                && url::Url::parse(uri).is_ok();
            return valid.then(|| Self::Uri(uri.to_string())).ok_or(InvalidPin);
        }
        if let Some(name) = entry.strip_prefix("dns:") {
            let valid = !name.is_empty()
                && name.len() <= 253
                && name
                    .bytes()
                    .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-'));
            return valid.then(|| Self::Dns(name.to_string())).ok_or(InvalidPin);
        }
        if let Some(x5t) = entry.strip_prefix("x5t#S256:") {
            let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(x5t);
            let valid = x5t.len() == 43 && decoded.is_ok_and(|d| d.len() == 32);
            return valid
                .then(|| Self::Thumbprint(x5t.to_string()))
                .ok_or(InvalidPin);
        }
        Err(InvalidPin)
    }
}

/// `brutor_proxy_listener_pins{state="loaded"}`: the pins in force.
fn record_pins(count: usize) {
    metrics::gauge!("brutor_proxy_listener_pins", "state" => "loaded")
        .set(f64::from(u32::try_from(count).unwrap_or(u32::MAX)));
}

/// The identities a proxy's leaf certificate offers to the pins.
#[derive(Debug, Default)]
struct LeafNames {
    uris: Vec<String>,
    dns: Vec<String>,
    x5t_s256: String,
}

fn leaf_names(leaf: &CertificateDer<'_>) -> Option<LeafNames> {
    let certificate = Certificate::from_der(leaf.as_ref()).ok()?;
    let mut names = LeafNames {
        x5t_s256: base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(Sha256::digest(leaf.as_ref())),
        ..LeafNames::default()
    };
    if let Ok(Some((_, san))) = certificate.tbs_certificate.get::<SubjectAltName>() {
        for name in san.0 {
            match name {
                GeneralName::UniformResourceIdentifier(uri) => {
                    names.uris.push(uri.as_str().to_string());
                }
                GeneralName::DnsName(dns) => {
                    names.dns.push(dns.as_str().to_ascii_lowercase());
                }
                _ => {}
            }
        }
    }
    Some(names)
}

/// The first pin of `pins` the leaf matches.
fn matching_pin(pins: &[ProxyPin], leaf: &CertificateDer<'_>) -> Option<ProxyPeer> {
    let names = leaf_names(leaf)?;
    let pin = pins.iter().find(|pin| match pin {
        ProxyPin::Uri(uri) => names.uris.iter().any(|u| u == uri),
        ProxyPin::Dns(name) => names.dns.iter().any(|d| d == name),
        ProxyPin::Thumbprint(x5t) => *x5t == names.x5t_s256,
    })?;
    Some(ProxyPeer {
        pin: pin.clone(),
        leaf_x5t_s256: names.x5t_s256,
    })
}

/// The proxy CAs as loaded.
struct ProxyRoots {
    inner: Option<Arc<dyn ClientCertVerifier>>,
    count: usize,
}

/// The proxy listener's client verifier. Its CA set and its pins are
/// swapped whole: a change applies to the next handshake (there is no
/// session resumption, so every connection is judged against the current
/// ones).
pub struct ProxyClientVerifier {
    limits: HandshakeLimits,
    roots: ArcSwap<ProxyRoots>,
    pins: ArcSwap<Vec<ProxyPin>>,
    provider: Arc<CryptoProvider>,
    /// When `proxy_peer_not_pinned` was last logged (seconds): at most one
    /// line every 10 s, so a scanner cannot flood the log.
    last_not_pinned_log: AtomicI64,
}

impl fmt::Debug for ProxyClientVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyClientVerifier")
            .field("limits", &self.limits)
            .field("authorities", &self.roots.load().count)
            .field("pins", &self.pins.load().len())
            .finish()
    }
}

impl ProxyClientVerifier {
    /// The verifier over `authorities` (the proxy CAs) and `pins` (at least
    /// one).
    pub fn new(authorities: &[Authority], pins: Vec<ProxyPin>, limits: HandshakeLimits) -> Self {
        let provider = crypto_provider();
        record_pins(pins.len());
        Self {
            limits,
            roots: ArcSwap::from_pointee(Self::roots(authorities, &provider)),
            pins: ArcSwap::from_pointee(pins),
            provider,
            last_not_pinned_log: AtomicI64::new(i64::MIN),
        }
    }

    fn roots(authorities: &[Authority], provider: &Arc<CryptoProvider>) -> ProxyRoots {
        ProxyRoots {
            inner: webpki_verifier(
                authorities.iter().map(|a| a.anchor().clone()),
                provider.clone(),
            ),
            count: authorities.len(),
        }
    }

    /// Replace the proxy CAs (a reloaded CA file).
    pub fn set_authorities(&self, authorities: &[Authority]) {
        self.roots
            .store(Arc::new(Self::roots(authorities, &self.provider)));
    }

    /// Replace the pins (a reloaded pins file): new handshakes, and the
    /// next request of every open connection, are judged against them.
    pub fn set_pins(&self, pins: Vec<ProxyPin>) {
        record_pins(pins.len());
        self.pins.store(Arc::new(pins));
    }

    /// How many proxy CAs and pins are in force.
    pub fn counts(&self) -> (usize, usize) {
        (self.roots.load().count, self.pins.load().len())
    }

    /// The pin a connected proxy's leaf matches now; `None` when the pins
    /// changed since its handshake and none matches any more (the
    /// connection is then dropped).
    pub fn peer_of(&self, leaf: &CertificateDer<'_>) -> Option<ProxyPeer> {
        matching_pin(&self.pins.load(), leaf)
    }

    /// The handshake's judgement, with the reason.
    pub fn judge(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ProxyPeer, HandshakeRefusal> {
        self.limits
            .check_chain(
                std::iter::once(end_entity.as_ref())
                    .chain(intermediates.iter().map(|c| c.as_ref())),
            )
            .map_err(|_| HandshakeRefusal::ChainTooLong)?;
        let roots = self.roots.load();
        let Some(inner) = &roots.inner else {
            return Err(HandshakeRefusal::Untrusted);
        };
        inner
            .verify_client_cert(end_entity, intermediates, now)
            .map_err(|_| HandshakeRefusal::Untrusted)?;
        self.peer_of(end_entity).ok_or(HandshakeRefusal::NotPinned)
    }

    fn log_not_pinned(&self, end_entity: &CertificateDer<'_>) {
        let now = brutor_time::UtcDateTime::now().unix_seconds();
        let last = self.last_not_pinned_log.load(Ordering::Relaxed);
        if now.saturating_sub(last) >= 10
            && self
                .last_not_pinned_log
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            let x5t = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(Sha256::digest(end_entity.as_ref()));
            tracing::warn!(
                reason = "proxy_peer_not_pinned",
                x5t_s256 = %x5t,
                "proxy listener: a client certificate chained to a proxy CA but matched no \
                 BRUTOR_GATEWAY_PROXY_CLIENT_IDS_FILE pin; the handshake was refused (logged at \
                 most every 10 s; brutor_proxy_listener_handshake_failures_total counts each)"
            );
        }
    }
}

impl ClientCertVerifier for ProxyClientVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        match self.judge(end_entity, intermediates, now) {
            Ok(_) => Ok(ClientCertVerified::assertion()),
            Err(reason) => {
                metrics::counter!(
                    "brutor_proxy_listener_handshake_failures_total",
                    "reason" => reason.as_str()
                )
                .increment(1);
                if reason == HandshakeRefusal::NotPinned {
                    self.log_not_pinned(end_entity);
                }
                Err(refused(reason))
            }
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pin_is_one_of_the_three_forms() {
        assert_eq!(
            ProxyPin::parse("uri:spiffe://example.org/envoy"),
            Ok(ProxyPin::Uri("spiffe://example.org/envoy".into()))
        );
        assert_eq!(
            ProxyPin::parse("dns:envoy.internal"),
            Ok(ProxyPin::Dns("envoy.internal".into()))
        );
        let x5t = "A".repeat(43);
        assert_eq!(
            ProxyPin::parse(&format!("x5t#S256:{x5t}")),
            Ok(ProxyPin::Thumbprint(x5t))
        );
        for bad in [
            "",
            "envoy",
            "uri:",
            "uri:not a uri",
            "dns:Envoy.Internal",
            "dns:",
            "x5t#S256:short",
            "x5t#S256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=",
            "sha256:abc",
        ] {
            assert_eq!(ProxyPin::parse(bad), Err(InvalidPin), "{bad}");
        }
    }

    #[test]
    fn a_pins_file_is_one_pin_per_line_with_comments_and_blank_lines() {
        let x5t = "A".repeat(43);
        let text = format!(
            "# the edge proxies\n\n  uri:spiffe://example.org/envoy  \n\t# x5t of the old one\n\
             dns:envoy.internal\nx5t#S256:{x5t}\ndns:envoy.internal\n"
        );
        assert_eq!(
            parse_pins(&text),
            Ok(vec![
                ProxyPin::Uri("spiffe://example.org/envoy".into()),
                ProxyPin::Dns("envoy.internal".into()),
                ProxyPin::Thumbprint(x5t),
            ])
        );
        assert_eq!(parse_pins(""), Err(PinsFileError::Empty));
        assert_eq!(parse_pins("# none\n\n   \n"), Err(PinsFileError::Empty));
        // The first malformed line, by number; its text is never in the
        // problem.
        assert_eq!(
            parse_pins("dns:envoy.internal\n# c\nEnvoy.Internal\nnot a pin\n"),
            Err(PinsFileError::Line(3))
        );
        assert!(!PinsFileError::Line(3).problem().contains("Envoy"));
        assert_eq!(
            parse_pins("dns:a,dns:b"),
            Err(PinsFileError::Line(1)),
            "a comma list is not a pins file"
        );
        let full: String = (0..MAX_PINS)
            .map(|i| format!("dns:p{i}.internal\n"))
            .collect();
        assert_eq!(parse_pins(&full).map(|p| p.len()), Ok(MAX_PINS));
        let over = format!("{full}dns:one-more.internal\n");
        assert_eq!(parse_pins(&over), Err(PinsFileError::TooMany));
    }

    #[test]
    fn a_pins_file_that_cannot_be_read_is_refused() {
        let dir = std::env::temp_dir().join(format!("brutor-pins-{}", ulid::Ulid::new()));
        std::fs::create_dir_all(&dir).expect("dir");
        assert_eq!(
            load_pins(&dir.join("absent")),
            Err(PinsFileError::Unreadable)
        );
        assert_eq!(
            load_pins(&dir),
            Err(PinsFileError::Unreadable),
            "a directory"
        );
        let binary = dir.join("binary");
        std::fs::write(&binary, [0xff, 0xfe, 0x00]).expect("write");
        assert_eq!(load_pins(&binary), Err(PinsFileError::Unreadable));
        let big = dir.join("big");
        let line =
            "# padding\n".repeat(usize::try_from(MAX_PINS_FILE_BYTES).expect("fits") / 10 + 1);
        std::fs::write(&big, format!("dns:envoy.internal\n{line}")).expect("write");
        assert_eq!(load_pins(&big), Err(PinsFileError::Unreadable));
        let good = dir.join("pins");
        std::fs::write(&good, "dns:envoy.internal\n").expect("write");
        assert_eq!(load_pins(&good).map(|p| p.len()), Ok(1));
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn a_leaf_matches_the_pins_it_carries() {
        let mut params =
            rcgen::CertificateParams::new(vec!["Envoy.Internal".to_string()]).expect("params");
        params.subject_alt_names.push(rcgen::SanType::URI(
            "spiffe://example.org/envoy".try_into().expect("uri"),
        ));
        let key = rcgen::KeyPair::generate().expect("key");
        let cert = params.self_signed(&key).expect("cert");
        let leaf = cert.der().clone();
        let x5t = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(&leaf));
        for pin in [
            ProxyPin::Uri("spiffe://example.org/envoy".into()),
            ProxyPin::Dns("envoy.internal".into()),
            ProxyPin::Thumbprint(x5t.clone()),
        ] {
            let peer = matching_pin(std::slice::from_ref(&pin), &leaf).expect("pinned");
            assert_eq!(peer.pin, pin);
            assert_eq!(peer.leaf_x5t_s256, x5t);
        }
        for pin in [
            ProxyPin::Uri("spiffe://example.org/other".into()),
            ProxyPin::Dns("envoy".into()),
            ProxyPin::Thumbprint("b".repeat(43)),
        ] {
            assert_eq!(matching_pin(&[pin], &leaf), None);
        }
    }
}
