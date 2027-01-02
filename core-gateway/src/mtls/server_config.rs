// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # The TLS listeners' server configurations
//!
//! The only place a `rustls::ServerConfig` is built (guard
//! `tests/proof_of_possession_guard.rs`). Both TLS listeners get the same
//! rules:
//!
//! * TLS 1.3 only, ALPN `h2` then `http/1.1`;
//! * no session resumption: no session cache, no tickets, no ticketer, no
//!   early data (a resumed session would carry a client certificate
//!   verified against an older trust bundle);
//! * a client certificate is mandatory and the `CertificateRequest` names
//!   no CA.
//!
//! The mTLS listener verifies clients against the union anchors
//! ([`super::client_verifier`]); its configuration is rebuilt and swapped
//! whenever the union's generation moves. The proxy listener verifies them
//! against the proxy CAs and the pins of its pins file
//! ([`super::proxy_verifier`]); both files are re-read like the
//! certificate files, and a change of either that does not parse keeps the
//! set in force (logged once per change, counted by
//! `brutor_proxy_listener_reload_failures_total{file}`). Each
//! listener's server certificate and key are re-read when either file's
//! modification time changes (polled every 60 s): a parse that succeeds
//! swaps the configuration for new connections, one that fails keeps the
//! current one and logs once per change. Neither the key nor any
//! certificate is ever logged.
//!
//! Where every tenant has an address of its own ([`super::by_tenant`]) there
//! is one configuration for each tenant, over that tenant's anchors
//! ([`ListenerTls::of_tenant`]): made when a connection first asks for it and
//! again when the tenant's anchors or the server's certificate changed, so
//! that a change of one tenant's costs the others nothing. The configuration
//! of all then trusts nobody. No two tenants share anything a session could be
//! resumed from: there is no resumption.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use arc_swap::ArcSwap;
use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::NoServerSessionStorage;
use rustls::server::danger::ClientCertVerifier;

use super::authority::{Authority, parse_pem_bundle};
use super::bundles::Generation;
use super::client_verifier::UnionClientVerifier;
use super::proxy_verifier::{PinsFileError, ProxyClientVerifier, load_pins};
use super::svid::crypto_provider;
use super::{CertificateTrust, HandshakeLimits, Listener, UnionAnchors};

/// How often the certificate files are looked at.
pub const RELOAD_POLL: Duration = Duration::from_secs(60);

/// The ALPN protocols both TLS listeners offer, preferred first.
pub const ALPN: [&[u8]; 2] = [b"h2", b"http/1.1"];

/// A listener's server certificate chain (leaf first) and private key.
pub struct ServerIdentity {
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
}

impl std::fmt::Debug for ServerIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the key.
        f.debug_struct("ServerIdentity")
            .field("certificates", &self.chain.len())
            .finish_non_exhaustive()
    }
}

/// Why a listener's certificate or key file was refused. Names the file
/// that is wrong, never its content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityError {
    /// The certificate file cannot be read or holds no certificate.
    Certificate,
    /// The key file cannot be read or holds no PKCS#8, SEC1 or PKCS#1 key.
    Key,
    /// The key is not the leaf certificate's, or rustls cannot use it.
    Mismatch,
}

impl ServerIdentity {
    /// Read `cert_file` (PEM chain, leaf first) and `key_file` (PEM
    /// private key: PKCS#8, SEC1 or PKCS#1).
    pub fn load(cert_file: &Path, key_file: &Path) -> Result<Self, IdentityError> {
        let chain_pem = std::fs::read(cert_file).map_err(|_| IdentityError::Certificate)?;
        let key_pem = std::fs::read(key_file).map_err(|_| IdentityError::Key)?;
        Self::from_pem(&chain_pem, &key_pem)
    }

    /// The identity of a PEM chain and a PEM key.
    pub fn from_pem(chain_pem: &[u8], key_pem: &[u8]) -> Result<Self, IdentityError> {
        let chain = CertificateDer::pem_slice_iter(chain_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| IdentityError::Certificate)?;
        if chain.is_empty() {
            return Err(IdentityError::Certificate);
        }
        let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|_| IdentityError::Key)?;
        let identity = Self { chain, key };
        // The key must sign for the leaf.
        let provider = crypto_provider();
        let signing = provider
            .key_provider
            .load_private_key(identity.key.clone_key())
            .map_err(|_| IdentityError::Mismatch)?;
        rustls::sign::CertifiedKey::new(identity.chain.clone(), signing)
            .keys_match()
            .map_err(|_| IdentityError::Mismatch)?;
        Ok(identity)
    }
}

/// A server configuration with the rules every TLS listener shares.
fn server_config(
    verifier: Arc<dyn ClientCertVerifier>,
    identity: &ServerIdentity,
) -> Result<Arc<ServerConfig>, rustls::Error> {
    let mut config = ServerConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(identity.chain.clone(), identity.key.clone_key())?;
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    config.max_early_data_size = 0;
    config.send_half_rtt_data = false;
    config.alpn_protocols = ALPN.iter().map(|p| p.to_vec()).collect();
    Ok(Arc::new(config))
}

/// The modification times of a listener's files, to see a change.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Stamp(Vec<Option<SystemTime>>);

fn stamp(files: &[&Path]) -> Stamp {
    Stamp(
        files
            .iter()
            .map(|f| std::fs::metadata(f).and_then(|m| m.modified()).ok())
            .collect(),
    )
}

/// `brutor_proxy_listener_reload_failures_total{file}`: a changed proxy
/// CA file (`client_ca`) or pins file (`pins`) that did not parse.
fn reload_failed(file: &'static str) {
    metrics::counter!("brutor_proxy_listener_reload_failures_total", "file" => file).increment(1);
}

/// How a listener's client verifier is made.
enum Clients {
    /// The mTLS listener: the union anchors of the trust.
    Union(Arc<dyn CertificateTrust>),
    /// The mTLS listener where every tenant has an address: the anchors of
    /// the tenant whose address it is.
    ByTenant {
        trust: Arc<dyn CertificateTrust>,
        kept: moka::sync::Cache<String, Arc<OfTenant>>,
    },
    /// The proxy listener: the proxy CAs (`ca_file`) and the pins
    /// (`pins_file`).
    Proxy {
        verifier: Arc<ProxyClientVerifier>,
        ca_file: PathBuf,
        pins_file: PathBuf,
    },
}

struct Built {
    config: Arc<ServerConfig>,
    generation: Generation,
}

/// One tenant's configuration, and what it was made of.
struct OfTenant {
    config: Arc<ServerConfig>,
    generations: Vec<Generation>,
    identity: Arc<ServerIdentity>,
}

/// How long a tenant's configuration is kept that nobody asks for.
const KEPT_UNUSED: Duration = Duration::from_secs(600);

/// One TLS listener's configuration: built at start, swapped on a changed
/// certificate or key file (and, for the proxy listener, CA file) and, for
/// the mTLS listener, on a moved union generation.
pub struct ListenerTls {
    listener: Listener,
    cert_file: PathBuf,
    key_file: PathBuf,
    limits: HandshakeLimits,
    clients: Clients,
    identity: ArcSwap<ServerIdentity>,
    built: ArcSwap<Built>,
    /// One rebuild at a time.
    rebuild: Mutex<()>,
    /// The files as last read, and as last refused (one log per change).
    files_read: Mutex<Stamp>,
    files_refused: Mutex<Option<Stamp>>,
    /// The proxy CA file as last looked at.
    proxy_ca_seen: Mutex<Option<Stamp>>,
    /// The proxy pins file as last looked at.
    proxy_pins_seen: Mutex<Option<Stamp>>,
}

impl std::fmt::Debug for ListenerTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ListenerTls")
            .field("listener", &self.listener)
            .field("generation", &self.built.load().generation)
            .finish_non_exhaustive()
    }
}

/// Why a listener's TLS could not be set up at start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupError {
    Identity(IdentityError),
    /// The proxy CA file cannot be read or is not 1 to 50 CA certificates
    /// of which one at least is valid.
    ProxyCa,
    /// The proxy pins file cannot be read or holds no valid pin set.
    ProxyPins(PinsFileError),
    /// rustls refused the configuration.
    Tls,
}

/// The proxy CAs of `ca_file`, under the PEM bundle rules.
pub fn load_proxy_cas(ca_file: &Path) -> Result<Vec<Authority>, SetupError> {
    let text = std::fs::read_to_string(ca_file).map_err(|_| SetupError::ProxyCa)?;
    parse_pem_bundle(&text, brutor_time::UtcDateTime::now())
        .map(|loaded| loaded.authorities)
        .map_err(|_| SetupError::ProxyCa)
}

impl ListenerTls {
    /// The mTLS listener's configuration over `trust`'s union anchors.
    pub fn mtls(
        cert_file: PathBuf,
        key_file: PathBuf,
        trust: Arc<dyn CertificateTrust>,
        limits: HandshakeLimits,
    ) -> Result<Self, SetupError> {
        Self::new(
            Listener::Mtls,
            cert_file,
            key_file,
            limits,
            Clients::Union(trust),
        )
    }

    /// The mTLS listener's configuration where every tenant has an address of
    /// its own: [`Self::of_tenant`] is the one a handshake gets.
    pub fn mtls_by_tenant(
        cert_file: PathBuf,
        key_file: PathBuf,
        trust: Arc<dyn CertificateTrust>,
        limits: HandshakeLimits,
    ) -> Result<Self, SetupError> {
        let kept = moka::sync::Cache::builder()
            .time_to_idle(KEPT_UNUSED)
            .build();
        Self::new(
            Listener::Mtls,
            cert_file,
            key_file,
            limits,
            Clients::ByTenant { trust, kept },
        )
    }

    /// The proxy listener's configuration: the CAs of `ca_file` and the
    /// pins of `pins_file`.
    pub fn proxy(
        cert_file: PathBuf,
        key_file: PathBuf,
        ca_file: PathBuf,
        pins_file: PathBuf,
        limits: HandshakeLimits,
    ) -> Result<Self, SetupError> {
        let pins_stamp = stamp(&[&pins_file]);
        let authorities = load_proxy_cas(&ca_file)?;
        let pins = load_pins(&pins_file).map_err(SetupError::ProxyPins)?;
        let verifier = Arc::new(ProxyClientVerifier::new(&authorities, pins, limits));
        let tls = Self::new(
            Listener::Proxy,
            cert_file,
            key_file,
            limits,
            Clients::Proxy {
                verifier,
                ca_file,
                pins_file,
            },
        )?;
        *tls.proxy_pins_seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(pins_stamp);
        Ok(tls)
    }

    fn new(
        listener: Listener,
        cert_file: PathBuf,
        key_file: PathBuf,
        limits: HandshakeLimits,
        clients: Clients,
    ) -> Result<Self, SetupError> {
        let read = stamp(&[&cert_file, &key_file]);
        let proxy_ca_seen = match &clients {
            Clients::Proxy { ca_file, .. } => Some(stamp(&[ca_file])),
            Clients::Union(_) | Clients::ByTenant { .. } => None,
        };
        let identity = ServerIdentity::load(&cert_file, &key_file).map_err(SetupError::Identity)?;
        let (verifier, generation) = Self::verifier(&clients, limits);
        let config = server_config(verifier, &identity).map_err(|_| SetupError::Tls)?;
        Ok(Self {
            listener,
            cert_file,
            key_file,
            limits,
            clients,
            identity: ArcSwap::from_pointee(identity),
            built: ArcSwap::from_pointee(Built { config, generation }),
            rebuild: Mutex::new(()),
            files_read: Mutex::new(read),
            files_refused: Mutex::new(None),
            proxy_ca_seen: Mutex::new(proxy_ca_seen),
            proxy_pins_seen: Mutex::new(None),
        })
    }

    fn verifier(
        clients: &Clients,
        limits: HandshakeLimits,
    ) -> (Arc<dyn ClientCertVerifier>, Generation) {
        match clients {
            Clients::Union(trust) => {
                let union = trust.union();
                let verifier = UnionClientVerifier::new(&union, trust.clone(), limits);
                (Arc::new(verifier), union.generation)
            }
            Clients::ByTenant { trust, .. } => {
                let nobody =
                    UnionClientVerifier::new(&UnionAnchors::empty(), trust.clone(), limits);
                (Arc::new(nobody), Generation(0))
            }
            Clients::Proxy { verifier, .. } => (verifier.clone(), Generation(0)),
        }
    }

    /// Which listener this is.
    pub fn listener(&self) -> Listener {
        self.listener
    }

    /// The proxy listener's verifier (its pins and CAs); `None` on the mTLS
    /// listener.
    pub fn proxy_verifier(&self) -> Option<&Arc<ProxyClientVerifier>> {
        match &self.clients {
            Clients::Proxy { verifier, .. } => Some(verifier),
            Clients::Union(_) | Clients::ByTenant { .. } => None,
        }
    }

    /// The union anchors' generation and counts (the mTLS listener's start
    /// log); `None` where there is no union.
    pub fn union_counts(&self) -> Option<(usize, usize)> {
        match &self.clients {
            Clients::Union(trust) => {
                let union = trust.union();
                Some((union.trust_domains, union.authorities.len()))
            }
            Clients::Proxy { .. } | Clients::ByTenant { .. } => None,
        }
    }

    /// The configuration for a connection at the address of `tenant_id`, made
    /// if this process has none that is of the tenant's anchors and the
    /// server's certificate as they are now. `None`: this listener does not
    /// tell tenants apart, or rustls refused the configuration (logged), and
    /// the connection is closed.
    pub fn of_tenant(&self, tenant_id: &str) -> Option<Arc<ServerConfig>> {
        let Clients::ByTenant { trust, kept } = &self.clients else {
            return None;
        };
        let anchors = trust.anchors_of(tenant_id, brutor_time::UtcDateTime::now());
        let identity = self.identity.load_full();
        if let Some(own) = kept.get(tenant_id)
            && own.generations == anchors.generations
            && Arc::ptr_eq(&own.identity, &identity)
        {
            return Some(own.config.clone());
        }
        let verifier =
            UnionClientVerifier::of_tenant(tenant_id, &anchors, trust.clone(), self.limits);
        match server_config(Arc::new(verifier), &identity) {
            Ok(config) => {
                let own = OfTenant {
                    config: config.clone(),
                    generations: anchors.generations,
                    identity,
                };
                kept.insert(tenant_id.to_string(), Arc::new(own));
                Some(config)
            }
            Err(_) => {
                tracing::error!(%tenant_id, "a tenant's TLS configuration could not be built");
                None
            }
        }
    }

    /// Whether the server's certificate is good for `host`.
    pub fn is_certificate_for(&self, host: &str) -> bool {
        let identity = self.identity.load();
        let name = rustls::pki_types::ServerName::try_from(host);
        let leaf = webpki::EndEntityCert::try_from(&identity.chain[0]);
        matches!((leaf, name), (Ok(leaf), Ok(name))
            if leaf.verify_is_valid_for_subject_name(&name).is_ok())
    }

    /// The configuration for a new connection. On the mTLS listener, a
    /// union whose generation moved since the configuration was built
    /// rebuilds it first, so a distrusted or rotated authority is out of the
    /// handshake from the next connection on.
    pub fn current(&self) -> Arc<ServerConfig> {
        if let Clients::Union(trust) = &self.clients {
            let generation = trust.union().generation;
            if self.built.load().generation != generation {
                self.rebuild(false);
            }
        }
        self.built.load().config.clone()
    }

    /// Rebuild with the current identity and clients; unless `force`, only
    /// when the union's generation still differs (another connection may
    /// have rebuilt it meanwhile). A rebuild rustls refuses keeps the
    /// configuration in force (logged).
    fn rebuild(&self, force: bool) {
        let _one = self.rebuild.lock().unwrap_or_else(PoisonError::into_inner);
        let (verifier, generation) = Self::verifier(&self.clients, self.limits);
        if !force && self.built.load().generation == generation {
            return;
        }
        match server_config(verifier, &self.identity.load()) {
            Ok(config) => self.built.store(Arc::new(Built { config, generation })),
            Err(_) => tracing::error!(
                listener = self.listener.as_str(),
                "the TLS configuration could not be rebuilt; the current one stays in force"
            ),
        }
    }

    /// Look at the files once: a changed certificate or key file is read
    /// and, when it parses, swapped in; a changed proxy CA file likewise.
    /// Returns whether anything was swapped.
    pub fn reload_if_changed(&self) -> bool {
        let mut swapped = false;
        let now = stamp(&[&self.cert_file, &self.key_file]);
        let changed = *self
            .files_read
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            != now;
        if changed {
            match ServerIdentity::load(&self.cert_file, &self.key_file) {
                Ok(identity) => {
                    self.identity.store(Arc::new(identity));
                    *self
                        .files_read
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner) = now;
                    *self
                        .files_refused
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner) = None;
                    self.rebuild(true);
                    swapped = true;
                    tracing::info!(
                        listener = self.listener.as_str(),
                        "server certificate reloaded; new connections use it"
                    );
                }
                Err(error) => {
                    let mut refused = self
                        .files_refused
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    if refused.as_ref() != Some(&now) {
                        *refused = Some(now);
                        let (cert_var, key_var) = self.variables();
                        let variable = match error {
                            IdentityError::Certificate => cert_var,
                            IdentityError::Key | IdentityError::Mismatch => key_var,
                        };
                        tracing::error!(
                            listener = self.listener.as_str(),
                            variable,
                            problem = ?error,
                            "the changed server certificate or key could not be read; the \
                             current one stays in force"
                        );
                    }
                }
            }
        }
        if let Clients::Proxy {
            verifier,
            ca_file,
            pins_file,
        } = &self.clients
        {
            if let Some(reloaded) = self.proxy_cas_changed(ca_file) {
                verifier.set_authorities(&reloaded);
                swapped = true;
                tracing::info!(
                    authorities = reloaded.len(),
                    "proxy listener: client CA file reloaded; new handshakes use it"
                );
            }
            if let Some(pins) = self.proxy_pins_changed(pins_file) {
                let count = pins.len();
                verifier.set_pins(pins);
                swapped = true;
                tracing::info!(
                    pins = count,
                    "proxy listener: pins file reloaded; new handshakes use it, and an open \
                     connection whose proxy is no longer pinned is refused and closed at its \
                     next request"
                );
            }
        }
        swapped
    }

    /// The pins, when the pins file changed and parses; a change that does
    /// not parse (or a file that went away) keeps the pins in force, logged
    /// once per change with the line number at most, never a line's text.
    fn proxy_pins_changed(&self, pins_file: &Path) -> Option<Vec<super::ProxyPin>> {
        let stamp_now = stamp(&[pins_file]);
        let mut seen = self
            .proxy_pins_seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if seen.as_ref() == Some(&stamp_now) {
            return None;
        }
        *seen = Some(stamp_now);
        match load_pins(pins_file) {
            Ok(pins) => Some(pins),
            Err(problem) => {
                reload_failed("pins");
                tracing::error!(
                    variable = "BRUTOR_GATEWAY_PROXY_CLIENT_IDS_FILE",
                    problem = %problem.problem(),
                    "the changed proxy pins file could not be read; the pins in force stay"
                );
                None
            }
        }
    }

    /// The proxy CAs, when the CA file changed and parses; a change that
    /// does not parse keeps the previous set (logged once per change).
    fn proxy_cas_changed(&self, ca_file: &Path) -> Option<Vec<Authority>> {
        let stamp_now = stamp(&[ca_file]);
        let mut seen = self
            .proxy_ca_seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if seen.as_ref() == Some(&stamp_now) {
            return None;
        }
        *seen = Some(stamp_now);
        match load_proxy_cas(ca_file) {
            Ok(authorities) => Some(authorities),
            Err(_) => {
                reload_failed("client_ca");
                tracing::error!(
                    variable = "BRUTOR_GATEWAY_PROXY_CLIENT_CA_FILE",
                    "the changed proxy client CA file could not be read as 1 to 50 valid CA \
                     certificates; the previous set stays in force"
                );
                None
            }
        }
    }

    fn variables(&self) -> (&'static str, &'static str) {
        match self.listener {
            Listener::Proxy => (
                "BRUTOR_GATEWAY_PROXY_CERT_FILE",
                "BRUTOR_GATEWAY_PROXY_KEY_FILE",
            ),
            _ => (
                "BRUTOR_GATEWAY_MTLS_CERT_FILE",
                "BRUTOR_GATEWAY_MTLS_KEY_FILE",
            ),
        }
    }
}
