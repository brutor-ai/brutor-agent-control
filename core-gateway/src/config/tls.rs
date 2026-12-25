// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # The TLS listeners' settings
//!
//! The mTLS listener (workloads present their X.509-SVID), the proxy
//! listener (a pinned terminating proxy that may forward its client's
//! certificate), their shared handshake limits, the forwarded-certificate
//! mode and its self-test. Every problem is found and refused at start, one
//! line per variable, never a value:
//!
//! * a limit that is not a whole number within its bounds, or a chain-bytes
//!   limit below the per-certificate limit (checked even when no TLS
//!   listener is configured);
//! * a listener's address without its certificate and key (and, for the
//!   proxy listener, its CA file and pins), or any of them without the
//!   address; a file that does not parse;
//! * an mTLS public URL that is not https;
//! * a forwarded mode other than `off` and `envoy`; `envoy` without the proxy
//!   listener or without `BRUTOR_TRUSTED_PROXIES`; the proxy listener with
//!   the mode `off`; a pin of none of the three forms;
//! * a self-test variable while the mode is `off`, or its certificate
//!   without its key (or the other way round).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use crate::env_registry::{Env, EnvError, EnvVar};
use crate::env_vars::{self, all_of, invalid};
use crate::mtls::proxy_verifier::load_pins;
use crate::mtls::server_config::{IdentityError, ServerIdentity, load_proxy_cas};
use crate::mtls::{HandshakeLimits, ProxyPin};
use crate::services::trusted_proxies::TrustedProxies;

/// The mTLS listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MtlsListenerSettings {
    pub listen_addr: SocketAddr,
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
    /// The https URL agents reach it at: the DPoP `htu` base on it.
    pub public_url: String,
}

/// The proxy listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyListenerSettings {
    pub listen_addr: SocketAddr,
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
    pub client_ca_file: PathBuf,
    /// The pins file, re-read when it changes.
    pub client_ids_file: PathBuf,
    /// The pins it held at start: at least one.
    pub client_ids: Vec<ProxyPin>,
}

/// Which forwarded client-certificate header is believed (on the proxy
/// listener only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ForwardedClientCert {
    #[default]
    Off,
    /// Envoy's `X-Forwarded-Client-Cert`.
    Envoy,
}

impl ForwardedClientCert {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Envoy => "envoy",
        }
    }
}

/// The forwarded-certificate self-test's own settings.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ForwardedSelfTestSettings {
    /// Where it enters the proxy; `None`: the gateway's public URL.
    pub url: Option<String>,
    /// The client certificate and key it presents to the proxy; `None`:
    /// the mTLS listener's server certificate, when that listener is set.
    pub client_cert: Option<(PathBuf, PathBuf)>,
}

/// Every TLS listener setting.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TlsSettings {
    /// Applied by each TLS listener, and to forwarded chains.
    pub limits: HandshakeLimits,
    pub mtls: Option<MtlsListenerSettings>,
    pub proxy: Option<ProxyListenerSettings>,
    pub forwarded_client_cert: ForwardedClientCert,
    pub forwarded_self_test: ForwardedSelfTestSettings,
}

/// A number within inclusive bounds.
pub(super) fn bounded(
    env: &Env,
    var: &'static EnvVar,
    min: u64,
    max: u64,
) -> Result<u64, EnvError> {
    let value: u64 = env.number(var).map_err(|_| invalid(var, var.accepted))?;
    if (min..=max).contains(&value) {
        Ok(value)
    } else {
        Err(invalid(var, var.accepted))
    }
}

/// The handshake limits: each within its bounds, the chain at least one
/// certificate's size.
pub fn limits(env: &Env) -> Result<HandshakeLimits, EnvError> {
    let timeout_var: &'static EnvVar = &env_vars::BRUTOR_GATEWAY_MTLS_HANDSHAKE_TIMEOUT_MS;
    let cert_bytes_var: &'static EnvVar = &env_vars::BRUTOR_GATEWAY_MTLS_MAX_CERTIFICATE_BYTES;
    let chain_bytes_var: &'static EnvVar = &env_vars::BRUTOR_GATEWAY_MTLS_MAX_CHAIN_BYTES;
    let chain_certs_var: &'static EnvVar = &env_vars::BRUTOR_GATEWAY_MTLS_MAX_CHAIN_CERTIFICATES;
    let connections_var: &'static EnvVar = &env_vars::BRUTOR_GATEWAY_MTLS_MAX_CONNECTIONS;
    let in_flight_var: &'static EnvVar = &env_vars::BRUTOR_GATEWAY_MTLS_MAX_HANDSHAKES_IN_FLIGHT;
    let timeout = bounded(env, timeout_var, 1_000, 60_000);
    let in_flight = bounded(env, in_flight_var, 16, 65_536);
    let connections = bounded(env, connections_var, 64, 1_000_000);
    let chain_certs = bounded(env, chain_certs_var, 2, 10);
    let cert_bytes = bounded(env, cert_bytes_var, 4_096, 65_536);
    let chain_bytes = bounded(env, chain_bytes_var, 8_192, 196_608);
    let order = match (&cert_bytes, &chain_bytes) {
        (Ok(cert), Ok(chain)) if chain < cert => Err(invalid(
            chain_bytes_var,
            format!(
                "{}, and at least BRUTOR_GATEWAY_MTLS_MAX_CERTIFICATE_BYTES",
                chain_bytes_var.accepted
            ),
        )),
        _ => Ok(()),
    };
    let problems = [
        timeout.as_ref().map(drop).map_err(Clone::clone),
        in_flight.as_ref().map(drop).map_err(Clone::clone),
        connections.as_ref().map(drop).map_err(Clone::clone),
        chain_certs.as_ref().map(drop).map_err(Clone::clone),
        cert_bytes.as_ref().map(drop).map_err(Clone::clone),
        chain_bytes.as_ref().map(drop).map_err(Clone::clone),
        order,
    ];
    all_of(problems)?;
    // The bounds fit usize on every target the gateway builds for.
    let usize_of = |value: u64| usize::try_from(value).unwrap_or(usize::MAX);
    Ok(HandshakeLimits {
        handshake_timeout: Duration::from_millis(timeout?),
        max_handshakes_in_flight: usize_of(in_flight?),
        max_connections: usize_of(connections?),
        max_chain_certificates: usize_of(chain_certs?),
        max_certificate_bytes: usize_of(cert_bytes?),
        max_chain_bytes: usize_of(chain_bytes?),
    })
}

/// A listener's address, parsed.
fn address(env: &Env, var: &'static EnvVar) -> Result<Option<SocketAddr>, EnvError> {
    env.parse::<SocketAddr>(var)
        .map_err(|_| invalid(var, var.accepted))
}

/// Each of `vars` set without `address_var`: refused, naming it.
fn without_address(
    env: &Env,
    address_var: &'static EnvVar,
    vars: &[&'static EnvVar],
) -> Vec<Result<(), EnvError>> {
    vars.iter()
        .filter(|var| env.is_set(var))
        .map(|var| {
            Err(invalid(
                var,
                format!("unset: it has no effect without {}", address_var.name),
            ))
        })
        .collect()
}

/// A required path of a configured listener.
fn required_path(
    env: &Env,
    var: &'static EnvVar,
    address_var: &'static EnvVar,
) -> Result<PathBuf, EnvError> {
    env.path(var).ok_or_else(|| {
        invalid(
            var,
            format!("{} (required with {})", var.accepted, address_var.name),
        )
    })
}

/// The certificate and key files read as a server identity; the refusal
/// names the file that is wrong.
fn identity(
    cert_var: &'static EnvVar,
    cert_file: &std::path::Path,
    key_var: &'static EnvVar,
    key_file: &std::path::Path,
) -> Result<(), EnvError> {
    ServerIdentity::load(cert_file, key_file)
        .map(drop)
        .map_err(|error| match error {
            IdentityError::Certificate => invalid(
                cert_var,
                "a readable PEM file with a certificate chain, leaf first",
            ),
            IdentityError::Key => invalid(
                key_var,
                "a readable PEM file with a PKCS#8, SEC1 or PKCS#1 private key",
            ),
            IdentityError::Mismatch => invalid(
                key_var,
                format!(
                    "the private key of the leaf certificate of {}",
                    cert_var.name
                ),
            ),
        })
}

fn mtls(env: &Env) -> Result<Option<MtlsListenerSettings>, EnvError> {
    let cert_var: &'static EnvVar = &env_vars::BRUTOR_GATEWAY_MTLS_CERT_FILE;
    let key_var: &'static EnvVar = &env_vars::BRUTOR_GATEWAY_MTLS_KEY_FILE;
    let addr_var: &'static EnvVar = &env_vars::BRUTOR_GATEWAY_MTLS_LISTEN_ADDR;
    let url_var: &'static EnvVar = &env_vars::BRUTOR_GATEWAY_MTLS_PUBLIC_URL;
    let Some(listen_addr) = address(env, addr_var)? else {
        all_of(without_address(
            env,
            addr_var,
            &[cert_var, key_var, url_var],
        ))?;
        return Ok(None);
    };
    let cert_file = required_path(env, cert_var, addr_var);
    let key_file = required_path(env, key_var, addr_var);
    let public_url = match env.string(url_var) {
        Some(url) => match url::Url::parse(&url) {
            Ok(parsed) if parsed.scheme() == "https" && parsed.host().is_some() => {
                Ok(url.trim_end_matches('/').to_string())
            }
            _ => Err(invalid(url_var, url_var.accepted)),
        },
        None => Ok(format!("https://localhost:{}", listen_addr.port())),
    };
    let files = match (&cert_file, &key_file) {
        (Ok(cert), Ok(key)) => identity(cert_var, cert, key_var, key),
        _ => Ok(()),
    };
    all_of([
        cert_file.as_ref().map(drop).map_err(Clone::clone),
        key_file.as_ref().map(drop).map_err(Clone::clone),
        public_url.as_ref().map(drop).map_err(Clone::clone),
        files,
    ])?;
    Ok(Some(MtlsListenerSettings {
        listen_addr,
        cert_file: cert_file?,
        key_file: key_file?,
        public_url: public_url?,
    }))
}

fn proxy(env: &Env) -> Result<Option<ProxyListenerSettings>, EnvError> {
    let cert_var: &'static EnvVar = &env_vars::BRUTOR_GATEWAY_PROXY_CERT_FILE;
    let ca_var: &'static EnvVar = &env_vars::BRUTOR_GATEWAY_PROXY_CLIENT_CA_FILE;
    let ids_var: &'static EnvVar = &env_vars::BRUTOR_GATEWAY_PROXY_CLIENT_IDS_FILE;
    let key_var: &'static EnvVar = &env_vars::BRUTOR_GATEWAY_PROXY_KEY_FILE;
    let addr_var: &'static EnvVar = &env_vars::BRUTOR_GATEWAY_PROXY_LISTEN_ADDR;
    let Some(listen_addr) = address(env, addr_var)? else {
        all_of(without_address(
            env,
            addr_var,
            &[cert_var, key_var, ca_var, ids_var],
        ))?;
        return Ok(None);
    };
    let cert_file = required_path(env, cert_var, addr_var);
    let key_file = required_path(env, key_var, addr_var);
    let client_ca_file = required_path(env, ca_var, addr_var);
    let client_ids_file = required_path(env, ids_var, addr_var);
    // The refusal names the variable and, for a malformed line, its number;
    // never a line's text.
    let client_ids: Result<Vec<ProxyPin>, EnvError> = match &client_ids_file {
        Ok(file) => load_pins(file).map_err(|problem| invalid(ids_var, problem.problem())),
        Err(missing) => Err(missing.clone()),
    };
    let files = match (&cert_file, &key_file) {
        (Ok(cert), Ok(key)) => identity(cert_var, cert, key_var, key),
        _ => Ok(()),
    };
    let cas = match &client_ca_file {
        Ok(file) => load_proxy_cas(file).map(drop).map_err(|_| {
            invalid(
                ca_var,
                "a readable PEM file of 1 to 50 CA certificates, one at least still valid",
            )
        }),
        Err(_) => Ok(()),
    };
    all_of([
        cert_file.as_ref().map(drop).map_err(Clone::clone),
        key_file.as_ref().map(drop).map_err(Clone::clone),
        client_ca_file.as_ref().map(drop).map_err(Clone::clone),
        client_ids.as_ref().map(drop).map_err(Clone::clone),
        files,
        cas,
    ])?;
    Ok(Some(ProxyListenerSettings {
        listen_addr,
        cert_file: cert_file?,
        key_file: key_file?,
        client_ca_file: client_ca_file?,
        client_ids_file: client_ids_file?,
        client_ids: client_ids?,
    }))
}

fn forwarded_mode(env: &Env) -> Result<ForwardedClientCert, EnvError> {
    let var = &env_vars::BRUTOR_FORWARDED_CLIENT_CERT;
    match env.string(var).as_deref().map(str::trim) {
        None | Some("off") => Ok(ForwardedClientCert::Off),
        Some("envoy") => Ok(ForwardedClientCert::Envoy),
        Some(_) => Err(invalid(var, var.accepted)),
    }
}

fn self_test(env: &Env, mode: ForwardedClientCert) -> Result<ForwardedSelfTestSettings, EnvError> {
    let cert_var: &'static EnvVar = &env_vars::BRUTOR_FORWARDED_CLIENT_CERT_SELF_TEST_CERT_FILE;
    let key_var: &'static EnvVar = &env_vars::BRUTOR_FORWARDED_CLIENT_CERT_SELF_TEST_KEY_FILE;
    let url_var: &'static EnvVar = &env_vars::BRUTOR_FORWARDED_CLIENT_CERT_SELF_TEST_URL;
    if mode == ForwardedClientCert::Off {
        all_of(
            [url_var, cert_var, key_var]
                .into_iter()
                .filter(|v| env.is_set(v))
                .map(|var| {
                    Err(invalid(
                        var,
                        "unset: it has no effect while BRUTOR_FORWARDED_CLIENT_CERT is off",
                    ))
                }),
        )?;
        return Ok(ForwardedSelfTestSettings::default());
    }
    let url = match env.string(url_var) {
        Some(url) => match url::Url::parse(&url) {
            Ok(parsed)
                if matches!(parsed.scheme(), "http" | "https") && parsed.host().is_some() =>
            {
                Ok(Some(url.trim_end_matches('/').to_string()))
            }
            _ => Err(invalid(url_var, url_var.accepted)),
        },
        None => Ok(None),
    };
    let client_cert = match (env.path(cert_var), env.path(key_var)) {
        (None, None) => Ok(None),
        (Some(cert), Some(key)) => {
            identity(cert_var, &cert, key_var, &key).map(|()| Some((cert, key)))
        }
        (Some(_), None) => Err(invalid(
            key_var,
            format!("{} (set with {})", key_var.accepted, cert_var.name),
        )),
        (None, Some(_)) => Err(invalid(
            cert_var,
            format!("{} (set with {})", cert_var.accepted, key_var.name),
        )),
    };
    all_of([
        url.as_ref().map(drop).map_err(Clone::clone),
        client_cert.as_ref().map(drop).map_err(Clone::clone),
    ])?;
    Ok(ForwardedSelfTestSettings {
        url: url?,
        client_cert: client_cert?,
    })
}

impl TlsSettings {
    /// The TLS listeners' settings from `env`; `trusted_proxies` is
    /// `BRUTOR_TRUSTED_PROXIES` as read.
    pub fn from_env(env: &Env, trusted_proxies: &TrustedProxies) -> Result<Self, EnvError> {
        let limits = limits(env);
        let mtls = mtls(env);
        let proxy = proxy(env);
        let mode = forwarded_mode(env);
        let self_test = mode
            .as_ref()
            .map_err(Clone::clone)
            .and_then(|mode| self_test(env, *mode));
        let mode_var = &env_vars::BRUTOR_FORWARDED_CLIENT_CERT;
        let coherence = match (&mode, &proxy) {
            (Ok(ForwardedClientCert::Envoy), Ok(proxy)) => {
                let mut problems = Vec::new();
                // The self-test proves the forwarding only with a client
                // certificate of its own: without one it reaches Envoy as a
                // client with none, Envoy drops the header of a connection
                // that is not mutual TLS, and a FORWARD_ONLY Envoy that passes
                // every certificate-holding client's own header looks safe.
                let no_self_test_certificate = matches!(
                    (&self_test, &mtls),
                    (Ok(test), Ok(None)) if test.client_cert.is_none()
                );
                if no_self_test_certificate {
                    problems.push(Err(invalid(
                        &env_vars::BRUTOR_FORWARDED_CLIENT_CERT_SELF_TEST_CERT_FILE,
                        "set with BRUTOR_FORWARDED_CLIENT_CERT_SELF_TEST_KEY_FILE while \
                         BRUTOR_FORWARDED_CLIENT_CERT is envoy (the self-test presents a client \
                         certificate Envoy accepts), unless the mutual-TLS listener's \
                         certificate serves",
                    )));
                }
                if proxy.is_none() {
                    problems.push(Err(invalid(
                        mode_var,
                        "off, or envoy with BRUTOR_GATEWAY_PROXY_LISTEN_ADDR set (forwarded \
                         certificates are read on the gateway's proxy listener only)",
                    )));
                }
                if trusted_proxies.is_empty() {
                    problems.push(Err(invalid(
                        mode_var,
                        "off, or envoy with BRUTOR_TRUSTED_PROXIES naming the terminating proxy's address",
                    )));
                }
                all_of(problems)
            }
            (Ok(ForwardedClientCert::Off), Ok(Some(_))) => Err(invalid(
                mode_var,
                "envoy: the gateway's proxy listener (BRUTOR_GATEWAY_PROXY_LISTEN_ADDR) is for forwarded \
                 client certificates and is refused with nothing to forward",
            )),
            _ => Ok(()),
        };
        all_of([
            limits.as_ref().map(drop).map_err(Clone::clone),
            mtls.as_ref().map(drop).map_err(Clone::clone),
            proxy.as_ref().map(drop).map_err(Clone::clone),
            mode.as_ref().map(drop).map_err(Clone::clone),
            self_test.as_ref().map(drop).map_err(Clone::clone),
            coherence,
        ])?;
        Ok(Self {
            limits: limits?,
            mtls: mtls?,
            proxy: proxy?,
            forwarded_client_cert: mode?,
            forwarded_self_test: self_test?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env_vars::REGISTRY;

    /// A directory of its own, removed on drop.
    struct Dir(PathBuf);

    impl Dir {
        fn new() -> Self {
            let dir =
                std::env::temp_dir().join(format!("brutor-tls-config-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).expect("dir");
            Self(dir)
        }

        fn path(&self, name: &str) -> String {
            self.0.join(name).display().to_string()
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A CA, a server certificate and key of it, and a client CA file.
    fn files(dir: &Dir) {
        let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca.not_before = time::OffsetDateTime::now_utc() - time::Duration::hours(1);
        ca.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(1);
        let ca_key = rcgen::KeyPair::generate().expect("key");
        let ca_cert = ca.self_signed(&ca_key).expect("ca");
        let issuer = rcgen::Issuer::from_params(&ca, &ca_key);
        let server = rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("params");
        let key = rcgen::KeyPair::generate().expect("key");
        let cert = server.signed_by(&key, &issuer).expect("server");
        std::fs::write(dir.path("server.pem"), cert.pem()).expect("write");
        std::fs::write(dir.path("server_key.pem"), key.serialize_pem()).expect("write");
        let other = rcgen::KeyPair::generate().expect("key");
        std::fs::write(dir.path("other_key.pem"), other.serialize_pem()).expect("write");
        std::fs::write(dir.path("ca.pem"), ca_cert.pem()).expect("write");
        std::fs::write(dir.path("garbage.pem"), "not a PEM file\n").expect("write");
        std::fs::write(
            dir.path("pins.txt"),
            "# the edge proxies\ndns:envoy.internal\n\nuri:spiffe://example.org/envoy\n",
        )
        .expect("write");
        std::fs::write(dir.path("one-pin.txt"), "dns:envoy.internal\n").expect("write");
        std::fs::write(dir.path("no-pins.txt"), "# nothing yet\n\n").expect("write");
        std::fs::write(
            dir.path("bad-pins.txt"),
            "dns:envoy.internal\n# a comment\nenvoy.secret-host\n",
        )
        .expect("write");
    }

    fn read(pairs: &[(&str, &str)]) -> Result<TlsSettings, EnvError> {
        let env = Env::from_pairs(&REGISTRY, pairs.iter().copied())?;
        let proxies = TrustedProxies::parse(
            &env.string(&env_vars::BRUTOR_TRUSTED_PROXIES)
                .unwrap_or_default(),
        )
        .expect("proxies");
        TlsSettings::from_env(&env, &proxies)
    }

    fn leak(s: &str) -> &'static str {
        Box::leak(s.to_owned().into_boxed_str())
    }

    fn refused(pairs: &[(&str, &str)]) -> String {
        match read(pairs) {
            Ok(settings) => panic!("accepted: {settings:?}"),
            Err(refusal) => refusal.to_string(),
        }
    }

    #[test]
    fn nothing_set_is_no_tls_listener_and_the_default_limits() {
        let settings = read(&[]).expect("accepted");
        assert_eq!(settings, TlsSettings::default());
        assert_eq!(settings.limits, HandshakeLimits::DEFAULT);
    }

    #[test]
    fn each_limit_is_refused_outside_its_bounds_and_accepted_at_them() {
        // Each with the others where its bounds can be reached (the chain at
        // least one certificate's size).
        for (name, low, high, extra) in [
            (
                "BRUTOR_GATEWAY_MTLS_HANDSHAKE_TIMEOUT_MS",
                1_000u64,
                60_000u64,
                None,
            ),
            (
                "BRUTOR_GATEWAY_MTLS_MAX_HANDSHAKES_IN_FLIGHT",
                16,
                65_536,
                None,
            ),
            ("BRUTOR_GATEWAY_MTLS_MAX_CONNECTIONS", 64, 1_000_000, None),
            ("BRUTOR_GATEWAY_MTLS_MAX_CHAIN_CERTIFICATES", 2, 10, None),
            (
                "BRUTOR_GATEWAY_MTLS_MAX_CERTIFICATE_BYTES",
                4_096,
                65_536,
                Some(("BRUTOR_GATEWAY_MTLS_MAX_CHAIN_BYTES", "196608")),
            ),
            (
                "BRUTOR_GATEWAY_MTLS_MAX_CHAIN_BYTES",
                8_192,
                196_608,
                Some(("BRUTOR_GATEWAY_MTLS_MAX_CERTIFICATE_BYTES", "4096")),
            ),
        ] {
            let pairs = |value: &str| -> Vec<(&str, String)> {
                let mut pairs = vec![(name, value.to_string())];
                if let Some((other, v)) = extra {
                    pairs.push((other, v.to_string()));
                }
                pairs
            };
            let run = |value: &str| {
                let owned = pairs(value);
                let borrowed: Vec<(&str, &str)> =
                    owned.iter().map(|(n, v)| (*n, v.as_str())).collect();
                read(&borrowed)
            };
            for ok in [low, high] {
                let value = ok.to_string();
                assert!(run(&value).is_ok(), "{name}={value}");
            }
            for bad in [low - 1, high + 1] {
                let value = bad.to_string();
                let refusal = run(&value).expect_err("refused").to_string();
                assert!(
                    refusal.contains(&format!("{name} is not valid")),
                    "{refusal}"
                );
                let accepted = REGISTRY.find(name).expect("registered").accepted;
                assert!(
                    !refusal.replace(accepted, "").contains(&value),
                    "the value is printed: {refusal}"
                );
            }
            let refusal = run("ten").expect_err("refused").to_string();
            assert!(refusal.contains(name), "{refusal}");
        }
        // The lowest chain bytes, with a certificate limit at most as large.
        assert!(
            read(&[
                ("BRUTOR_GATEWAY_MTLS_MAX_CERTIFICATE_BYTES", "8192"),
                ("BRUTOR_GATEWAY_MTLS_MAX_CHAIN_BYTES", "8192"),
            ])
            .is_ok()
        );
    }

    #[test]
    fn a_chain_below_one_certificate_is_refused() {
        let refusal = refused(&[
            ("BRUTOR_GATEWAY_MTLS_MAX_CERTIFICATE_BYTES", "32768"),
            ("BRUTOR_GATEWAY_MTLS_MAX_CHAIN_BYTES", "16384"),
        ]);
        assert!(
            refusal.contains("BRUTOR_GATEWAY_MTLS_MAX_CHAIN_BYTES is not valid"),
            "{refusal}"
        );
        assert!(
            refusal.contains("at least BRUTOR_GATEWAY_MTLS_MAX_CERTIFICATE_BYTES"),
            "{refusal}"
        );
    }

    #[test]
    fn the_mtls_listener_needs_its_files_and_an_https_url() {
        let dir = Dir::new();
        files(&dir);
        let (cert, key, other) = (
            dir.path("server.pem"),
            dir.path("server_key.pem"),
            dir.path("other_key.pem"),
        );
        let addr = ("BRUTOR_GATEWAY_MTLS_LISTEN_ADDR", "127.0.0.1:8443");
        let settings = read(&[
            addr,
            ("BRUTOR_GATEWAY_MTLS_CERT_FILE", &cert),
            ("BRUTOR_GATEWAY_MTLS_KEY_FILE", &key),
        ])
        .expect("accepted");
        let mtls = settings.mtls.expect("the listener");
        assert_eq!(mtls.public_url, "https://localhost:8443");

        let refusal = refused(&[addr]);
        assert!(
            refusal.contains("BRUTOR_GATEWAY_MTLS_CERT_FILE"),
            "{refusal}"
        );
        assert!(
            refusal.contains("BRUTOR_GATEWAY_MTLS_KEY_FILE"),
            "{refusal}"
        );
        let refusal = refused(&[
            addr,
            ("BRUTOR_GATEWAY_MTLS_CERT_FILE", &cert),
            ("BRUTOR_GATEWAY_MTLS_KEY_FILE", &other),
        ]);
        assert!(
            refusal.contains("BRUTOR_GATEWAY_MTLS_KEY_FILE is not valid"),
            "{refusal}"
        );
        let garbage = dir.path("garbage.pem");
        let refusal = refused(&[
            addr,
            ("BRUTOR_GATEWAY_MTLS_CERT_FILE", &garbage),
            ("BRUTOR_GATEWAY_MTLS_KEY_FILE", &key),
        ]);
        assert!(
            refusal.contains("BRUTOR_GATEWAY_MTLS_CERT_FILE is not valid"),
            "{refusal}"
        );
        let refusal = refused(&[
            addr,
            ("BRUTOR_GATEWAY_MTLS_CERT_FILE", &cert),
            ("BRUTOR_GATEWAY_MTLS_KEY_FILE", &key),
            (
                "BRUTOR_GATEWAY_MTLS_PUBLIC_URL",
                "http://gateway.example.com:8443",
            ),
        ]);
        assert!(
            refusal.contains("BRUTOR_GATEWAY_MTLS_PUBLIC_URL is not valid"),
            "{refusal}"
        );
        // Its variables without the address do nothing: refused.
        let refusal = refused(&[("BRUTOR_GATEWAY_MTLS_CERT_FILE", &cert)]);
        assert!(
            refusal.contains("BRUTOR_GATEWAY_MTLS_CERT_FILE is not valid"),
            "{refusal}"
        );
        assert!(!refusal.contains(&cert), "a path is printed: {refusal}");
    }

    #[test]
    fn forwarded_certificates_need_the_pinned_proxy_listener_and_trusted_proxies() {
        let dir = Dir::new();
        files(&dir);
        let (cert, key, ca, pins) = (
            dir.path("server.pem"),
            dir.path("server_key.pem"),
            dir.path("ca.pem"),
            dir.path("pins.txt"),
        );
        let proxy: [(&str, &str); 5] = [
            ("BRUTOR_GATEWAY_PROXY_LISTEN_ADDR", "127.0.0.1:8445"),
            ("BRUTOR_GATEWAY_PROXY_CERT_FILE", &cert),
            ("BRUTOR_GATEWAY_PROXY_KEY_FILE", &key),
            ("BRUTOR_GATEWAY_PROXY_CLIENT_CA_FILE", &ca),
            ("BRUTOR_GATEWAY_PROXY_CLIENT_IDS_FILE", &pins),
        ];
        let with = |extra: &[(&'static str, &'static str)]| {
            let mut pairs: Vec<(&str, &str)> = proxy.to_vec();
            pairs.extend_from_slice(extra);
            pairs
        };
        // envoy with no client certificate for the self-test is refused:
        // without one the self-test cannot tell a sanitising Envoy from one
        // that forwards a client's own header (FORWARD_ONLY).
        let refusal = refused(&with(&[
            ("BRUTOR_FORWARDED_CLIENT_CERT", "envoy"),
            ("BRUTOR_TRUSTED_PROXIES", "10.0.0.0/8"),
        ]));
        assert!(
            refusal.contains("BRUTOR_FORWARDED_CLIENT_CERT_SELF_TEST_CERT_FILE is not valid"),
            "{refusal}"
        );
        let settings = read(&with(&[
            ("BRUTOR_FORWARDED_CLIENT_CERT", "envoy"),
            ("BRUTOR_TRUSTED_PROXIES", "10.0.0.0/8"),
            (
                "BRUTOR_FORWARDED_CLIENT_CERT_SELF_TEST_CERT_FILE",
                leak(&cert),
            ),
            (
                "BRUTOR_FORWARDED_CLIENT_CERT_SELF_TEST_KEY_FILE",
                leak(&key),
            ),
        ]))
        .expect("accepted");
        assert_eq!(settings.forwarded_client_cert, ForwardedClientCert::Envoy);
        let listener = settings.proxy.expect("the listener");
        assert_eq!(listener.client_ids.len(), 2);
        assert_eq!(listener.client_ids_file, PathBuf::from(&pins));

        // The ALB mode does not exist.
        for mode in ["aws_alb", "ENVOY", "on"] {
            let refusal = refused(&[("BRUTOR_FORWARDED_CLIENT_CERT", mode)]);
            assert!(
                refusal.contains("BRUTOR_FORWARDED_CLIENT_CERT is not valid"),
                "{mode}: {refusal}"
            );
        }
        // envoy without the proxy listener, and without trusted proxies.
        let refusal = refused(&[
            ("BRUTOR_FORWARDED_CLIENT_CERT", "envoy"),
            ("BRUTOR_TRUSTED_PROXIES", "10.0.0.1"),
        ]);
        assert!(
            refusal.contains("BRUTOR_GATEWAY_PROXY_LISTEN_ADDR"),
            "{refusal}"
        );
        let refusal = refused(&with(&[("BRUTOR_FORWARDED_CLIENT_CERT", "envoy")]));
        assert!(refusal.contains("BRUTOR_TRUSTED_PROXIES"), "{refusal}");
        // The proxy listener with nothing to forward.
        let refusal = refused(&with(&[("BRUTOR_TRUSTED_PROXIES", "10.0.0.1")]));
        assert!(
            refusal.contains("BRUTOR_FORWARDED_CLIENT_CERT is not valid"),
            "{refusal}"
        );
        // No pins file, an unreadable one, an empty one, a malformed line:
        // each refused naming the variable (and the line), never the
        // content or the path.
        let mut bad_pin = with(&[
            ("BRUTOR_FORWARDED_CLIENT_CERT", "envoy"),
            ("BRUTOR_TRUSTED_PROXIES", "10.0.0.1"),
        ]);
        bad_pin.retain(|(n, _)| *n != "BRUTOR_GATEWAY_PROXY_CLIENT_IDS_FILE");
        let refusal = refused(&bad_pin);
        assert!(
            refusal.contains("BRUTOR_GATEWAY_PROXY_CLIENT_IDS_FILE is not valid"),
            "{refusal}"
        );
        let absent = dir.path("absent.txt");
        let no_pins = dir.path("no-pins.txt");
        let bad_pins = dir.path("bad-pins.txt");
        for (file, problem) in [
            (&absent, "a readable UTF-8 file"),
            (&no_pins, "at least one pin line"),
            (&bad_pins, "line 3 is not a pin"),
        ] {
            let mut pairs = bad_pin.clone();
            pairs.push(("BRUTOR_GATEWAY_PROXY_CLIENT_IDS_FILE", file));
            let refusal = refused(&pairs);
            assert!(
                refusal.contains("BRUTOR_GATEWAY_PROXY_CLIENT_IDS_FILE is not valid")
                    && refusal.contains(problem),
                "{file}: {refusal}"
            );
            assert!(
                !refusal.contains(file.as_str()),
                "a path is printed: {refusal}"
            );
            assert!(
                !refusal.contains("secret-host"),
                "a line is printed: {refusal}"
            );
        }
        // The variable this file replaced is not read (no alias): with it
        // and without the file, the start is refused for the file.
        let mut old_name = bad_pin.clone();
        old_name.push(("BRUTOR_GATEWAY_PROXY_CLIENT_IDS", "dns:envoy.internal"));
        let refusal = refused(&old_name);
        assert!(
            refusal.contains("BRUTOR_GATEWAY_PROXY_CLIENT_IDS_FILE is not valid"),
            "{refusal}"
        );
        // A CA file that is not CA certificates.
        let mut bad_ca = with(&[
            ("BRUTOR_FORWARDED_CLIENT_CERT", "envoy"),
            ("BRUTOR_TRUSTED_PROXIES", "10.0.0.1"),
        ]);
        bad_ca.retain(|(n, _)| *n != "BRUTOR_GATEWAY_PROXY_CLIENT_CA_FILE");
        bad_ca.push((
            "BRUTOR_GATEWAY_PROXY_CLIENT_CA_FILE",
            Box::leak(cert.clone().into_boxed_str()),
        ));
        let refusal = refused(&bad_ca);
        assert!(
            refusal.contains("BRUTOR_GATEWAY_PROXY_CLIENT_CA_FILE is not valid"),
            "{refusal}"
        );
        // A proxy variable without the listen address.
        let refusal = refused(&[("BRUTOR_GATEWAY_PROXY_CLIENT_IDS_FILE", &pins)]);
        assert!(
            refusal.contains("BRUTOR_GATEWAY_PROXY_CLIENT_IDS_FILE is not valid"),
            "{refusal}"
        );
        assert!(
            refusal.contains("BRUTOR_GATEWAY_PROXY_LISTEN_ADDR"),
            "{refusal}"
        );
    }

    #[test]
    fn the_self_test_variables_need_the_mode_and_each_other() {
        let dir = Dir::new();
        files(&dir);
        let (cert, key) = (dir.path("server.pem"), dir.path("server_key.pem"));
        let refusal = refused(&[(
            "BRUTOR_FORWARDED_CLIENT_CERT_SELF_TEST_URL",
            "https://envoy.internal:8443",
        )]);
        assert!(
            refusal.contains("BRUTOR_FORWARDED_CLIENT_CERT_SELF_TEST_URL is not valid"),
            "{refusal}"
        );
        let ca = dir.path("ca.pem");
        let one_pin = dir.path("one-pin.txt");
        let base: Vec<(&str, &str)> = vec![
            ("BRUTOR_GATEWAY_PROXY_LISTEN_ADDR", "127.0.0.1:8445"),
            ("BRUTOR_GATEWAY_PROXY_CERT_FILE", &cert),
            ("BRUTOR_GATEWAY_PROXY_KEY_FILE", &key),
            ("BRUTOR_GATEWAY_PROXY_CLIENT_CA_FILE", &ca),
            ("BRUTOR_GATEWAY_PROXY_CLIENT_IDS_FILE", &one_pin),
            ("BRUTOR_FORWARDED_CLIENT_CERT", "envoy"),
            ("BRUTOR_TRUSTED_PROXIES", "10.0.0.1"),
        ];
        let mut only_cert = base.clone();
        only_cert.push(("BRUTOR_FORWARDED_CLIENT_CERT_SELF_TEST_CERT_FILE", &cert));
        let refusal = refused(&only_cert);
        assert!(
            refusal.contains("BRUTOR_FORWARDED_CLIENT_CERT_SELF_TEST_KEY_FILE is not valid"),
            "{refusal}"
        );
        let mut both = only_cert.clone();
        both.push(("BRUTOR_FORWARDED_CLIENT_CERT_SELF_TEST_KEY_FILE", &key));
        both.push((
            "BRUTOR_FORWARDED_CLIENT_CERT_SELF_TEST_URL",
            "https://envoy.internal:8443/",
        ));
        let settings = read(&both).expect("accepted");
        assert_eq!(
            settings.forwarded_self_test.url.as_deref(),
            Some("https://envoy.internal:8443")
        );
        assert!(settings.forwarded_self_test.client_cert.is_some());
    }
}
