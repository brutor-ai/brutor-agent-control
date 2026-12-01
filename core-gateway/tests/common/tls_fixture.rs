// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The live TLS tests' fixture: a TLS-only Valkey and an HTTPS server whose
//! certificates a CA made for the run signed, and the trust each case runs
//! under. Test code only.
//!
//! `scripts/tls-test-fixture.sh up` (at the repository's root) makes the CA
//! with the product's own `install_ca`, starts the Valkey and writes the
//! variables read here:
//!
//! * `BRUTOR_TEST_TLS_REDIS_URL`: the Valkey, `rediss://localhost:<port>/0`;
//! * `BRUTOR_TEST_TLS_CA`: the installation's CA, which signed its certificate;
//! * `BRUTOR_TEST_TLS_OTHER_CA`: a CA nobody configured;
//! * `BRUTOR_TEST_TLS_SERVER_CERT`, `BRUTOR_TEST_TLS_SERVER_KEY`: the server's
//!   certificate and key, for the HTTPS server a test serves itself
//!   ([`https_server`]).
//!
//! Without them a test is skipped and says so, unless the run says TLS is
//! there (`BRUTOR_TEST_TLS=required`, the CI): then the test fails. Every
//! test reads the fixture through this module and nowhere else (each
//! crate's `tests/tls_fixture_guard.rs`), so none can skip in a run that
//! promised the fixture.
//!
//! Each test runs every case of [`CASES`] in a child process of its own
//! ([`each_case_in_a_child`]): the case's trust is the child's environment
//! (`BRUTOR_EXTRA_CA_FILE`, and `SSL_CERT_FILE` for the system's roots), read
//! by the product's own code as at a start.
//!
//! The same file in the Core Gateway, the KB Uploader, the KB Connector Sync
//! and the MCP Registry (`tests/common/tls_fixture.rs`, included by path
//! where a test needs it), byte for byte after the licence header: the
//! Enterprise services' copies tests hold them together. It names nothing of the crate it is
//! compiled into.

use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Says whether the run provides the fixture: `required` or `optional`.
pub(crate) const REQUIRED_ENV: &str = "BRUTOR_TEST_TLS";
const REDIS_URL_ENV: &str = "BRUTOR_TEST_TLS_REDIS_URL";
const CA_ENV: &str = "BRUTOR_TEST_TLS_CA";
const OTHER_CA_ENV: &str = "BRUTOR_TEST_TLS_OTHER_CA";
const SERVER_CERT_ENV: &str = "BRUTOR_TEST_TLS_SERVER_CERT";
const SERVER_KEY_ENV: &str = "BRUTOR_TEST_TLS_SERVER_KEY";
/// Set in a child: the name of the case it checks.
const CASE_ENV: &str = "BRUTOR_TEST_TLS_CASE";

/// What the fixture script made for this run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Fixture {
    pub redis_url: String,
    pub ca: PathBuf,
    pub other_ca: PathBuf,
    pub server_cert: PathBuf,
    pub server_key: PathBuf,
}

impl Fixture {
    fn ca_file(&self, ca: Ca) -> &Path {
        match ca {
            Ca::Installation => &self.ca,
            Ca::Other => &self.other_ca,
        }
    }
}

/// The fixture, from `lookup` (the process's environment in a test).
/// `Ok(None)`: not there and not required (the test skips). `Err`: required
/// and not there, or a `BRUTOR_TEST_TLS` that is neither value.
pub(crate) fn fixture_from(
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<Option<Fixture>, String> {
    let flag = lookup(REQUIRED_ENV).unwrap_or_default();
    let required = match flag.trim() {
        "" | "optional" => false,
        "required" => true,
        other => {
            return Err(format!(
                "{REQUIRED_ENV}={other} is neither optional nor required"
            ));
        }
    };
    let names = [
        REDIS_URL_ENV,
        CA_ENV,
        OTHER_CA_ENV,
        SERVER_CERT_ENV,
        SERVER_KEY_ENV,
    ];
    let values: Vec<Option<String>> = names
        .iter()
        .map(|name| lookup(name).filter(|v| !v.trim().is_empty()))
        .collect();
    let missing: Vec<&str> = names
        .iter()
        .zip(&values)
        .filter(|(_, v)| v.is_none())
        .map(|(n, _)| *n)
        .collect();
    if !missing.is_empty() {
        if required {
            return Err(format!(
                "{REQUIRED_ENV}=required and {} not set: start the fixture \
                 (scripts/tls-test-fixture.sh up) and export what it writes",
                missing.join(", ")
            ));
        }
        return Ok(None);
    }
    let [url, ca, other, cert, key] = <[Option<String>; 5]>::try_from(values)
        .map_err(|_| "five values".to_string())?
        .map(Option::unwrap_or_default);
    let fixture = Fixture {
        redis_url: url,
        ca: ca.into(),
        other_ca: other.into(),
        server_cert: cert.into(),
        server_key: key.into(),
    };
    for path in [
        &fixture.ca,
        &fixture.other_ca,
        &fixture.server_cert,
        &fixture.server_key,
    ] {
        if !path.is_file() {
            return Err(format!(
                "the TLS fixture names {} and there is no such file",
                path.display()
            ));
        }
    }
    Ok(Some(fixture))
}

/// The fixture of this run, or `None` (the caller returns: skipped, and the
/// reason printed). Panics where the run requires it and it is not there.
pub(crate) fn fixture() -> Option<Fixture> {
    match fixture_from(|name| std::env::var(name).ok()) {
        Ok(Some(fixture)) => Some(fixture),
        Ok(None) => {
            skipped();
            None
        }
        Err(reason) => panic!("{reason}"),
    }
}

/// Record the skip of the running test: a `SKIPPED:` line on stderr and,
/// when `BRUTOR_TEST_SKIP_LOG` names a file, a line in it.
fn skipped() {
    use std::io::Write;

    let test = std::thread::current()
        .name()
        .unwrap_or("unnamed")
        .to_string();
    eprintln!(
        "SKIPPED: {test}: no TLS fixture ({REDIS_URL_ENV} and the rest are not set; \
         scripts/tls-test-fixture.sh up makes one, and {REQUIRED_ENV}=required fails instead)"
    );
    if let Some(log) = std::env::var_os("BRUTOR_TEST_SKIP_LOG").filter(|v| !v.is_empty()) {
        let line = format!("{test}\tthe TLS fixture\t{REDIS_URL_ENV}\n");
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log)
            .and_then(|mut f| f.write_all(line.as_bytes()))
            .unwrap_or_else(|e| panic!("the skip log {log:?} is not writable: {e}"));
    }
}

/// A certificate authority of the fixture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ca {
    /// The installation's: it signed the servers' certificates.
    Installation,
    /// One nobody configured.
    Other,
}

/// The trust one case runs under, and what it must conclude.
#[derive(Debug)]
pub(crate) struct Case {
    pub name: &'static str,
    /// `SSL_CERT_FILE`: the process's system roots. `None`: the platform's own.
    pub system_roots: Option<Ca>,
    /// `BRUTOR_EXTRA_CA_FILE`. `None`: unset.
    pub extra_ca: Option<Ca>,
    /// Whether the server must be trusted.
    pub trusted: bool,
    pub why: &'static str,
}

/// The cases every live TLS test checks, each against the product's own
/// client of the server.
pub(crate) const CASES: [Case; 5] = [
    Case {
        name: "the_installation_ca_is_trusted",
        system_roots: None,
        extra_ca: Some(Ca::Installation),
        trusted: true,
        why: "BRUTOR_EXTRA_CA_FILE holds the CA that signed the server's certificate",
    },
    Case {
        name: "the_system_roots_alone_do_not_trust_it",
        system_roots: None,
        extra_ca: None,
        trusted: false,
        why: "no system store holds a CA made per installation",
    },
    Case {
        name: "an_unknown_ca_is_refused",
        system_roots: None,
        extra_ca: Some(Ca::Other),
        trusted: false,
        why: "BRUTOR_EXTRA_CA_FILE holds a CA that did not sign the server's certificate",
    },
    Case {
        name: "the_system_roots_are_used_without_the_extra_ca",
        system_roots: Some(Ca::Installation),
        extra_ca: None,
        trusted: true,
        why: "the system's roots hold the CA here (SSL_CERT_FILE): the client reads the system's roots",
    },
    Case {
        name: "the_extra_ca_adds_to_the_system_roots",
        system_roots: Some(Ca::Installation),
        extra_ca: Some(Ca::Other),
        trusted: true,
        why: "an extra CA is added to the system's roots: with another one configured, the CA the \
              system holds still verifies the server",
    },
];

/// `module::test` without the crate's name, as the test harness names a test.
pub(crate) fn test_path(module: &str, test: &str) -> String {
    match module.split_once("::") {
        Some((_, rest)) => format!("{rest}::{test}"),
        // At the root of an integration test's crate.
        None => test.to_string(),
    }
}

/// In a child: the case it checks. In the test itself: runs the test `test`
/// (its [`test_path`]) once per case of [`CASES`], each in a child process
/// whose environment is that case's trust and `env`, asserts that each
/// passed, and returns `None`.
pub(crate) fn each_case_in_a_child(
    fixture: &Fixture,
    test: &str,
    env: &[(&str, &str)],
) -> Option<&'static Case> {
    if let Ok(name) = std::env::var(CASE_ENV) {
        let case = CASES
            .iter()
            .find(|c| c.name == name)
            .unwrap_or_else(|| panic!("{CASE_ENV}={name} is no case"));
        return Some(case);
    }
    let exe = std::env::current_exe().expect("the test binary");
    let children: Vec<_> = CASES
        .iter()
        .map(|case| {
            let mut command = std::process::Command::new(&exe);
            command
                .args([test, "--exact", "--nocapture", "--test-threads", "1"])
                .envs(env.iter().copied())
                .env(CASE_ENV, case.name)
                .env_remove("SSL_CERT_DIR")
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());
            match case.system_roots {
                Some(ca) => command.env("SSL_CERT_FILE", fixture.ca_file(ca)),
                None => command.env_remove("SSL_CERT_FILE"),
            };
            match case.extra_ca {
                Some(ca) => command.env("BRUTOR_EXTRA_CA_FILE", fixture.ca_file(ca)),
                None => command.env_remove("BRUTOR_EXTRA_CA_FILE"),
            };
            (case, command.spawn().expect("start the child"))
        })
        .collect();
    let mut failed = Vec::new();
    for (case, child) in children {
        let output = child.wait_with_output().expect("the child's output");
        let stdout = String::from_utf8_lossy(&output.stdout);
        // `1 passed`: a name that matched no test would pass with 0.
        if !(output.status.success() && stdout.contains("1 passed")) {
            failed.push(format!(
                "{} ({}):\n{stdout}\n{}",
                case.name,
                case.why,
                String::from_utf8_lossy(&output.stderr)
            ));
        }
    }
    assert!(failed.is_empty(), "{test}:\n{}", failed.join("\n"));
    None
}

/// An HTTPS server on a loopback port with the fixture's server certificate,
/// answering every request `200` with `body`; its URL, `https://localhost:<port>`.
/// It runs until the process ends.
pub(crate) fn https_server(fixture: &Fixture, body: &'static str) -> String {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    let certs = CertificateDer::pem_file_iter(&fixture.server_cert)
        .expect("the server certificate")
        .collect::<Result<Vec<_>, _>>()
        .expect("the server certificate");
    let key = PrivateKeyDer::from_pem_file(&fixture.server_key).expect("the server key");
    let config = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("the provider's protocol versions")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("the server's TLS configuration"),
    );
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("address").port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let config = config.clone();
            std::thread::spawn(move || serve(stream, config, body));
        }
    });
    format!("https://localhost:{port}")
}

/// One connection: the handshake, one request, `200` with `body`. A client
/// that refuses the certificate ends it at the handshake.
fn serve(stream: std::net::TcpStream, config: Arc<rustls::ServerConfig>, body: &str) {
    use std::io::{Read, Write};

    let timeout = Some(std::time::Duration::from_secs(10));
    let _ = stream.set_read_timeout(timeout);
    let _ = stream.set_write_timeout(timeout);
    let Ok(connection) = rustls::ServerConnection::new(config) else {
        return;
    };
    let mut tls = rustls::StreamOwned::new(connection, stream);
    let mut request = Vec::new();
    let mut buf = [0u8; 4096];
    let head_end = loop {
        match tls.read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => request.extend_from_slice(&buf[..n]),
        }
        if let Some(at) = request.windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
    };
    let head = String::from_utf8_lossy(&request[..head_end]).to_ascii_lowercase();
    let length = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(0);
    while request.len() < head_end + length {
        match tls.read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => request.extend_from_slice(&buf[..n]),
        }
    }
    let response = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = tls.write_all(response.as_bytes());
    tls.conn.send_close_notify();
    let _ = tls.flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lookup<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |name| {
            pairs
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, v)| v.to_string())
        }
    }

    #[test]
    fn without_the_fixture_a_test_skips_unless_the_run_requires_it() {
        for flag in [None, Some(""), Some("optional")] {
            let pairs: Vec<(&str, &str)> =
                flag.map(|f| vec![(REQUIRED_ENV, f)]).unwrap_or_default();
            assert_eq!(fixture_from(lookup(&pairs)), Ok(None), "{flag:?}");
        }
        let refused = fixture_from(lookup(&[(REQUIRED_ENV, "required")])).unwrap_err();
        assert!(
            refused.contains("BRUTOR_TEST_TLS=required")
                && refused.contains(REDIS_URL_ENV)
                && refused.contains(SERVER_KEY_ENV),
            "{refused}"
        );
        let partial = fixture_from(lookup(&[
            (REQUIRED_ENV, "required"),
            (REDIS_URL_ENV, "rediss://localhost:1/0"),
        ]))
        .unwrap_err();
        assert!(
            partial.contains(CA_ENV) && !partial.contains(REDIS_URL_ENV),
            "{partial}"
        );
        let unknown = fixture_from(lookup(&[(REQUIRED_ENV, "sometimes")])).unwrap_err();
        assert!(
            unknown.contains("neither optional nor required"),
            "{unknown}"
        );
    }

    #[test]
    fn a_fixture_that_names_no_file_is_refused_even_where_optional() {
        let refused = fixture_from(lookup(&[
            (REDIS_URL_ENV, "rediss://localhost:1/0"),
            (CA_ENV, "/nonexistent/ca.crt"),
            (OTHER_CA_ENV, "/nonexistent/other.crt"),
            (SERVER_CERT_ENV, "/nonexistent/server.crt"),
            (SERVER_KEY_ENV, "/nonexistent/server.key"),
        ]))
        .unwrap_err();
        assert!(refused.contains("/nonexistent/ca.crt"), "{refused}");
    }

    #[test]
    fn the_cases_cover_trust_refusal_and_addition() {
        assert!(CASES.iter().any(|c| c.extra_ca == Some(Ca::Installation)
            && c.system_roots.is_none()
            && c.trusted));
        assert!(
            CASES
                .iter()
                .any(|c| c.extra_ca.is_none() && c.system_roots.is_none() && !c.trusted)
        );
        assert!(
            CASES
                .iter()
                .any(|c| c.extra_ca == Some(Ca::Other) && c.system_roots.is_none() && !c.trusted)
        );
        assert!(CASES.iter().any(|c| c.extra_ca == Some(Ca::Other)
            && c.system_roots == Some(Ca::Installation)
            && c.trusted));
    }

    /// The run requires TLS (the CI): the fixture is there and its server
    /// answers TLS. Where it does not require it, nothing to check.
    #[test]
    fn where_the_run_requires_tls_the_fixture_is_there() {
        if std::env::var(REQUIRED_ENV).as_deref() != Ok("required") {
            return;
        }
        let fixture = fixture().expect("required: fixture() panics instead");
        assert!(
            fixture.redis_url.starts_with("rediss://"),
            "{}",
            fixture.redis_url
        );
    }
}
