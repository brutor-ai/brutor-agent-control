// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The egress proxy (`BRUTOR_OUTBOUND_PROXY`), live: the outbound-policy
//! clients through a real forward proxy (`common/connect_proxy.rs`, a
//! CONNECT proxy in the test) to HTTPS destinations whose certificate the
//! installation's CA signed (the TLS fixture, `scripts/tls-test-fixture.sh`).
//!
//! **What was true.** The gateway read no proxy setting of its own, and
//! reqwest's clients honoured the process's `HTTPS_PROXY`: a client of an
//! administrator's destination then handed the destination's name to that
//! proxy, and the outbound policy's resolver, which judges every address a
//! name resolves to, never saw it. A name that resolves to a private address
//! went out through the proxy unjudged
//! ([`a_refused_destination_never_reaches_the_proxy`] failed: the loopback
//! destination answered through the ambient proxy).
//!
//! Each test runs its client in a child process ([`in_a_child`]), whose
//! environment is the deployment's (the variables are read once, as at a
//! start) and whose log, at debug level, comes back to the test: the proxy
//! and the destinations run in the test, which checks what the proxy saw.
//! Skipped without the TLS fixture; a failure where the run requires it
//! (`BRUTOR_TEST_TLS=required`).
//!
//! The destinations the proxy is asked for are named
//! `egress-destination.localhost` ([`proxied`]): a loopback name (every
//! name under `.localhost` is reserved for loopback; the fixture's
//! certificate names it) that is not `localhost` itself. The
//! gateway never sends this machine's own addresses (`localhost`, loopback
//! and link-local literals) through a proxy, which would reach its own, so a
//! destination at `localhost` is connected directly.

#[path = "common/connect_proxy.rs"]
mod connect_proxy;
#[path = "common/tls_fixture.rs"]
mod tls;

use std::path::PathBuf;

use brutor_gateway_core::services::outbound_policy::{self, OutboundPolicy};
use connect_proxy::{Answer, ConnectProxy, basic};

/// Set in a child: it runs the test's own part.
const CHILD: &str = "BRUTOR_EGRESS_TEST_CHILD";
/// The destinations a child is given, by the test.
const TARGET: &str = "BRUTOR_EGRESS_TEST_TARGET";
const OTHER: &str = "BRUTOR_EGRESS_TEST_OTHER";
const PASSWORD: &str = "s3cret-proxy-password";

/// In the child: `true`, with its log (debug level, every library's) on
/// stderr. In the test: runs the test `test` in a child process with `env`
/// added, asserts it passed, and returns `false` with the child's output.
fn in_a_child(test: &str, env: &[(&str, &str)]) -> Result<(), String> {
    if std::env::var_os(CHILD).is_some() {
        let _ = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(std::io::stderr)
            .try_init();
        return Ok(());
    }
    let output = std::process::Command::new(std::env::current_exe().expect("the test binary"))
        .args([test, "--exact", "--nocapture", "--test-threads", "1"])
        .envs(env.iter().copied())
        .env(CHILD, "1")
        .env_remove("SSL_CERT_FILE")
        .env_remove("SSL_CERT_DIR")
        .output()
        .expect("run the child");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{test} in a child:\n{stdout}\n{stderr}"
    );
    Err(format!("{stdout}\n{stderr}"))
}

/// Every error in `err`'s source chain, displayed.
fn chain(err: &dyn std::error::Error) -> String {
    let mut out = err.to_string();
    let mut cur = err.source();
    while let Some(e) = cur {
        out.push_str(" / ");
        out.push_str(&e.to_string());
        cur = e.source();
    }
    out
}

fn client(builder: reqwest::ClientBuilder) -> reqwest::Client {
    builder
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .expect("the client")
}

/// A client of a policy that allows no private destination.
fn client_refusing() -> reqwest::Client {
    client(outbound_policy::client_builder_with(
        OutboundPolicy::default(),
    ))
}

/// `env` as the child takes it.
fn refs<'a>(env: &'a [(&'static str, String)]) -> Vec<(&'static str, &'a str)> {
    env.iter().map(|(k, v)| (*k, v.as_str())).collect()
}

fn var(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name}"))
}

/// The loopback name the proxy is asked for: not `localhost`, which the
/// gateway never sends through a proxy.
const PROXIED_NAME: &str = "egress-destination.localhost";

/// `url` (`https://localhost:<port>…`, a server of the test's) under
/// [`PROXIED_NAME`]: the same server, a destination the gateway proxies.
fn proxied(url: &str) -> String {
    let rest = url
        .strip_prefix("https://localhost:")
        .unwrap_or_else(|| panic!("a server of the test's: {url}"));
    format!("https://{PROXIED_NAME}:{rest}")
}

fn path(p: &std::path::Path) -> String {
    p.to_string_lossy().into_owned()
}

/// A credentials file for the proxy, in a directory of this test's.
fn credentials(test: &str, content: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("brutor-egress-{test}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("proxy-credentials");
    std::fs::write(&file, content).unwrap();
    file
}

/// What no log line may hold: the password, and the header it is sent in.
fn assert_no_credentials(output: &str, password: &str) {
    assert!(
        !output.contains(password),
        "the password was logged:\n{output}"
    );
    let header = basic("egress-user", password);
    let encoded = header.trim_start_matches("Basic ");
    assert!(
        !output.contains(encoded),
        "the credentials were logged:\n{output}"
    );
}

/// `BRUTOR_OUTBOUND_PROXY` carries an administrator's HTTPS destination:
/// the proxy is asked for `CONNECT <host>:<port>` with the credentials of
/// `BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE`; what it relays is TLS, never
/// the request; the destination's certificate is verified end to end (under
/// a CA that did not sign it the request fails, though the tunnel was made);
/// and neither the password nor the header is logged.
#[tokio::test]
async fn the_outbound_proxy_carries_an_administrator_destination() {
    const TEST: &str = "the_outbound_proxy_carries_an_administrator_destination";
    let Some(fixture) = tls::fixture() else {
        return;
    };
    let proxy = ConnectProxy::start(Answer::Tunnel, None);
    let destination = proxied(&tls::https_server(&fixture, r#"{"through":"the proxy"}"#));
    let file = path(&credentials(TEST, &format!("egress-user:{PASSWORD}\n")));
    let proxy_url = proxy.url(false);
    let ca = path(&fixture.ca);
    let target = format!("{destination}/brutor-plaintext-marker");
    if let Err(output) = in_a_child(
        TEST,
        &[
            ("BRUTOR_OUTBOUND_PROXY", proxy_url.as_str()),
            ("BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE", file.as_str()),
            ("BRUTOR_EXTRA_CA_FILE", ca.as_str()),
            (TARGET, target.as_str()),
        ],
    ) {
        let seen = proxy.seen();
        let authority = destination.trim_start_matches("https://");
        assert_eq!(seen.connects.len(), 1, "{seen:?}");
        let connect = &seen.connects[0];
        assert_eq!(connect.authority, authority);
        assert_eq!(
            connect.proxy_authorization.as_deref(),
            Some(basic("egress-user", PASSWORD).as_str())
        );
        // A TLS handshake record, and nothing of the request in clear.
        assert_eq!(&connect.client_bytes[..2], &[0x16, 0x03], "{connect:?}");
        let relayed = String::from_utf8_lossy(&connect.client_bytes);
        assert!(!relayed.contains("brutor-plaintext-marker"), "{relayed}");
        assert_no_credentials(&output, PASSWORD);
        return;
    }
    // The process's policy: the tests allow loopback (nextest's setup).
    let response = client(outbound_policy::client_builder())
        .get(var(TARGET))
        .header("x-brutor-marker", "brutor-plaintext-marker")
        .send()
        .await
        .expect("the destination, through the proxy");
    assert!(response.status().is_success(), "{}", response.status());
    assert_eq!(response.text().await.unwrap(), r#"{"through":"the proxy"}"#);
}

/// TLS runs end to end to the destination, verified with the installation's
/// trust, through the proxy: under each trust case (`tls::CASES`) the
/// destination is reached where the trust holds the CA that signed its
/// certificate and refused at the certificate everywhere else, though the
/// proxy opened the tunnel every time.
#[tokio::test]
async fn the_destination_is_verified_end_to_end_through_the_proxy() {
    let Some(fixture) = tls::fixture() else {
        return;
    };
    let test = tls::test_path(
        module_path!(),
        "the_destination_is_verified_end_to_end_through_the_proxy",
    );
    let proxy = ConnectProxy::start(Answer::Tunnel, None);
    let destination = proxied(&tls::https_server(&fixture, "{}"));
    let proxy_url = proxy.url(false);
    let env = [
        ("BRUTOR_OUTBOUND_PROXY", proxy_url.as_str()),
        (TARGET, destination.as_str()),
    ];
    let Some(case) = tls::each_case_in_a_child(&fixture, &test, &env) else {
        let seen = proxy.seen();
        assert_eq!(
            seen.connects.len(),
            tls::CASES.len(),
            "a tunnel per case: {seen:?}"
        );
        return;
    };
    match client(outbound_policy::client_builder())
        .get(var(TARGET))
        .send()
        .await
    {
        Ok(response) => {
            assert!(case.trusted, "{}: trusted ({})", case.name, case.why);
            assert!(response.status().is_success());
        }
        Err(refused) => {
            assert!(
                !case.trusted,
                "{}: refused ({}): {refused:?}",
                case.name, case.why
            );
            assert!(
                format!("{refused:?}").contains("InvalidCertificate"),
                "not a refused certificate: {refused:?}"
            );
        }
    }
}

/// A destination the outbound policy refuses is refused before the proxy
/// is contacted: a name the proxy would be asked for that resolves to
/// loopback (under a policy that does not allow it; the relay judges it),
/// `localhost` (never proxied: refused on the direct path), a private
/// address, the metadata address. Each refusal names its destination. An
/// ambient `HTTPS_PROXY` that names the same proxy routes nothing either: a
/// client of the installation's own services connects directly.
#[tokio::test]
async fn a_refused_destination_never_reaches_the_proxy() {
    const TEST: &str = "a_refused_destination_never_reaches_the_proxy";
    let Some(fixture) = tls::fixture() else {
        return;
    };
    let proxy = ConnectProxy::start(Answer::Tunnel, None);
    let destination = tls::https_server(&fixture, "{}");
    let proxy_url = proxy.url(false);
    let ca = path(&fixture.ca);
    if let Err(output) = in_a_child(
        TEST,
        &[
            ("BRUTOR_OUTBOUND_PROXY", proxy_url.as_str()),
            ("HTTPS_PROXY", proxy_url.as_str()),
            ("BRUTOR_EXTRA_CA_FILE", ca.as_str()),
            (TARGET, destination.as_str()),
            (OTHER, proxied(&destination).as_str()),
        ],
    ) {
        assert_eq!(proxy.seen().accepted, 0, "the proxy was contacted");
        for host in [PROXIED_NAME, "localhost", "10.0.0.1", "169.254.169.254"] {
            assert!(
                output.contains(&format!("outbound destination '{host}' refused by policy")),
                "{host}:\n{output}"
            );
        }
        return;
    }
    let refusing = client(outbound_policy::client_builder_with(
        OutboundPolicy::default(),
    ));
    for url in [
        var(OTHER),
        var(TARGET),
        "https://10.0.0.1/".into(),
        "https://169.254.169.254/latest/meta-data/".into(),
    ] {
        let refused = refusing
            .get(&url)
            .send()
            .await
            .expect_err("a destination the policy refuses");
        assert!(refused.is_connect(), "{url}: {}", chain(&refused));
        // For the test's assertions on what the refusal says.
        eprintln!("refused {url}: {}", chain(&refused));
    }
    // The installation's own services: no proxy at all.
    let first_party = client(brutor_gateway_core::services::extra_ca::apply(
        reqwest::Client::builder(),
    ));
    let response = first_party.get(var(TARGET)).send().await.expect("direct");
    assert!(response.status().is_success());
}

/// `BRUTOR_OUTBOUND_NO_PROXY` hosts and `http://` destinations are
/// connected directly (still under the policy); the proxy sees neither.
#[tokio::test]
async fn bypassed_and_plain_http_destinations_are_connected_directly() {
    const TEST: &str = "bypassed_and_plain_http_destinations_are_connected_directly";
    let Some(fixture) = tls::fixture() else {
        return;
    };
    let proxy = ConnectProxy::start(Answer::Tunnel, None);
    let destination = proxied(&tls::https_server(&fixture, "{}"));
    let plain = connect_proxy::http_server("plain");
    let proxy_url = proxy.url(false);
    let ca = path(&fixture.ca);
    if in_a_child(
        TEST,
        &[
            ("BRUTOR_OUTBOUND_PROXY", proxy_url.as_str()),
            ("BRUTOR_OUTBOUND_NO_PROXY", PROXIED_NAME),
            ("BRUTOR_EXTRA_CA_FILE", ca.as_str()),
            (TARGET, destination.as_str()),
            (OTHER, plain.as_str()),
        ],
    )
    .is_err()
    {
        assert_eq!(proxy.seen().accepted, 0, "the proxy was contacted");
        return;
    }
    let client = client(outbound_policy::client_builder());
    for url in [var(TARGET), var(OTHER)] {
        let response = client.get(&url).send().await.expect("direct");
        assert!(response.status().is_success(), "{url}");
    }
    // Still under the policy: a bypassed name it refuses stays refused.
    let refused = client_refusing()
        .get(var(TARGET))
        .send()
        .await
        .expect_err("a loopback name the policy refuses");
    assert!(
        chain(&refused).contains("refused by policy"),
        "{}",
        chain(&refused)
    );
}

/// A redirect to a refused host is blocked: the proxy saw the first
/// destination only. Through a client that follows redirects across
/// origins and one that refuses them.
#[tokio::test]
async fn a_redirect_to_a_refused_host_is_blocked() {
    const TEST: &str = "a_redirect_to_a_refused_host_is_blocked";
    let Some(fixture) = tls::fixture() else {
        return;
    };
    let proxy = ConnectProxy::start(Answer::Tunnel, None);
    let metadata = proxied(&connect_proxy::https_redirect(
        &fixture.server_cert,
        &fixture.server_key,
        "https://169.254.169.254/latest/meta-data/",
    ));
    let loopback_port = metadata.rsplit(':').next().unwrap().to_string();
    let to_loopback = proxied(&connect_proxy::https_redirect(
        &fixture.server_cert,
        &fixture.server_key,
        &format!("https://127.0.0.1:{loopback_port}/"),
    ));
    let proxy_url = proxy.url(false);
    let ca = path(&fixture.ca);
    if in_a_child(
        TEST,
        &[
            ("BRUTOR_OUTBOUND_PROXY", proxy_url.as_str()),
            ("BRUTOR_EXTRA_CA_FILE", ca.as_str()),
            (TARGET, metadata.as_str()),
            (OTHER, to_loopback.as_str()),
        ],
    )
    .is_err()
    {
        let seen = proxy.seen();
        let authorities: Vec<&str> = seen.connects.iter().map(|c| c.authority.as_str()).collect();
        let first = metadata.trim_start_matches("https://");
        let second = to_loopback.trim_start_matches("https://");
        assert_eq!(authorities, vec![first, first, second], "{seen:?}");
        return;
    }
    // Loopback allowed: the name resolves to `::1` and `127.0.0.1`.
    let loopback = OutboundPolicy::with_allowed(&["localhost", "127.0.0.0/8", "::1"]).unwrap();
    for builder in [
        outbound_policy::public_fetch_builder_with(loopback.clone()),
        outbound_policy::client_builder_with(loopback),
    ] {
        let refused = client(builder)
            .get(var(TARGET))
            .send()
            .await
            .expect_err("a redirect to the metadata address");
        assert!(refused.is_redirect(), "{}", chain(&refused));
    }
    // The name only: its loopback address as a literal is refused.
    let by_name = OutboundPolicy::with_allowed(&[PROXIED_NAME]).unwrap();
    let refused = client(outbound_policy::public_fetch_builder_with(by_name))
        .get(var(OTHER))
        .send()
        .await
        .expect_err("a redirect to a loopback address");
    assert!(
        chain(&refused).contains("refused by policy"),
        "{}",
        chain(&refused)
    );
}

/// An `https://` proxy: TLS to the proxy first, verified against the
/// installation's trust; under a CA that did not sign the proxy's
/// certificate, the tunnel is never asked for.
#[tokio::test]
async fn an_https_proxy_is_verified_before_it_is_asked() {
    const TEST: &str = "an_https_proxy_is_verified_before_it_is_asked";
    let Some(fixture) = tls::fixture() else {
        return;
    };
    let proxy = ConnectProxy::start_tls(
        &fixture.server_cert,
        &fixture.server_key,
        Answer::Tunnel,
        None,
    );
    let destination = proxied(&tls::https_server(&fixture, "{}"));
    let proxy_url = proxy.url(true);
    let (ca, other) = (path(&fixture.ca), path(&fixture.other_ca));
    let env = |ca: &str, untrusted: bool| {
        let mut env = vec![
            ("BRUTOR_OUTBOUND_PROXY", proxy_url.clone()),
            ("BRUTOR_EXTRA_CA_FILE", ca.to_string()),
            (TARGET, destination.clone()),
        ];
        if untrusted {
            env.push((OTHER, "untrusted".into()));
        }
        env
    };
    let (trusted, untrusted) = (env(&ca, false), env(&other, true));
    let (trusted, untrusted) = (refs(&trusted), refs(&untrusted));
    if in_a_child(TEST, &trusted).is_err() {
        assert_eq!(proxy.seen().connects.len(), 1, "{:?}", proxy.seen());
        let output = in_a_child(TEST, &untrusted).unwrap_err();
        let seen = proxy.seen();
        assert_eq!(
            seen.connects.len(),
            1,
            "a tunnel past a refused proxy: {seen:?}"
        );
        assert!(seen.tls_failures >= 1, "{seen:?}");
        assert!(
            output.contains("the egress proxy cannot be reached"),
            "{output}"
        );
        return;
    }
    let sent = client(outbound_policy::client_builder())
        .get(var(TARGET))
        .send()
        .await;
    if std::env::var_os(OTHER).is_some() {
        let refused = sent.expect_err("a proxy the trust does not hold");
        assert!(refused.is_connect(), "{}", chain(&refused));
    } else {
        assert!(sent.expect("through the proxy").status().is_success());
    }
}

/// A proxy that refuses the credentials (`407`): an error that says so,
/// the relay's log names the proxy and the status, and the credentials are
/// nowhere in either.
#[tokio::test]
async fn refused_credentials_are_an_error_that_shows_none() {
    const TEST: &str = "refused_credentials_are_an_error_that_shows_none";
    const WRONG: &str = "wrong-proxy-password";
    let Some(fixture) = tls::fixture() else {
        return;
    };
    let proxy = ConnectProxy::start(Answer::Tunnel, Some(basic("egress-user", PASSWORD)));
    let destination = proxied(&tls::https_server(&fixture, "{}"));
    let file = path(&credentials(TEST, &format!("egress-user:{WRONG}")));
    let proxy_url = proxy.url(false);
    let ca = path(&fixture.ca);
    if let Err(output) = in_a_child(
        TEST,
        &[
            ("BRUTOR_OUTBOUND_PROXY", proxy_url.as_str()),
            ("BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE", file.as_str()),
            ("BRUTOR_EXTRA_CA_FILE", ca.as_str()),
            (TARGET, destination.as_str()),
        ],
    ) {
        let seen = proxy.seen();
        assert_eq!(seen.connects.len(), 1, "{seen:?}");
        assert_eq!(
            seen.connects[0].proxy_authorization.as_deref(),
            Some(basic("egress-user", WRONG).as_str())
        );
        assert!(
            output.contains("the egress proxy refused the tunnel")
                && output.contains("407")
                && output.contains(&proxy.addr.to_string()),
            "{output}"
        );
        assert_no_credentials(&output, WRONG);
        return;
    }
    let refused = client(outbound_policy::client_builder())
        .get(var(TARGET))
        .send()
        .await
        .expect_err("credentials the proxy refuses");
    let said = chain(&refused);
    assert!(said.contains("proxy authorization required"), "{said}");
    assert!(!said.contains(WRONG), "{said}");
}

/// A proxy that refuses the tunnel (`403`): a connection error, and the
/// relay's log names the proxy and the status.
#[tokio::test]
async fn a_tunnel_the_proxy_refuses_is_an_error_naming_the_proxy() {
    const TEST: &str = "a_tunnel_the_proxy_refuses_is_an_error_naming_the_proxy";
    let Some(fixture) = tls::fixture() else {
        return;
    };
    let proxy = ConnectProxy::start(Answer::Status(403), None);
    let destination = proxied(&tls::https_server(&fixture, "{}"));
    let proxy_url = proxy.url(false);
    let ca = path(&fixture.ca);
    if let Err(output) = in_a_child(
        TEST,
        &[
            ("BRUTOR_OUTBOUND_PROXY", proxy_url.as_str()),
            ("BRUTOR_EXTRA_CA_FILE", ca.as_str()),
            (TARGET, destination.as_str()),
        ],
    ) {
        assert_eq!(proxy.seen().connects.len(), 1);
        assert!(
            output.contains("the egress proxy refused the tunnel")
                && output.contains("403")
                && output.contains(&proxy.addr.to_string()),
            "{output}"
        );
        return;
    }
    let refused = client(outbound_policy::client_builder())
        .get(var(TARGET))
        .send()
        .await
        .expect_err("a tunnel the proxy refuses");
    assert!(refused.is_connect(), "{}", chain(&refused));
}
