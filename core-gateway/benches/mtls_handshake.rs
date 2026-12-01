// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! What the TLS listeners cost, measured to fix their handshake limits
//! (`BRUTOR_GATEWAY_MTLS_*`) and to hold the per-request certificate check
//! to its budget. On loopback, with certificates minted at start:
//!
//! * `handshake/<alg>/<n>`: one full mTLS handshake (TLS 1.3, a client
//!   chain of `n` certificates: leaf and `n − 1` intermediates, ECDSA P-256
//!   or RSA-2048 throughout) against the mTLS listener, the server on one
//!   core: p50, p99, p99.9 and handshakes per second (several clients at
//!   once, the server on its one core). Budget: ECDSA P-256, one
//!   certificate, p99 < 5 ms.
//! * `request_check/cached`: the per-request verification of a direct
//!   certificate on an established connection (rules 9 to 12d, the chain
//!   building kept by the connection). Budget: p99 < 0.05 ms.
//!   `request_check/uncached`: the same with the chain built (the first
//!   request of a connection, or after a bundle change), reported.
//! * `memory/in_flight/<n>`: the resident memory each handshake in progress
//!   costs (RSS delta with `n` clients stalled after their ClientHello).
//! * `memory/idle_connection/<n>`: the resident memory each established,
//!   idle HTTP/1.1 connection costs.
//!
//! Then the rules that fix the defaults are judged against the figures:
//! timeout ≥ 20 × the p99.9 of a 5-certificate RSA chain and ≥ 10 s;
//! in flight × per-handshake memory ≤ 64 MiB; connections × per-idle
//! memory ≤ 512 MiB. `benches/README.md` records a run.
//!
//! `cargo bench --bench mtls_handshake` (`-- --quick` halves the samples).

#[path = "../tests/support/mtls_pki.rs"]
mod mtls_pki;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::routing::get;
use brutor_gateway_core::mtls::listener::TlsListener;
use brutor_gateway_core::mtls::server_config::ListenerTls;
use brutor_gateway_core::mtls::{
    CertificateTrust, ConnectionState, HandshakeLimits, VerifiedPeer, svid,
};
use mtls_pki::{Ca, Leaf, P256, RSA2048, TempDir, TestTrust};
use rcgen::SignatureAlgorithm;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

const ID: &str = "spiffe://example.org/ns/loans/sa/screener";

struct Server {
    addr: SocketAddr,
    server_ca: Ca,
    _dir: TempDir,
    shutdown: CancellationToken,
}

/// The mTLS listener on a runtime of its own with one worker thread: the
/// figures are one core's.
fn serve(trust: Arc<TestTrust>, limits: HandshakeLimits) -> Server {
    let server_ca = Ca::root("bench server CA", P256, 30);
    let leaf = mtls_pki::server(&server_ca, &["localhost"]);
    let dir = TempDir::new();
    let (cert, key) = mtls_pki::server_files(&dir, "server", &leaf, &[]);
    let tls = Arc::new(
        ListenerTls::mtls(cert, key, trust as Arc<dyn CertificateTrust>, limits).expect("tls"),
    );
    let shutdown = CancellationToken::new();
    let (tx, rx) = std::sync::mpsc::channel();
    let token = shutdown.clone();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async move {
            let tcp = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            tx.send(tcp.local_addr().expect("addr")).expect("send");
            let app = Router::new().route("/", get(|| async { "ok" }));
            TlsListener::new(tcp, tls, limits).serve(app, token).await;
        });
    });
    let addr = rx.recv().expect("the server's address");
    Server {
        addr,
        server_ca,
        _dir: dir,
        shutdown,
    }
}

/// A client chain of `n` certificates under `root`, all of `alg`.
fn chain(
    root: &Ca,
    alg: &'static SignatureAlgorithm,
    n: usize,
) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let mut issuers: Vec<Ca> = Vec::new();
    for i in 1..n {
        let next = match issuers.last() {
            Some(last) => last.intermediate(&format!("intermediate {i}"), alg),
            None => root.intermediate(&format!("intermediate {i}"), alg),
        };
        issuers.push(next);
    }
    let issuer = issuers.last().unwrap_or(root);
    let leaf: Leaf = mtls_pki::svid_with(
        issuer,
        ID,
        alg,
        time::Duration::seconds(10),
        time::Duration::minutes(30),
    );
    let mut certificates = vec![leaf.der.clone()];
    certificates.extend(issuers.iter().rev().map(|c| c.der.clone()));
    (certificates, leaf.key_der())
}

fn percentile(sorted: &[Duration], p: f64) -> Duration {
    let at = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[at.min(sorted.len() - 1)]
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

/// One full handshake and one request on it.
async fn handshake(addr: SocketAddr, config: Arc<rustls::ClientConfig>) {
    let mut stream = mtls_pki::connect(addr, config).await.expect("handshake");
    stream
        .write_all(b"GET / HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n")
        .await
        .expect("request");
    let mut response = Vec::new();
    let _ = stream.read_to_end(&mut response).await;
    assert!(
        response.starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&response)
    );
}

struct Handshakes {
    p50: Duration,
    p99: Duration,
    p999: Duration,
    per_second: f64,
}

fn measure_handshakes(
    client_runtime: &tokio::runtime::Runtime,
    alg: &'static SignatureAlgorithm,
    n: usize,
    samples: usize,
) -> Handshakes {
    let root = Ca::root("bench root", alg, 30);
    let trust = TestTrust::new();
    trust.trust("tenant-a", "example.org", "idp-a", vec![root.authority()]);
    let server = serve(trust, HandshakeLimits::DEFAULT);
    let config = mtls_pki::client_config(
        &server.server_ca,
        Some(chain(&root, alg, n)),
        &[b"http/1.1"],
    );
    let addr = server.addr;
    let (latencies, per_second) = client_runtime.block_on(async {
        // Warm up.
        for _ in 0..20 {
            handshake(addr, config.clone()).await;
        }
        // Latency: one at a time.
        let mut latencies = Vec::with_capacity(samples);
        for _ in 0..samples {
            let started = Instant::now();
            handshake(addr, config.clone()).await;
            latencies.push(started.elapsed());
        }
        // Throughput: eight clients at once against the one server core.
        let total = samples.max(400);
        let started = Instant::now();
        let mut clients = Vec::new();
        for _ in 0..8 {
            let config = config.clone();
            clients.push(tokio::spawn(async move {
                for _ in 0..total / 8 {
                    handshake(addr, config.clone()).await;
                }
            }));
        }
        for client in clients {
            client.await.expect("client");
        }
        let per_second = (total / 8 * 8) as f64 / started.elapsed().as_secs_f64();
        (latencies, per_second)
    });
    server.shutdown.cancel();
    let mut sorted = latencies;
    sorted.sort();
    Handshakes {
        p50: percentile(&sorted, 0.50),
        p99: percentile(&sorted, 0.99),
        p999: percentile(&sorted, 0.999),
        per_second,
    }
}

/// This process's resident memory, bytes.
fn rss() -> u64 {
    let output = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .expect("ps");
    String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse::<u64>()
        .expect("rss in KiB")
        * 1024
}

/// What the client process of a memory measurement does.
const ROLE: &str = "BRUTOR_MTLS_BENCH_CLIENT";

/// The client side of a memory measurement, in a process of its own so that
/// the server's resident memory is the bench process's alone: `n`
/// connections to `addr`, either stalled after their ClientHello
/// (`stalled`) or established and idle after one request (`idle`). Prints
/// `ready` once they are all open and holds them until stdin closes.
fn client_process() {
    let args: Vec<String> = std::env::var(ROLE)
        .expect("role")
        .split(' ')
        .map(str::to_string)
        .collect();
    let (mode, addr, n, dir) = (
        args[0].clone(),
        args[1].parse::<SocketAddr>().expect("addr"),
        args[2].parse::<usize>().expect("n"),
        std::path::PathBuf::from(&args[3]),
    );
    let read = |name: &str| std::fs::read(dir.join(name)).expect(name);
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(read("server_ca.der")))
        .expect("root");
    let chain = vec![CertificateDer::from(read("client.der"))];
    let key = PrivateKeyDer::try_from(read("client_key.der")).expect("key");
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .expect("tls 1.3")
    .with_root_certificates(roots)
    .with_client_auth_cert(chain, key)
    .expect("client cert");
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let config = Arc::new(config);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async move {
        let mut held: Vec<Box<dyn std::any::Any + Send>> = Vec::with_capacity(n);
        for _ in 0..n {
            if mode == "stalled" {
                let mut tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
                let mut client = rustls::ClientConnection::new(
                    config.clone(),
                    rustls::pki_types::ServerName::try_from("localhost").expect("name"),
                )
                .expect("client");
                let mut hello = Vec::new();
                client.write_tls(&mut hello).expect("hello");
                tcp.write_all(&hello).await.expect("sent");
                // The server answers up to its CertificateRequest and waits
                // for the client's Finished, which never comes.
                let mut answer = [0u8; 8192];
                let _ =
                    tokio::time::timeout(Duration::from_millis(500), tcp.read(&mut answer)).await;
                held.push(Box::new((tcp, client)));
            } else {
                let mut stream = mtls_pki::connect(addr, config.clone())
                    .await
                    .expect("handshake");
                stream
                    .write_all(b"GET / HTTP/1.1\r\nhost: localhost\r\n\r\n")
                    .await
                    .expect("request");
                let mut answer = [0u8; 512];
                let _ = stream.read(&mut answer).await;
                held.push(Box::new(stream));
            }
        }
        println!("ready");
        let mut line = String::new();
        let _ = std::io::stdin().read_line(&mut line);
        drop(held);
    });
}

/// What the server process of a memory measurement does.
const SERVER_ROLE: &str = "BRUTOR_MTLS_BENCH_SERVER";

/// The server side of a memory measurement, in a fresh process (an
/// allocator that already holds freed memory would hide what connections
/// cost): mints the PKI into the directory it is given, serves, prints
/// `addr <address>`, then answers `rss` with its resident memory until
/// `quit`.
fn server_process() {
    use std::io::{BufRead, Write};
    let args: Vec<String> = std::env::var(SERVER_ROLE)
        .expect("role")
        .split(' ')
        .map(str::to_string)
        .collect();
    let n: usize = args[0].parse().expect("n");
    let dir = std::path::PathBuf::from(&args[1]);
    let root = Ca::root("bench root", P256, 30);
    let trust = TestTrust::new();
    trust.trust("tenant-a", "example.org", "idp-a", vec![root.authority()]);
    let limits = HandshakeLimits {
        max_handshakes_in_flight: n + 16,
        max_connections: n + 16,
        handshake_timeout: Duration::from_secs(60),
        ..HandshakeLimits::DEFAULT
    };
    let server = serve(trust, limits);
    let leaf = mtls_pki::svid(&root, ID);
    std::fs::write(dir.join("server_ca.der"), server.server_ca.der.as_ref()).expect("write");
    std::fs::write(dir.join("client.der"), leaf.der.as_ref()).expect("write");
    std::fs::write(dir.join("client_key.der"), leaf.key.serialize_der()).expect("write");
    println!("addr {}", server.addr);
    std::io::stdout().flush().expect("flush");
    for line in std::io::stdin().lock().lines() {
        match line.expect("line").trim() {
            "rss" => {
                println!("{}", rss());
                std::io::stdout().flush().expect("flush");
            }
            _ => break,
        }
    }
    server.shutdown.cancel();
}

/// The server's resident memory per connection with `n` connections of
/// `mode` held open, the server and the client each in a process of its
/// own.
fn measure_memory(mode: &str, n: usize) -> f64 {
    use std::io::{BufRead, Write};
    let dir = TempDir::new();
    let exe = std::env::current_exe().expect("exe");
    let mut server = std::process::Command::new(&exe)
        .env(SERVER_ROLE, format!("{n} {}", dir.0.display()))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("the server process");
    let mut to_server = server.stdin.take().expect("stdin");
    let mut from_server = std::io::BufReader::new(server.stdout.take().expect("stdout"));
    let mut line = String::new();
    from_server.read_line(&mut line).expect("addr");
    let addr = line
        .trim()
        .strip_prefix("addr ")
        .expect("addr line")
        .to_string();
    let mut ask_rss = || -> u64 {
        writeln!(to_server, "rss").expect("ask");
        let mut answer = String::new();
        from_server.read_line(&mut answer).expect("rss");
        answer.trim().parse().expect("bytes")
    };
    std::thread::sleep(Duration::from_millis(500));
    let before = ask_rss();
    let mut client = std::process::Command::new(&exe)
        .env(ROLE, format!("{mode} {addr} {n} {}", dir.0.display()))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("the client process");
    let mut ready = String::new();
    std::io::BufReader::new(client.stdout.take().expect("stdout"))
        .read_line(&mut ready)
        .expect("ready");
    assert_eq!(ready.trim(), "ready");
    std::thread::sleep(Duration::from_millis(1_000));
    let after = ask_rss();
    let _ = client.stdin.take().expect("stdin").write_all(b"\n");
    let _ = client.wait();
    let _ = writeln!(to_server, "quit");
    let _ = server.wait();
    after.saturating_sub(before) as f64 / n as f64
}

/// p50 and p99 of `f`, run `samples` times.
fn timed(samples: usize, mut f: impl FnMut()) -> (Duration, Duration) {
    let mut times = Vec::with_capacity(samples);
    for _ in 0..samples {
        let started = Instant::now();
        f();
        times.push(started.elapsed());
    }
    times.sort();
    (percentile(&times, 0.5), percentile(&times, 0.99))
}

/// What a refused request on an established connection costs: the
/// tenant's bundle distrusted or unavailable, and the leaf denied (each
/// answered before or after the cached chain).
fn measure_refusals(samples: usize) -> Vec<(&'static str, Duration, Duration)> {
    let root = Ca::root("bench root", P256, 30);
    let trust = TestTrust::new();
    trust.trust("tenant-a", "example.org", "idp-a", vec![root.authority()]);
    let leaf = mtls_pki::svid(&root, ID);
    let connection = Arc::new(ConnectionState::new());
    let VerifiedPeer::Presented(presented) = VerifiedPeer::from_handshake(
        std::slice::from_ref(&leaf.der),
        &HandshakeLimits::DEFAULT,
        connection,
    ) else {
        panic!("the profile refused the bench certificate");
    };
    let now = brutor_time::UtcDateTime::now();
    let mut out = Vec::new();
    for (name, state) in [
        ("request_check/distrusted", mtls_pki::State::Distrusted),
        ("request_check/unavailable", mtls_pki::State::Unavailable),
    ] {
        trust.set_state("idp-a", state);
        let (p50, p99) = timed(samples, || {
            assert!(
                futures::executor::block_on(svid::verify_for_tenant(
                    &*trust, "tenant-a", &presented, now
                ))
                .is_err()
            );
        });
        out.push((name, p50, p99));
    }
    trust.set_state("idp-a", mtls_pki::State::Ok);
    trust.rotate("idp-a", vec![root.authority()]);
    use base64::Engine as _;
    use sha2::Digest as _;
    let x5t =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(&leaf.der));
    trust.deny("idp-a", &x5t);
    let (p50, p99) = timed(samples, || {
        assert!(
            futures::executor::block_on(svid::verify_for_tenant(
                &*trust, "tenant-a", &presented, now
            ))
            .is_err()
        );
    });
    out.push(("request_check/denied", p50, p99));
    out
}

/// What the proxy listener's client verification costs per handshake:
/// the chain to the proxy CA and the pin match.
fn measure_proxy_judge(samples: usize) -> (Duration, Duration) {
    let ca = Ca::root("bench proxy CA", P256, 30);
    let proxy = mtls_pki::proxy_client(&ca, &["envoy.internal"], &["spiffe://example.org/envoy"]);
    let verifier = brutor_gateway_core::mtls::proxy_verifier::ProxyClientVerifier::new(
        &[ca.authority()],
        vec![
            brutor_gateway_core::mtls::ProxyPin::Uri("spiffe://example.org/other".into()),
            brutor_gateway_core::mtls::ProxyPin::Dns("envoy.internal".into()),
        ],
        HandshakeLimits::DEFAULT,
    );
    let now = rustls::pki_types::UnixTime::now();
    timed(samples, || {
        assert!(verifier.judge(&proxy.der, &[], now).is_ok());
    })
}

/// The per-request check of a direct certificate on an established
/// connection.
fn measure_request_check(samples: usize) -> (Duration, Duration, Duration, Duration) {
    let root = Ca::root("bench root", P256, 30);
    let intermediate = root.intermediate("bench intermediate", P256);
    let trust = TestTrust::new();
    trust.trust("tenant-a", "example.org", "idp-a", vec![root.authority()]);
    let leaf = mtls_pki::svid(&intermediate, ID);
    let certificates = vec![leaf.der.clone(), intermediate.der.clone()];
    let connection = Arc::new(ConnectionState::new());
    let VerifiedPeer::Presented(presented) =
        VerifiedPeer::from_handshake(&certificates, &HandshakeLimits::DEFAULT, connection)
    else {
        panic!("the profile refused the bench certificate");
    };
    let now = brutor_time::UtcDateTime::now();
    futures::executor::block_on(svid::verify_for_tenant(
        &*trust, "tenant-a", &presented, now,
    ))
    .expect("verifies");
    let mut cached = Vec::with_capacity(samples);
    for _ in 0..samples {
        let started = Instant::now();
        let identity = futures::executor::block_on(svid::verify_for_tenant(
            &*trust, "tenant-a", &presented, now,
        ));
        cached.push(started.elapsed());
        assert!(identity.is_ok());
    }
    let mut uncached = Vec::with_capacity(samples / 10);
    for _ in 0..samples / 10 {
        let fresh = brutor_gateway_core::mtls::PresentedCertificate::new(
            brutor_gateway_core::mtls::CertificateSource::Envoy,
            presented.chain().clone(),
            &HandshakeLimits::DEFAULT,
        )
        .expect("profile");
        let started = Instant::now();
        let identity =
            futures::executor::block_on(svid::verify_for_tenant(&*trust, "tenant-a", &fresh, now));
        uncached.push(started.elapsed());
        assert!(identity.is_ok());
    }
    cached.sort();
    uncached.sort();
    (
        percentile(&cached, 0.5),
        percentile(&cached, 0.99),
        percentile(&uncached, 0.5),
        percentile(&uncached, 0.99),
    )
}

fn main() {
    if std::env::var_os(ROLE).is_some() {
        client_process();
        return;
    }
    if std::env::var_os(SERVER_ROLE).is_some() {
        server_process();
        return;
    }
    let quick = std::env::args().any(|a| a == "--quick");
    // `cargo bench --no-run` builds this; `cargo test --benches` runs it
    // with `--bench` absent: a smoke run then.
    let smoke = !std::env::args().any(|a| a == "--bench");
    let samples = if smoke {
        20
    } else if quick {
        500
    } else {
        2_000
    };
    let client_runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("runtime");

    let (c50, c99, u50, u99) = measure_request_check(if smoke { 100 } else { 100_000 });
    println!(
        "request_check/cached      p50 {:.4} ms  p99 {:.4} ms  (budget p99 < 0.05 ms)",
        ms(c50),
        ms(c99)
    );
    println!(
        "request_check/uncached    p50 {:.4} ms  p99 {:.4} ms",
        ms(u50),
        ms(u99)
    );

    for (name, p50, p99) in measure_refusals(if smoke { 100 } else { 100_000 }) {
        println!("{name:<25} p50 {:.4} ms  p99 {:.4} ms", ms(p50), ms(p99));
    }
    let (p50, p99) = measure_proxy_judge(if smoke { 20 } else { 5_000 });
    println!(
        "proxy_judge               p50 {:.4} ms  p99 {:.4} ms  (chain and pin, per proxy handshake)",
        ms(p50),
        ms(p99)
    );

    let mut rsa5_p999 = Duration::ZERO;
    let mut p256_1_p99 = Duration::ZERO;
    for (name, alg) in [("ecdsa_p256", P256), ("rsa2048", RSA2048)] {
        for n in [1, 3, 5] {
            let figures = measure_handshakes(&client_runtime, alg, n, samples);
            println!(
                "handshake/{name}/{n}  p50 {:.3} ms  p99 {:.3} ms  p99.9 {:.3} ms  {:.0} handshakes/s on one core",
                ms(figures.p50),
                ms(figures.p99),
                ms(figures.p999),
                figures.per_second
            );
            if name == "rsa2048" && n == 5 {
                rsa5_p999 = figures.p999;
            }
            if name == "ecdsa_p256" && n == 1 {
                p256_1_p99 = figures.p99;
            }
        }
    }

    let stalled: &[usize] = if smoke { &[32] } else { &[512, 4096] };
    let mut per_handshake = 0f64;
    for n in stalled {
        let per = measure_memory("stalled", *n);
        per_handshake = per_handshake.max(per);
        println!(
            "memory/in_flight/{n}  {:.1} KiB per handshake in progress",
            per / 1024.0
        );
    }
    let idle_n = if smoke { 32 } else { 2_000 };
    let per_idle = measure_memory("idle", idle_n);
    println!(
        "memory/idle_connection/{idle_n}  {:.1} KiB per idle established connection",
        per_idle / 1024.0
    );

    let defaults = HandshakeLimits::DEFAULT;
    let timeout_floor = (rsa5_p999 * 20).max(Duration::from_secs(10));
    println!();
    println!("rules for the defaults:");
    println!(
        "  handshake timeout {} ms >= max(20 x p99.9 RSA-2048/5 = {:.1} ms, 10 s): {}",
        defaults.handshake_timeout.as_millis(),
        ms(rsa5_p999 * 20),
        defaults.handshake_timeout >= timeout_floor
    );
    println!(
        "  {} in flight x {:.1} KiB = {:.1} MiB <= 64 MiB: {}",
        defaults.max_handshakes_in_flight,
        per_handshake / 1024.0,
        defaults.max_handshakes_in_flight as f64 * per_handshake / 1_048_576.0,
        defaults.max_handshakes_in_flight as f64 * per_handshake <= 64.0 * 1_048_576.0
    );
    println!(
        "  {} connections x {:.1} KiB = {:.1} MiB <= 512 MiB: {}",
        defaults.max_connections,
        per_idle / 1024.0,
        defaults.max_connections as f64 * per_idle / 1_048_576.0,
        defaults.max_connections as f64 * per_idle <= 512.0 * 1_048_576.0
    );
    println!(
        "  handshake ECDSA P-256 p99 {:.3} ms < 5 ms: {}",
        ms(p256_1_p99),
        p256_1_p99 < Duration::from_millis(5)
    );
    println!(
        "  per-request check p99 {:.4} ms < 0.05 ms: {}",
        ms(c99),
        c99 < Duration::from_micros(50)
    );
}
