// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Outbound-client guard: every HTTP client in product code is built
//! through `outbound_policy::client_builder`, and nothing replaces the
//! redirect policy it installs.
//!
//! `client_builder` checks destinations twice: the DNS resolver drops denied
//! addresses for hostnames, and the redirect policy checks every hop's URL,
//! because an IP-literal redirect target never reaches the resolver. A
//! client built with `reqwest::Client::builder()` has neither, and a later
//! `.redirect(Policy::limited(n))` silently removes the hop check: that is
//! how the shared client followed `302 → http://169.254.169.254/` before.
//!
//! And no client falls back when it cannot be built: a client whose
//! `build()` fails is never replaced by a default one (`unwrap_or_default`,
//! `unwrap_or_else`, `Client::new()`), which has neither the destination
//! checks nor the timeouts. A client that cannot be built refuses the start.
//!
//! And every TLS client trusts the installation's roots: the system's and
//! BRUTOR_EXTRA_CA_FILE's, through `services::extra_ca`, the one trust
//! builder (`every_tls_client_trusts_the_installation_roots`). A bare-client
//! file wraps each builder in `extra_ca::apply`; the Redis client is made in
//! `extra_ca` alone; the AWS SDK loader takes `extra_ca::aws_http_client()`;
//! the OTLP exporter takes `extra_ca::otlp_tls_config()` for an https endpoint;
//! the Enterprise Qdrant client is `QdrantGrpc` (`enterprise/src/qdrant_grpc.rs`),
//! whose every `connect` passes `extra_ca::pem()`, and the library's own client
//! is made nowhere; no other file configures rustls, tonic or hyper-rustls
//! itself. The clients that cannot take the trust are named with the reason
//! (`TRUST_EXEMPT`); that list may only shrink.
//!
//! And the egress proxy is the outbound policy's alone: no file but
//! `outbound_policy` (which routes a policy client's proxied requests
//! through the egress relay), `egress_proxy` (the relay) and `extra_ca`
//! (whose builder turns the environment's proxies off for every client)
//! sets a client's proxy (`.proxy(`, `.no_proxy(`, `Proxy::`): a client that
//! did would send an administrator destination past the relay, which judges
//! it before the proxy is asked for it, or a first-party request through a
//! proxy. And the trust builder keeps turning the environment's proxies off
//! (`the_trust_builder_turns_the_environment_proxies_off`).
//!
//! No TLS client relaxes the verification either: no rustls `ClientConfig`
//! built outside the trust builder, no `dangerous()` configuration, no
//! custom `ServerCertVerifier`, no `danger_accept_invalid_*` and no
//! preconfigured TLS on a reqwest client. The one exception, by what it is,
//! is the `https_spiffe` bundle endpoint client in `src/mtls/bundle_fetch.rs`
//! (SPIFFE authentication of the endpoint by its X.509-SVID replaces the web
//! PKI): named by file and item ([`VERIFIER_EXCEPTION`]); the same shapes
//! anywhere else in that file, or the exception's items gone, fail.
//!
//! Scans `src/` (not `src/bin/`, which holds tools) with `#[cfg(test)]`
//! items removed.
#[path = "support/roots.rs"]
mod roots;

use std::fs;
use std::path::{Path, PathBuf};

/// Files that may construct a client directly. The skill runner and the
/// reranker only ever reach operator-configured services; see the
/// `outbound_policy` module doc. This list may only shrink.
const BARE_CLIENT_ALLOWED: &[&str] = &[
    "src/services/outbound_policy.rs",
    "src/services/skill_runner_client.rs",
    "enterprise/src/knowledge_base.rs",
];

/// The files that build a client with the process-wide policy alone
/// (`outbound_policy::client_builder()`), each with its reason. Every other
/// client goes where some tenant's setting says and is a
/// `outbound_policy::PolicyClient` (one for each tenant policy, so that no
/// connection made for one tenant carries another's request) or, for one use,
/// comes from `one_use_builder()`. This list may only shrink.
const PROCESS_POLICY_ALLOWED: &[&str] = &[
    // Hands its client to the state's `PolicyClient`.
    "src/builder.rs",
    // The same, for the trust bundles.
    "src/mtls/bundle_fetch.rs",
    // The published address ranges of clouds: the operator's setting.
    "src/services/source_network/fetch.rs",
    // A rig of the tests.
    "src/services/cache/invalidation_rig.rs",
    "src/services/outbound_policy.rs",
];

const BARE_CLIENT: &[&str] = &["Client::builder()", "Client::new()", "ClientBuilder::new()"];

/// A client in place of one that could not be built, as code spells it once
/// whitespace is removed. Forbidden in every file, the bare-client ones
/// included: a default client has no destination checks and no timeouts.
const FALLBACK: &[&str] = &[
    ".build().unwrap_or_default()",
    ".build().unwrap_or_else(",
    ".build().unwrap_or(",
    "Client::new()",
    "Client::default()",
];

/// The one trust builder: the only file that builds a Redis client or
/// configures TLS itself, but the Qdrant channel it hands its roots to.
const TRUST_BUILDER: &str = "src/services/extra_ca.rs";
/// The Enterprise Qdrant channel (`QdrantGrpc`): its TLS takes
/// `extra_ca::pem()` from every caller.
const QDRANT_CHANNEL: &str = "enterprise/src/qdrant_grpc.rs";

/// What builds a TLS client's trust by itself. Outside [`TRUST_BUILDER`],
/// none.
const OWN_TLS: &[&str] = &[
    "Client::open(",
    "build_with_tls(",
    "rustls::ClientConfig",
    "ClientTlsConfig",
    // tokio-rustls's client side; its server side (`TlsAcceptor`, the TLS
    // listeners) makes no outbound connection and trusts nothing of the
    // installation's.
    "tokio_rustls::TlsConnector",
    "tokio_rustls::client",
    "TlsConnector::from(",
    "hyper_rustls::",
    "native_tls",
    "TrustStore::",
    // A TLS client that verifies by other rules than the installation's
    // trust: outside the one named exception, none.
    "ClientConfig::builder",
    ".dangerous()",
    "ServerCertVerifier",
    "danger_accept_invalid",
    "use_preconfigured_tls",
];

/// The one TLS client that does not verify with the installation's trust:
/// the `https_spiffe` bundle endpoint client, which authenticates the
/// endpoint by its X.509-SVID. (file, the items it may hold them in). Each
/// item must be there: an exception for something gone is stale.
const VERIFIER_EXCEPTION: (&str, &[&str]) = (
    "src/mtls/bundle_fetch.rs",
    &[
        "use rustls::client::danger::",
        "fn spiffe_client(",
        "impl ServerCertVerifier for SpiffeEndpointVerifier",
    ],
);

/// `code` without the item that starts at `head`: up to the end of its
/// `;` (a `use`) or its matching closing brace. `None` when absent.
fn without_item(code: &str, head: &str) -> Option<String> {
    let at = code.find(head)?;
    let rest = &code[at..];
    let end = if head.starts_with("use ") {
        rest.find(';')? + 1
    } else {
        let open = rest.find('{')?;
        let mut depth = 0usize;
        let mut end = None;
        for (i, c) in rest[open..].char_indices() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(open + i + 1);
                        break;
                    }
                }
                _ => {}
            }
        }
        end?
    };
    Some(format!("{}{}", &code[..at], &rest[end..]))
}

/// `code` of `path` with the exception's items taken out (only in its
/// file), or why the exception is stale.
fn outside_the_exception(path: &str, code: &str) -> Result<String, String> {
    let (file, items) = VERIFIER_EXCEPTION;
    if path != file {
        return Ok(code.to_string());
    }
    let mut rest = code.to_string();
    for item in items {
        rest = without_item(&rest, item).ok_or_else(|| {
            format!("{path}: the TLS verifier exception names `{item}`, which is not there")
        })?;
    }
    Ok(rest)
}

/// TLS clients of libraries that take no trust of ours: (file, what makes
/// one, reason). May only shrink.
const TRUST_EXEMPT: &[(&str, &str, &str)] = &[];

/// What makes the clients [`TRUST_EXEMPT`] names: one outside its listed
/// files is a TLS client nobody reviewed.
const EXEMPT_MAKERS: &[&str] = &["Qdrant::from_url(", "Qdrant::new(", "gcp_auth::"];

/// Why `path`'s running code builds a TLS client outside the trust builder.
fn tls_violations(path: &str, src: &str) -> Vec<String> {
    let code = without_comments(&without_test_items(src));
    let compact: String = code.split_whitespace().collect();
    let mut found = Vec::new();
    if BARE_CLIENT_ALLOWED.contains(&path) {
        let built = compact.matches("Client::builder()").count();
        let trusted = compact
            .matches("extra_ca::apply(reqwest::Client::builder())")
            .count();
        if built != trusted {
            found.push(format!(
                "{path}: a `Client::builder()` not wrapped in `extra_ca::apply`: it trusts neither \
                 the system's roots nor BRUTOR_EXTRA_CA_FILE"
            ));
        }
    }
    for (at, _) in compact.match_indices("QdrantGrpc::connect(") {
        let call = &compact[at..];
        let call = &call[..call.find(';').unwrap_or(call.len())];
        if !call.contains("extra_ca::pem()") {
            found.push(format!(
                "{path}: a Qdrant client without the installation's trust (`extra_ca::pem()`)"
            ));
        }
    }
    if path != TRUST_BUILDER && path != QDRANT_CHANNEL {
        let code = match outside_the_exception(path, &code) {
            Ok(code) => code,
            Err(stale) => {
                found.push(stale);
                code.clone()
            }
        };
        let own: Vec<&str> = OWN_TLS
            .iter()
            .copied()
            .filter(|pat| code.contains(pat))
            .collect();
        if !own.is_empty() {
            found.push(format!(
                "{path}: `{}` builds TLS trust outside services::extra_ca",
                own.join("`, `")
            ));
        }
    }
    for (at, _) in compact.match_indices("aws_config::defaults(") {
        let statement = &compact[at..];
        let statement = &statement[..statement.find(".load()").unwrap_or(statement.len())];
        if !statement.contains(".http_client(crate::services::extra_ca::aws_http_client())") {
            found.push(format!(
                "{path}: an AWS SDK loader without `.http_client(extra_ca::aws_http_client())`"
            ));
        }
    }
    if compact.contains("with_tonic()")
        && !compact.contains(".with_tls_config(crate::services::extra_ca::otlp_tls_config())")
    {
        found.push(format!(
            "{path}: an OTLP exporter without `.with_tls_config(extra_ca::otlp_tls_config())` \
             for an https endpoint"
        ));
    }
    if compact.contains("aws_config::from_env(") || compact.contains("aws_config::load_") {
        found.push(format!(
            "{path}: an AWS SDK loader that cannot take `extra_ca::aws_http_client()`"
        ));
    }
    for maker in EXEMPT_MAKERS {
        let listed = TRUST_EXEMPT
            .iter()
            .any(|(file, m, _)| *file == path && m == maker);
        if code.contains(maker) && !listed {
            found.push(format!(
                "{path}: `{maker}` builds a TLS client that takes no trust of ours; \
                 list it in TRUST_EXEMPT with the reason, or build it through services::extra_ca"
            ));
        }
    }
    found
}

/// Files that may use the public-fetch client, which follows cross-origin
/// redirects: only uncredentialed fetches of public URLs. This list
/// may only shrink.
const PUBLIC_FETCH_ALLOWED: &[&str] = &[
    "src/builder.rs",
    "src/services/outbound_policy.rs",
    "src/services/search_providers.rs",
    "src/routes/images.rs",
    "src/services/video_pipeline.rs",
];

/// The files that set a client's proxy: the egress route and the trust
/// builder that turns the environment's proxies off. This list may only
/// shrink.
const PROXY_SETTERS: &[&str] = &[
    "src/services/outbound_policy.rs",
    "src/services/egress_proxy.rs",
    TRUST_BUILDER,
];

/// Whether `path` is a `tests.rs` that its directory's module declares only
/// under `#[cfg(test)]` (`#[cfg(test)] mod tests;` in `mod.rs`): test code,
/// as a `#[cfg(test)]` block is. A `tests.rs` declared otherwise is product
/// code.
fn is_test_module_file(path: &str) -> bool {
    let Some(dir) = path.strip_suffix("/tests.rs") else {
        return false;
    };
    let parent = fs::read_to_string(format!("{dir}/mod.rs"))
        .or_else(|_| fs::read_to_string(format!("{dir}.rs")))
        .unwrap_or_default();
    let compact: String = parent.split_whitespace().collect();
    compact.contains("#[cfg(test)]modtests;")
}

/// What sets a client's proxy.
const PROXY_CALLS: &[&str] = &[".proxy(", ".no_proxy(", "Proxy::"];

/// Ways to attach a credential to a request.
const CREDENTIALS: &[&str] = &[
    ".bearer_auth(",
    ".basic_auth(",
    "\"authorization\"",
    "\"Authorization\"",
    "AUTHORIZATION",
    "api-key",
    "api_key",
    "token",
];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            if p != Path::new("src/bin") {
                rust_files(&p, out);
            }
        } else if p.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(p);
        }
    }
}

/// `src` with every `#[cfg(test)]` item removed: from the attribute to the
/// end of the brace-balanced block (or `;`) that follows it.
fn without_test_items(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let mut rest = src;
    while let Some(at) = rest.find("#[cfg(test)]") {
        out.push_str(&rest[..at]);
        let after = &rest[at..];
        let semi = after.find(';').unwrap_or(after.len());
        let Some(open) = after.find('{').filter(|o| *o < semi) else {
            rest = &after[(semi + 1).min(after.len())..];
            continue;
        };
        let mut depth = 0usize;
        let mut end = after.len();
        for (i, c) in after[open..].char_indices() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = open + i + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

/// Violations in one file's product code, as `rule: snippet`.
/// `src` without comments: whole-line `//` comments and trailing ones
/// preceded by whitespace (so `"http://…"` in a string literal stays).
fn without_comments(src: &str) -> String {
    src.lines()
        .map(|line| {
            if line.trim_start().starts_with("//") {
                return "";
            }
            match line.find(" //") {
                Some(at) => &line[..at],
                None => line,
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn violations(path: &str, src: &str) -> Vec<String> {
    let code = without_comments(&without_test_items(src));
    let mut found = Vec::new();
    if !BARE_CLIENT_ALLOWED.contains(&path) {
        for pat in BARE_CLIENT {
            if code.contains(pat) {
                found.push(format!(
                    "{path}: `{pat}` — build tenant-reachable clients with outbound_policy::client_builder()"
                ));
            }
        }
    }
    let compact: String = code.split_whitespace().collect();
    for pat in FALLBACK {
        // Outside the bare-client files the bare-client rule already names a
        // default client.
        let named_above = pat.starts_with("Client::") && !BARE_CLIENT_ALLOWED.contains(&path);
        if !named_above && compact.contains(pat) {
            found.push(format!(
                "{path}: `{pat}` replaces a client that could not be built with an unguarded one; \
                 refuse the start instead"
            ));
        }
    }
    if !PROCESS_POLICY_ALLOWED.contains(&path)
        && !is_test_module_file(path)
        && code.contains("outbound_policy::client_builder()")
    {
        found.push(format!(
            "{path}: `outbound_policy::client_builder()` knows no tenant's policy: keep a \
             `PolicyClient`, or take `one_use_builder()` for one use"
        ));
    }
    for (at, _) in code.match_indices("public_fetch_client()") {
        if !PUBLIC_FETCH_ALLOWED.contains(&path) {
            found.push(format!(
                "{path}: `public_fetch_client()` follows cross-origin redirects; use the shared client"
            ));
            break;
        }
        // The request built on it: up to the `.send()` that ends it.
        let call = &code[at..];
        let call = &call[..call.find(".send()").unwrap_or(call.len().min(600))];
        for cred in CREDENTIALS {
            if call.contains(cred) {
                found.push(format!(
                    "{path}: a request on public_fetch_client() carries `{cred}`; credentials go on the shared client only"
                ));
            }
        }
    }
    if !PROXY_SETTERS.contains(&path) && !is_test_module_file(path) {
        for pat in PROXY_CALLS {
            if compact.contains(pat) {
                found.push(format!(
                    "{path}: `{pat}` sets a client's proxy outside the egress route \
                     (outbound_policy, egress_proxy, extra_ca)"
                ));
            }
        }
    }
    if path != "src/services/outbound_policy.rs" {
        let mut rest = code.as_str();
        while let Some(at) = rest.find(".redirect(") {
            let call: String = rest[at..].chars().take(80).collect();
            let compact: String = call.split_whitespace().collect();
            if !compact.starts_with(".redirect(reqwest::redirect::Policy::none())") {
                found.push(format!(
                    "{path}: `{}` replaces the checked redirect policy (only Policy::none() may)",
                    call.lines().next().unwrap_or("")
                ));
            }
            rest = &rest[at + 1..];
        }
    }
    found
}

#[test]
fn every_product_client_keeps_the_outbound_policy() {
    let mut files = Vec::new();
    rust_files(Path::new("src"), &mut files);
    // The Enterprise workspace's sources too, where this repository carries
    // them (the source-scan guards are root-aware).
    if let Some(enterprise) = roots::tree("enterprise") {
        rust_files(&enterprise.join("src"), &mut files);
    }
    let mut found = Vec::new();
    for f in &files {
        let path = f.to_string_lossy().replace('\\', "/");
        found.extend(violations(&path, &fs::read_to_string(f).unwrap()));
    }
    assert!(
        found.is_empty(),
        "outbound client guard:\n{}",
        found.join("\n")
    );
}

/// Every client is built on `extra_ca::apply_pem`, which must turn the
/// environment's proxies off (`HTTPS_PROXY` and the system's settings,
/// which reqwest reads by default): the installation's own services never
/// go through a proxy, and an administrator destination only through the
/// egress route.
fn ambient_proxy_violations(trust_builder: &str) -> Vec<String> {
    let code = without_comments(&without_test_items(trust_builder));
    let compact: String = code.split_whitespace().collect();
    let body = match compact.find("pubfnapply_pem(") {
        Some(at) => {
            let rest = &compact[at..];
            // To the next public item.
            &rest[..rest[1..].find("pubfn").map_or(rest.len(), |end| end + 1)]
        }
        None => "",
    };
    if body.contains(".no_proxy()") {
        Vec::new()
    } else {
        vec![format!(
            "{TRUST_BUILDER}: `apply_pem` does not call `.no_proxy()`: every client would \
             honour the environment's HTTPS_PROXY"
        )]
    }
}

#[test]
fn the_trust_builder_turns_the_environment_proxies_off() {
    let found = ambient_proxy_violations(&fs::read_to_string(TRUST_BUILDER).unwrap());
    assert!(found.is_empty(), "{}", found.join("\n"));
    let without = "pub fn apply_pem(builder: B, pem: P) -> B {\n    let Some(pem) = pem else { return builder };\n    builder\n}\npub fn apply(b: B) -> B { b.no_proxy() }";
    assert_eq!(
        ambient_proxy_violations(without).len(),
        1,
        "a `.no_proxy()` in another function is not apply_pem's"
    );
    let with = "pub fn apply_pem(builder: B, pem: P) -> B {\n    let builder = builder.no_proxy();\n    builder\n}";
    assert!(ambient_proxy_violations(with).is_empty());
}

#[test]
fn every_tls_client_trusts_the_installation_roots() {
    let mut files = Vec::new();
    rust_files(Path::new("src"), &mut files);
    if let Some(enterprise) = roots::tree("enterprise") {
        rust_files(&enterprise.join("src"), &mut files);
    }
    let mut found = Vec::new();
    let mut paths = Vec::new();
    for f in &files {
        let path = f.to_string_lossy().replace('\\', "/");
        let path = match path.find("enterprise/src/") {
            Some(at) => path[at..].to_string(),
            None => path,
        };
        found.extend(tls_violations(&path, &fs::read_to_string(f).unwrap()));
        paths.push(path);
    }
    assert!(found.is_empty(), "TLS trust guard:\n{}", found.join("\n"));
    // An exemption whose file is gone, or no longer uses the library, is stale.
    for (file, maker, _) in TRUST_EXEMPT {
        if file.starts_with("enterprise/") && roots::tree("enterprise").is_none() {
            continue;
        }
        let at = files
            .iter()
            .zip(&paths)
            .find(|(_, p)| p.as_str() == *file)
            .map(|(f, _)| f)
            .unwrap_or_else(|| panic!("TRUST_EXEMPT names {file}, which is not there"));
        let code = without_comments(&without_test_items(&fs::read_to_string(at).unwrap()));
        assert!(
            code.contains(maker),
            "TRUST_EXEMPT names {file} for `{maker}`, which it no longer uses: remove the entry"
        );
    }
}

#[test]
fn the_tls_guard_catches_what_it_guards() {
    let unwrapped = "let c = reqwest::Client::builder().build()?;";
    assert_eq!(
        tls_violations("src/services/skill_runner_client.rs", unwrapped).len(),
        1
    );
    let wrapped = "let c = crate::services::extra_ca::apply(reqwest::Client::builder()).build()?;";
    assert!(tls_violations("src/services/skill_runner_client.rs", wrapped).is_empty());
    let redis = "let c = redis::Client::open(url)?;";
    assert_eq!(tls_violations("src/services/cache/mod.rs", redis).len(), 1);
    assert!(tls_violations(TRUST_BUILDER, redis).is_empty());
    let rustls = "let cfg = rustls::ClientConfig::builder();";
    assert_eq!(tls_violations("src/routes/x.rs", rustls).len(), 1);
    // A tokio-rustls client is a client; the TLS listeners' acceptor is not.
    for client in [
        "let c = tokio_rustls::TlsConnector::from(config);",
        "use tokio_rustls::TlsConnector;\nlet c = TlsConnector::from(config);",
        "let s: tokio_rustls::client::TlsStream<TcpStream> = c;",
    ] {
        assert!(
            !tls_violations("src/services/x.rs", client).is_empty(),
            "{client}"
        );
    }
    assert!(
        tls_violations(
            "src/mtls/listener.rs",
            "use tokio_rustls::TlsAcceptor;\nlet a = TlsAcceptor::from(server_config);"
        )
        .is_empty()
    );
    let aws = "let l = aws_config::defaults(BehaviorVersion::latest()).region(r);\nlet shared = l.load().await;";
    assert_eq!(tls_violations("src/services/x.rs", aws).len(), 1);
    let aws_trusted = "let l = aws_config::defaults(BehaviorVersion::latest())\n    .http_client(crate::services::extra_ca::aws_http_client());\nl.load().await;";
    assert!(tls_violations("src/services/x.rs", aws_trusted).is_empty());
    let otlp = "let e = SpanExporter::builder().with_tonic().with_endpoint(e).build()?;";
    assert_eq!(tls_violations("src/services/telemetry.rs", otlp).len(), 1);
    let otlp_trusted = "let b = SpanExporter::builder().with_tonic();\nlet b = b.with_tls_config(crate::services::extra_ca::otlp_tls_config());";
    assert!(tls_violations("src/services/telemetry.rs", otlp_trusted).is_empty());
    let qdrant = "let q = qdrant_client::Qdrant::from_url(u).build()?;";
    assert_eq!(
        tls_violations("enterprise/src/new_feature.rs", qdrant).len(),
        1
    );
    assert_eq!(
        tls_violations("enterprise/src/qdrant_auth.rs", qdrant).len(),
        1,
        "the library's client, which takes no trust of ours, is made nowhere"
    );
    let untrusted = "QdrantGrpc::connect(&self.url, Some(jwt), None)";
    assert_eq!(
        tls_violations("enterprise/src/qdrant_auth.rs", untrusted).len(),
        1
    );
    let trusted =
        "QdrantGrpc::connect(&self.url, Some(jwt), brutor_gateway_core::services::extra_ca::pem())";
    assert!(tls_violations("enterprise/src/qdrant_auth.rs", trusted).is_empty());
    let types_only = "use qdrant_client::qdrant::PointStruct;";
    assert!(tls_violations("enterprise/src/semantic_cache.rs", types_only).is_empty());
    let test_only = "#[cfg(test)]\nmod tests { fn t() { let c = redis::Client::open(u); } }";
    assert!(tls_violations("src/routes/x.rs", test_only).is_empty());
}

/// The verifier rule: each shape outside the exception fails, in another
/// file and in the exception's own file outside its items; the exception
/// itself passes; an exception whose items are gone is stale.
#[test]
fn the_tls_verifier_guard_catches_what_it_guards() {
    let exception = "use rustls::client::danger::{ServerCertVerified, ServerCertVerifier};\n\
        fn spiffe_client(v: Arc<V>) -> Result<Client, E> {\n\
            let tls = rustls::ClientConfig::builder_with_provider(p).dangerous()\n\
                .with_custom_certificate_verifier(v).with_no_client_auth();\n\
            crate::services::outbound_policy::client_builder().use_preconfigured_tls(tls).build()\n\
        }\n\
        impl ServerCertVerifier for SpiffeEndpointVerifier { fn verify_server_cert(&self) {} }\n";
    let (file, _) = VERIFIER_EXCEPTION;
    assert!(
        tls_violations(file, exception).is_empty(),
        "{:?}",
        tls_violations(file, exception)
    );
    for plant in [
        "let c = rustls::ClientConfig::builder().with_root_certificates(r);",
        "let c = ClientConfig::builder_with_provider(p);",
        "let c = config.dangerous().with_custom_certificate_verifier(v);",
        "struct Yes; impl rustls::client::danger::ServerCertVerifier for Yes {}",
        "let c = reqwest::Client::builder().danger_accept_invalid_certs(true);",
        "let c = builder.danger_accept_invalid_hostnames(true);",
        "let c = crate::services::outbound_policy::client_builder().use_preconfigured_tls(tls);",
    ] {
        assert!(
            !tls_violations("src/services/x.rs", plant).is_empty(),
            "elsewhere: {plant}"
        );
        // In the exception's file, outside its items: still a violation.
        let planted = format!("{exception}\nfn another() {{ {plant} }}");
        assert!(
            !tls_violations(file, &planted).is_empty(),
            "in {file} outside the exception: {plant}"
        );
    }
    // The exception's items gone: stale.
    let stale = "fn fetch() {}";
    assert!(
        tls_violations(file, stale)
            .iter()
            .any(|v| v.contains("not there"))
    );
}

/// The guard catches the two shapes it exists for, and ignores test code.
#[test]
fn the_guard_catches_what_it_guards() {
    let regressed = r#"
        let c = services::outbound_policy::one_use_builder()
            .timeout(t)
            .redirect(reqwest::redirect::Policy::limited(5))
            .build()?;
    "#;
    assert_eq!(violations("src/main.rs", regressed).len(), 1);

    let bare = "fn f() { let c = reqwest::Client::new(); }";
    assert_eq!(violations("src/routes/x.rs", bare).len(), 1);

    let commented = "        // No `.redirect(…)` here: the builder's policy checks every hop\n        .build()?;";
    assert!(
        violations("src/main.rs", commented).is_empty(),
        "comments are not code"
    );
    let url = r#"let u = "http://x/"; let c = b.redirect(reqwest::redirect::Policy::limited(5));"#;
    assert_eq!(
        violations("src/main.rs", url).len(),
        1,
        "a URL string does not hide the call"
    );

    let public_elsewhere = "let r = outbound_policy::public_fetch_client().get(u).send().await;";
    assert_eq!(violations("src/routes/mcp.rs", public_elsewhere).len(), 1);
    let keyed = "let r = outbound_policy::public_fetch_client()\n    .get(u)\n    .header(\"x-api-key\", key)\n    .send()\n    .await;";
    assert_eq!(violations("src/routes/images.rs", keyed).len(), 1);
    let bearer = "public_fetch_client().get(u).bearer_auth(t).send().await";
    assert_eq!(violations("src/routes/images.rs", bearer).len(), 1);
    assert!(violations("src/routes/images.rs", public_elsewhere).is_empty());

    let none = "let c = client_builder().redirect(reqwest::redirect::Policy::none()).build();";
    assert!(violations("src/services/cimd.rs", none).is_empty());

    let fallback = "static C: OnceLock<Client> = OnceLock::new();\nfn c() -> &'static Client {\n    C.get_or_init(|| {\n        outbound_policy::client_builder()\n            .timeout(t)\n            .build()\n            .unwrap_or_default()\n    })\n}";
    assert_eq!(violations("src/mtls/bundle_fetch.rs", fallback).len(), 1);
    let new_on_error = "reqwest::Client::builder()\n    .connect_timeout(t)\n    .build()\n    .unwrap_or_else(|e| {\n        tracing::error!(error = %e, \"x\");\n        reqwest::Client::new()\n    })";
    assert_eq!(
        violations("src/services/skill_runner_client.rs", new_on_error).len(),
        2,
        "the fallback and the default client, in a bare-client file too"
    );
    let refused = "let c = outbound_policy::client_builder().timeout(t).build()?;";
    assert!(violations("src/mtls/bundle_fetch.rs", refused).is_empty());
    assert_eq!(
        violations("src/services/workload_identity.rs", refused).len(),
        1,
        "a client all tenants would share"
    );
    let of_tenants = "static C: PolicyClient = PolicyClient::new(|b| b.timeout(t));";
    assert!(violations("src/services/workload_identity.rs", of_tenants).is_empty());

    let own_proxy = "let c = outbound_policy::one_use_builder()\n    .proxy(reqwest::Proxy::https(p)?)\n    .build()?;";
    assert_eq!(
        violations("src/mtls/bundle_fetch.rs", own_proxy).len(),
        2,
        "a client's own proxy: past the egress relay"
    );
    let direct = "let c = outbound_policy::one_use_builder().no_proxy().build()?;";
    assert_eq!(violations("src/routes/mcp.rs", direct).len(), 1);
    assert!(violations("src/services/egress_proxy.rs", own_proxy).is_empty());
    let test_module = "fn t() { let c = client_builder().proxy(reqwest::Proxy::all(a).unwrap()); }";
    assert_eq!(
        violations("src/x/tests.rs", test_module).len(),
        2,
        "a tests.rs no module declares under #[cfg(test)] is product code"
    );

    let test_only = "fn f() {}\n#[cfg(test)]\nmod tests { fn t() { let c = reqwest::Client::new(); } }\nfn g() {}";
    assert!(violations("src/routes/x.rs", test_only).is_empty());
    assert!(
        without_test_items(test_only).contains("fn g()"),
        "code after a test module is still scanned"
    );
}
