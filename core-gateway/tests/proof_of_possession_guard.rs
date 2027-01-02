// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: proof of possession reaches the request through one path each.
//!
//! * **(a) The connection's certificate.** Only the TLS listeners
//!   (`src/mtls/`) read a handshake's peer certificates
//!   (`peer_certificates(`) or make a `VerifiedPeer`; only
//!   `src/routes/request.rs` names `ConnectionFacts`; and only the TLS
//!   listeners' accept loop hands a connection to
//!   `connection_service`. So no route can see a certificate the handshake
//!   did not verify, and none can read the connection's facts but through
//!   `Caller`.
//! * **(b) The TLS configuration.** A `rustls::ServerConfig` (the mTLS
//!   listener's and the proxy listener's) is built only in
//!   `src/mtls/server_config.rs`, where TLS 1.3 only, no resumption, a
//!   mandatory client certificate and no CA hints are set; and nothing
//!   under `src/` ever turns client authentication off
//!   (`with_no_client_auth`) or lets a client through without a certificate
//!   (`allow_unauthenticated`). The outgoing TLS clients that present no
//!   certificate are the named exceptions: the `https_spiffe` bundle
//!   endpoint client (`fn spiffe_client` in `src/mtls/bundle_fetch.rs`) and
//!   the TLS to an `https://` egress proxy (`fn egress_tls_with` in
//!   `src/services/extra_ca.rs`). Each must build a `rustls::ClientConfig`
//!   and never a `ServerConfig`, so an exception can never cover a listener.
//! * **(f) The trust of a certificate.** Outside `src/mtls/`, no code asks
//!   the trust for a provider, a bundle or a status itself
//!   (`.identity_provider(`, `.authenticates(`, `.certificate_status(`):
//!   every certificate path (direct, forwarded, bearer on mTLS, the
//!   verify-certificate route) goes through `svid::verify_for_tenant`. The
//!   ONE exception is `svid::judge_carried`, which judges again, without a
//!   chain and without a revocation status, the certificate a carried
//!   possession of method `mtls` names (its chain and status were judged by
//!   `verify_for_tenant` at the virtual route for the same call). It is
//!   callable ONLY from `PopServices::check_carried_certificate` in
//!   `src/services/dpop.rs`, which calls it exactly once; no other code
//!   names it. In
//!   `src/mtls/svid.rs` the verification asks `authenticates` (rules 10a,
//!   10) before the chain and `certificate_status` (rules 12a to 12d) after
//!   it, and reads no authority any other way (`.union(`, `.anchors_of(`,
//!   `.merged(`, `.jwt_authorities(`); the gateway's `certificate_status` asks the deny
//!   list before revocation. The merged authorities are read only in
//!   `src/mtls/bundles.rs`.
//! * **(g) The bundle signals.** The `identity:trust_bundle_` fingerprints
//!   are built only in `src/mtls/bundle_signals.rs`.
//! * **(h) The deny list.** The `agent_certificate_denials` statement and
//!   the deny sets are read only in `src/mtls/denials.rs`; only the trust
//!   (`src/mtls/bundles.rs`) asks whether a certificate is denied.
//!
//! Test modules (`#[cfg(test)] mod tests`) are not production code and are
//! not scanned. Each rule is proven against the shape it forbids
//! (`the_guard_sees_every_shape_it_forbids`).

#[path = "support/production_source.rs"]
mod production_source;
#[path = "support/roots.rs"]
mod roots;

use std::fs;
use std::path::{Path, PathBuf};

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read dir") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

fn production(text: &str) -> String {
    production_source::production(text)
}

/// Every production source file, as (path relative to its tree, text).
fn sources() -> Vec<(String, String)> {
    let community = roots::tree("community").expect("the Community tree");
    let mut trees = vec![(community.clone(), "src"), (community.clone(), "crates")];
    if let Some(enterprise) = roots::tree("enterprise") {
        trees.push((enterprise, "src"));
    }
    let mut out = Vec::new();
    for (root, dir) in trees {
        let mut files = Vec::new();
        rust_files(&root.join(dir), &mut files);
        files.sort();
        for path in files {
            let rel = path
                .strip_prefix(&root)
                .expect("under its root")
                .display()
                .to_string();
            let label = if root == community {
                rel
            } else {
                format!("enterprise/{rel}")
            };
            let text = fs::read_to_string(&path).expect("read");
            out.push((label, production(&text)));
        }
    }
    for home in [MTLS_HOME, SERVER_CONFIG_HOME, REQUEST_HOME, LISTENER_HOME] {
        assert!(
            out.iter().any(|(p, _)| p.starts_with(home)),
            "the scan did not see {home}"
        );
    }
    out
}

/// `file:line` of every line that names one of `needles` in a file whose
/// path does not start with one of `homes`.
fn offenders(files: &[(String, String)], needles: &[&str], homes: &[&str]) -> Vec<String> {
    let mut found = Vec::new();
    for (path, text) in files {
        if homes.iter().any(|home| path.starts_with(home)) {
            continue;
        }
        for (i, line) in text.lines().enumerate() {
            if line.trim_start().starts_with("//") {
                continue;
            }
            if needles.iter().any(|n| line.contains(n)) {
                found.push(format!("{path}:{}: {}", i + 1, line.trim()));
            }
        }
    }
    found
}

const MTLS_HOME: &str = "src/mtls/";
const SERVER_CONFIG_HOME: &str = "src/mtls/server_config.rs";
const REQUEST_HOME: &str = "src/routes/request.rs";
const LISTENER_HOME: &str = "src/mtls/listener.rs";

/// (a) What only the TLS listeners do with a connection's certificate.
const PEER_CERTIFICATE: &[&str] = &[
    "peer_certificates(",
    "VerifiedPeer::Presented(",
    "VerifiedPeer::Refused(",
    "VerifiedPeer::from_handshake(",
];
/// (a) The connection's facts, read only by the caller extractor.
const CONNECTION_FACTS: &[&str] = &["ConnectionFacts"];
/// (a) A connection handed to the router with its facts.
const CONNECTION_SERVICE: &[&str] = &["connection_service("];
/// (b) A rustls server configuration.
const SERVER_CONFIG: &[&str] = &[
    "ServerConfig::builder",
    "rustls::ServerConfig",
    "rustls::server::ServerConfig",
    "ServerConfig::new(",
];
/// (b) Client authentication switched off or made optional.
const NO_CLIENT_AUTH: &[&str] = &["with_no_client_auth", "allow_unauthenticated"];
/// The outgoing TLS clients that present no client certificate, as (file,
/// function head). Each builds a `rustls::ClientConfig` and no
/// `ServerConfig` (checked by [`without_client_exceptions`]).
const CLIENTS_WITHOUT_CERTIFICATE: &[(&str, &str)] = &[
    ("src/mtls/bundle_fetch.rs", "fn spiffe_client("),
    ("src/services/extra_ca.rs", "fn egress_tls_with("),
    // reqwest's clients of a tenant with private networks: only who is
    // believed as the server is the gateway's own.
    ("src/services/extra_ca.rs", "fn by_host("),
];
/// What a listed client function must build.
const CLIENT_CONFIG: &str = "ClientConfig";

/// `text` split at the function that starts at `head` (to its matching
/// closing brace): (the text without it, the function); `None` when there
/// is none. The function's line breaks stay in the rest, so a line found
/// there keeps its number.
fn split_fn(text: &str, head: &str) -> Option<(String, String)> {
    let at = text.find(head)?;
    let open = at + text[at..].find('{')?;
    let mut depth = 0usize;
    for (i, c) in text[open..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    let end = open + i + 1;
                    let body = &text[at..end];
                    let breaks = "\n".repeat(body.matches('\n').count());
                    return Some((
                        format!("{}{breaks}{}", &text[..at], &text[end..]),
                        body.to_string(),
                    ));
                }
            }
            _ => {}
        }
    }
    None
}

/// Why the listed client function `body` (in `path`) is not a TLS client
/// alone: it builds no `rustls::ClientConfig`, or it names a
/// `ServerConfig`.
fn not_a_client(path: &str, head: &str, body: &str) -> Vec<String> {
    let code: String = body
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    let mut found = Vec::new();
    if !code.contains(CLIENT_CONFIG) {
        found.push(format!(
            "{path}: the exception `{head}` builds no rustls::ClientConfig"
        ));
    }
    if code.contains("ServerConfig") {
        found.push(format!(
            "{path}: the exception `{head}` names a ServerConfig: only a TLS client may \
             present no client certificate"
        ));
    }
    found
}

/// The files with each named client exception taken out of its file; an
/// exception whose function is gone, or that is not a TLS client alone, is
/// reported.
fn without_client_exceptions(files: &[(String, String)]) -> (Vec<(String, String)>, Vec<String>) {
    let mut problems = Vec::new();
    let mut files = files.to_vec();
    for (file, head) in CLIENTS_WITHOUT_CERTIFICATE {
        let Some((path, text)) = files.iter_mut().find(|(path, _)| path == file) else {
            problems.push(format!(
                "{file}: the exception names `{head}` in a file that is not there"
            ));
            continue;
        };
        match split_fn(text, head) {
            Some((rest, body)) => {
                problems.extend(not_a_client(path, head, &body));
                *text = rest;
            }
            None => problems.push(format!(
                "{path}: the exception names `{head}`, which is not there"
            )),
        }
    }
    (files, problems)
}

const BUNDLES_HOME: &str = "src/mtls/bundles.rs";
const SVID_HOME: &str = "src/mtls/svid.rs";
const SIGNALS_HOME: &str = "src/mtls/bundle_signals.rs";
const DENIALS_HOME: &str = "src/mtls/denials.rs";

/// (f) What only `src/mtls/` asks of the trust.
const TRUST_QUESTIONS: &[&str] = &[
    ".identity_provider(",
    ".authenticates(",
    ".certificate_status(",
];
/// (f) Ways to read authorities other than `authenticates`.
const AUTHORITY_READS: &[&str] = &[".union(", ".anchors_of(", ".merged(", ".jwt_authorities("];
/// (g)
const SIGNAL_FINGERPRINTS: &[&str] = &["identity:trust_bundle_"];
/// (h)
const DENY_LIST_READS: &[&str] = &["agent_certificate_denials", "DENIALS_SQL"];
const DENY_QUESTION: &[&str] = &[".is_denied("];

/// (f) The one exception to `verify_for_tenant`: `judge_carried`, defined in
/// `svid.rs` and called only from the function of [`CARRIED_JUDGE_CALLER`].
const CARRIED_JUDGE: &str = "judge_carried";
const CARRIED_JUDGE_HEAD: &str = "pub fn judge_carried(";
const CARRIED_JUDGE_CALLER: (&str, &str) =
    ("src/services/dpop.rs", "pub fn check_carried_certificate(");

/// (f) Every place that names `judge_carried` but its definition in
/// `svid.rs` and its one call in `PopServices::check_carried_certificate`;
/// and why the exception itself does not stand (the definition or the
/// caller is gone, or the caller calls it other than once).
fn carried_judge_offenders(files: &[(String, String)]) -> Vec<String> {
    let code = |text: &str| -> String {
        text.lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let (caller_home, caller_head) = CARRIED_JUDGE_CALLER;
    let mut problems = Vec::new();
    let mut scanned = Vec::with_capacity(files.len());
    for (path, text) in files {
        let mut text = text.clone();
        if path == SVID_HOME {
            match split_fn(&text, CARRIED_JUDGE_HEAD) {
                Some((rest, _)) => text = rest,
                None => problems.push(format!(
                    "{path}: the exception names `{CARRIED_JUDGE_HEAD}`, which is not there"
                )),
            }
        } else if path == caller_home {
            match split_fn(&text, caller_head) {
                Some((rest, body)) => {
                    let calls = code(&body).matches(CARRIED_JUDGE).count();
                    if calls != 1 {
                        problems.push(format!(
                            "{path}: `{caller_head}` names `{CARRIED_JUDGE}` {calls} times, \
                             not once"
                        ));
                    }
                    text = rest;
                }
                None => problems.push(format!(
                    "{path}: the exception names `{caller_head}`, which is not there"
                )),
            }
        }
        scanned.push((path.clone(), text));
    }
    for home in [SVID_HOME, caller_home] {
        if !files.iter().any(|(p, _)| p == home) {
            problems.push(format!("the scan did not see {home}"));
        }
    }
    problems.extend(offenders(&scanned, &[CARRIED_JUDGE], &[]));
    problems
}

/// (f) Why `svid.rs`'s verification does not ask the trust in order:
/// `authenticates` before the chain, `certificate_status` after it.
fn verification_order(text: &str) -> Vec<String> {
    let text: String = text.split_whitespace().collect();
    let Some(at) = text.find("asyncfnverify(") else {
        return vec!["svid.rs: the per-tenant verification `async fn verify(` is not there".into()];
    };
    let body = &text[at..];
    let position = |needle: &str| body.find(needle);
    match (
        position(".authenticates("),
        position("verify_chain("),
        position(".certificate_status("),
    ) {
        (Some(a), Some(c), Some(s)) if a < c && c < s => Vec::new(),
        found => vec![format!(
            "svid.rs: the verification must ask authenticates, then build the chain, then ask              certificate_status (found at {found:?})"
        )],
    }
}

/// (f) Why the gateway's `certificate_status` does not ask the deny list
/// before revocation.
fn deny_before_revocation(text: &str) -> Vec<String> {
    let text: String = text.split_whitespace().collect();
    let Some(at) = text.find("fncertificate_status<'a>(") else {
        return vec!["bundles.rs: the gateway's `certificate_status` is not there".into()];
    };
    let body = &text[at..];
    match (body.find(".is_denied("), body.find(".revocation.check(")) {
        (Some(d), Some(r)) if d < r => Vec::new(),
        found => vec![format!(
            "bundles.rs: certificate_status must ask the deny list before revocation (found at {found:?})"
        )],
    }
}

/// `use rustls::{…ServerConfig…}` imports, across lines.
fn server_config_imports(files: &[(String, String)], homes: &[&str]) -> Vec<String> {
    let mut found = Vec::new();
    for (path, text) in files {
        if homes.iter().any(|home| path.starts_with(home)) {
            continue;
        }
        let code: String = text
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        for statement in code.split(';') {
            let Some(at) = statement
                .match_indices("use ")
                .map(|(at, _)| at)
                .find(|at| *at == 0 || !statement.as_bytes()[at - 1].is_ascii_alphanumeric())
            else {
                continue;
            };
            let statement = &statement[at..];
            let words: Vec<&str> = statement
                .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                .collect();
            if words.first() == Some(&"use")
                && words.iter().any(|w| *w == "rustls" || *w == "tokio_rustls")
                && words.contains(&"ServerConfig")
            {
                found.push(format!(
                    "{path}: {}",
                    statement.split_whitespace().collect::<Vec<_>>().join(" ")
                ));
            }
        }
    }
    found
}

fn assert_none(found: Vec<String>, rule: &str) {
    assert!(found.is_empty(), "{rule}:\n{}", found.join("\n"));
}

/// Whether `needle` at `at` in `line` is a pattern (a match arm's, a `let`
/// or `if let`'s) rather than a construction: reading a `VerifiedPeer` is
/// allowed anywhere, making one is not.
fn is_pattern(line: &str, at: usize) -> bool {
    let rest = &line[at..];
    let trimmed = line.trim_start();
    rest.contains("=>")
        || ((trimmed.starts_with("let ")
            || trimmed.starts_with("if let ")
            || trimmed.starts_with("while let "))
            && rest.contains(" = "))
}

/// [`offenders`] for the constructions of [`PEER_CERTIFICATE`]: a pattern
/// that matches a `VerifiedPeer` is not one.
fn certificate_offenders(files: &[(String, String)], homes: &[&str]) -> Vec<String> {
    let mut found = Vec::new();
    for (path, text) in files {
        if homes.iter().any(|home| path.starts_with(home)) {
            continue;
        }
        for (i, line) in text.lines().enumerate() {
            if line.trim_start().starts_with("//") {
                continue;
            }
            let constructs = PEER_CERTIFICATE.iter().any(|needle| {
                line.match_indices(needle)
                    .any(|(at, _)| needle.starts_with("peer_certificates") || !is_pattern(line, at))
            });
            if constructs {
                found.push(format!("{path}:{}: {}", i + 1, line.trim()));
            }
        }
    }
    found
}

#[test]
fn only_the_tls_listeners_read_a_handshakes_certificate() {
    assert_none(
        certificate_offenders(&sources(), &[MTLS_HOME]),
        "a handshake's peer certificates are read, and a VerifiedPeer made, only under \
         src/mtls/: anything else would hand a route a certificate the handshake did not \
         verify",
    );
}

#[test]
fn only_the_caller_extractor_reads_the_connections_facts() {
    assert_none(
        offenders(&sources(), CONNECTION_FACTS, &[REQUEST_HOME]),
        "ConnectionFacts is named only in src/routes/request.rs: routes read the \
         connection through Caller",
    );
    assert_none(
        offenders(
            &sources(),
            CONNECTION_SERVICE,
            &[REQUEST_HOME, LISTENER_HOME],
        ),
        "a connection is handed to the router with its facts only by the TLS listeners' \
         accept loop",
    );
}

#[test]
fn only_the_server_config_module_builds_a_tls_server_configuration() {
    let files = sources();
    assert_none(
        offenders(&files, SERVER_CONFIG, &[SERVER_CONFIG_HOME]),
        "a rustls::ServerConfig is built only in src/mtls/server_config.rs (TLS 1.3 only, \
         no resumption, a mandatory client certificate, no CA hints)",
    );
    assert_none(
        server_config_imports(&files, &[SERVER_CONFIG_HOME]),
        "rustls's ServerConfig is imported only in src/mtls/server_config.rs",
    );
}

#[test]
fn no_code_turns_client_authentication_off() {
    let (files, problems) = without_client_exceptions(&sources());
    assert_none(
        problems,
        "the client exceptions (each an outgoing TLS client that builds a rustls::ClientConfig \
         and no ServerConfig)",
    );
    assert_none(
        offenders(&files, NO_CLIENT_AUTH, &[]),
        "with_no_client_auth / allow_unauthenticated under src/: a TLS listener of the \
         gateway always requires a client certificate",
    );
}

#[test]
fn only_the_mtls_module_asks_the_trust_and_in_order() {
    let files = sources();
    assert_none(
        offenders(&files, TRUST_QUESTIONS, &[MTLS_HOME]),
        "the trust asked outside src/mtls/: every certificate path goes through          svid::verify_for_tenant",
    );
    let svid = files
        .iter()
        .filter(|(p, _)| p == SVID_HOME)
        .cloned()
        .collect::<Vec<_>>();
    assert_none(
        offenders(&svid, AUTHORITY_READS, &[]),
        "svid.rs reads authorities besides authenticates",
    );
    assert_none(
        offenders(&files, &[".merged("], &[BUNDLES_HOME]),
        "the merged authorities read outside bundles.rs",
    );
    let text = |home: &str| {
        files
            .iter()
            .find(|(p, _)| p == home)
            .map(|(_, t)| t.clone())
            .unwrap_or_default()
    };
    assert_none(verification_order(&text(SVID_HOME)), "rules 10a to 12d");
    assert_none(
        deny_before_revocation(&text(BUNDLES_HOME)),
        "rule 12a first",
    );
}

#[test]
fn only_the_carried_possession_check_judges_a_carried_certificate() {
    assert_none(
        carried_judge_offenders(&sources()),
        "svid::judge_carried named outside PopServices::check_carried_certificate: every other \
         certificate path goes through svid::verify_for_tenant",
    );
}

#[test]
fn the_guard_sees_a_new_caller_of_the_carried_judgement() {
    let plant = |files: &[(&str, &str)]| {
        files
            .iter()
            .map(|(p, t)| (p.to_string(), production(t)))
            .collect::<Vec<_>>()
    };
    let svid = "pub fn judge_carried(trust: &dyn T, carried: &C<'_>) -> R {\n    trust.denies(t, x);\n}\npub async fn verify_for_tenant() {}\n";
    let dpop = "impl PopServices {\n    pub fn check_carried_certificate(&self) -> R {\n        let identity = crate::mtls::svid::judge_carried(\n            self.trust.as_ref(),\n        );\n    }\n}\n";
    let clean = plant(&[(SVID_HOME, svid), (CARRIED_JUDGE_CALLER.0, dpop)]);
    assert_none(
        carried_judge_offenders(&clean),
        "the exception as it stands",
    );

    // A new caller anywhere else, in either edition, by call, path, import,
    // re-export or function pointer.
    for (path, line) in [
        (
            "src/services/auth.rs",
            "    let id = crate::mtls::svid::judge_carried(trust, t, &c, now)?;",
        ),
        (
            "src/routes/mcp.rs",
            "use crate::mtls::svid::judge_carried as judge;",
        ),
        ("src/mtls/mod.rs", "pub use svid::judge_carried;"),
        (
            "src/services/trusted_proxies.rs",
            "    let f = svid::judge_carried;",
        ),
        (
            "enterprise/src/routes/portal_auth.rs",
            "    judge_carried(trust, t, &c, now)",
        ),
    ] {
        let mut files = clean.clone();
        files.push((path.to_string(), production(line)));
        let found = carried_judge_offenders(&files);
        assert_eq!(found.len(), 1, "{path}: {line}: {found:?}");
        assert!(found[0].starts_with(path), "{found:?}");
    }
    // A second call in dpop.rs outside the one caller, and one in svid.rs
    // itself (the direct verification taking the chain-less path).
    let outside = format!("{dpop}fn forwarded() {{ crate::mtls::svid::judge_carried(t); }}\n");
    assert_eq!(
        carried_judge_offenders(&plant(&[
            (SVID_HOME, svid),
            (CARRIED_JUDGE_CALLER.0, &outside)
        ]))
        .len(),
        1
    );
    let inside_svid = format!("{svid}fn verify() {{ judge_carried(trust, t, &c, now) }}\n");
    assert_eq!(
        carried_judge_offenders(&plant(&[
            (SVID_HOME, &inside_svid),
            (CARRIED_JUDGE_CALLER.0, dpop)
        ]))
        .len(),
        1
    );
    // The caller calling it twice, or not at all; the exception gone stale.
    let twice = dpop.replace(
        "        );\n    }",
        "        );\n        let again = crate::mtls::svid::judge_carried(x);\n    }",
    );
    let none = "impl PopServices {\n    pub fn check_carried_certificate(&self) -> R {\n        verify_for_tenant(x)\n    }\n}\n";
    for (name, files) in [
        (
            "called twice",
            plant(&[(SVID_HOME, svid), (CARRIED_JUDGE_CALLER.0, &twice)]),
        ),
        (
            "not called",
            plant(&[(SVID_HOME, svid), (CARRIED_JUDGE_CALLER.0, none)]),
        ),
        (
            "no caller",
            plant(&[
                (SVID_HOME, svid),
                (CARRIED_JUDGE_CALLER.0, "fn other() {}\n"),
            ]),
        ),
        (
            "no definition",
            plant(&[
                (SVID_HOME, "pub async fn verify_for_tenant() {}\n"),
                (CARRIED_JUDGE_CALLER.0, dpop),
            ]),
        ),
    ] {
        assert!(!carried_judge_offenders(&files).is_empty(), "{name}");
    }
    // A comment naming it is no call.
    let mut files = clean.clone();
    files.push((
        "src/services/auth.rs".into(),
        production("    // see svid::judge_carried\n"),
    ));
    assert_none(carried_judge_offenders(&files), "a comment");
}

#[test]
fn only_the_signals_module_builds_the_bundle_fingerprints() {
    assert_none(
        offenders(&sources(), SIGNAL_FINGERPRINTS, &[SIGNALS_HOME]),
        "identity:trust_bundle_ fingerprints built outside bundle_signals.rs",
    );
}

#[test]
fn only_the_deny_list_module_reads_the_deny_list() {
    let files = sources();
    assert_none(
        offenders(&files, DENY_LIST_READS, &[DENIALS_HOME]),
        "the deny list read outside denials.rs",
    );
    assert_none(
        offenders(&files, DENY_QUESTION, &[DENIALS_HOME, BUNDLES_HOME]),
        "a deny-list question outside the trust",
    );
}

#[test]
fn the_guard_sees_the_trust_shapes_it_forbids() {
    let plant = |path: &str, text: &str| vec![(path.to_string(), production(text))];
    // (f) the trust asked outside src/mtls/: a forwarded path that skips the
    // deny lookup, one that reads the bundle itself.
    for line in [
        "    let bundle = trust.authenticates(&idp, now)?;",
        "    let provider = trust.identity_provider(tenant, td);",
        "    trust.certificate_status(check).await?;",
    ] {
        assert_eq!(
            offenders(
                &plant("src/services/trusted_proxies.rs", line),
                TRUST_QUESTIONS,
                &[MTLS_HOME]
            )
            .len(),
            1,
            "{line}"
        );
    }
    // svid.rs reading the union or the merge directly.
    for line in [
        "    let anchors = trust.union().authorities.clone();",
        "    let anchors = trust.anchors_of(tenant, now);",
        "    let m = idp.merged(now);",
    ] {
        assert_eq!(
            offenders(&plant(SVID_HOME, line), AUTHORITY_READS, &[]).len(),
            1,
            "{line}"
        );
    }
    // The verification without its status step, or out of order.
    let good = "async fn verify() { trust.authenticates(x); verify_chain(y); trust.certificate_status(z); }";
    assert!(verification_order(good).is_empty());
    for bad in [
        "async fn verify() { trust.authenticates(x); verify_chain(y); }",
        "async fn verify() { verify_chain(y); trust.authenticates(x); trust.certificate_status(z); }",
        "async fn verify() { trust.authenticates(x); trust.certificate_status(z); verify_chain(y); }",
    ] {
        assert_eq!(verification_order(bad).len(), 1, "{bad}");
    }
    let ordered = "fn certificate_status<'a>(&'a self) { if self.denials.is_denied(t, x) {} self.revocation.check(i).await }";
    assert!(deny_before_revocation(ordered).is_empty());
    let skipped = "fn certificate_status<'a>(&'a self) { self.revocation.check(i).await }";
    assert_eq!(deny_before_revocation(skipped).len(), 1);
    // (g)
    assert_eq!(
        offenders(
            &plant(
                "src/mtls/bundles.rs",
                "    let f = format!(\"identity:trust_bundle_stale:{id}\");"
            ),
            SIGNAL_FINGERPRINTS,
            &[SIGNALS_HOME]
        )
        .len(),
        1
    );
    // (h)
    assert_eq!(
        offenders(
            &plant(
                "src/mtls/svid.rs",
                "    sqlx::query(\"SELECT x5t_s256 FROM agent_certificate_denials\")"
            ),
            DENY_LIST_READS,
            &[DENIALS_HOME]
        )
        .len(),
        1
    );
    assert_eq!(
        offenders(
            &plant(
                "src/routes/identity_internal.rs",
                "    if denials.is_denied(t, &x5t) {"
            ),
            DENY_QUESTION,
            &[DENIALS_HOME, BUNDLES_HOME]
        )
        .len(),
        1
    );
    // (b)'s client exceptions: only those functions of those files, each a
    // TLS client alone.
    let spiffe = "fn spiffe_client(v: V) -> C { let c = rustls::ClientConfig::builder().dangerous().with_no_client_auth(); c }\nfn other() {}\n";
    let egress = "fn egress_tls_with(e: E) -> T { rustls::ClientConfig::builder().with_root_certificates(r).with_no_client_auth() }\n";
    let by_host = "fn by_host(b: B) -> B { let c = rustls::ClientConfig::builder().dangerous().with_no_client_auth(); b.use_preconfigured_tls(c) }\n";
    let both = |spiffe: &str, egress: &str| {
        let egress = format!("{egress}{by_host}");
        vec![
            (
                CLIENTS_WITHOUT_CERTIFICATE[0].0.to_string(),
                production(spiffe),
            ),
            (
                CLIENTS_WITHOUT_CERTIFICATE[1].0.to_string(),
                production(&egress),
            ),
        ]
    };
    let (files, problems) = without_client_exceptions(&both(spiffe, egress));
    assert!(problems.is_empty(), "{problems:?}");
    assert!(offenders(&files, NO_CLIENT_AUTH, &[]).is_empty());
    // Turned off in a function the list does not name.
    let outside = format!("{spiffe}fn sneaky() {{ let c = b.with_no_client_auth(); }}\n");
    let (files, problems) = without_client_exceptions(&both(&outside, egress));
    assert!(problems.is_empty(), "{problems:?}");
    assert_eq!(offenders(&files, NO_CLIENT_AUTH, &[]).len(), 1);
    // A named function that is gone, or whose file is gone.
    let (_, problems) = without_client_exceptions(&both("fn fetch() {}\n", egress));
    assert_eq!(problems.len(), 1);
    let (_, problems) = without_client_exceptions(&plant(CLIENTS_WITHOUT_CERTIFICATE[0].0, spiffe));
    assert_eq!(problems.len(), 2, "both functions of the file");
    // A named function that builds a listener, or no client configuration.
    for listener in [
        "fn egress_tls_with(e: E) -> T { rustls::ServerConfig::builder().with_no_client_auth() }\n",
        "fn egress_tls_with(e: E) -> T { let c = rustls::ClientConfig::builder().with_no_client_auth(); let s = rustls::ServerConfig::builder().with_no_client_auth(); }\n",
        "fn egress_tls_with(e: E) -> T { let s: ServerConfig = build(); s.with_no_client_auth() }\n",
    ] {
        let (_, problems) = without_client_exceptions(&both(spiffe, listener));
        assert!(
            problems.iter().any(|p| p.contains("ServerConfig")),
            "{listener}: {problems:?}"
        );
    }
}

#[test]
fn the_guard_sees_every_shape_it_forbids() {
    let plant = |path: &str, text: &str| vec![(path.to_string(), production(text))];

    // (a)
    for line in [
        "    let certs = tls.get_ref().1.peer_certificates();",
        "    let peer = VerifiedPeer::Presented(certificate);",
        "    let peer = VerifiedPeer::Refused(CertRefusal::San);",
        "    let peer = VerifiedPeer::from_handshake(&certs, &limits, state);",
    ] {
        assert_eq!(
            certificate_offenders(&plant("src/routes/llm.rs", line), &[MTLS_HOME]).len(),
            1,
            "{line}"
        );
        assert!(
            certificate_offenders(&plant("src/mtls/listener.rs", line), &[MTLS_HOME]).is_empty(),
            "{line}"
        );
    }
    // A construction in a match arm's body is one; reading one is not.
    assert_eq!(
        certificate_offenders(
            &plant(
                "src/routes/llm.rs",
                "        Err(r) => VerifiedPeer::Refused(r),"
            ),
            &[MTLS_HOME]
        )
        .len(),
        1
    );
    for reading in [
        "            Some(VerifiedPeer::Presented(certificate)) => Some(certificate.clone()),",
        "    let VerifiedPeer::Presented(p) = peer else { return };",
        "    if let VerifiedPeer::Refused(reason) = peer.as_ref() {",
    ] {
        assert!(
            certificate_offenders(&plant("src/routes/request.rs", reading), &[MTLS_HOME])
                .is_empty(),
            "{reading}"
        );
    }
    assert_eq!(
        offenders(
            &plant(
                "src/routes/mcp.rs",
                "    let facts = parts.extensions.get::<ConnectionFacts>();"
            ),
            CONNECTION_FACTS,
            &[REQUEST_HOME]
        )
        .len(),
        1
    );
    assert_eq!(
        offenders(
            &plant(
                "src/app.rs",
                "    let r = connection_service(app, peer, Listener::Mtls, None, None);"
            ),
            CONNECTION_SERVICE,
            &[REQUEST_HOME, LISTENER_HOME]
        )
        .len(),
        1
    );

    // (b)
    for line in [
        "    let c = ServerConfig::builder_with_provider(p).with_protocol_versions(&[&TLS12]);",
        "    let c: rustls::ServerConfig = make();",
        "    let c = rustls::server::ServerConfig::builder();",
    ] {
        assert_eq!(
            offenders(
                &plant("src/services/telemetry.rs", line),
                SERVER_CONFIG,
                &[SERVER_CONFIG_HOME]
            )
            .len(),
            1,
            "{line}"
        );
    }
    assert_eq!(
        server_config_imports(
            &plant(
                "src/mtls/listener.rs",
                "use rustls::{\n    ServerConfig,\n    server::NoServerSessionStorage,\n};\n"
            ),
            &[SERVER_CONFIG_HOME]
        )
        .len(),
        1
    );
    assert!(
        server_config_imports(
            &plant(
                "src/services/extra_ca.rs",
                "use rustls::{ClientConfig, RootCertStore};\n"
            ),
            &[SERVER_CONFIG_HOME]
        )
        .is_empty()
    );
    // The MCP server configuration row is not a TLS configuration.
    assert!(
        offenders(
            &plant("src/models/db.rs", "pub struct ServerConfig {"),
            SERVER_CONFIG,
            &[SERVER_CONFIG_HOME]
        )
        .is_empty()
    );
    for line in [
        "    .with_no_client_auth()",
        "    WebPkiClientVerifier::builder(roots).allow_unauthenticated().build()",
    ] {
        assert_eq!(
            offenders(
                &plant("src/mtls/server_config.rs", line),
                NO_CLIENT_AUTH,
                &[]
            )
            .len(),
            1,
            "{line}"
        );
    }

    // A test module is not scanned; code before and after it is.
    let text = "fn a() { peer_certificates(); }\n#[cfg(test)]\nmod tests {\n    fn b() { \"}\"; peer_certificates(); }\n}\nfn c() { peer_certificates(); }\n";
    assert_eq!(
        certificate_offenders(&plant("src/routes/x.rs", text), &[MTLS_HOME]).len(),
        2
    );
}
