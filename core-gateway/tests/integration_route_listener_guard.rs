// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: the partner findings route is served on the mTLS listener alone.
//!
//! `POST /v1/integrations/findings` (`routes::integrations`) trusts the
//! connection's client certificate, which only the mTLS listener verifies in
//! its handshake. Merged into the public application it would answer on the
//! plain listener (no certificate: refused, but a route that should not be
//! there) and on the proxy listener, where the certificate is a proxy's
//! forwarded header. So:
//!
//! * `routes::integrations::router()` is merged in `app::mtls_router_with`
//!   and nowhere else: not in the public application (`router_with`), not
//!   in another file of the Community or the Enterprise sources, not through
//!   an alias;
//! * the builder serves the mTLS application (`mtls_app`) to the mTLS
//!   listener alone, and the public application to every other one;
//! * and as behaviour: the public application answers the path 404, the
//!   mTLS application answers it (503 here: no forward configured).
//!
//! Proven against each shape it forbids
//! (`the_guard_catches_each_shape_it_forbids`).

#[path = "support/roots.rs"]
mod roots;

#[path = "support/fn_scan.rs"]
mod fns;

use std::fs;
use std::path::{Path, PathBuf};

/// What merges the route.
const MOUNT: &str = "integrations::router(";
/// The one function allowed to.
const MOUNTER: &str = "mtls_router_with";
const APP: &str = "src/app.rs";
const BUILDER: &str = "src/builder.rs";
/// The route's own file and the module list that declares it.
const OWN: &[&str] = &["src/routes/integrations.rs", "src/routes/mod.rs"];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The text without line comments (prose may name the route).
fn code(src: &str) -> String {
    src.lines()
        .map(|line| match line.find("//") {
            Some(at) => &line[..at],
            None => line,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// What is wrong with `app.rs`: the route merged anywhere but in
/// [`MOUNTER`], or not there.
fn app_violations(app: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut mounted_by_mounter = 0;
    for (name, text) in fns::functions(app) {
        let mounts = code(&text).matches(MOUNT).count();
        if name == MOUNTER {
            mounted_by_mounter += mounts;
        } else if mounts > 0 {
            out.push(format!("{APP}: `{name}` merges the partner findings route"));
        }
    }
    if mounted_by_mounter != 1 {
        out.push(format!(
            "{APP}: `{MOUNTER}` merges the partner findings route {mounted_by_mounter} times, \
             not once"
        ));
    }
    out
}

/// What is wrong with another source file: it names the route's router (a
/// merge, or an alias of it).
fn other_violations(path: &str, src: &str) -> Vec<String> {
    let code = code(src);
    let mut out = Vec::new();
    if code.contains(MOUNT) {
        out.push(format!("{path}: merges the partner findings route"));
    }
    if code.contains("integrations::{") || code.contains("integrations::router as") {
        out.push(format!("{path}: imports the partner findings router"));
    }
    if code.contains("use crate::routes::integrations;")
        || code.contains("use brutor_gateway_core::routes::integrations;")
    {
        out.push(format!("{path}: imports the partner findings module"));
    }
    out
}

/// What is wrong with the builder: the mTLS application served to a
/// listener that is not the mTLS one.
fn builder_violations(builder: &str) -> Vec<String> {
    let code = code(builder);
    let mut out = Vec::new();
    let served: Vec<&str> = code
        .lines()
        .filter(|line| line.contains("mtls_app.clone()"))
        .collect();
    if served.is_empty() {
        out.push(format!("{BUILDER}: the mTLS application is served nowhere"));
    }
    for line in served {
        if !line.contains("Listener::Mtls =>") {
            out.push(format!(
                "{BUILDER}: the mTLS application is served beyond the mTLS listener: {}",
                line.trim()
            ));
        }
    }
    if code.contains("tls.serve(mtls_app") || code.contains("serve(listener, mtls_app") {
        out.push(format!(
            "{BUILDER}: the mTLS application is served to every listener"
        ));
    }
    out
}

fn violations_in(root: &Path, dirs: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for dir in dirs {
        let mut files = Vec::new();
        rust_files(&root.join(dir), &mut files);
        for file in files {
            let relative = file
                .strip_prefix(root)
                .unwrap_or(&file)
                .to_string_lossy()
                .replace('\\', "/");
            if OWN.contains(&relative.as_str()) {
                continue;
            }
            let src = fs::read_to_string(&file).unwrap();
            match relative.as_str() {
                APP => out.extend(app_violations(&src)),
                BUILDER => {
                    out.extend(builder_violations(&src));
                    out.extend(other_violations(&relative, &src));
                }
                _ => out.extend(other_violations(&relative, &src)),
            }
        }
    }
    out
}

#[test]
fn the_partner_route_is_merged_into_the_mtls_application_alone() {
    let community = roots::tree("community").expect("the Community tree");
    let mut found = violations_in(&community, &["src"]);
    if let Some(enterprise) = roots::tree("enterprise") {
        found.extend(violations_in(&enterprise, &["src"]));
    } else {
        eprintln!(
            "SKIPPED (the Enterprise half): the Enterprise workspace is not here, so its \
             sources cannot be read"
        );
    }
    assert!(
        found.is_empty(),
        "the partner findings route outside the mTLS listener:\n{}",
        found.join("\n")
    );
}

#[test]
fn the_guard_catches_each_shape_it_forbids() {
    let clean = "pub fn router_with(s: S) -> R {\n    assemble(s, Router::new())\n}\n\
                 pub fn mtls_router_with(s: S) -> R {\n    assemble(s, routes::integrations::router())\n}\n";
    assert!(
        app_violations(clean).is_empty(),
        "{:?}",
        app_violations(clean)
    );

    // Merged into the public application too.
    let public = "pub fn router_with(s: S) -> R {\n    assemble(s, routes::integrations::router())\n}\n\
                  pub fn mtls_router_with(s: S) -> R {\n    assemble(s, routes::integrations::router())\n}\n";
    assert_eq!(
        app_violations(public).len(),
        1,
        "{:?}",
        app_violations(public)
    );

    // Merged inside the shared assembly (so into both).
    let shared = "fn assemble(s: S) -> R {\n    Router::new().merge(routes::integrations::router())\n}\n\
                  pub fn mtls_router_with(s: S) -> R {\n    assemble(s)\n}\n";
    assert_eq!(
        app_violations(shared).len(),
        2,
        "{:?}",
        app_violations(shared)
    );

    // A comment naming it is prose, not a merge.
    let prose = "// routes::integrations::router() is the mTLS listener's\n\
                 pub fn mtls_router_with(s: S) -> R {\n    assemble(s, routes::integrations::router())\n}\n";
    assert!(app_violations(prose).is_empty());

    // Another file merges it, or brings it in under another name.
    for planted in [
        "fn gateway_router() -> R { Router::new().merge(crate::routes::integrations::router()) }",
        "use crate::routes::integrations::router as partner_routes;",
        "use crate::routes::integrations::{router};",
        "use crate::routes::integrations;\nfn r() -> R { integrations::router() }",
    ] {
        assert!(
            !other_violations("src/routes/gateway.rs", planted).is_empty(),
            "{planted}"
        );
    }
    assert!(other_violations("src/routes/gateway.rs", "fn f() {}").is_empty());

    // The builder serves the mTLS application to every listener.
    let good = "let application = match tls.listener() {\n    \
                crate::mtls::Listener::Mtls => mtls_app.clone(),\n    _ => app.clone(),\n};";
    assert!(
        builder_violations(good).is_empty(),
        "{:?}",
        builder_violations(good)
    );
    let every = ".map(|tls| tls.serve(mtls_app.clone(), token))";
    assert!(!builder_violations(every).is_empty());
    let proxy = "crate::mtls::Listener::Proxy | _ => mtls_app.clone(),";
    assert!(!builder_violations(proxy).is_empty());
    assert!(!builder_violations("let app = gateway.app;").is_empty());
}

/// As behaviour: the public application does not have the route; the mTLS
/// one does (and, with no forward configured, answers it 503). Built on the
/// invalidation rig's bare state, which the library compiles only with
/// `db-tests`; the source checks above run in every build.
#[cfg(feature = "db-tests")]
#[tokio::test]
async fn the_public_application_does_not_answer_the_partner_route() {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use brutor_gateway_core::services::SharedState;
    use std::sync::Arc;
    use tower::ServiceExt;

    let state: SharedState =
        Arc::new(brutor_gateway_core::services::cache::invalidation_rig::bare_state());
    let post = || {
        Request::post("/v1/integrations/findings")
            .header("content-type", "application/json")
            .header("x-tenant-id", "default")
            .header("x-brutor-integration-credential", "ic-forged")
            .body(Body::from("{}"))
            .unwrap()
    };
    let public = brutor_gateway_core::app::router(state.clone()).unwrap();
    let answer = public.oneshot(post()).await.unwrap();
    assert_eq!(answer.status(), StatusCode::NOT_FOUND);

    let mtls = brutor_gateway_core::app::mtls_router(state).unwrap();
    let answer = mtls.oneshot(post()).await.unwrap();
    assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = axum::body::to_bytes(answer.into_body(), 64 * 1024)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        body["detail"]["code"], "integration_mtls_unavailable",
        "{body}"
    );
}
