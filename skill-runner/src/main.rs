// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Brutor Skill Runner binary entry point.
//!
//! Loads config from env, builds the axum app, and listens. The body
//! of the logic lives in the library crate so integration tests can
//! mount the same app without going through a real network.

use std::net::SocketAddr;
use std::time::Duration;

use brutor_skill_runner::env_registry::{self, Env};
use brutor_skill_runner::{api, config::Config, env_vars, logging, sandbox};
use tower_http::trace::TraceLayer;

/// How often the sandbox self-test runs again (also on SIGHUP).
const SELF_TEST_INTERVAL: Duration = Duration::from_secs(600);

fn main() -> anyhow::Result<()> {
    // `--sandbox-init <spec>`: this process is a script's sandbox. It must
    // stay single-threaded (user namespaces need it), so it is decided
    // before any runtime starts.
    let mut args = std::env::args();
    if args.nth(1).as_deref() == Some(sandbox::INIT_FLAG) {
        let spec = args.next().unwrap_or_default();
        sandbox::init_main(&spec);
    }
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(serve())
}

async fn serve() -> anyhow::Result<()> {
    // `--print-env`: the registry of environment variables as JSON, for the
    // packages' contract test and the documentation. Reads no variable.
    if env_registry::print_requested() {
        print!("{}", env_vars::REGISTRY.json_text());
        return Ok(());
    }

    // Load .env in dev only — Docker runs always get config from
    // proper env vars, never from a leftover dotfile.
    let _ = dotenvy::dotenv();

    // The environment is read once, here. A malformed value or a missing
    // required variable stops the runner, one line per name.
    let env = Env::load(&env_vars::REGISTRY)?;

    logging::init(&env);
    deny_same_uid_inspection()?;

    let config = Config::from_env(&env)?;
    let listen_addr = config.listen_addr;

    tracing::info!(
        addr = %listen_addr,
        max_request_bytes = brutor_skill_runner::config::MAX_REQUEST_BYTES,
        sandbox_timeout_secs = config.sandbox_timeout_secs,
        trusted_timeout_secs = config.trusted_timeout_secs,
        "starting brutor-skill-runner"
    );
    if !config.egress_private_networks.is_empty() {
        tracing::warn!(
            destinations = ?config.egress_private_networks.to_strings(),
            "skills may reach these private destinations (BRUTOR_SKILL_RUNNER_EGRESS_PRIVATE_NETWORKS)"
        );
        if !config.egress_private_networks.has_networks() {
            tracing::warn!(
                "BRUTOR_SKILL_RUNNER_EGRESS_PRIVATE_NETWORKS declares names and no network: a name \
                 reaches a private address only inside a declared network, so these reach none"
            );
        }
    }

    // Run directories a previous process left (it was killed mid-run): no
    // run of this process owns them.
    brutor_skill_runner::workspace::remove_leftover_runs(&config.workspace_root);
    let workspace_root = config.workspace_root.clone();
    let init_program = std::env::current_exe()?;
    let state = api::AppState::new(config, init_program);
    // Fail closed: the self-test runs before the first request, and the
    // runner refuses executions (503) while any check fails.
    state.self_test().await;
    tokio::spawn(self_test_loop(state.clone()));
    tokio::spawn(workspace_gc_loop(workspace_root));
    let scanners = state.clone();
    let app = api::build_router(state).layer(TraceLayer::new_for_http());

    let listener = tokio::net::TcpListener::bind(listen_addr).await?;
    // After the runner answers: a check takes seconds of processor time.
    tokio::spawn(scanner_check_loop(scanners));
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;

    Ok(())
}

/// Remove expired session files, whoever they are of, every
/// [`GC_INTERVAL`](brutor_skill_runner::workspace::GC_INTERVAL).
async fn workspace_gc_loop(root: std::path::PathBuf) {
    use brutor_skill_runner::{config::WORKSPACE_TTL_SECS, workspace};
    let mut every = tokio::time::interval(workspace::GC_INTERVAL);
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        every.tick().await;
        let root = root.clone();
        let swept =
            tokio::task::spawn_blocking(move || workspace::gc_all(&root, WORKSPACE_TTL_SECS));
        if let Err(e) = swept.await {
            tracing::error!(error = %e, "expired session files could not be removed");
        }
    }
}

/// Try each installed scanner once, and one that does not work again later
/// (`scanner_check.rs`).
async fn scanner_check_loop(state: api::AppState) {
    use brutor_skill_runner::scanner_check::{FIRST_AFTER, LOOK_EVERY};
    tokio::time::sleep(FIRST_AFTER).await;
    loop {
        state.check_scanners().await;
        tokio::time::sleep(LOOK_EVERY).await;
    }
}

/// Run the self-test again every [`SELF_TEST_INTERVAL`] and on SIGHUP.
async fn self_test_loop(state: api::AppState) {
    let mut every = tokio::time::interval(SELF_TEST_INTERVAL);
    every.tick().await;
    #[cfg(unix)]
    let mut hup = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) {
        Ok(s) => Some(s),
        Err(e) => {
            tracing::error!(error = %e, "no SIGHUP handler: the self-test runs on its interval only");
            None
        }
    };
    loop {
        #[cfg(unix)]
        {
            let on_hup = async {
                match hup.as_mut() {
                    Some(h) => {
                        h.recv().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            };
            tokio::select! {
                _ = every.tick() => {}
                _ = on_hup => {
                    tracing::info!("SIGHUP: running the sandbox self-test, then the scanners' checks");
                    state.scanner_checks.again();
                }
            }
        }
        #[cfg(not(unix))]
        every.tick().await;
        state.self_test().await;
    }
}

/// Make this process non-dumpable before any skill runs.
///
/// Skill subprocesses run as the runner's own UID, so without this a skill
/// could read `/proc/1/environ` (the runner's environment, which holds
/// `BRUTOR_SKILL_RUNNER_JWT_SECRET` and any cloud credential reference the
/// platform puts there) or ptrace the runner. A non-dumpable process's `/proc`
/// entries belong to root and it cannot be ptraced by its UID. The flag is
/// not inherited across `execve`, so skills are unaffected. Clearing the
/// child's environment does not cover this: the runner's own stays readable.
#[cfg(target_os = "linux")]
fn deny_same_uid_inspection() -> anyhow::Result<()> {
    // SAFETY: prctl(PR_SET_DUMPABLE, 0) takes no pointers and only changes
    // this process's dumpable flag.
    let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
    if rc != 0 {
        anyhow::bail!(
            "prctl(PR_SET_DUMPABLE, 0) failed: {}; refusing to run skills",
            std::io::Error::last_os_error()
        );
    }
    Ok(())
}

/// Development hosts (macOS) have no prctl; production images are Linux.
#[cfg(not(target_os = "linux"))]
fn deny_same_uid_inspection() -> anyhow::Result<()> {
    tracing::warn!("not Linux: the runner's environment is readable by the skills it runs");
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("ctrl_c handler install")
    };
    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("install SIGTERM handler")
            .recv()
            .await;
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => tracing::info!("shutting down (ctrl-c)"),
        _ = terminate => tracing::info!("shutting down (SIGTERM)"),
    }
}
