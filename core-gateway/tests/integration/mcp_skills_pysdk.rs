// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The reference MCP Python SDK's Skills client (python-sdk #3485, merge
//! commit 9a754b0aabb873d9707d52dc165b569fb442ec8c) as a black-box client of
//! the Agent Skills server's MCP Skills extension, over real HTTP.
//!
//! Opt-in: `BRUTOR_MCP_SKILLS_PYSDK_PYTHON` names an interpreter with that
//! SDK installed (its own virtual environment). The script
//! (`tests/conformance/mcp_skills_pysdk_client.py`) is written to a fresh
//! directory and run isolated (`python -I`). Without the variable the test
//! is skipped, with a `SKIPPED:` line (and one in `BRUTOR_TEST_SKIP_LOG`).

use std::io::Write as _;

use serde_json::Value;
use sqlx::PgPool;

use super::mcp_skills_server::{RG, T, topology, version};
use crate::common;

const CLIENT: &str = include_str!("../conformance/mcp_skills_pysdk_client.py");
const PYTHON: &str = "BRUTOR_MCP_SKILLS_PYSDK_PYTHON";

fn skipped(why: &str) {
    let test = std::thread::current()
        .name()
        .unwrap_or("unnamed")
        .to_string();
    eprintln!("SKIPPED: {test}: {why}");
    if let Ok(log) = std::env::var("BRUTOR_TEST_SKIP_LOG") {
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log)
            .unwrap_or_else(|e| panic!("the skip log {log} is not writable: {e}"));
        f.write_all(format!("{test}\t{PYTHON}\tunset\n").as_bytes())
            .expect("skip log");
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_reference_python_sdk_client_lists_gets_and_verifies_every_file(pool: PgPool) {
    let Ok(python) = std::env::var(PYTHON) else {
        skipped(&format!(
            "{PYTHON} is not set (an interpreter with the MCP Python SDK)"
        ));
        return;
    };
    let key = topology(&pool).await;
    version(&pool, T, "sk-notes", "release-notes", "2.1.0", RG, true).await;
    common::clear_skill_for_distribution(&pool, "sk-notes").await;

    let app = common::build_mcp_proxy_app(common::build_test_state(pool.clone()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });
    let dir = std::env::temp_dir().join(format!("brutor-pysdk-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&dir).expect("a fresh directory");
    let script = dir.join("client.py");
    std::fs::write(&script, CLIENT).expect("write the client");
    let url = format!("http://{addr}/v1/proxy/mcp/ms-skills-mcp");
    let out = tokio::process::Command::new(&python)
        .arg("-I")
        .arg(&script)
        .arg(&url)
        .arg(&key)
        .current_dir(&dir)
        .output()
        .await
        .expect("run the Python SDK client");
    let _ = std::fs::remove_dir_all(&dir);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "the SDK client failed:\n{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let seen: Value =
        serde_json::from_str(stdout.trim().lines().last().unwrap_or("")).expect("one JSON line");
    assert_eq!(
        seen["skills"],
        serde_json::json!([
            "skill://pdf-tools/1.0.0/pdf-tools/SKILL.md",
            "skill://release-notes/2.1.0/release-notes/SKILL.md"
        ])
    );
    assert_eq!(
        seen["files"], 8,
        "four files of each skill read and verified"
    );
    assert_eq!(
        seen["directories"], 8,
        "each skill's root and three subdirectories"
    );
}
