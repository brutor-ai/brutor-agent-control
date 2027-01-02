// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The running service removes expired session files of every tenant by
//! itself: one that never runs a skill again leaves nothing behind.

use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

use brutor_skill_runner::config::WORKSPACE_TTL_SECS;
use brutor_skill_runner::workspace::{ensure_session, write_file};

/// Stops the service and removes its folder, whatever the test found.
struct Service(std::process::Child, std::path::PathBuf);

impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

#[test]
fn the_service_sweeps_the_files_of_a_tenant_that_asks_for_nothing() {
    let folder = std::env::temp_dir().join(format!("brutor-sweep-{}", ulid::Ulid::new()));
    let root = folder.join("workspaces");
    std::fs::create_dir_all(&root).expect("the folder");
    let old = SystemTime::now() - Duration::from_secs(2 * WORKSPACE_TTL_SECS);
    for (tenant, last_used) in [("ten-gone", old), ("ten-here", SystemTime::now())] {
        let session = ensure_session(&root, tenant, "ws-1", WORKSPACE_TTL_SECS).expect("a session");
        write_file(&session, "skill/data.csv", b"a customer's data").expect("a file");
        std::fs::File::open(&session)
            .and_then(|f| f.set_modified(last_used))
            .expect("its age");
    }
    let child = Command::new(env!("CARGO_BIN_EXE_brutor-skill-runner"))
        .current_dir(&folder)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env(
            "BRUTOR_SKILL_RUNNER_JWT_SECRET",
            "a-throwaway-secret-of-this-test-0123456789",
        )
        .env("BRUTOR_SKILL_RUNNER_LISTEN_ADDR", "127.0.0.1:0")
        .env("BRUTOR_SKILL_RUNNER_WORKSPACE_ROOT", &root)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("the service starts");
    let _service = Service(child, folder);

    let deadline = Instant::now() + Duration::from_secs(60);
    while root.join("ten-gone").exists() {
        assert!(Instant::now() < deadline, "the files are still there");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(root.join("ten-here").exists(), "used a moment ago");
}
