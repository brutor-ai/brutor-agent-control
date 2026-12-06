// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The built `brutor` binary.

use assert_cmd::Command;
use predicates::prelude::*;

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn brutor() -> Command {
    let mut c = Command::cargo_bin("brutor").unwrap();
    c.env_clear();
    c
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn platform_version() -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../VERSION");
    std::fs::read_to_string(path).unwrap().trim().to_owned()
}

#[test]
fn version_is_the_platforms() {
    assert_eq!(
        env!("CARGO_PKG_VERSION"),
        platform_version(),
        "cli/Cargo.toml and the root VERSION"
    );
    brutor()
        .arg("--version")
        .assert()
        .success()
        .stdout(format!("brutor {}\n", platform_version()))
        .stderr("");
}

#[test]
fn no_arguments_prints_usage_and_exits_2() {
    brutor()
        .assert()
        .code(2)
        .stdout("")
        .stderr(predicate::str::contains("Usage: brutor"));
}

#[test]
fn commands_prints_the_tree() {
    brutor()
        .arg("commands")
        .assert()
        .success()
        .stdout(predicate::str::starts_with(
            "commands  Print the command tree",
        ))
        .stderr("");
}

#[test]
fn an_unknown_command_exits_2() {
    brutor()
        .arg("frobnicate")
        .assert()
        .code(2)
        .stderr(predicate::str::contains("frobnicate"));
}

#[test]
fn help_lists_the_community_groups() {
    brutor()
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("commands"));
}
