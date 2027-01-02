// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0
//! The image's build checks each scanner without the packages it leaves out
//! (`scanners/check.py`, `scanners/<id>/left-out.txt`). That check means
//! something only when it scans as the runner does, and when the build runs it.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use brutor_skill_runner::scan::Adapter;

fn scanners() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("scanners")
}

/// The names of a list with one name a line (`name` or `name==version ...`).
fn names(text: &str) -> BTreeSet<String> {
    text.lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .map(|l| {
            l.split("==")
                .next()
                .unwrap_or_default()
                .trim()
                .to_lowercase()
                .replace(['_', '.'], "-")
        })
        .collect()
}

#[test]
fn the_build_s_check_scans_with_the_runner_s_arguments() {
    let check = fs::read_to_string(scanners().join("check.py")).unwrap();
    let flat = check.split_whitespace().collect::<Vec<_>>().join(" ");
    for adapter in Adapter::ALL {
        let args = adapter.fixed_args();
        assert_eq!(&args[..3], ["-I", "-B", "-m"], "{}", adapter.id());
        let list = |a: &[&str]| {
            a.iter()
                .map(|x| format!("\"{x}\""))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let row = format!(
            "\"{}\": (\"{}\", [{}], ",
            adapter.id(),
            args[3],
            list(&args[4..])
        );
        assert!(flat.contains(&row), "check.py lacks {row}");
        for (name, value) in adapter.env() {
            assert!(flat.contains(&format!("\"{name}\": \"{value}\"")), "{name}");
        }
    }
}

#[test]
fn the_build_runs_the_check_for_each_scanner_without_a_network() {
    let dockerfile =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Dockerfile")).unwrap();
    let step = dockerfile
        .split("\nRUN ")
        .find(|s| s.contains("/build/scanners/check.py \"$s\""))
        .expect("the build runs scanners/check.py");
    assert!(step.starts_with("--network=none set -eux;"), "{step}");
    for adapter in Adapter::ALL {
        assert!(step.contains(adapter.id()), "{}", adapter.id());
    }
}

#[test]
fn what_is_left_out_is_in_no_lock_and_the_model_clients_are_left_out() {
    for adapter in Adapter::ALL {
        let home = scanners().join(adapter.id());
        let left = names(&fs::read_to_string(home.join("left-out.txt")).unwrap());
        for lock in ["constraints.txt", "constraints.hashes.txt"] {
            let pinned = names(&fs::read_to_string(home.join(lock)).unwrap());
            let both: Vec<_> = left.intersection(&pinned).collect();
            assert!(both.is_empty(), "{}/{lock}: {both:?}", adapter.id());
        }
        assert!(left.contains("boto3"), "{}", adapter.id());
    }
    let cisco =
        names(&fs::read_to_string(scanners().join("cisco-skill-scanner/left-out.txt")).unwrap());
    for client in ["openai", "anthropic"] {
        assert!(cisco.contains(client), "{client}");
    }
}
