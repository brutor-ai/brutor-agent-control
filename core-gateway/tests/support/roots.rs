// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Where the trees a test reads are: ONE function, [`tree`], for every test
//! of this repository that opens a file outside its own crate's `src/`.
//!
//! A test never spells the layout itself (`"enterprise/src"`,
//! `"../control-plane"`): the layout changes, and a guard that walks a
//! directory "if it is there" then passes without reading one file. Each
//! tree is named by an environment variable. A tree of this repository has
//! its directory in the repository as its default: the Community root is
//! `core-gateway/`, and the other components are its sibling directories
//! (`control-plane/`, `skill-runner/`, `kb-uploader/`, `kb-connectors/`), and
//! the edition records are `release/edition-records/` of the repository. A
//! tree kept in another repository has no default.
//!
//! | `tree(..)` | Variable | Default | When it is not there |
//! |---|---|---|---|
//! | `"community"` | `BRUTOR_COMMUNITY_ROOT` | the directory that holds this file's `tests/support/`, found from the crate being compiled | (always there) |
//! | `"enterprise"` | `BRUTOR_ENTERPRISE_ROOT` | the crate being compiled when that is the Enterprise crate; else `enterprise/` under the Community root, when it is there | `None`: a Community tree alone (not recorded as a skip: a guard reads the Enterprise tree as well when it is there). **A root that was given and holds no source file is a failure**, never `None`; so is an absent one under `BRUTOR_TEST_SIBLINGS=required` |
//! | `"repository"` | none | the directory above the Community root, when it holds `editions.yaml` (the edition boundary file) | absent |
//! | `"control-plane"` | `BRUTOR_CONTROL_REPO` | `../control-plane` beside the Community root | a failure, unless `BRUTOR_TEST_SIBLINGS=optional`: then absent |
//! | `"skill-runner"` | `BRUTOR_SKILL_RUNNER_REPO` | `../skill-runner` | absent |
//! | `"kb-uploader"`, `"kb-connectors"` | `BRUTOR_KB_UPLOADER_REPO`, `BRUTOR_KB_CONNECTOR_SYNC_REPO` | `../kb-uploader`, `../kb-connectors` (Enterprise only: not in the public repository) | absent |
//! | `"edition-records"` | `BRUTOR_EDITION_RECORDS_DIR` | `../release/edition-records` beside the Community root (the Enterprise repository keeps the edition-install contract there; the public one has no `release/`) | absent. **Given and not a directory: a failure** |
//! | `"licence-library"` | `BRUTOR_LICENSE_REPO` | none: a separate private repository | absent. **Given and not a directory: a failure** |
//!
//! "Absent" is `None` and a recorded skip, except where the run says every
//! tree is required: `BRUTOR_TEST_SIBLINGS=required` (the private
//! repository's CI, where every tree is there) turns every absent tree into
//! a failure, so no guard reads nothing and passes. `optional` makes the
//! control plane skippable too (a Community crate on its own); unset, only
//! the control plane is required. Any other value is a failure.
//!
//! A recorded skip is a line on stderr that starts with `SKIPPED:` and, when
//! `BRUTOR_TEST_SKIP_LOG` names a file, a line appended to it
//! (`<test>\t<tree>\t<where it was looked for>`): a passing test's output is
//! not shown, so the run that allows a skip (`scripts/ci-community-alone.sh`)
//! reads the file and prints what was skipped.
//!
//! Included by path (`#[path = "support/roots.rs"] mod roots;`); it has one
//! public function so that no including test leaves part of it unused.

use std::io::Write;
use std::path::{Path, PathBuf};

/// The root of the tree called `name`, or `None` where the table in the
/// module documentation says so. Panics on a name it does not know.
pub fn tree(name: &str) -> Option<PathBuf> {
    match name {
        "community" => Some(community()),
        "enterprise" => enterprise(),
        "repository" => repository(),
        "control-plane" => sibling(name, "BRUTOR_CONTROL_REPO", "control-plane", true),
        "skill-runner" => sibling(name, "BRUTOR_SKILL_RUNNER_REPO", "skill-runner", false),
        "kb-uploader" => sibling(name, "BRUTOR_KB_UPLOADER_REPO", "kb-uploader", false),
        "kb-connectors" => sibling(
            name,
            "BRUTOR_KB_CONNECTOR_SYNC_REPO",
            "kb-connectors",
            false,
        ),
        "edition-records" => in_repository(
            name,
            "BRUTOR_EDITION_RECORDS_DIR",
            "release/edition-records",
        ),
        "licence-library" => named_only(name, "BRUTOR_LICENSE_REPO"),
        other => panic!("roots::tree: no tree is called {other:?}"),
    }
}

fn given(variable: &str) -> Option<PathBuf> {
    std::env::var(variable)
        .ok()
        .filter(|value| !value.trim().is_empty())
        .map(PathBuf::from)
}

fn community() -> PathBuf {
    if let Some(root) = given("BRUTOR_COMMUNITY_ROOT") {
        assert!(
            root.join("tests/support/roots.rs").is_file() && root.join("src/lib.rs").is_file(),
            "BRUTOR_COMMUNITY_ROOT={} is not the Community crate: it has no src/lib.rs and \
             tests/support/roots.rs",
            root.display()
        );
        return root;
    }
    // The crate being compiled is the Community crate, one of its workspace
    // members (`crates/*`), or a workspace nested in it (`enterprise/`).
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .find(|dir| dir.join("tests/support/roots.rs").is_file())
        .unwrap_or_else(|| {
            panic!(
                "the Community crate is not {} and does not enclose it: set BRUTOR_COMMUNITY_ROOT",
                env!("CARGO_MANIFEST_DIR")
            )
        })
        .to_path_buf()
}

fn has_rust_source(dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        let path = entry.path();
        if path.is_dir() {
            has_rust_source(&path)
        } else {
            path.extension().is_some_and(|x| x == "rs")
        }
    })
}

fn enterprise() -> Option<PathBuf> {
    let community = community();
    let root = if let Some(root) = given("BRUTOR_ENTERPRISE_ROOT") {
        // Given: it is the Enterprise tree or the run fails. A scan of
        // nothing is not a pass.
        assert!(
            has_rust_source(&root.join("src")),
            "BRUTOR_ENTERPRISE_ROOT={} holds no Rust source under src/: the Enterprise tree is \
             not there, and a guard that reads it would pass without reading a file",
            root.display()
        );
        root
    } else if env!("CARGO_PKG_NAME") == "brutor-gateway-enterprise" {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    } else {
        let nested = community.join("enterprise");
        if !nested.is_dir() {
            // A Community tree alone, unless the run says every tree is
            // there: then its absence is a failure, not a smaller scan.
            if matches!(siblings(), Siblings::Required) {
                panic!(
                    "it reads the Enterprise tree, which is not at {} (set BRUTOR_ENTERPRISE_ROOT \
                     to where it is); BRUTOR_TEST_SIBLINGS=required: every tree a test reads must \
                     be there",
                    nested.display()
                );
            }
            return None;
        }
        assert!(
            has_rust_source(&nested.join("src")),
            "{} is there and holds no Rust source under src/",
            nested.display()
        );
        nested
    };
    // The guards run from the Community root and name files relative to it
    // (`enterprise/src/main.rs`); where the tree is that directory, it is
    // returned under that name.
    let nested = Path::new("enterprise");
    match (nested.canonicalize(), root.canonicalize()) {
        (Ok(a), Ok(b)) if a == b => Some(nested.to_path_buf()),
        _ => Some(root),
    }
}

/// The directory above the Community root: the repository's root.
fn beside_community() -> PathBuf {
    let community = community();
    let community = community.canonicalize().unwrap_or(community);
    community
        .parent()
        .expect("the Community root has a parent")
        .to_path_buf()
}

/// The repository root, recognised by the edition boundary file at it.
fn repository() -> Option<PathBuf> {
    let root = beside_community();
    let boundary = root.join("editions.yaml");
    if boundary.is_file() {
        return Some(root);
    }
    absent(
        "repository",
        false,
        &format!(
            "it reads the repository root, and {} is not there",
            boundary.display()
        ),
        &boundary.display().to_string(),
    )
}

/// The sibling `directory` beside the Community root, or where `variable`
/// says. `needed`: absent, it fails the test unless the run made siblings
/// optional.
fn sibling(name: &str, variable: &str, directory: &str, needed: bool) -> Option<PathBuf> {
    let place = given(variable).unwrap_or_else(|| beside_community().join(directory));
    if place.is_dir() {
        return Some(place);
    }
    absent(
        name,
        needed,
        &format!(
            "it needs the {name} tree, which is not at {} (set {variable} to where it is)",
            place.display()
        ),
        &place.display().to_string(),
    )
}

/// A tree of the repository that is not a component: `directory` of the
/// repository root, or where `variable` says. Absent: the rule of an absent
/// tree that is not needed, with the place named. Given and not a directory:
/// a failure, since a run that names the tree means to read it.
fn in_repository(name: &str, variable: &str, directory: &str) -> Option<PathBuf> {
    if let Some(root) = given(variable) {
        assert!(
            root.is_dir(),
            "{variable}={} is not a directory: the {name} tree is not there, and a test that \
             reads it would pass without reading a file",
            root.display()
        );
        return Some(root);
    }
    let place = beside_community().join(directory);
    if place.is_dir() {
        return Some(place);
    }
    absent(
        name,
        false,
        &format!(
            "it reads the {name} tree, which is not at {} (set {variable} to where it is)",
            place.display()
        ),
        &place.display().to_string(),
    )
}

/// A tree that has no default place: it is where `variable` says, and
/// nowhere else. Not given: absent, with the variable to set. Given and not
/// a directory: a failure, since a run that names the tree means to read it.
fn named_only(name: &str, variable: &str) -> Option<PathBuf> {
    let Some(root) = given(variable) else {
        return absent(
            name,
            false,
            &format!(
                "it reads the {name} tree, and {variable} is not set (set {variable} to the directory that holds it)"
            ),
            &format!("{variable} is not set"),
        );
    };
    assert!(
        root.is_dir(),
        "{variable}={} is not a directory: the {name} tree is not there, and a test that \
         reads it would pass without reading a file",
        root.display()
    );
    Some(root)
}

/// What `BRUTOR_TEST_SIBLINGS` says about a tree that is not there.
enum Siblings {
    /// Unset: a needed tree fails, any other is skipped.
    Default,
    /// `optional`: every absent tree is skipped.
    Optional,
    /// `required`: every absent tree fails.
    Required,
}

fn siblings() -> Siblings {
    match given("BRUTOR_TEST_SIBLINGS") {
        None => Siblings::Default,
        Some(value) => match value.to_str() {
            Some("optional") => Siblings::Optional,
            Some("required") => Siblings::Required,
            _ => panic!(
                "BRUTOR_TEST_SIBLINGS={} is neither optional nor required",
                value.display()
            ),
        },
    }
}

/// The tree `name` is not there: a failure where the run requires it,
/// else `None` and a recorded skip.
fn absent(name: &str, needed: bool, why: &str, looked_for: &str) -> Option<PathBuf> {
    match siblings() {
        Siblings::Required => {
            panic!("{why}; BRUTOR_TEST_SIBLINGS=required: every tree a test reads must be there")
        }
        Siblings::Default if needed => panic!(
            "{why}; this test needs it (BRUTOR_TEST_SIBLINGS=optional skips the test, and says so)"
        ),
        _ => {
            skipped(name, why, looked_for);
            None
        }
    }
}

/// Record that the running test is skipped: a `SKIPPED:` line on stderr
/// and, when `BRUTOR_TEST_SKIP_LOG` names a file, a line in it.
fn skipped(name: &str, why: &str, looked_for: &str) {
    let test = std::thread::current()
        .name()
        .unwrap_or("unnamed")
        .to_string();
    eprintln!("SKIPPED: {test}: {why}");
    if let Some(log) = given("BRUTOR_TEST_SKIP_LOG") {
        let line = format!("{test}\t{name}\t{looked_for}\n");
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log)
            .and_then(|mut f| f.write_all(line.as_bytes()))
            .unwrap_or_else(|e| panic!("the skip log {} is not writable: {e}", log.display()));
    }
}
