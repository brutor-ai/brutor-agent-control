// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: the pre-commit hook that inserts a source header inserts the
//! header of the file's edition, and never fights a header a file has.
//!
//! The repository holds both editions, and their headers differ: a Community
//! file says `Copyright 2026 Brutor AI Ltd.` and
//! `SPDX-License-Identifier: Apache-2.0`, a file of an Enterprise path the
//! Enterprise wording. An Enterprise path is an `enterprise/` directory of a
//! component (`core-gateway/enterprise/`) or a component that is Enterprise
//! only (`services.enterprise` of `editions.yaml`: `kb-uploader/`, ...).
//!
//! pre-commit reads only the configuration at the root of the git
//! repository, `.pre-commit-config.yaml` there, and this crate is one
//! directory of that repository. The hook (`insert-license`, one entry per
//! component and edition) inserts a header only into a file that has none:
//! a file whose first lines name the company is skipped
//! (`--skip-license-insertion-comment`), whatever header it carries. A hook
//! that inserted one edition's header into every file, or inserted a header
//! above an existing one, would put a second, contradicting header into each
//! file it touched.
//!
//! Every Rust file the repository tracks, in every component, is held to
//! this: exactly one entry applies to it, and it inserts the header of the
//! file's edition. The Enterprise header's exact wording is pinned in the
//! Enterprise workspace (`enterprise/tests/licence_header.rs`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[path = "support/roots.rs"]
mod roots;

/// The configuration, relative to the root of the git repository.
const CONFIG: &str = ".pre-commit-config.yaml";
/// The header a Community file gets, exactly.
const COMMUNITY_HEADER: &str =
    "Copyright 2026 Brutor AI Ltd.\nSPDX-License-Identifier: Apache-2.0\n";
/// Where the Community repository's root files are kept in this one.
const COMMUNITY_ROOT: &str = "release/community-root";
/// The header files, relative to the root of the git repository.
const COMMUNITY_HEADER_FILE: &str = "core-gateway/license-header.txt";
const ENTERPRISE_HEADER_FILE: &str = "core-gateway/enterprise/license-header.txt";
/// What every header of either edition names.
const COMPANY: &str = "Brutor AI Ltd.";

/// One `insert-license` entry of the config: its `files` and `exclude`
/// patterns and its arguments.
#[derive(Debug, Default)]
struct Entry {
    files: String,
    exclude: Option<String>,
    args: Vec<String>,
}

impl Entry {
    fn arg(&self, flag: &str) -> Option<String> {
        let at = self.args.iter().position(|a| a == flag)?;
        self.args.get(at + 1).cloned()
    }

    fn applies_to(&self, path: &str) -> bool {
        let files = regex_lite::Regex::new(&self.files).expect("files is a pattern");
        let excluded = self
            .exclude
            .as_ref()
            .is_some_and(|e| regex_lite::Regex::new(e).expect("exclude").is_match(path));
        files.is_match(path) && !excluded
    }
}

/// The `insert-license` entries of `config`, read line by line: the file is
/// pre-commit's YAML, written one key per line.
fn entries(config: &str) -> Vec<Entry> {
    let mut out: Vec<Entry> = Vec::new();
    let mut inside = false;
    let mut in_args = false;
    for line in config.lines() {
        let trimmed = line.trim();
        if let Some(id) = trimmed.strip_prefix("- id:") {
            inside = id.trim() == "insert-license";
            in_args = false;
            if inside {
                out.push(Entry::default());
            }
            continue;
        }
        if trimmed.starts_with("- repo:") {
            inside = false;
            continue;
        }
        if !inside {
            continue;
        }
        let entry = out.last_mut().expect("an entry");
        if let Some(v) = trimmed.strip_prefix("files:") {
            entry.files = v.trim().to_string();
            in_args = false;
        } else if let Some(v) = trimmed.strip_prefix("exclude:") {
            entry.exclude = Some(v.trim().to_string());
            in_args = false;
        } else if trimmed == "args:" {
            in_args = true;
        } else if in_args && let Some(v) = trimmed.strip_prefix("- ") {
            // A quoted scalar is its text.
            entry.args.push(v.trim().trim_matches('"').to_string());
        } else if !trimmed.is_empty() {
            in_args = false;
        }
    }
    out
}

/// The root of the git repository this crate is a directory of.
fn repository_root() -> PathBuf {
    let community = roots::tree("community").expect("the Community root");
    let out = Command::new("git")
        .arg("-C")
        .arg(&community)
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .expect("git rev-parse");
    assert!(
        out.status.success(),
        "{} is not in a git repository",
        community.display()
    );
    PathBuf::from(String::from_utf8_lossy(&out.stdout).trim())
}

/// Every Rust file the repository tracks, relative to its root.
fn tracked_rust_files(root: &Path) -> Vec<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["ls-files", "-z", "--", "*.rs"])
        .output()
        .expect("git ls-files");
    assert!(out.status.success(), "git ls-files failed");
    String::from_utf8_lossy(&out.stdout)
        .split('\0')
        .filter(|p| !p.is_empty())
        .map(str::to_string)
        .collect()
}

/// The components that are Enterprise only: `services.enterprise` of
/// `editions.yaml`, written `  enterprise: [a, b, ...]` under `services:`.
fn enterprise_only_components(editions: &str) -> Vec<String> {
    let mut in_services = false;
    for line in editions.lines() {
        if !line.starts_with(' ') && !line.starts_with('#') && !line.trim().is_empty() {
            in_services = line.trim_end() == "services:";
            continue;
        }
        if let Some(list) = in_services
            .then(|| line.trim().strip_prefix("enterprise:"))
            .flatten()
        {
            let list = list.split('#').next().unwrap_or_default().trim();
            let list = list
                .strip_prefix('[')
                .and_then(|l| l.strip_suffix(']'))
                .expect("services.enterprise is a flow list");
            return list.split(',').map(|c| c.trim().to_string()).collect();
        }
    }
    panic!("editions.yaml has no services.enterprise list")
}

/// The directories the Community repository never gets: the Enterprise-only
/// components, and the `private` paths of the export's layout (`tests/`, the
/// live tests of the whole platform).
fn never_exported(root: &Path) -> Vec<String> {
    let read =
        |path: &str| fs::read_to_string(root.join(path)).unwrap_or_else(|e| panic!("{path}: {e}"));
    let layout: serde_json::Value =
        serde_json::from_str(&read("release/export/layout.json")).expect("layout.json");
    let private = layout["private"].as_array().expect("layout.json: private");
    let mut out = enterprise_only_components(&read("editions.yaml"));
    out.extend(
        private
            .iter()
            .filter_map(|p| p.as_str().map(str::to_string)),
    );
    out
}

/// Whether `path` (relative to the repository root) is an Enterprise path:
/// in a directory that is never exported, or in a component's `enterprise/`.
fn is_enterprise(path: &str, enterprise_only: &[String]) -> bool {
    let mut parts = path.split('/');
    let component = parts.next().unwrap_or_default();
    enterprise_only.iter().any(|c| c == component) || parts.next() == Some("enterprise")
}

/// Whether `root` is the repository of both editions: the one that keeps the
/// Community repository's root files (`release/community-root/`, which the
/// export puts at the public root and does not ship). Its root configuration
/// names both editions even where a run has deleted an `enterprise/`
/// directory (the Community-alone CI job); the public repository's is the
/// Community one.
fn both_editions_repository(root: &Path) -> bool {
    root.join(COMMUNITY_ROOT).join(CONFIG).is_file()
}

#[test]
fn each_edition_gets_its_own_header_and_no_header_is_fought() {
    let root = repository_root();
    let config = read_config(&root.join(CONFIG));
    let files = tracked_rust_files(&root);
    assert!(files.len() > 500, "{} Rust files", files.len());
    if both_editions_repository(&root) {
        // The repository of both editions: its configuration inserts each
        // edition's header into that edition's files.
        hold(&root, CONFIG, &config, &files, Some(&never_exported(&root)));
    } else {
        // A Community tree (the public repository): one header, everywhere.
        hold(&root, CONFIG, &config, &files, None);
    }
}

/// The configuration the Community repository gets (the export puts
/// `release/community-root/` at its root) holds the Community files to the
/// Community header, and names no other: in the public repository there is
/// no other header to insert. Asked in the repository of both editions; in
/// the public repository that file is the root configuration, held above.
#[test]
fn the_configuration_the_community_repository_ships_inserts_the_community_header_only() {
    let root = repository_root();
    if !both_editions_repository(&root) {
        return;
    }
    let path = format!("{COMMUNITY_ROOT}/{CONFIG}");
    let config = read_config(&root.join(&path));
    let enterprise_only = never_exported(&root);
    let community: Vec<String> = tracked_rust_files(&root)
        .into_iter()
        .filter(|f| !is_enterprise(f, &enterprise_only))
        .collect();
    assert!(
        community.len() > 500,
        "{} Community Rust files",
        community.len()
    );
    hold(&root, &path, &config, &community, None);
}

fn read_config(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// `config` (at `label`) inserts the header of each file's edition into every
/// one of `files`, with exactly one entry each, and fights no header.
/// `enterprise_only`: the configuration of both editions, with the
/// Enterprise-only components; `None`: a Community configuration, where
/// every file is a Community file and no entry inserts the Enterprise header.
fn hold(
    root: &Path,
    label: &str,
    config: &str,
    files: &[String],
    enterprise_only: Option<&[String]>,
) {
    let entries = entries(config);
    let both = enterprise_only.is_some();
    assert!(
        !config.contains("LICENSE_HEADER.txt"),
        "{label}: the hook still inserts LICENSE_HEADER.txt, the header of neither edition"
    );

    let header_of = |e: &Entry| e.arg("--license-filepath").expect("--license-filepath");
    let headers: &[&str] = if both {
        &[COMMUNITY_HEADER_FILE, ENTERPRISE_HEADER_FILE]
    } else {
        &[COMMUNITY_HEADER_FILE]
    };
    for entry in &entries {
        assert!(
            headers.contains(&header_of(entry).as_str()),
            "{label}: an entry inserts a header this edition does not have: {entry:#?}"
        );
    }
    for header in headers {
        assert!(
            entries.iter().any(|e| header_of(e) == *header),
            "{label}: no entry inserts {header}: {entries:#?}"
        );
    }

    // The Community header, word for word.
    assert_eq!(
        fs::read_to_string(root.join(COMMUNITY_HEADER_FILE)).expect("the Community header"),
        COMMUNITY_HEADER
    );
    if both && let Some(enterprise_root) = roots::tree("enterprise") {
        let theirs = fs::read_to_string(enterprise_root.join("license-header.txt"))
            .expect("the Enterprise header");
        assert!(
            theirs.starts_with("Copyright 2026 Brutor AI Ltd."),
            "{theirs}"
        );
        assert_ne!(theirs, COMMUNITY_HEADER);
    }

    // Every Rust file is one edition's: exactly one entry applies to it, and
    // it inserts the header of the file's edition.
    let mut faults = Vec::new();
    for file in files {
        let applying: Vec<&Entry> = entries.iter().filter(|e| e.applies_to(file)).collect();
        let expected = if enterprise_only.is_some_and(|only| is_enterprise(file, only)) {
            ENTERPRISE_HEADER_FILE
        } else {
            COMMUNITY_HEADER_FILE
        };
        match applying.as_slice() {
            [one] if header_of(one) == expected => {}
            [one] => faults.push(format!("{file}: gets {}, not {expected}", header_of(one))),
            [] => faults.push(format!("{file}: no entry applies")),
            many => faults.push(format!("{file}: {} entries apply", many.len())),
        }
    }
    assert!(faults.is_empty(), "{label}:\n{}", faults.join("\n"));

    // No entry fights a header: a file whose first lines name the company is
    // skipped, and those lines reach every header there is.
    for entry in &entries {
        assert_eq!(
            entry.arg("--skip-license-insertion-comment").as_deref(),
            Some(COMPANY),
            "{entry:#?}"
        );
        assert_eq!(entry.arg("--comment-style").as_deref(), Some("//"));
    }
    let top: usize = entries[0]
        .arg("--detect-license-in-X-top-lines")
        .and_then(|n| n.parse().ok())
        .expect("--detect-license-in-X-top-lines");
    for entry in &entries {
        assert_eq!(
            entry.arg("--detect-license-in-X-top-lines"),
            Some(top.to_string()),
            "{entry:#?}"
        );
    }
    let mut out_of_reach = Vec::new();
    for file in files {
        let text = fs::read_to_string(root.join(file)).unwrap_or_default();
        if let Some(at) = text.lines().position(|l| l.contains(COMPANY))
            && at >= top
        {
            out_of_reach.push(format!("{file}: line {}", at + 1));
        }
    }
    assert!(
        out_of_reach.is_empty(),
        "a header below the first {top} lines: the hook would insert a second header above \
         it:\n{}",
        out_of_reach.join("\n")
    );
}

/// An Enterprise path is a component's `enterprise/` or an Enterprise-only
/// component, as `services.enterprise` lists them.
#[test]
fn the_edition_of_a_path_is_read_from_editions_yaml() {
    let editions = "services:\n  community:  [core-gateway, skill-runner]\n  enterprise: [kb-uploader, user-portal]   # a comment\n  removed: [x]\n\ndocs:\n  enterprise: [not-this]\n";
    let only = enterprise_only_components(editions);
    assert_eq!(only, ["kb-uploader", "user-portal"]);
    assert!(is_enterprise("kb-uploader/src/main.rs", &only));
    assert!(is_enterprise("core-gateway/enterprise/src/lib.rs", &only));
    assert!(!is_enterprise("core-gateway/src/enterprise.rs", &only));
    assert!(!is_enterprise("core-gateway/src/lib.rs", &only));
    assert!(!is_enterprise("skill-runner/src/main.rs", &only));
}

/// The reading of the config is proven on the shape it replaced: one entry,
/// every Rust file, the header of neither edition.
#[test]
fn the_reading_of_the_config_finds_the_entries() {
    let old = "repos:\n  - repo: https://github.com/Lucas-C/pre-commit-hooks\n    rev: v1.5.5\n    \
               hooks:\n      - id: insert-license\n        files: \\.rs$\n        args:\n          \
               - --license-filepath\n          - LICENSE_HEADER.txt\n          - --comment-style\n          \
               - //\n";
    let found = entries(old);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].files, "\\.rs$");
    assert_eq!(
        found[0].arg("--license-filepath").as_deref(),
        Some("LICENSE_HEADER.txt")
    );
    assert!(found[0].applies_to("enterprise/src/lib.rs") && found[0].applies_to("src/lib.rs"));
    assert!(found[0].arg("--skip-license-insertion-comment").is_none());
}
