// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: a test makes an AI System through the shared helper only.
//!
//! An AI System always has a lifecycle stage: the control plane creates it
//! `proposed`, and the table holds the rule as
//! `ck_resource_groups_ai_system_lifecycle_stage`. When the constraint came,
//! some forty tests that wrote `group_type = 'AI_SYSTEM'` in SQL of their own
//! seeded a row the schema refuses, and over four hundred cases failed at
//! their seed. `tests/integration/common.rs` is the one writer
//! (`make_ai_system`, `make_ai_system_in_stage`, `seed_ai_system`), so the
//! next rule an AI System row must keep is kept in one place.
//!
//! What fails, in `tests/` and `enterprise/tests/`: the SQL literal
//! `'AI_SYSTEM'` on a line that is not a comment, anywhere but `common.rs`.

#[path = "support/roots.rs"]
mod roots;

use std::fs;
use std::path::{Path, PathBuf};

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(p);
        }
    }
}

/// Every offence in one file's text, as `name:line: text`.
fn offences(name: &str, text: &str) -> Vec<String> {
    if name.ends_with("tests/integration/common.rs") {
        return Vec::new();
    }
    text.lines()
        .enumerate()
        .filter(|(_, line)| {
            let code = line.trim_start();
            !code.starts_with("//") && code.contains("'AI_SYSTEM'")
        })
        .map(|(i, line)| format!("{name}:{}: {}", i + 1, line.trim()))
        .collect()
}

#[test]
fn tests_make_an_ai_system_through_the_shared_helper() {
    let community = roots::tree("community").expect("the Community root");
    let mut files = Vec::new();
    rust_files(&community.join("tests"), &mut files);
    if let Some(ent) = roots::tree("enterprise") {
        rust_files(&ent.join("tests"), &mut files);
    }
    assert!(files.len() > 50, "the scan read the tests: {}", files.len());
    let mut found = Vec::new();
    for f in &files {
        // This file names the shape it forbids.
        if f.ends_with("tests/ai_system_seed_guard.rs") {
            continue;
        }
        let text = fs::read_to_string(f).unwrap();
        found.extend(offences(&f.display().to_string(), &text));
    }
    assert!(
        found.is_empty(),
        "tests write an AI System row in SQL of their own; use common::make_ai_system, \
         make_ai_system_in_stage or seed_ai_system, which give it its lifecycle stage:\n{}",
        found.join("\n")
    );
}

/// The guard catches each shape it forbids, and lets the allowed ones pass.
#[test]
fn the_guard_catches_an_ai_system_written_in_a_test() {
    let planted = r#"
        "UPDATE resource_groups SET group_type = 'AI_SYSTEM', system_kind = 'agent' WHERE id = $1",
        VALUES ($1, $2, 0, true, $1, true, false, 'AI_SYSTEM', 'agent')
        CAST('AI_SYSTEM' AS public.grouptype)
    "#;
    let found = offences("tests/integration/planted.rs", planted);
    assert_eq!(found.len(), 3, "{found:#?}");

    let allowed = r#"
        //! the database spells the type `'AI_SYSTEM'`
        // a comment naming 'AI_SYSTEM'
        common::make_ai_system(pool, id, Some("agent")).await;
        seed_group(&pool, "sys", t, None, Some("AI_SYSTEM"), None, 0).await;
    "#;
    assert!(offences("tests/integration/fine.rs", allowed).is_empty());
    let common = "\"UPDATE resource_groups SET group_type = 'AI_SYSTEM', lifecycle_stage = $3\"";
    assert!(offences("tests/integration/common.rs", common).is_empty());
    assert_eq!(
        offences("enterprise/tests/integration/x.rs", common).len(),
        1
    );
}
