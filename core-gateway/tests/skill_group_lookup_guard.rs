// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: a surface that hands out or runs a skill resolves the caller's
//! group with `usage::resolve_target_group_checked`.
//!
//! `usage::resolve_target_group` reads a database error as "no group", and
//! with no group there is no AI System whose contract could refuse the skill
//! (`skill_contract::declared_for`): the error served what the contract
//! refuses. Behaviour is pinned by
//! `a_group_that_cannot_be_read_never_skips_the_contract` in
//! `tests/integration/skill_check.rs` and `skill_evidence.rs`.

#[path = "support/roots.rs"]
mod roots;

const COMMUNITY: [&str; 3] = [
    "src/services/mcp_skills_server.rs",
    "src/services/skill_check.rs",
    "src/services/system_server.rs",
];
/// The Portal's export (this tree has it only with the Enterprise package).
const ENTERPRISE: &str = "enterprise/src/routes/portal_skills.rs";

#[test]
fn a_skill_surface_reads_the_callers_group_with_the_checked_lookup() {
    let root = roots::tree("community").expect("the Community tree");
    let enterprise = root.join(ENTERPRISE);
    let mut files: Vec<_> = COMMUNITY.iter().map(|f| root.join(f)).collect();
    if enterprise.exists() {
        files.push(enterprise);
    }
    for file in files {
        let src = std::fs::read_to_string(&file).expect("the source");
        assert!(
            !src.contains("resolve_target_group("),
            "{} reads a database error as \"no group\", which skips the AI System's contract; \
             use `resolve_target_group_checked` and refuse the error",
            file.display()
        );
        assert!(
            src.contains("resolve_target_group_checked("),
            "{} no longer resolves the caller's group: take it off this list",
            file.display()
        );
    }
}
