// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Whether copies of skills on a caller's own computer are approved ones
//! (`POST /v1/proxy/skills/check`, `brutor skills check`).
//!
//! The caller sends names and digests, never content or paths: for each copy
//! the portable bundle digest of its files ([`crate::services::skill_bundle`]),
//! which is the digest the version has here (`agent_skills.bundle_digest`),
//! and, for a copy that carries a `brutor.skill.yaml` (which is not in the
//! bundle digest), the SHA-256 of that file. Each is answered with one
//! [`state`]:
//!
//! | state | when |
//! |---|---|
//! | `blocked` | the tenant's block list has a live entry for these files, or a version with these files came from a blocked repository. Told whoever asks: it wins over every other state |
//! | `approved` | the files are those of the version the name reaches for the caller's group, and standard distribution hands that version out now (`skill_distribution`), and the AI System's contract does not refuse it |
//! | `older` | the files of another version of the caller's group than the current one, still published or deprecated |
//! | `revoked` | a version of the caller's group that was withdrawn |
//! | `not_cleared` | a version of the caller's group that is not for use on a computer: its distribution is off or not cleared, it is switched off or archived |
//! | `changed` | the group has a skill of this name, and these are not the files of any of its versions. Among them the files a version was **imported from** (`original_of`): the import writes the frontmatter anew, so what a repository holds was never scanned as it is |
//! | `unknown` | anything else |
//!
//! `blocked` and `revoked` hold for the files a version was imported from as
//! well (`agent_skills.original_digest`, while its files are the imported
//! ones): that is what a computer has that took the skill from its repository.
//!
//! **What a caller learns.** `unknown` says no more than "not approved for
//! you": it is the answer for a name nobody has, for another group's skill
//! and for a version not assigned to the caller's group alike. A block is the
//! exception; its reason is told only to a caller whose group has the skill.
//! The files of the current version are listed (path, digest, size) for a
//! `changed` copy only when the caller could be handed them.
//!
//! Read from the database on every request, but for the AI System's contract,
//! which is cached for up to a minute, as where a skill is served. Nothing is
//! recorded: like the catalog (`GET /v1/proxy/skills/catalog`), this is a
//! listing, not a use.

use std::collections::{HashMap, HashSet};

use sqlx::PgPool;

use crate::models::auth::AuthContext;
use crate::models::db::AgentSkill;
use crate::services::SharedState;
use crate::services::skill_distribution::{self, Distributable};
use crate::services::skill_lifecycle::{self, Choice, status};
use crate::services::skill_orchestrator::SkillError;

/// The most copies one request asks about.
pub const MAX_COPIES: usize = 100;

/// The states a copy is answered with.
pub mod state {
    pub const APPROVED: &str = "approved";
    pub const OLDER: &str = "older";
    pub const CHANGED: &str = "changed";
    pub const BLOCKED: &str = "blocked";
    pub const REVOKED: &str = "revoked";
    pub const NOT_CLEARED: &str = "not_cleared";
    pub const UNKNOWN: &str = "unknown";
}

/// One copy asked about.
#[derive(Debug, Clone)]
pub struct Copy {
    /// The skill's name, when the copy states a valid one.
    pub name: Option<String>,
    /// `sha256:<hex>`: the bundle digest of its files.
    pub digest: String,
    /// `sha256:<hex>` of its `brutor.skill.yaml`, when it has one.
    pub settings_digest: Option<String>,
}

/// A file of the current version, for a caller who may be handed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct File {
    pub path: String,
    pub digest: String,
    pub size: u64,
}

/// The answer for one copy.
#[derive(Debug, Clone, Default)]
pub struct Answer {
    pub state: &'static str,
    /// The version whose files these are.
    pub version: Option<String>,
    /// The version the name reaches for the caller's group.
    pub current_version: Option<String>,
    /// Why it is blocked or revoked, where the caller may know.
    pub reason: Option<String>,
    /// `changed`: the current version's files.
    pub files: Option<Vec<File>>,
    /// The version these files were imported as, when they are not its own.
    pub original_of: Option<String>,
    /// `changed`: only the `brutor.skill.yaml` is not the version's.
    pub settings_changed: bool,
}

/// An assignment of `s` reaches the group `$3` (directly, or inherited by the
/// predicate of `skill_orchestrator::check_skill_group_access`), and the key
/// is not restricted to other skills (`$4`, NULL: unrestricted).
const HELD: &str = "EXISTS (SELECT 1 FROM resource_group_agent_skills rgas \
     JOIN resource_groups child ON child.id = $3 AND child.tenant_id = s.tenant_id \
     JOIN resource_groups anc ON anc.id = rgas.resource_group_id \
     WHERE rgas.agent_skill_id = s.id \
       AND (rgas.resource_group_id = child.id \
            OR (child.inherit_from_parent = true \
                AND child.hierarchy_path LIKE anc.hierarchy_path || '/%'))) \
     AND ($4::text[] IS NULL OR s.id = ANY($4))";

#[derive(sqlx::FromRow)]
struct Version {
    bundle_digest: String,
    /// The digest of the files it was imported from, while its files are those.
    original_digest: Option<String>,
    id: String,
    name: String,
    version: String,
    status: String,
    enabled: bool,
    revocation_reason: Option<String>,
    /// The SHA-256 of `brutor.skill.yaml` as an export writes it.
    settings_sha: Option<String>,
}

fn unreadable(e: sqlx::Error) -> SkillError {
    tracing::error!(error = %e, "the approved skills could not be read to check copies; refusing (fail closed)");
    SkillError::unavailable("The approved skills could not be read; retry")
}

/// The versions with one of these digests, or imported from files with one,
/// that the caller's group holds.
async fn held_versions(
    db: &PgPool,
    tenant_id: &str,
    digests: &[String],
    group: Option<&str>,
    allowed: Option<&[String]>,
) -> Result<Vec<Version>, sqlx::Error> {
    // The code's own SQL text: `HELD` is a constant.
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT s.bundle_digest, \
                CASE WHEN s.original_bundle_digest = s.bundle_digest THEN s.original_digest END AS original_digest, \
                s.id, s.name, s.version, s.status::text AS status, s.enabled, \
                s.revocation_reason, \
                substring(s.content_manifest from E'\\nsidecar ([0-9a-f]{{64}}) ') AS settings_sha \
         FROM agent_skills s WHERE s.tenant_id = $1 AND (s.bundle_digest = ANY($2) \
               OR (s.original_digest = ANY($2) AND s.original_bundle_digest = s.bundle_digest)) AND {HELD} \
         ORDER BY s.name, s.id"
    )))
    .bind(tenant_id)
    .bind(digests)
    .bind(group)
    .bind(allowed)
    .fetch_all(db)
    .await
}

/// Of `names`, the ones the caller's group holds a version of that was ever
/// published.
async fn held_names(
    db: &PgPool,
    tenant_id: &str,
    names: &[String],
    group: Option<&str>,
    allowed: Option<&[String]>,
) -> Result<HashSet<String>, sqlx::Error> {
    let rows: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT DISTINCT s.name FROM agent_skills s WHERE s.tenant_id = $1 AND s.name = ANY($2) \
           AND s.status::text NOT IN ('DRAFT', 'VALIDATED') AND {HELD}"
    )))
    .bind(tenant_id)
    .bind(names)
    .bind(group)
    .bind(allowed)
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().collect())
}

/// The digests a live entry of the block list holds for: its own files, the
/// version it names, or a version of the tenant from a blocked repository; of
/// each, the files it was imported from too.
async fn blocked(
    db: &PgPool,
    tenant_id: &str,
    digests: &[String],
) -> Result<HashMap<String, String>, sqlx::Error> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT d.digest, b.reason FROM unnest($2::text[]) AS d(digest) \
         JOIN agent_skill_blocks b ON b.tenant_id = $1 AND b.lifted_at IS NULL \
          AND (d.digest IN (b.bundle_digest, b.original_digest) OR EXISTS ( \
                SELECT 1 FROM agent_skills s WHERE s.tenant_id = $1 \
                  AND (s.bundle_digest = d.digest OR (s.original_digest = d.digest \
                       AND s.original_bundle_digest = s.bundle_digest)) \
                  AND ((b.kind = 'content_hash' AND (b.value = s.content_hash \
                         OR b.bundle_digest = s.bundle_digest)) \
                    OR (b.kind = 'repository' AND (b.value = s.source_repository \
                         OR starts_with(s.source_repository, b.value || '/')))))) \
         ORDER BY b.kind DESC, b.created_at DESC",
    )
    .bind(tenant_id)
    .bind(digests)
    .fetch_all(db)
    .await?;
    // The last one wins: an entry for the content before one for a repository.
    Ok(rows.into_iter().collect())
}

/// What a name reaches for the caller: the version, and its files when it is
/// handed out to a computer.
struct Current {
    skill: AgentSkill,
    handed_out: Option<Distributable>,
}

async fn current(
    state: &SharedState,
    auth: &AuthContext,
    name: &str,
    group: &str,
    declared: Option<&crate::services::skill_contract::Declared>,
) -> Result<Option<Current>, SkillError> {
    use crate::services::skill_contract::{Conformance, judge};
    let Choice::Served { skill, .. } =
        skill_lifecycle::resolve_name(&state.db, &auth.tenant_id, name, group).await?
    else {
        return Ok(None);
    };
    if auth
        .allowed_skill_ids
        .as_ref()
        .is_some_and(|ids| !ids.contains(&skill.id))
    {
        return Ok(None);
    }
    let refused = match judge(declared, &skill) {
        Conformance::Revoked => true,
        Conformance::Undeclared(_) => declared.is_some_and(|d| d.enforcing),
        _ => false,
    };
    let handed_out = if refused {
        None
    } else {
        skill_distribution::distributable(&state.db, &state.skill_cache, (*skill).clone())
            .await
            .map_err(unreadable)?
            .ok()
    };
    Ok(Some(Current {
        skill: *skill,
        handed_out,
    }))
}

/// Answer each copy, in order. `group`: the group the caller's skills are
/// scoped to (none: every copy is `unknown` or `blocked`).
pub async fn check(
    app: &SharedState,
    auth: &AuthContext,
    group: Option<&str>,
    copies: &[Copy],
) -> Result<Vec<Answer>, SkillError> {
    let (db, tenant_id) = (&app.db, auth.tenant_id.as_str());
    let allowed = auth.allowed_skill_ids.as_deref();
    let digests: Vec<String> = copies.iter().map(|c| c.digest.clone()).collect();
    let blocked = blocked(db, tenant_id, &digests).await.map_err(unreadable)?;
    let versions = held_versions(db, tenant_id, &digests, group, allowed)
        .await
        .map_err(unreadable)?;
    let mut names: Vec<String> = copies.iter().filter_map(|c| c.name.clone()).collect();
    names.extend(versions.iter().map(|v| v.name.clone()));
    names.sort();
    names.dedup();
    let held = held_names(db, tenant_id, &names, group, allowed)
        .await
        .map_err(unreadable)?;
    // The checked lookup: a failure read as "no group" would skip the
    // contract, and call a skill approved that it refuses.
    let exec_group = crate::services::usage::resolve_target_group_checked(db, auth, tenant_id)
        .await
        .map_err(unreadable)?
        .map(|g| g.id);
    let declared =
        crate::services::skill_contract::declared_for(db, tenant_id, exec_group.as_deref())
            .await
            .map_err(unreadable)?;
    let mut currents: HashMap<&str, Current> = HashMap::new();
    if let Some(group) = group {
        for name in &held {
            if let Some(c) = current(app, auth, name, group, declared.as_deref()).await? {
                currents.insert(name, c);
            }
        }
    }
    Ok(copies
        .iter()
        .map(|copy| {
            let same_files: Vec<&Version> = versions
                .iter()
                .filter(|v| v.bundle_digest == copy.digest)
                .collect();
            let imported_from: Vec<&Version> = versions
                .iter()
                .filter(|v| v.original_digest.as_ref() == Some(&copy.digest))
                .collect();
            answer(
                copy,
                &same_files,
                &imported_from,
                &held,
                &currents,
                &blocked,
            )
        })
        .collect())
}

fn answer(
    copy: &Copy,
    same_files: &[&Version],
    imported_from: &[&Version],
    held: &HashSet<String>,
    currents: &HashMap<&str, Current>,
    blocked: &HashMap<String, String>,
) -> Answer {
    // The name of the content where it is known, else the one the copy states.
    let name = same_files
        .first()
        .or(imported_from.first())
        .map(|v| v.name.as_str())
        .or(copy.name.as_deref())
        .filter(|n| held.contains(*n));
    let current = name.and_then(|n| currents.get(n));
    let mut a = Answer {
        state: state::UNKNOWN,
        current_version: current.map(|c| c.skill.version.clone()),
        ..Default::default()
    };
    if let Some(reason) = blocked.get(&copy.digest) {
        a.state = state::BLOCKED;
        a.version = same_files.first().map(|v| v.version.clone());
        a.original_of = original_of(same_files, imported_from, current);
        a.reason = name.map(|_| reason.clone());
        return a;
    }
    let Some(_) = name else {
        return a;
    };
    // The settings file is no part of the digest: one that is there is the
    // version's own, to the byte, or the copy is a changed one.
    let whole: Vec<&&Version> = same_files
        .iter()
        .filter(|v| match &copy.settings_digest {
            None => true,
            Some(d) => v.settings_sha.as_deref() == d.strip_prefix("sha256:"),
        })
        .collect();
    if let Some((c, v)) =
        current.and_then(|c| whole.iter().find(|v| v.id == c.skill.id).map(|v| (c, v)))
    {
        // Before "revoked": the same files may have been withdrawn under one
        // version number and approved under the current one.
        a.version = Some(v.version.clone());
        a.state = if c.handed_out.is_some() {
            state::APPROVED
        } else {
            state::NOT_CLEARED
        };
    } else if let Some(v) = same_files.iter().find(|v| v.status == status::REVOKED) {
        a.state = state::REVOKED;
        a.version = Some(v.version.clone());
        a.reason = v.revocation_reason.clone();
    } else if same_files.is_empty()
        && !imported_from.is_empty()
        && imported_from.iter().all(|v| v.status == status::REVOKED)
    {
        a.state = state::REVOKED;
        a.original_of = original_of(same_files, imported_from, current);
        a.reason = imported_from[0].revocation_reason.clone();
    } else if whole.is_empty() {
        a.state = state::CHANGED;
        a.original_of = original_of(same_files, imported_from, current);
        a.settings_changed = !same_files.is_empty();
        if !a.settings_changed {
            a.files = current.and_then(|c| c.handed_out.as_ref()).map(files_of);
        }
    } else if let Some(v) = whole
        .iter()
        .find(|v| v.enabled && matches!(v.status.as_str(), status::PUBLISHED | status::DEPRECATED))
    {
        a.state = state::OLDER;
        a.version = Some(v.version.clone());
    } else {
        a.state = state::NOT_CLEARED;
        a.version = whole.first().map(|v| v.version.clone());
    }
    a
}

/// The version that was imported from these files, the current one first;
/// none for files that are a version's own.
fn original_of(
    same_files: &[&Version],
    imported_from: &[&Version],
    current: Option<&Current>,
) -> Option<String> {
    if !same_files.is_empty() {
        return None;
    }
    imported_from
        .iter()
        .find(|v| current.is_some_and(|c| c.skill.id == v.id))
        .or(imported_from.first())
        .map(|v| v.version.clone())
}

fn files_of(d: &Distributable) -> Vec<File> {
    d.entry
        .manifest
        .files
        .iter()
        .map(|f| File {
            path: f.path.clone(),
            digest: f.digest(),
            size: f.length,
        })
        .collect()
}
