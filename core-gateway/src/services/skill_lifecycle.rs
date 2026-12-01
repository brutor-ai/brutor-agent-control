// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The Agent Skill lifecycle as the gateway enforces it (LIFE-03): a
//! revoked, archived or never-published version reaches no caller.
//!
//! **Which status serves which access.** One rule, [`servable`]:
//!
//! | status | by name (catalog, load, read, render, run) | by id (REST execute, A2A) |
//! |---|---|---|
//! | `PUBLISHED` (enabled) | served | served |
//! | `DEPRECATED` (enabled) | no | served, for a group it is assigned to |
//! | `REVOKED` | **refused** (`skill_revoked`) | **refused** (`skill_revoked`) |
//! | `DRAFT`, `VALIDATED`, `ARCHIVED`, disabled | no | refused |
//!
//! **The revocation check** is [`ensure_not_revoked`]: a fresh read of the
//! row (never a cached one), failing closed. The runner dispatch, the
//! contract check ([`crate::services::skill_contract::judge`]) and every
//! resolution apply the same rule; a caller that holds a row it read
//! earlier (an approval, a run's next step) asks [`ensure_not_revoked`].
//!
//! **Which version a name reaches**, for a group ([`choose`], loaded by
//! [`resolve_name`]; the one entry point is
//! `skill_orchestrator::resolve_skill_for_group`). Of the assignments of
//! the name that reach the group (direct, or inherited from an ancestor the
//! group inherits from, by the check every execution makes), in order:
//!
//! 1. the nearest pin (the group's own, else the nearest ancestor's);
//! 2. the tenant's active version, when it is among them;
//! 3. the highest version (`major.minor.patch`) that is servable by name.
//!
//! A pin or a selection whose version is not servable by name makes the name
//! unavailable: it never falls through to another version (fail closed).
//! The order rows were created in decides nothing.

use sqlx::PgPool;

use crate::constants::proxy_subtype;
use crate::models::db::AgentSkill;
use crate::services::skill_orchestrator::SkillError;

/// The statuses, as the database stores them (`skillstatus`).
pub mod status {
    pub const DRAFT: &str = "DRAFT";
    pub const VALIDATED: &str = "VALIDATED";
    pub const PUBLISHED: &str = "PUBLISHED";
    pub const DEPRECATED: &str = "DEPRECATED";
    pub const ARCHIVED: &str = "ARCHIVED";
    pub const REVOKED: &str = "REVOKED";
}

/// How a caller names the version it uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// By the skill's name: the catalog, load, read, render, run, an
    /// execution by name.
    ByName,
    /// By the row's id: an execution by id (REST, A2A), the Portal export.
    ById,
}

/// Why a row is not served.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unservable {
    /// Revoked: refused everywhere.
    Revoked,
    /// Turned off (`enabled = false`).
    Disabled,
    /// A status this access does not serve (the status, as stored).
    Status(String),
}

/// THE rule: does a row of `status` (and `enabled`) serve `access`?
/// Unknown statuses are refused.
pub fn servable(status: &str, enabled: bool, access: Access) -> Result<(), Unservable> {
    if status == status::REVOKED {
        return Err(Unservable::Revoked);
    }
    if !enabled {
        return Err(Unservable::Disabled);
    }
    match (status, access) {
        (status::PUBLISHED, _) | (status::DEPRECATED, Access::ById) => Ok(()),
        (other, _) => Err(Unservable::Status(other.to_owned())),
    }
}

/// Whether the row is revoked (the contract check's question).
pub fn is_revoked(skill: &AgentSkill) -> bool {
    skill.status == status::REVOKED
}

/// The refusal of a revoked version: `403`, `skill_revoked`, with the
/// reason when it is known.
pub fn revoked_error(skill_name: &str, version: &str, reason: Option<&str>) -> SkillError {
    let why = reason
        .map(|r| format!(": {}", r.chars().take(500).collect::<String>()))
        .unwrap_or_default();
    SkillError::forbidden(format!(
        "Skill '{skill_name}' version {version} is revoked{why}"
    ))
    .refused(proxy_subtype::SKILL_REVOKED)
}

/// Refuse `skill` for `access` by [`servable`]. A revoked row's refusal
/// carries the reason, read fresh (`db`).
pub async fn check(db: &PgPool, skill: &AgentSkill, access: Access) -> Result<(), SkillError> {
    match servable(&skill.status, skill.enabled, access) {
        Ok(()) => Ok(()),
        Err(Unservable::Revoked) => {
            let reason = revocation_reason(db, &skill.tenant_id, &skill.id).await?;
            Err(revoked_error(
                &skill.name,
                &skill.version,
                reason.as_deref(),
            ))
        }
        Err(Unservable::Disabled) => Err(SkillError::forbidden(format!(
            "Skill '{}' is disabled",
            skill.name
        ))
        .refused(proxy_subtype::ACCESS_DENIED)),
        Err(Unservable::Status(s)) => Err(SkillError::forbidden(format!(
            "Skill '{}' version {} is in '{}' status and cannot be executed. Only a published \
             version (or, by id, a deprecated one assigned to your group) can be executed.",
            skill.name,
            skill.version,
            s.to_lowercase()
        ))
        .refused(proxy_subtype::ACCESS_DENIED)),
    }
}

async fn revocation_reason(
    db: &PgPool,
    tenant_id: &str,
    skill_id: &str,
) -> Result<Option<String>, SkillError> {
    sqlx::query_scalar::<_, Option<String>>(
        "SELECT revocation_reason FROM agent_skills WHERE id = $1 AND tenant_id = $2",
    )
    .bind(skill_id)
    .bind(tenant_id)
    .fetch_optional(db)
    .await
    .map(Option::flatten)
    .map_err(|e| SkillError::unavailable(format!("the skill's revocation cannot be read: {e}")))
}

/// THE revocation check, for a caller that holds a version it resolved
/// earlier (the runner dispatch, an approval redeemed, a run's next step):
/// the row is read now. `Ok(())`: the version exists in the tenant and is
/// not revoked. `403` `skill_revoked` (with the reason) when it is revoked,
/// `404` when the tenant has no such row, `503` when it cannot be read
/// (fail closed).
pub async fn ensure_not_revoked(
    db: &PgPool,
    tenant_id: &str,
    skill_id: &str,
) -> Result<(), SkillError> {
    let row: Option<(String, String, String, Option<String>)> = sqlx::query_as(
        "SELECT name, version, status::text, revocation_reason \
         FROM agent_skills WHERE id = $1 AND tenant_id = $2",
    )
    .bind(skill_id)
    .bind(tenant_id)
    .fetch_optional(db)
    .await
    .map_err(|e| SkillError::unavailable(format!("the skill's status cannot be read: {e}")))?;
    match row {
        None => Err(SkillError::not_found(format!(
            "Skill with id '{skill_id}' not found"
        ))),
        Some((name, version, st, reason)) if st == status::REVOKED => {
            Err(revoked_error(&name, &version, reason.as_deref()))
        }
        Some(_) => Ok(()),
    }
}

/// `deprecated_at` of a deprecated version, as the value of the HTTP
/// `Deprecation` response header (IETF) (`@<unix seconds>`). `Ok(None)` for any other row. A read
/// that fails is the execution's error (503), as every read it makes.
pub async fn deprecation_header(
    db: &PgPool,
    skill: &AgentSkill,
) -> Result<Option<String>, SkillError> {
    if skill.status != status::DEPRECATED {
        return Ok(None);
    }
    let at: Option<Option<brutor_time::UtcDateTime>> = sqlx::query_scalar(
        "SELECT deprecated_at FROM agent_skills WHERE id = $1 AND tenant_id = $2",
    )
    .bind(&skill.id)
    .bind(&skill.tenant_id)
    .fetch_optional(db)
    .await
    .map_err(|e| SkillError::unavailable(format!("the skill's deprecation cannot be read: {e}")))?;
    // Deprecated without a recorded time is still deprecated.
    Ok(Some(format!(
        "@{}",
        at.flatten().map(|at| at.unix_seconds()).unwrap_or(0)
    )))
}

// =============================================================================
// Which version a name reaches
// =============================================================================

/// One assignment of a version of the name that reaches the group.
#[derive(Debug, Clone)]
pub struct Candidate {
    pub skill: AgentSkill,
    /// The assignment pins its version.
    pub pinned: bool,
    /// How far up the assignment is: 0 the group's own, then the nearer an
    /// ancestor the smaller.
    pub distance: i64,
}

/// How a version was reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Via {
    Pin,
    Active,
    Highest,
}

/// Why a name is unavailable to the group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Why {
    /// No servable version of the name is assigned to the group.
    NoVersion,
    /// The pin that applies names a version not servable by name.
    PinNotServable { skill_id: String },
    /// The active version (assigned to the group) is not servable by name.
    ActiveNotServable { skill_id: String },
    /// Two pins at the same distance, or versions that cannot be ordered:
    /// refused rather than guessed.
    Ambiguous,
}

/// The answer for a name.
#[derive(Debug, Clone)]
pub enum Choice {
    Served { skill: Box<AgentSkill>, via: Via },
    Unavailable(Why),
}

/// `major.minor.patch` as numbers; `None` for anything else.
pub fn version_key(version: &str) -> Option<(u64, u64, u64)> {
    let mut parts = version.split('.');
    let mut next = || parts.next().and_then(|p| p.parse::<u64>().ok());
    let key = (next()?, next()?, next()?);
    if version.split('.').count() != 3 {
        return None;
    }
    Some(key)
}

fn by_name(skill: &AgentSkill) -> bool {
    servable(&skill.status, skill.enabled, Access::ByName).is_ok()
}

/// THE precedence (pure). `candidates`: every assignment of the name that
/// reaches the group; `active`: the tenant's selected version id, if any.
pub fn choose(candidates: &[Candidate], active: Option<&str>) -> Choice {
    // 1. The nearest pin.
    if let Some(nearest) = candidates
        .iter()
        .filter(|c| c.pinned)
        .map(|c| c.distance)
        .min()
    {
        let pins: Vec<&Candidate> = candidates
            .iter()
            .filter(|c| c.pinned && c.distance == nearest)
            .collect();
        if pins.iter().any(|c| c.skill.id != pins[0].skill.id) {
            return Choice::Unavailable(Why::Ambiguous);
        }
        let pin = pins[0];
        return if by_name(&pin.skill) {
            Choice::Served {
                skill: Box::new(pin.skill.clone()),
                via: Via::Pin,
            }
        } else {
            Choice::Unavailable(Why::PinNotServable {
                skill_id: pin.skill.id.clone(),
            })
        };
    }
    // 2. The tenant's active version, when the group holds it.
    if let Some(active) = active
        && let Some(c) = candidates.iter().find(|c| c.skill.id == active)
    {
        return if by_name(&c.skill) {
            Choice::Served {
                skill: Box::new(c.skill.clone()),
                via: Via::Active,
            }
        } else {
            Choice::Unavailable(Why::ActiveNotServable {
                skill_id: c.skill.id.clone(),
            })
        };
    }
    // 3. The highest servable version.
    let mut best: Option<(&Candidate, (u64, u64, u64))> = None;
    for c in candidates.iter().filter(|c| by_name(&c.skill)) {
        let Some(key) = version_key(&c.skill.version) else {
            return Choice::Unavailable(Why::Ambiguous);
        };
        match best {
            Some((b, bkey)) if bkey == key && b.skill.id != c.skill.id => {
                return Choice::Unavailable(Why::Ambiguous);
            }
            Some((_, bkey)) if bkey >= key => {}
            _ => best = Some((c, key)),
        }
    }
    match best {
        Some((c, _)) => Choice::Served {
            skill: Box::new(c.skill.clone()),
            via: Via::Highest,
        },
        None => Choice::Unavailable(Why::NoVersion),
    }
}

impl Why {
    /// The version the reason names, if any (for the record).
    pub fn skill_id(&self) -> Option<&str> {
        match self {
            Self::PinNotServable { skill_id } | Self::ActiveNotServable { skill_id } => {
                Some(skill_id)
            }
            Self::NoVersion | Self::Ambiguous => None,
        }
    }
}

/// The refusal of an execution named by name that reached no version, for a
/// caller whose group was resolved: `404` when the tenant has no version of
/// the name, `403` otherwise; `skill_revoked` with the reason when the pin
/// or the selection names a revoked version. `Err` of a read: `503`.
pub async fn unavailable_error(db: &PgPool, tenant_id: &str, name: &str, why: &Why) -> SkillError {
    if let Some(skill_id) = why.skill_id() {
        return match ensure_not_revoked(db, tenant_id, skill_id).await {
            Err(e) => e,
            Ok(()) => SkillError::forbidden(format!(
                "Skill '{name}' is not available: the version your group is pinned or selected to \
                 cannot be served by name (deprecated, archived or disabled)"
            ))
            .refused(proxy_subtype::ACCESS_DENIED),
        };
    }
    if *why == Why::Ambiguous {
        return SkillError::forbidden(format!(
            "Skill '{name}' is not available: its versions cannot be ordered"
        ))
        .refused(proxy_subtype::ACCESS_DENIED);
    }
    let exists: Result<Option<i32>, _> =
        sqlx::query_scalar("SELECT 1 FROM agent_skills WHERE tenant_id = $1 AND name = $2 LIMIT 1")
            .bind(tenant_id)
            .bind(name)
            .fetch_optional(db)
            .await;
    match exists {
        Err(e) => SkillError::unavailable(format!("the skill cannot be read: {e}")),
        Ok(None) => SkillError::not_found(format!("No published skill found with name '{name}'")),
        Ok(Some(_)) => SkillError::forbidden("Skill is not assigned to the target group")
            .refused(proxy_subtype::ACCESS_DENIED),
    }
}

#[derive(sqlx::FromRow)]
struct CandidateRow {
    #[sqlx(flatten)]
    skill: AgentSkill,
    version_pinned: bool,
    distance: i64,
}

/// The assignments of `name` that reach `group_id` and the tenant's active
/// version, then [`choose`]. `Err`: the database could not be read (fail
/// closed).
pub async fn resolve_name(
    db: &PgPool,
    tenant_id: &str,
    name: &str,
    group_id: &str,
) -> Result<Choice, SkillError> {
    // Direct (distance 0) and inherited assignments, by the predicate of
    // `skill_orchestrator::check_skill_group_access`; a nearer ancestor has
    // the longer path.
    let rows = sqlx::query_as::<_, CandidateRow>(
        r#"SELECT s.id, s.tenant_id, s.name, s.description, s.license, s.compatibility,
                  s.allowed_tools, s.version, s.status::text AS status, s.enabled,
                  s.metadata, s.gateway_config, s.skill_md_content, s.execution_count,
                  s.last_executed_at, s.published_at, s.created_at, s.source_repo_id,
                  s.pricing, s.trusted_fact_source, s.content_hash,
                  rgas.version_pinned,
                  CASE WHEN rgas.resource_group_id = child.id THEN 0::bigint
                       ELSE (length(child.hierarchy_path) - length(anc.hierarchy_path))::bigint
                  END AS distance
           FROM resource_group_agent_skills rgas
           JOIN agent_skills s ON s.id = rgas.agent_skill_id
           JOIN resource_groups child ON child.id = $3
           JOIN resource_groups anc ON anc.id = rgas.resource_group_id
           WHERE s.tenant_id = $1 AND s.name = $2
             AND (rgas.resource_group_id = child.id
                  OR (child.inherit_from_parent = true
                      AND child.hierarchy_path LIKE anc.hierarchy_path || '/%'))"#,
    )
    .bind(tenant_id)
    .bind(name)
    .bind(group_id)
    .fetch_all(db)
    .await
    .map_err(|e| SkillError::internal(format!("DB error resolving skill: {e}")))?;
    let active: Option<String> = sqlx::query_scalar(
        "SELECT agent_skill_id FROM agent_skill_active_versions \
         WHERE tenant_id = $1 AND skill_name = $2",
    )
    .bind(tenant_id)
    .bind(name)
    .fetch_optional(db)
    .await
    .map_err(|e| SkillError::internal(format!("DB error resolving skill: {e}")))?;
    let candidates: Vec<Candidate> = rows
        .into_iter()
        .map(|r| Candidate {
            skill: r.skill,
            pinned: r.version_pinned,
            distance: r.distance,
        })
        .collect();
    Ok(choose(&candidates, active.as_deref()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn skill(id: &str, version: &str, status: &str, enabled: bool) -> AgentSkill {
        AgentSkill {
            id: id.into(),
            tenant_id: "t".into(),
            name: "report".into(),
            description: String::new(),
            license: None,
            compatibility: None,
            allowed_tools: None,
            version: version.into(),
            status: status.into(),
            enabled,
            metadata: None,
            gateway_config: serde_json::json!({}),
            skill_md_content: None,
            execution_count: 0,
            last_executed_at: None,
            published_at: None,
            created_at: None,
            source_repo_id: None,
            pricing: None,
            trusted_fact_source: false,
            content_hash: Some("h".into()),
        }
    }

    fn c(id: &str, version: &str, status: &str, pinned: bool, distance: i64) -> Candidate {
        Candidate {
            skill: skill(id, version, status, true),
            pinned,
            distance,
        }
    }

    fn served(choice: Choice) -> (String, Via) {
        match choice {
            Choice::Served { skill, via } => (skill.id, via),
            Choice::Unavailable(why) => panic!("unavailable: {why:?}"),
        }
    }

    const P: &str = status::PUBLISHED;

    #[test]
    fn the_rule_of_status_and_access() {
        use Access::*;
        assert_eq!(servable(P, true, ByName), Ok(()));
        assert_eq!(servable(P, true, ById), Ok(()));
        assert_eq!(servable(status::DEPRECATED, true, ById), Ok(()));
        assert!(servable(status::DEPRECATED, true, ByName).is_err());
        for access in [ByName, ById] {
            assert_eq!(
                servable(status::REVOKED, true, access),
                Err(Unservable::Revoked)
            );
            assert_eq!(
                servable(status::REVOKED, false, access),
                Err(Unservable::Revoked),
                "revoked wins over disabled"
            );
            assert_eq!(servable(P, false, access), Err(Unservable::Disabled));
            for s in [
                status::DRAFT,
                status::VALIDATED,
                status::ARCHIVED,
                "WEIRD",
                "",
            ] {
                assert!(servable(s, true, access).is_err(), "{s}");
            }
        }
    }

    #[test]
    fn highest_version_by_number_not_text() {
        let cands = [c("a", "1.9.0", P, false, 0), c("b", "1.10.0", P, false, 0)];
        assert_eq!(served(choose(&cands, None)), ("b".into(), Via::Highest));
    }

    #[test]
    fn a_pin_beats_the_active_version_and_the_highest() {
        let cands = [
            c("a", "1.0.0", P, true, 0),
            c("b", "2.0.0", P, false, 0),
            c("x", "3.0.0", P, false, 0),
        ];
        assert_eq!(served(choose(&cands, Some("b"))), ("a".into(), Via::Pin));
    }

    #[test]
    fn the_nearest_pin_wins() {
        let cands = [
            c("far", "1.0.0", P, true, 9),
            c("near", "2.0.0", P, true, 3),
        ];
        assert_eq!(served(choose(&cands, None)), ("near".into(), Via::Pin));
        let cands = [
            c("own", "1.0.0", P, true, 0),
            c("parent", "2.0.0", P, true, 5),
        ];
        assert_eq!(served(choose(&cands, None)), ("own".into(), Via::Pin));
    }

    #[test]
    fn the_active_version_applies_only_where_assigned() {
        let cands = [c("a", "1.0.0", P, false, 0), c("b", "2.0.0", P, false, 0)];
        assert_eq!(served(choose(&cands, Some("a"))), ("a".into(), Via::Active));
        assert_eq!(
            served(choose(&cands, Some("elsewhere"))),
            ("b".into(), Via::Highest)
        );
    }

    #[test]
    fn a_pin_or_selection_that_cannot_be_served_never_falls_through() {
        for bad in [status::REVOKED, status::DEPRECATED, status::ARCHIVED] {
            let cands = [c("a", "1.0.0", bad, true, 0), c("b", "2.0.0", P, false, 0)];
            assert!(matches!(
                choose(&cands, None),
                Choice::Unavailable(Why::PinNotServable { .. })
            ));
            let cands = [c("a", "1.0.0", bad, false, 0), c("b", "2.0.0", P, false, 0)];
            assert!(matches!(
                choose(&cands, Some("a")),
                Choice::Unavailable(Why::ActiveNotServable { .. })
            ));
        }
        let mut off = c("a", "1.0.0", P, true, 0);
        off.skill.enabled = false;
        assert!(matches!(
            choose(&[off, c("b", "2.0.0", P, false, 0)], None),
            Choice::Unavailable(Why::PinNotServable { .. })
        ));
    }

    #[test]
    fn unservable_versions_are_not_the_highest() {
        let cands = [
            c("a", "1.0.0", P, false, 0),
            c("r", "9.0.0", status::REVOKED, false, 0),
            c("d", "8.0.0", status::DEPRECATED, false, 0),
            c("x", "7.0.0", status::DRAFT, false, 0),
        ];
        assert_eq!(served(choose(&cands, None)), ("a".into(), Via::Highest));
        assert!(matches!(
            choose(&cands[1..], None),
            Choice::Unavailable(Why::NoVersion)
        ));
        assert!(matches!(
            choose(&[], None),
            Choice::Unavailable(Why::NoVersion)
        ));
    }

    #[test]
    fn what_cannot_be_ordered_is_refused_not_guessed() {
        let cands = [c("a", "1.0", P, false, 0), c("b", "2.0.0", P, false, 0)];
        assert!(matches!(
            choose(&cands, None),
            Choice::Unavailable(Why::Ambiguous)
        ));
        let cands = [c("a", "1.0.0", P, true, 2), c("b", "2.0.0", P, true, 2)];
        assert!(matches!(
            choose(&cands, None),
            Choice::Unavailable(Why::Ambiguous)
        ));
        // The same row reached twice (direct and inherited) is one version.
        let cands = [c("a", "1.0.0", P, false, 0), c("a", "1.0.0", P, false, 3)];
        assert_eq!(served(choose(&cands, None)), ("a".into(), Via::Highest));
    }

    #[test]
    fn version_keys() {
        assert_eq!(version_key("1.10.3"), Some((1, 10, 3)));
        for bad in ["1.0", "1.0.0.0", "1.0.x", "", "v1.0.0", "1.0.0-rc1"] {
            assert_eq!(version_key(bad), None, "{bad}");
        }
    }
}
