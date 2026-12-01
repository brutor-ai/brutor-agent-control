// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Does the AI System's contract declare the skill the gateway resolved?
//! (BEH-03.)
//!
//! An AI System contract pins each bound skill's row id and, since closure
//! schema 5, its `version` and `content_hash` (`composition.skills[]`,
//! control plane `ai_system_closure.py::_skills`). The gateway resolves a
//! skill by name to the newest published version, so the version it serves
//! or runs can differ from the one an approver signed. [`admit`] is asked
//! wherever a skill is resolved for use: a load, a resource read, a template
//! render (`system_server`) and every execution (`skill_orchestrator`), and
//! it decides with ONE pure function, [`judge`], over the resolved row.
//!
//! | case | verdict | what happens |
//! |---|---|---|
//! | the caller's group is in no AI System, or the system has no active contract | `not_governed` | served |
//! | the contract declares this name, version and content hash | `declared` | served |
//! | it declares no version of the skill, another version, or other content (or the content has no identity) | `undeclared` | flagged on the record and served; **refused** (403, `skill_contract_undeclared`) when the contract states `ai_system.enforce_declared_skills` |
//! | the contract cannot be read | — | refused (503, `engine_failure`): fail closed |
//!
//! The same way the platform treats a configuration nobody approved: the
//! record says what governed the call (`context.skill.contract`), and an
//! operator who asked for refusal gets refusal. The contract is the one an
//! approver signed (append-only rows, cached by id), never the live
//! configuration.
//!
//! A revoked row is `revoked` whatever the contract says, and always refused
//! (403, `skill_revoked`): revocation is a fact of the resolved row
//! (`skill_lifecycle::is_revoked`), so [`judge`] decides it first. Version
//! pinning is the resolution's (`skill_orchestrator::resolve_skill_for_group`):
//! the row judged here is the one the pin or selection chose.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use moka::future::Cache;
use serde_json::Value;
use sqlx::PgPool;

use crate::models::db::AgentSkill;
use crate::services::SharedState;
use crate::services::skill_evidence::{SkillFacts, conformance, delivery};

/// What one contract declares about skills.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declared {
    pub contract_id: String,
    pub contract_version: Option<i64>,
    /// `ai_system.enforce_declared_skills`: refuse an undeclared version.
    pub enforcing: bool,
    entries: Vec<Entry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    id: Option<String>,
    name: Option<String>,
    version: Option<String>,
    content_hash: Option<String>,
}

impl Declared {
    /// From the closure's `composition.skills` and
    /// `ai_system.enforce_declared_skills`. A section that is not a list
    /// declares nothing (every skill is undeclared), never "everything";
    /// an enforcement flag that is not `true` is off.
    pub fn from_closure(
        contract_id: String,
        contract_version: Option<i64>,
        skills: Option<&Value>,
        enforce: Option<&Value>,
    ) -> Self {
        let s = |e: &Value, k: &str| e.get(k).and_then(Value::as_str).map(str::to_owned);
        let entries = skills
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter(|e| e.is_object())
                    .map(|e| Entry {
                        id: s(e, "id"),
                        name: s(e, "name"),
                        version: s(e, "version"),
                        content_hash: s(e, "content_hash"),
                    })
                    .collect()
            })
            .unwrap_or_default();
        Self {
            contract_id,
            contract_version,
            enforcing: enforce.and_then(Value::as_bool) == Some(true),
            entries,
        }
    }
}

/// The verdict on one resolved skill.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Conformance {
    NotGoverned,
    Declared,
    /// With its reason ([`conformance::reason`]).
    Undeclared(&'static str),
    /// The version is revoked: refused, contract or not.
    Revoked,
}

impl Conformance {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotGoverned => conformance::NOT_GOVERNED,
            Self::Declared => conformance::DECLARED,
            Self::Undeclared(_) => conformance::UNDECLARED,
            Self::Revoked => conformance::REVOKED,
        }
    }

    pub fn reason(self) -> Option<&'static str> {
        match self {
            Self::Undeclared(r) => Some(r),
            _ => None,
        }
    }
}

/// THE check: does `declared` (the contract in force, `None` when none
/// governs) declare the resolved `skill`? Declared means an entry for the
/// skill (by id or by name) states exactly this version and this content
/// hash. A row whose content has no identity is never declared.
pub fn judge(declared: Option<&Declared>, skill: &AgentSkill) -> Conformance {
    use conformance::reason;
    if crate::services::skill_lifecycle::is_revoked(skill) {
        return Conformance::Revoked;
    }
    let Some(declared) = declared else {
        return Conformance::NotGoverned;
    };
    let for_skill: Vec<&Entry> = declared
        .entries
        .iter()
        .filter(|e| {
            e.id.as_deref() == Some(skill.id.as_str())
                || e.name.as_deref() == Some(skill.name.as_str())
        })
        .collect();
    if for_skill.is_empty() {
        return Conformance::Undeclared(reason::SKILL);
    }
    let same_version: Vec<&&Entry> = for_skill
        .iter()
        .filter(|e| e.version.as_deref() == Some(skill.version.as_str()))
        .collect();
    if same_version.is_empty() {
        return Conformance::Undeclared(reason::VERSION);
    }
    let Some(hash) = skill.content_hash.as_deref() else {
        return Conformance::Undeclared(reason::CONTENT_HASH);
    };
    if same_version
        .iter()
        .any(|e| e.content_hash.as_deref() == Some(hash))
    {
        Conformance::Declared
    } else {
        Conformance::Undeclared(reason::CONTENT_HASH)
    }
}

/// Why [`admit`] refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The contract refuses undeclared versions and this one is undeclared.
    Undeclared { message: String },
    /// The contract could not be read: the caller fails closed.
    Unavailable,
    /// The version is revoked.
    Revoked { message: String },
}

/// The message of a fail-closed refusal.
pub const UNAVAILABLE_MESSAGE: &str =
    "Refused: the gateway cannot read the AI System's contract to check the skill version";

impl Refusal {
    pub fn status(&self) -> u16 {
        match self {
            Self::Undeclared { .. } | Self::Revoked { .. } => 403,
            Self::Unavailable => 503,
        }
    }

    pub fn subtype(&self) -> &'static str {
        match self {
            Self::Undeclared { .. } => crate::constants::proxy_subtype::SKILL_CONTRACT_UNDECLARED,
            Self::Unavailable => crate::constants::proxy_subtype::ENGINE_FAILURE,
            Self::Revoked { .. } => crate::constants::proxy_subtype::SKILL_REVOKED,
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::Undeclared { message } | Self::Revoked { message } => message,
            Self::Unavailable => UNAVAILABLE_MESSAGE,
        }
    }
}

impl From<Refusal> for crate::services::skill_orchestrator::SkillError {
    fn from(r: Refusal) -> Self {
        Self {
            status_code: r.status(),
            message: r.message().to_owned(),
            body: None,
            refusal: Some(r.subtype()),
            argument_policy_denied: false,
            run_refusal: None,
            run_policy: None,
            // Refused before the action gate: no step of the run's history.
            record: Default::default(),
            error_type: None,
        }
    }
}

/// Judge the resolved `skill` for a call attributed to `group_id`, record
/// the skill's facts on the request's evidence scope (every row the request
/// writes afterwards carries them), and refuse when the contract asks for
/// refusal. `event` is what the call does with the skill
/// (`skill_evidence::event`).
pub async fn admit(
    state: &SharedState,
    tenant_id: &str,
    group_id: Option<&str>,
    skill: &AgentSkill,
    event: &'static str,
) -> Result<Conformance, Refusal> {
    Box::pin(admit_delivery(
        state,
        tenant_id,
        group_id,
        skill,
        delivery::REMOTE_EXEC,
        event,
    ))
    .await
}

/// [`admit`] for a use delivered as `delivery_mode`
/// (`skill_evidence::delivery`): `remote_exec` for the Agent Skills
/// server's tools and executions, `distribution` for standard distribution
/// (`skill_distribution`).
pub async fn admit_delivery(
    state: &SharedState,
    tenant_id: &str,
    group_id: Option<&str>,
    skill: &AgentSkill,
    delivery_mode: &'static str,
    event: &'static str,
) -> Result<Conformance, Refusal> {
    let declared = match declared_for(&state.db, tenant_id, group_id).await {
        Ok(d) => d,
        Err(e) => {
            tracing::error!(
                tenant_id,
                skill_id = %skill.id,
                error = %e,
                "the AI System's contract could not be read to check the skill version; refusing (fail closed)"
            );
            return Err(Refusal::Unavailable);
        }
    };
    let verdict = judge(declared.as_deref(), skill);
    crate::services::evidence::request::record_skill(SkillFacts {
        skill_id: skill.id.clone(),
        version: skill.version.clone(),
        content_hash: skill.content_hash.clone(),
        delivery_mode,
        event,
        conformance: verdict.as_str(),
        reason: verdict.reason(),
        activation_id: None,
    });
    match (verdict, declared.as_deref()) {
        (Conformance::Revoked, _) => Err(Refusal::Revoked {
            message: format!(
                "Skill '{}' version {} is revoked",
                skill.name, skill.version
            ),
        }),
        (Conformance::Undeclared(reason), Some(d)) if d.enforcing => Err(Refusal::Undeclared {
            message: undeclared_message(skill, reason, d),
        }),
        _ => Ok(verdict),
    }
}

fn undeclared_message(skill: &AgentSkill, reason: &str, d: &Declared) -> String {
    let what = match reason {
        conformance::reason::SKILL => "declares no version of this skill".to_owned(),
        conformance::reason::VERSION => "declares another version of this skill".to_owned(),
        _ => "does not declare this version's content".to_owned(),
    };
    let contract = d
        .contract_version
        .map(|v| format!("contract v{v}"))
        .unwrap_or_else(|| "contract".to_owned());
    format!(
        "Refused: skill '{}' version {} (content {}) is not declared by the AI System's active \
         {contract}, which {what} and refuses undeclared versions. Approve a contract that \
         declares it.",
        skill.name,
        skill.version,
        skill
            .content_hash
            .as_deref()
            .map(|h| format!("sha256:{h}"))
            .unwrap_or_else(|| "with no content hash".to_owned()),
    )
}

type Key = (String, String, String);

/// Contract id → what it declares. Contracts are append-only and their
/// closure never changes, so an entry is never stale; the bound is memory.
fn cache() -> &'static Cache<Key, Arc<Declared>> {
    static C: OnceLock<Cache<Key, Arc<Declared>>> = OnceLock::new();
    C.get_or_init(|| {
        Cache::builder()
            .max_capacity(10_000)
            .time_to_live(Duration::from_secs(60 * 60))
            .build()
    })
}

/// What the active contract of the AI System `group_id` belongs to declares
/// about skills. `Ok(None)` when no contract governs. A read failure is
/// returned, never read as "no contract".
pub async fn declared_for(
    pool: &PgPool,
    tenant_id: &str,
    group_id: Option<&str>,
) -> Result<Option<Arc<Declared>>, sqlx::Error> {
    let Some(attr) =
        crate::services::evidence::attribution::resolve(pool, tenant_id, group_id).await?
    else {
        return Ok(None);
    };
    let Some(contract_id) = attr.contract_id.clone() else {
        return Ok(None);
    };
    let db_key = pool
        .connect_options()
        .get_database()
        .unwrap_or("")
        .to_string();
    let key = (db_key, tenant_id.to_string(), contract_id.clone());
    if let Some(hit) = cache().get(&key).await {
        return Ok(Some(hit));
    }
    let row: Option<(Option<Value>, Option<Value>)> = sqlx::query_as(
        "SELECT resolved_closure->'composition'->'skills', \
                resolved_closure->'ai_system'->'enforce_declared_skills' \
           FROM ai_system_contracts WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(&contract_id)
    .fetch_optional(pool)
    .await?;
    // The attribution named a contract the table no longer has: that is a
    // read we cannot trust, not "no contract".
    let Some((skills, enforce)) = row else {
        return Err(sqlx::Error::RowNotFound);
    };
    let declared = Arc::new(Declared::from_closure(
        contract_id,
        attr.contract_version,
        skills.as_ref(),
        enforce.as_ref(),
    ));
    cache().insert(key, declared.clone()).await;
    Ok(Some(declared))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::skill_evidence::conformance::reason;
    use serde_json::json;

    const H1: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const H2: &str = "2222222222222222222222222222222222222222222222222222222222222222";

    fn row(id: &str, version: &str, hash: Option<&str>) -> AgentSkill {
        AgentSkill {
            id: id.into(),
            tenant_id: "t".into(),
            name: "sanctions".into(),
            description: "d".into(),
            license: None,
            compatibility: None,
            allowed_tools: None,
            version: version.into(),
            status: "PUBLISHED".into(),
            enabled: true,
            metadata: None,
            gateway_config: json!({}),
            skill_md_content: None,
            execution_count: 0,
            last_executed_at: None,
            published_at: None,
            created_at: None,
            source_repo_id: None,
            pricing: None,
            trusted_fact_source: false,
            content_hash: hash.map(str::to_owned),
        }
    }

    fn contract(skills: Value, enforce: Option<Value>) -> Declared {
        Declared::from_closure("ctr-1".into(), Some(3), Some(&skills), enforce.as_ref())
    }

    fn entry(id: &str, version: &str, hash: Option<&str>) -> Value {
        json!({"id": id, "name": "sanctions", "version": version, "content_hash": hash})
    }

    #[test]
    fn a_revoked_version_is_revoked_whatever_the_contract_declares() {
        let mut revoked = row("s1", "1.0.0", Some(H1));
        revoked.status = "REVOKED".into();
        let c = contract(json!([entry("s1", "1.0.0", Some(H1))]), None);
        assert_eq!(judge(Some(&c), &revoked), Conformance::Revoked);
        assert_eq!(judge(None, &revoked), Conformance::Revoked);
        assert_eq!(Conformance::Revoked.as_str(), "revoked");
        let r = Refusal::Revoked {
            message: "x".into(),
        };
        assert_eq!((r.status(), r.subtype()), (403, "skill_revoked"));
    }

    #[test]
    fn no_contract_is_not_governed() {
        assert_eq!(
            judge(None, &row("s1", "1.0.0", Some(H1))),
            Conformance::NotGoverned
        );
    }

    #[test]
    fn the_declared_version_and_content_is_declared() {
        let c = contract(json!([entry("s1", "1.0.0", Some(H1))]), None);
        assert_eq!(
            judge(Some(&c), &row("s1", "1.0.0", Some(H1))),
            Conformance::Declared
        );
    }

    #[test]
    fn a_newer_version_served_by_name_is_undeclared() {
        // The contract pinned s1 at 1.0.0; the gateway resolved s2, 1.1.0.
        let c = contract(json!([entry("s1", "1.0.0", Some(H1))]), None);
        assert_eq!(
            judge(Some(&c), &row("s2", "1.1.0", Some(H2))),
            Conformance::Undeclared(reason::VERSION)
        );
    }

    #[test]
    fn other_content_under_the_same_version_is_undeclared() {
        let c = contract(json!([entry("s1", "1.0.0", Some(H1))]), None);
        assert_eq!(
            judge(Some(&c), &row("s1", "1.0.0", Some(H2))),
            Conformance::Undeclared(reason::CONTENT_HASH)
        );
    }

    #[test]
    fn content_without_identity_is_never_declared() {
        // Neither side states a digest: equal None is not a declaration.
        let c = contract(json!([entry("s1", "1.0.0", None)]), None);
        assert_eq!(
            judge(Some(&c), &row("s1", "1.0.0", None)),
            Conformance::Undeclared(reason::CONTENT_HASH)
        );
    }

    #[test]
    fn a_skill_the_contract_does_not_name_is_undeclared() {
        let c = contract(
            json!([{"id": "other", "name": "other", "version": "1.0.0", "content_hash": H1}]),
            None,
        );
        assert_eq!(
            judge(Some(&c), &row("s1", "1.0.0", Some(H1))),
            Conformance::Undeclared(reason::SKILL)
        );
    }

    #[test]
    fn a_contract_minted_before_declarations_declares_nothing() {
        // Closure schema 4: an entry with no version and no hash.
        let c = contract(json!([{"id": "s1", "name": "sanctions"}]), None);
        assert_eq!(
            judge(Some(&c), &row("s1", "1.0.0", Some(H1))),
            Conformance::Undeclared(reason::VERSION)
        );
    }

    #[test]
    fn a_malformed_section_declares_nothing() {
        for skills in [
            json!({"s1": true}),
            json!("all"),
            json!(null),
            json!([1, "x"]),
        ] {
            let c = contract(skills.clone(), None);
            assert_eq!(
                judge(Some(&c), &row("s1", "1.0.0", Some(H1))),
                Conformance::Undeclared(reason::SKILL),
                "{skills}"
            );
        }
    }

    #[test]
    fn enforcement_is_on_only_when_stated_true() {
        assert!(contract(json!([]), Some(json!(true))).enforcing);
        for v in [json!(false), json!("true"), json!(1), json!(null)] {
            assert!(!contract(json!([]), Some(v.clone())).enforcing, "{v}");
        }
        assert!(!contract(json!([]), None).enforcing);
    }

    #[test]
    fn a_refusal_is_a_governance_verdict_with_its_subtype() {
        let r = Refusal::Undeclared {
            message: "m".into(),
        };
        assert_eq!(r.status(), 403);
        assert_eq!(r.subtype(), "skill_contract_undeclared");
        assert_eq!(Refusal::Unavailable.status(), 503);
        assert_eq!(Refusal::Unavailable.subtype(), "engine_failure");
        let e: crate::services::skill_orchestrator::SkillError = r.into();
        assert_eq!(e.refusal, Some("skill_contract_undeclared"));
    }

    #[test]
    fn the_message_names_the_version_digest_and_contract() {
        let c = contract(json!([entry("s1", "1.0.0", Some(H1))]), Some(json!(true)));
        let m = undeclared_message(&row("s2", "1.1.0", Some(H2)), reason::VERSION, &c);
        assert!(
            m.contains("1.1.0") && m.contains(H2) && m.contains("contract v3"),
            "{m}"
        );
    }
}
