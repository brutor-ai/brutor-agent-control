// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The contract a replay evaluates.
//!
//! A replay run names one contract (`ai_system_replay_runs.contract_id`) and
//! every recorded step is re-decided under **that contract's frozen
//! closure** (`ai_system_contracts.resolved_closure`, the configuration its
//! hash is taken over), never under the AI System's configuration as it
//! stands when the run executes. The promotion gate asks whether the
//! contract being promoted governs this traffic differently; only that
//! contract can answer it, and a replay that read the live configuration
//! instead passed or failed a contract it never looked at.
//!
//! The Control Plane mints the closure (`app/services/ai_system_closure.py`).
//! The terms read here, and their shape, are stated once in
//! `tests/fixtures/replay_contract_terms.json`, which both planes test
//! against:
//!
//! * `autonomy_level`: the AI System's level, already resolved over its
//!   inheritance chain;
//! * `composition.llm_models[]`: `name` and `model_name`, what a recorded
//!   completion asked for;
//! * `composition.mcp_servers[]`: `mcp_server_id` and `virtual_server_id`,
//!   the server a recorded MCP step called;
//! * `composition.agent_identities[]`: `id`, `default_deny` and the
//!   identity's own `autonomy_level`;
//! * `agent_grants[]` (absent when no member holds one): the enabled grants
//!   with their `id`, `agent_id`, `action_type`, `target`, `effect`,
//!   `constraints` and `expires_at`;
//! * `run_continuity` (absent when `optional`): how firmly the system's
//!   steps must belong to a run the gateway follows, judged as the run step
//!   judges it (`run_continuity::judge`);
//! * `operating_envelope.max_open_runs_per_principal` (absent when not
//!   declared): the open runs one principal may hold, read as the live
//!   path reads it (`run_budget::RunCaps::from_envelope`; undeclared is
//!   the default).
//!
//! A key that is missing is an error, never a default: a contract that does
//! not state a term cannot be evaluated on it, and the run fails with the
//! reason. A contract minted before the closure carried these terms
//! (`schema_version` below [`CLOSURE_SCHEMA_VERSION`]) is refused the same
//! way: mint a new version.
//!
//! ## A change preview
//!
//! A run may name one side of a change preview instead of a contract
//! ([`Named::Preview`]): the closure the AI System had when the preview was
//! built (`base`) or the one it would have with the drafted change
//! (`draft`), both minted by the Control Plane's one closure resolver
//! (`app/services/ai_system_change_preview.py`). [`load`] reads that closure
//! from `ai_system_change_previews` and evaluates it exactly as it evaluates
//! a contract's: [`Contract::from_closure`], the same terms, the same agent
//! bindings. There is no second evaluator. A preview is never a contract
//! version and nothing but this loader reads its table
//! (`tests/replay_guard.rs`): the gateway's live decisions never see one.
//!
//! ## An agent that acts for more than one AI System
//!
//! Production decides an agent's call with the agent's grants and its
//! identity's default, under an autonomy level that is the strictest of its
//! own and of every AI System it is a member of
//! (`autonomy::resolve_for_agent`). A replay mirrors that from contracts
//! only: besides the named contract, [`load`] reads the **active** contract
//! of every other AI System of the tenant that names one of this contract's
//! agents ([`Contract::agent_bindings`]), and the executor holds each step to
//! the strictest of them. An AI System with no active contract governs
//! nothing a replay can read, so it binds nothing here.

use std::collections::BTreeMap;

use serde_json::Value;
use sqlx::PgPool;

use crate::services::agent_authz::{Grant, StoredGrant, with_model_names, with_skill_versions};
use crate::services::autonomy::{self, Autonomy};

/// The closure schema version that carries every term a replay evaluates.
/// Mirrored as `CLOSURE_SCHEMA_VERSION` in `app/services/ai_system_closure.py`.
pub const CLOSURE_SCHEMA_VERSION: i64 = 5;

/// One agent identity as the contract states it.
#[derive(Debug, Clone)]
pub struct AgentTerms {
    /// Whether an action no grant matches is denied.
    pub default_deny: bool,
    /// The level in force for this identity: its own and its AI System's,
    /// min-wins.
    pub autonomy: Autonomy,
    /// Its enabled grants, read with the gateway's own rules
    /// ([`Grant::from_stored`]: an unknown effect, or constraints that cannot
    /// be read, deny).
    pub grants: Vec<Grant>,
}

/// What a replay run names: a contract, or one side of a change preview.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Named<'a> {
    Contract(&'a str),
    Preview { id: &'a str, side: &'a str },
}

/// The sides of a change preview a run can name
/// (`ai_system_replay_runs.preview_side`).
pub mod preview_side {
    pub const BASE: &str = "base";
    pub const DRAFT: &str = "draft";
}

/// One contract, reduced to the terms a replay evaluates.
#[derive(Debug, Clone)]
pub struct Contract {
    pub id: String,
    /// The contract's version; 0 for a preview side, which has none.
    pub version: i32,
    pub ai_system_id: String,
    /// How a verdict names it to an operator.
    label: String,
    /// The AI System's own level, for a step taken with no agent actor.
    pub autonomy: Autonomy,
    /// `(name, model_name)` of each bound model.
    models: Vec<(Option<String>, Option<String>)>,
    /// `(mcp_server_id, virtual_server_id)` of each bound server.
    servers: Vec<(Option<String>, Option<String>)>,
    agents: BTreeMap<String, AgentTerms>,
    /// The run continuity the contract states (`optional` when it states
    /// none).
    pub run_continuity: crate::services::run_continuity::RunContinuity,
    /// The open runs one principal may hold under the contract's envelope.
    pub max_open_runs_per_principal: i64,
    /// The active contracts of other AI Systems that name one of this
    /// contract's agents ([`load`]).
    also_bound: Vec<Contract>,
}

impl Contract {
    /// Every contract that binds `agent_id`, with the terms it states for
    /// the agent: this contract first, then each other AI System's active
    /// contract that names it. Empty when this contract does not name it.
    pub fn agent_bindings(&self, agent_id: &str) -> Vec<(&Contract, &AgentTerms)> {
        let Some(own) = self.agents.get(agent_id) else {
            return Vec::new();
        };
        let mut out = vec![(self, own)];
        for other in &self.also_bound {
            if let Some(terms) = other.agents.get(agent_id) {
                out.push((other, terms));
            }
        }
        out
    }

    /// How a verdict names this contract when it is another AI System's.
    pub fn label_with_system(&self) -> String {
        format!("{} of AI System {}", self.label, self.ai_system_id)
    }

    /// How a verdict names this contract to an operator.
    pub fn label(&self) -> String {
        self.label.clone()
    }

    /// Whether the contract binds the model a completion asked for, by its
    /// configured name or its provider model name.
    pub fn binds_model(&self, requested: &str) -> bool {
        self.models.iter().any(|(name, model_name)| {
            name.as_deref() == Some(requested) || model_name.as_deref() == Some(requested)
        })
    }

    /// Whether the contract binds the server an MCP step called (an
    /// `mcp_servers` or a virtual server id).
    pub fn binds_server(&self, server_id: &str) -> bool {
        self.servers.iter().any(|(mcp, virt)| {
            mcp.as_deref() == Some(server_id) || virt.as_deref() == Some(server_id)
        })
    }

    /// The agent identity, when the contract names it as one of the AI
    /// System's.
    pub fn agent(&self, agent_id: &str) -> Option<&AgentTerms> {
        self.agents.get(agent_id)
    }

    /// Read a minted closure. `Err` names the term that is missing or
    /// unreadable.
    pub fn from_closure(
        id: &str,
        version: i32,
        ai_system_id: &str,
        closure: &Value,
    ) -> Result<Self, String> {
        Self::read(
            id,
            version,
            format!("contract v{version}"),
            ai_system_id,
            closure,
        )
    }

    /// Read one side of a change preview: the same reading as a contract's,
    /// named as the preview side it is.
    pub fn from_preview(
        id: &str,
        side: &str,
        ai_system_id: &str,
        closure: &Value,
    ) -> Result<Self, String> {
        let label = match side {
            preview_side::BASE => "the configuration the preview was built on".to_string(),
            preview_side::DRAFT => "the previewed change".to_string(),
            other => return Err(format!("preview side {other:?} is neither base nor draft")),
        };
        Self::read(id, 0, label, ai_system_id, closure)
    }

    fn read(
        id: &str,
        version: i32,
        label: String,
        ai_system_id: &str,
        closure: &Value,
    ) -> Result<Self, String> {
        let schema = closure.get("schema_version").and_then(Value::as_i64);
        if schema != Some(CLOSURE_SCHEMA_VERSION) {
            return Err(format!(
                "{label} was minted with closure schema_version {}, which does not state every \
                 term a replay evaluates ({CLOSURE_SCHEMA_VERSION} does); mint a new version of \
                 the contract (or build a new preview) and replay that",
                schema.map_or_else(|| "none".to_string(), |s| s.to_string())
            ));
        }
        let named = field(closure, "the closure", "ai_system")
            .and_then(|s| text(field(s, "ai_system", "id")?, "ai_system.id"))?;
        if named.as_deref() != Some(ai_system_id) {
            return Err(format!(
                "{label}'s closure is of AI System {named:?}, not {ai_system_id:?}"
            ));
        }
        let level = text(
            field(closure, "the closure", "autonomy_level")?,
            "autonomy_level",
        )?;
        let system_autonomy = autonomy::resolve([level.as_deref()]);
        let composition = field(closure, "the closure", "composition")?;

        let mut models = Vec::new();
        for (i, m) in list(composition, "composition", "llm_models")?
            .iter()
            .enumerate()
        {
            let at = format!("composition.llm_models[{i}]");
            models.push((
                text(field(m, &at, "name")?, &at)?,
                text(field(m, &at, "model_name")?, &at)?,
            ));
        }
        let mut servers = Vec::new();
        for (i, s) in list(composition, "composition", "mcp_servers")?
            .iter()
            .enumerate()
        {
            let at = format!("composition.mcp_servers[{i}]");
            servers.push((
                text(field(s, &at, "mcp_server_id")?, &at)?,
                text(field(s, &at, "virtual_server_id")?, &at)?,
            ));
        }

        let mut grants: BTreeMap<String, Vec<Grant>> = BTreeMap::new();
        // Absent when no member holds a grant (the closure leaves the key
        // out rather than writing an empty list).
        if let Some(entries) = closure.get("agent_grants") {
            let entries = entries
                .as_array()
                .ok_or_else(|| "agent_grants is not a list".to_string())?;
            for (i, g) in entries.iter().enumerate() {
                let at = format!("agent_grants[{i}]");
                let required = |key: &str| -> Result<String, String> {
                    text(field(g, &at, key)?, &format!("{at}.{key}"))?
                        .ok_or_else(|| format!("{at}.{key} is null"))
                };
                let expires_at = match text(field(g, &at, "expires_at")?, &at)? {
                    None => None,
                    Some(raw) => Some(
                        brutor_time::UtcDateTime::parse_rfc3339(&raw)
                            .map_err(|e| format!("{at}.expires_at {raw:?} cannot be read: {e}"))?
                            .unix_seconds(),
                    ),
                };
                let constraints = field(g, &at, "constraints")?;
                let stored = StoredGrant {
                    id: required("id")?,
                    // The grant's revision when the closure records it.
                    revision: g
                        .get("revision")
                        .and_then(Value::as_i64)
                        .and_then(|r| i32::try_from(r).ok()),
                    action_type: required("action_type")?,
                    target: required("target")?,
                    effect: required("effect")?,
                    // The closure lists enabled grants only.
                    enabled: true,
                    expires_at,
                    constraints: (!constraints.is_null()).then(|| constraints.clone()),
                };
                grants
                    .entry(required("agent_id")?)
                    .or_default()
                    .push(Grant::from_stored(stored));
            }
        }

        // A skill_exec grant that names the skill by its name covers every
        // version of it the closure binds, as the gateway decides it live
        // (`agent_authz::with_skill_versions`).
        let mut skills: Vec<(String, String)> = Vec::new();
        if let Some(entries) = composition.get("skills") {
            let entries = entries
                .as_array()
                .ok_or_else(|| "composition.skills is not a list".to_string())?;
            for (i, k) in entries.iter().enumerate() {
                let at = format!("composition.skills[{i}]");
                if let (Some(id), Some(name)) = (
                    text(field(k, &at, "id")?, &at)?,
                    text(field(k, &at, "name")?, &at)?,
                ) {
                    skills.push((id, name));
                }
            }
        }

        // An llm_call grant on the provider model a bound model calls
        // covers that model, as the live gate decides it.
        let model_names: Vec<(String, String)> = models
            .iter()
            .filter_map(|(name, provider)| Some((name.clone()?, provider.clone()?)))
            .collect();

        let mut agents = BTreeMap::new();
        for (i, a) in list(composition, "composition", "agent_identities")?
            .iter()
            .enumerate()
        {
            let at = format!("composition.agent_identities[{i}]");
            let agent_id =
                text(field(a, &at, "id")?, &at)?.ok_or_else(|| format!("{at}.id is null"))?;
            let default_deny = field(a, &at, "default_deny")?
                .as_bool()
                .ok_or_else(|| format!("{at}.default_deny is not a boolean"))?;
            let own = text(field(a, &at, "autonomy_level")?, &at)?;
            agents.insert(
                agent_id.clone(),
                AgentTerms {
                    default_deny,
                    autonomy: autonomy::resolve([level.as_deref(), own.as_deref()]),
                    grants: with_model_names(
                        with_skill_versions(grants.remove(&agent_id).unwrap_or_default(), &skills),
                        &model_names,
                    ),
                },
            );
        }
        if let Some(stray) = grants.keys().next() {
            return Err(format!(
                "{label} holds grants of agent {stray}, which it does not name as an identity"
            ));
        }

        // Absent when `optional`; a value that is no continuity cannot be
        // evaluated.
        let run_continuity = match closure.get("run_continuity") {
            None | Some(Value::Null) => crate::services::run_continuity::RunContinuity::Optional,
            Some(Value::String(v)) => crate::services::run_continuity::RunContinuity::ALL
                .into_iter()
                .find(|c| c.as_str() == v)
                .ok_or_else(|| format!("{label}'s run_continuity {v:?} is no run continuity"))?,
            Some(other) => {
                return Err(format!("{label}'s run_continuity is not text: {other}"));
            }
        };
        let envelope = closure.get("operating_envelope");
        if envelope.is_some_and(|e| !e.is_object() && !e.is_null()) {
            return Err(format!("{label}'s operating_envelope is not an object"));
        }
        let max_open_runs_per_principal =
            crate::services::run_budget::RunCaps::from_envelope(envelope)
                .principal
                .max_open_runs;

        Ok(Self {
            id: id.to_string(),
            version,
            ai_system_id: ai_system_id.to_string(),
            label,
            autonomy: system_autonomy,
            models,
            servers,
            agents,
            run_continuity,
            max_open_runs_per_principal,
            also_bound: Vec::new(),
        })
    }
}

fn field<'a>(obj: &'a Value, at: &str, key: &str) -> Result<&'a Value, String> {
    obj.get(key)
        .ok_or_else(|| format!("{at} does not state `{key}`"))
}

fn list<'a>(obj: &'a Value, at: &str, key: &str) -> Result<&'a Vec<Value>, String> {
    field(obj, at, key)?
        .as_array()
        .ok_or_else(|| format!("{at}.{key} is not a list"))
}

/// A string or null; anything else is an error.
fn text(v: &Value, at: &str) -> Result<Option<String>, String> {
    match v {
        Value::Null => Ok(None),
        Value::String(s) => Ok(Some(s.clone())),
        other => Err(format!("{at}: expected text, found {other}")),
    }
}

/// Load the contract a run names, for the AI System the run's suite is of.
///
/// `Ok(Err(reason))` when it cannot be evaluated: it does not exist in the
/// tenant, it is another AI System's, or its closure does not state a term
/// a replay evaluates. A database error is returned, so the run errors (and
/// is retried) rather than failing for a reason that is not true.
pub async fn load(
    db: &PgPool,
    tenant_id: &str,
    ai_system_id: &str,
    contract_id: &str,
) -> Result<Result<Contract, String>, sqlx::Error> {
    load_named(db, tenant_id, ai_system_id, Named::Contract(contract_id)).await
}

/// Load what a run names, a contract or a preview side, for the AI System
/// the run's suite is of: the one reader of both, so a preview is evaluated
/// exactly as a contract is.
pub async fn load_named(
    db: &PgPool,
    tenant_id: &str,
    ai_system_id: &str,
    named: Named<'_>,
) -> Result<Result<Contract, String>, sqlx::Error> {
    let read = match named {
        Named::Contract(contract_id) => {
            read_contract(db, tenant_id, ai_system_id, contract_id).await?
        }
        Named::Preview { id, side } => read_preview(db, tenant_id, ai_system_id, id, side).await?,
    };
    let mut contract = match read {
        Ok(c) => c,
        Err(reason) => return Ok(Err(reason)),
    };
    if contract.agents.is_empty() {
        return Ok(Ok(contract));
    }

    // The other AI Systems this contract's agents act for, by their active
    // contracts (one per system, the database holds it so).
    let others: Vec<(String, String, i32, Value)> = sqlx::query_as(
        "SELECT id, ai_system_id, version, resolved_closure FROM ai_system_contracts \
          WHERE tenant_id = $1 AND status = 'active' AND ai_system_id <> $2 \
          ORDER BY ai_system_id",
    )
    .bind(tenant_id)
    .bind(ai_system_id)
    .fetch_all(db)
    .await?;
    for (id, system, version, closure) in others {
        let Some(shared) = names_any_agent(&closure, &contract.agents) else {
            continue;
        };
        match Contract::from_closure(&id, version, &system, &closure) {
            Ok(other) => contract.also_bound.push(other),
            Err(reason) => {
                return Ok(Err(format!(
                    "agent {shared} also acts for AI System {system}, whose active contract \
                     v{version} cannot be evaluated: {reason}"
                )));
            }
        }
    }
    Ok(Ok(contract))
}

async fn read_contract(
    db: &PgPool,
    tenant_id: &str,
    ai_system_id: &str,
    contract_id: &str,
) -> Result<Result<Contract, String>, sqlx::Error> {
    let row: Option<(String, i32, Value)> = sqlx::query_as(
        "SELECT ai_system_id, version, resolved_closure FROM ai_system_contracts \
          WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(contract_id)
    .fetch_optional(db)
    .await?;
    let Some((system, version, closure)) = row else {
        return Ok(Err(format!(
            "contract {contract_id} does not exist in this tenant"
        )));
    };
    if system != ai_system_id {
        return Ok(Err(format!(
            "contract {contract_id} belongs to another AI System ({system}), not {ai_system_id}"
        )));
    }
    Ok(Contract::from_closure(
        contract_id,
        version,
        ai_system_id,
        &closure,
    ))
}

async fn read_preview(
    db: &PgPool,
    tenant_id: &str,
    ai_system_id: &str,
    preview_id: &str,
    side: &str,
) -> Result<Result<Contract, String>, sqlx::Error> {
    let row: Option<(String, Value, Value, bool)> = sqlx::query_as(
        "SELECT ai_system_id, base_closure, draft_closure, expires_at > now() \
           FROM ai_system_change_previews WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(preview_id)
    .fetch_optional(db)
    .await?;
    let Some((system, base, draft, open)) = row else {
        return Ok(Err(format!(
            "change preview {preview_id} does not exist in this tenant"
        )));
    };
    if system != ai_system_id {
        return Ok(Err(format!(
            "change preview {preview_id} belongs to another AI System ({system}), not {ai_system_id}"
        )));
    }
    if !open {
        return Ok(Err(format!(
            "change preview {preview_id} has expired; build a new one"
        )));
    }
    let closure = match side {
        preview_side::BASE => base,
        preview_side::DRAFT => draft,
        _ => serde_json::Value::Null,
    };
    Ok(Contract::from_preview(
        preview_id,
        side,
        ai_system_id,
        &closure,
    ))
}

/// The first agent of `agents` the closure names as one of its identities.
fn names_any_agent(closure: &Value, agents: &BTreeMap<String, AgentTerms>) -> Option<String> {
    closure
        .get("composition")?
        .get("agent_identities")?
        .as_array()?
        .iter()
        .filter_map(|a| a.get("id")?.as_str())
        .find(|id| agents.contains_key(*id))
        .map(str::to_string)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::json;

    fn closure() -> Value {
        tests_closure()
    }

    /// The test closure, for the executor's tests.
    pub(crate) fn tests_closure() -> Value {
        json!({
            "schema_version": 5,
            "ai_system": {"id": "sys", "name": "sys"},
            "autonomy_level": "approval_required",
            "composition": {
                "llm_models": [{"id": "m1", "name": "Primary", "model_name": "gpt-4o"}],
                "mcp_servers": [{"id": "sc1", "name": "crm", "mcp_server_id": "ms1",
                                 "virtual_server_id": null}],
                "agent_identities": [{"id": "a1", "name": "a1", "default_deny": true,
                                      "autonomy_level": "restricted"},
                                     {"id": "a2", "name": "a2", "default_deny": false,
                                      "autonomy_level": null}],
            },
            "agent_grants": [{"id": "g1", "agent_id": "a1", "agent_name": "a1",
                              "action_type": "mcp_tool", "target": "*/*", "effect": "allow",
                              "constraints": null, "expires_at": "2026-12-01T00:00:00+00:00"}],
        })
    }

    /// The envelope's open-runs term is read as the live path reads it.
    #[test]
    fn the_open_runs_term_is_read_as_the_live_path_reads_it() {
        let c = Contract::from_closure("ctr", 3, "sys", &closure()).unwrap();
        assert_eq!(
            c.max_open_runs_per_principal,
            crate::services::run_budget::DEFAULT_MAX_OPEN_RUNS_PER_PRINCIPAL
        );
        let mut with = closure();
        with["operating_envelope"] = json!({"max_open_runs_per_principal": 7});
        let c = Contract::from_closure("ctr", 3, "sys", &with).unwrap();
        assert_eq!(c.max_open_runs_per_principal, 7);
        with["operating_envelope"] = json!("seven");
        assert!(Contract::from_closure("ctr", 3, "sys", &with).is_err());
    }

    #[test]
    fn a_closure_reads_into_its_terms() {
        let c = Contract::from_closure("ctr", 3, "sys", &closure()).unwrap();
        assert_eq!(c.label(), "contract v3");
        assert_eq!(c.autonomy, Autonomy::ApprovalRequired);
        assert!(c.binds_model("gpt-4o") && c.binds_model("Primary"));
        assert!(!c.binds_model("gpt-5"));
        assert!(c.binds_server("ms1") && !c.binds_server("sc1"));
        let a1 = c.agent("a1").unwrap();
        assert!(a1.default_deny);
        // Min-wins: the identity is stricter than its system.
        assert_eq!(a1.autonomy, Autonomy::Restricted);
        assert_eq!(a1.grants.len(), 1);
        assert_eq!(a1.grants[0].id, "g1");
        assert_eq!(a1.grants[0].expires_at, Some(1_796_083_200));
        let a2 = c.agent("a2").unwrap();
        assert!(!a2.default_deny && a2.grants.is_empty());
        assert_eq!(a2.autonomy, Autonomy::ApprovalRequired);
        assert!(c.agent("a3").is_none());
    }

    /// A replay decides a skill grant by name as the live gate does: it
    /// covers every version of the skill the closure binds.
    #[test]
    fn a_skill_grant_by_name_covers_every_version_the_closure_binds() {
        let mut closure = closure();
        closure["composition"]["skills"] = json!([
            {"id": "skill-v1", "name": "refunds"},
            {"id": "skill-v2", "name": "refunds"},
            {"id": "skill-x", "name": "ledger"}
        ]);
        closure["agent_grants"] = json!([{
            "id": "g-name", "agent_id": "a1", "action_type": "skill_exec", "target": "refunds",
            "effect": "deny", "expires_at": null, "constraints": null
        }]);
        let c = Contract::from_closure("ctr", 3, "sys", &closure).unwrap();
        let grants = &c.agent("a1").unwrap().grants;
        let mut targets: Vec<&str> = grants.iter().map(|g| g.target.as_str()).collect();
        targets.sort_unstable();
        assert_eq!(targets, ["refunds", "skill-v1", "skill-v2"]);
        assert!(grants.iter().all(|g| g.id == "g-name"));
    }

    fn fixture() -> Value {
        let v: Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/replay_contract_terms.json"
        ))
        .expect("the shared terms parse");
        assert_eq!(v["schema"], "brutor/replay-contract-terms/1");
        assert_eq!(v["closure_schema_version"], CLOSURE_SCHEMA_VERSION);
        v
    }

    /// The element `path` names in `closure` (`a.b[]` is `a.b`'s first
    /// element).
    fn at<'a>(closure: &'a mut Value, path: &str) -> &'a mut Value {
        let mut v = closure;
        for part in path.split('.').filter(|p| !p.is_empty()) {
            v = match part.strip_suffix("[]") {
                Some(list) => &mut v[list][0],
                None => &mut v[part],
            };
        }
        v
    }

    #[test]
    fn the_shared_closure_reads_into_its_expected_terms() {
        let f = fixture();
        let e = &f["expect"];
        let system = e["ai_system_id"].as_str().unwrap();
        let c = Contract::from_closure("ctr", 1, system, &f["closure"]).unwrap();
        assert_eq!(c.autonomy.as_str(), e["autonomy"]);
        for m in e["models_bound"].as_array().unwrap() {
            assert!(c.binds_model(m.as_str().unwrap()), "{m}");
        }
        for m in e["models_not_bound"].as_array().unwrap() {
            assert!(!c.binds_model(m.as_str().unwrap()), "{m}");
        }
        for s in e["servers_bound"].as_array().unwrap() {
            assert!(c.binds_server(s.as_str().unwrap()), "{s}");
        }
        for s in e["servers_not_bound"].as_array().unwrap() {
            assert!(!c.binds_server(s.as_str().unwrap()), "{s}");
        }
        let agents = e["agents"].as_object().unwrap();
        assert_eq!(c.agents.len(), agents.len());
        for (id, want) in agents {
            let got = c.agent(id).unwrap_or_else(|| panic!("{id}"));
            assert_eq!(got.default_deny, want["default_deny"], "{id}");
            assert_eq!(got.autonomy.as_str(), want["autonomy"], "{id}");
            let grants: Vec<&str> = got.grants.iter().map(|g| g.id.as_str()).collect();
            let wanted: Vec<&str> = want["grants"]
                .as_array()
                .unwrap()
                .iter()
                .map(|g| g.as_str().unwrap())
                .collect();
            assert_eq!(grants, wanted, "{id}");
        }
    }

    #[test]
    fn every_shared_term_is_required_not_defaulted() {
        let f = fixture();
        let system = f["expect"]["ai_system_id"].as_str().unwrap();
        for term in f["terms"].as_array().unwrap() {
            let path = term["path"].as_str().unwrap();
            for key in term["keys"].as_object().unwrap().keys() {
                let mut closure = f["closure"].clone();
                let removed = at(&mut closure, path)
                    .as_object_mut()
                    .unwrap_or_else(|| panic!("{path} is an object"))
                    .remove(key);
                assert!(removed.is_some(), "the shared closure states {path}.{key}");
                let err = Contract::from_closure("ctr", 1, system, &closure)
                    .err()
                    .unwrap_or_else(|| panic!("{path}.{key} missing must refuse"));
                assert!(err.contains(key.as_str()), "{path}.{key}: {err}");
            }
        }
    }

    #[test]
    fn an_older_closure_schema_is_refused_with_the_way_out() {
        let mut c = closure();
        c["schema_version"] = json!(3);
        let err = Contract::from_closure("ctr", 7, "sys", &c).unwrap_err();
        assert!(
            err.contains("contract v7") && err.contains("mint a new version"),
            "{err}"
        );
    }

    #[test]
    fn another_systems_closure_is_refused() {
        let err = Contract::from_closure("ctr", 1, "other", &closure()).unwrap_err();
        assert!(err.contains("not \"other\""), "{err}");
    }

    #[test]
    fn a_grant_of_an_agent_the_contract_does_not_name_is_refused() {
        let mut c = closure();
        c["agent_grants"][0]["agent_id"] = json!("ghost");
        let err = Contract::from_closure("ctr", 1, "sys", &c).unwrap_err();
        assert!(err.contains("ghost"), "{err}");
    }

    #[test]
    fn an_unknown_autonomy_level_reads_as_suspended() {
        let mut c = closure();
        c["autonomy_level"] = json!("whatever");
        let c = Contract::from_closure("ctr", 1, "sys", &c).unwrap();
        assert_eq!(c.autonomy, Autonomy::Suspended);
    }

    #[test]
    fn an_unreadable_grant_denies_as_the_gateway_reads_it() {
        let mut c = closure();
        c["agent_grants"][0]["constraints"] = json!({"no_such_key": 1});
        let c = Contract::from_closure("ctr", 1, "sys", &c).unwrap();
        let g = &c.agent("a1").unwrap().grants[0];
        assert_eq!(g.effect, crate::services::agent_authz::Decision::Deny);
        assert!(g.unreadable.is_some());
    }
}
