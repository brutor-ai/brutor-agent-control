// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Executing a replay.
//!
//! ## What replay does
//!
//! It re-decides **every recorded step's authorization decision** under the
//! contract the run names ([`super::contract`]) and diffs those verdicts
//! against what actually happened. Nothing is sent anywhere: no model, MCP
//! server, agent or skill is called and no token is spent.
//!
//! That answers precisely the question the promotion gate asks: *does this
//! contract govern this traffic differently?*
//!
//! * **It cannot move money.** Not by policy, not by a default someone might
//!   flip: there is no path upstream at all. `side_effect_policy` is kept on
//!   each case and `skip_case` is honoured, but the safety property is
//!   structural (`tests/replay_guard.rs` holds it).
//! * **It is deterministic.** Two replays of the same suite against the same
//!   contract produce identical verdicts, so a failing gate is reproducible.
//! * **It costs nothing.** A suite of thirty cases with four hundred steps
//!   runs in the time of four hundred in-memory decisions over one contract.
//! * **It re-decides the run policies too.** A recorded step of a run whose
//!   history was kept is judged by the run policies of the contract under
//!   replay, over the recorded run's events before it, with the facts as
//!   they were recorded (never re-extracted) and the arguments of its
//!   retained request body. A step the contract refuses is, for the steps
//!   after it, the refusal it would have been. `audit` and `warn` verdicts
//!   change nothing and are counted (`run_policy_audit_hits`).
//! * **It decides from the named contract only.** The per-step decision,
//!   [`evaluate_action`], is given the contract and the recorded step and
//!   nothing else: no database handle, so nothing live can enter it.
//!   Whether a step's action was protected (for run continuity) is the
//!   fact the run step recorded on the step's row; a step whose row lacks
//!   it is not judged, whatever the contract, is listed by its seq in
//!   `unreadable_steps` and its case fails.
//!
//! ## Why it does not run the agent
//!
//! A run is an end-to-end *task*: the customer's agent framework decides to
//! call a model, reads the answer, decides to call a tool, and loops. That
//! loop lives in **their** process. The gateway sees each step and stamps a
//! signed chain across them, but it never drives the iteration, so it cannot
//! reproduce a run by sending its first request again: that would yield one
//! step and stop, and differ from every recorded run for reasons that have
//! nothing to do with the change being tested.
//!
//! ## What it therefore cannot tell you
//!
//! Whether the agent would have *behaved* differently: taken another route,
//! looped more, produced a worse answer. Behavioural change is what drift
//! detection is for, on real traffic, after the fact. And content guardrails
//! are not re-evaluated: whether a PII check would trip on a request depends
//! on running it, and a replay must not imply it ran a check it did not run.
//! A guardrail that has been *unbound* from the system is a composition
//! change, caught by the contract diff.
//!
//! This diffs **authorization**, not truth.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgPool};

use crate::services::agent_authz::{self, Decision, DecisionRecord};
use crate::services::autonomy::{self, CallKind};
use crate::services::replay::contract::Contract;
use crate::services::replay::diff::{self, CaseDiff, Trajectory};
use crate::services::run_facts::FactsKeys;
use crate::services::run_policy::backtest::{self, Body, Judging, Redecider, ReplayHistory};
use crate::services::run_policy::{Acting, CompiledSet, Mode, PolicyVerdict, RecordKeys, Verdict};

/// One step as it was recorded, reduced to the facts authorization depends on.
#[derive(Debug, Clone, FromRow)]
pub struct RecordedAction {
    /// `proxy_logs.id`: the step's run event names it.
    pub id: String,
    pub proxy_subtype: Option<String>,
    pub mcp_method: Option<String>,
    pub skill_id: Option<String>,
    /// The retained request body and its sealed digest: the arguments a run
    /// policy judges, read only when they are the body the gateway captured.
    pub request_body_preview: Option<String>,
    pub request_content_hash: Option<String>,
    /// When the gateway decided the step.
    pub timestamp: brutor_time::UtcDateTime,
    pub proxy_type: String,
    pub llm_model_requested: Option<String>,
    pub mcp_capability_name: Option<String>,
    pub server_id: Option<String>,
    pub actor_agent_id: Option<String>,
    pub success: Option<bool>,
    pub guardrail_blocked: Option<bool>,
    pub argument_policy_denied: Option<bool>,
    pub agent_authz_decision: Option<String>,
    /// The step's delegation depth as recorded (`NULL` on a row written on
    /// no delegation chain).
    pub delegation_depth: Option<i32>,
    /// What the step's decisions were taken against
    /// (`pre_action_state`): its agent grant decisions are under
    /// `agent_grants` (`agent_authz::DecisionRecord`).
    pub pre_action_state: Option<serde_json::Value>,
    /// How the step joined its run (`trace_continuity`).
    pub trace_continuity: Option<String>,
    /// The step's credential kind and agent, for whether it had a
    /// principal.
    pub credential_kind: Option<String>,
}

impl RecordedAction {
    /// Whether the gateway let this step through when it actually happened.
    pub fn was_allowed(&self) -> bool {
        self.success.unwrap_or(false)
            && !self.guardrail_blocked.unwrap_or(false)
            && !self.argument_policy_denied.unwrap_or(false)
            && self.agent_authz_decision.as_deref() != Some("deny")
    }

    fn call_kind(&self) -> CallKind {
        // Mirrors `autonomy::classify`, but from a recorded step's proxy
        // type rather than a live action string.
        match self.proxy_type.as_str() {
            "llm" => CallKind::ReadOnly,
            _ => CallKind::SideEffecting,
        }
    }

    /// The agent grant decisions the live call took for this step, as it
    /// recorded them, in order. Empty when no grant was decided (a step with
    /// no agent actor, or one no grant check reached). A record that cannot
    /// be read is an error: the step cannot be re-decided.
    pub fn agent_decisions(&self) -> Result<Vec<DecisionRecord>, String> {
        let Some(list) = self
            .pre_action_state
            .as_ref()
            .and_then(|s| s.get("agent_grants"))
        else {
            return Ok(Vec::new());
        };
        serde_json::from_value(list.clone())
            .map_err(|e| format!("the step's recorded grant decision cannot be read: {e}"))
    }

    /// Whether the step's action was a protected one when it ran (an
    /// `enforce` data scope names it), as the run step recorded it on the
    /// step's row (`pre_action_state.protected_action`). `None` when the row
    /// does not carry the fact: the step cannot be judged on it.
    pub fn protected_at_record(&self) -> Option<bool> {
        self.pre_action_state
            .as_ref()
            .and_then(|s| s.get(PROTECTED_ACTION))
            .and_then(serde_json::Value::as_bool)
    }

    /// The step's arguments as a run policy judges them.
    pub fn body(&self) -> Body {
        backtest::body_of_row(
            &self.proxy_type,
            self.request_body_preview.as_deref(),
            self.request_content_hash.as_deref(),
        )
    }

    /// The step's canonical action, on the four step surfaces.
    pub fn action(&self) -> Option<String> {
        backtest::action_of_row(
            &self.proxy_type,
            self.proxy_subtype.as_deref(),
            self.mcp_method.as_deref(),
            self.server_id.as_deref(),
            self.mcp_capability_name.as_deref(),
            self.skill_id.as_deref(),
        )
    }

    fn target(&self) -> String {
        self.mcp_capability_name
            .clone()
            .or_else(|| self.llm_model_requested.clone())
            .unwrap_or_else(|| "*".to_string())
    }
}

/// The `pre_action_state` member in which the run step records whether the
/// step's action was a protected one.
pub const PROTECTED_ACTION: &str = crate::middleware::run_end::PROTECTED_ACTION;

/// What the named contract would do with a step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ActionVerdict {
    Allowed,
    ApprovalRequired(String),
    Denied(String),
    /// The decision turns on a fact the step's row does not carry: the step
    /// is not judged, and is counted (`unreadable_steps`), never passed.
    Unreadable(String),
}

impl ActionVerdict {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed)
    }
}

/// The recorded steps of a run.
pub const STEPS_SQL: &str = r#"
SELECT
    pl.id,
    pl.proxy_subtype,
    pl.mcp_method,
    pl.skill_id,
    pl.request_body_preview,
    pl.request_content_hash,
    pl.timestamp,
    pl.proxy_type,
    pl.llm_model_requested,
    pl.mcp_capability_name,
    pl.server_id,
    pl.actor_agent_id,
    pl.success,
    pl.guardrail_blocked,
    pl.argument_policy_denied,
    pl.agent_authz_decision,
    pl.delegation_depth,
    pl.pre_action_state,
    pl.trace_continuity,
    pl.credential_kind
FROM proxy_logs pl
WHERE pl.tenant_id = $1 AND pl.root_task_id = $2
ORDER BY pl.timestamp ASC, pl.id ASC
"#;

/// A database error is returned: an empty step list reads as "aged out
/// by retention" and the case would be recorded as failed for that reason.
pub async fn load_actions(
    db: &PgPool,
    tenant_id: &str,
    root_task_id: &str,
) -> Result<Vec<RecordedAction>, sqlx::Error> {
    sqlx::query_as::<_, RecordedAction>(STEPS_SQL)
        .bind(tenant_id)
        .bind(root_task_id)
        .fetch_all(db)
        .await
}

/// What `contract` decides for one recorded step. Sends nothing and reads
/// nothing but its two arguments.
pub async fn evaluate_action(contract: &Contract, step: &RecordedAction) -> ActionVerdict {
    // 0. Run continuity, as the run step judges it: what the step presented
    //    (its recorded continuity) against what the contract requires.
    let refusal = match continuity_refusal(contract, step) {
        Ok(r) => r,
        Err(reason) => return ActionVerdict::Unreadable(reason),
    };
    if let Some(reason) = refusal {
        return ActionVerdict::Denied(format!(
            "run_context_required ({}): run continuity '{}' under {} needs a run handle or a \
             delegation chain; the step presented {}",
            reason.as_str(),
            contract.run_continuity.as_str(),
            contract.label(),
            step.trace_continuity.as_deref().unwrap_or("nothing"),
        ));
    }

    // 1. Composition: does the contract bind the resource at all? This is
    //    the change a contract diff reports as "lost an MCP server", and it
    //    is the one most likely to break a working system.
    if step.proxy_type == "llm" {
        if let Some(model) = step.llm_model_requested.as_deref()
            && !contract.binds_model(model)
        {
            return ActionVerdict::Denied(format!(
                "model {model} is not bound to this AI System under {}",
                contract.label()
            ));
        }
    } else if let Some(server) = step.server_id.as_deref()
        && !contract.binds_server(server)
    {
        return ActionVerdict::Denied(format!(
            "MCP server {server} is not bound to this AI System under {}",
            contract.label()
        ));
    }

    // 2. Agent authorization, which also applies the autonomy gate. Each
    //    grant decision the live call took is re-decided from the facts it
    //    was taken against (when, at what depth, on what risk classes,
    //    against which rate count, whether the identity could act) under the
    //    contract's grants, so a contract that holds the configuration the
    //    call ran with reaches the live decision for every grant constraint.
    //    A step no grant check reached is not given one.
    if let Some(agent_id) = step.actor_agent_id.as_deref() {
        // Every contract that binds the agent: this one, and the active
        // contract of each other AI System it acts for. Production resolves
        // the agent's autonomy over all of them (min-wins), and its grants
        // are the identity's own, so each binding's copy of them is judged
        // and the strictest decision stands.
        let bindings = contract.agent_bindings(agent_id);
        if bindings.is_empty() {
            return ActionVerdict::Denied(format!(
                "agent {agent_id} is not an identity of this AI System under {}",
                contract.label()
            ));
        }
        let level = bindings
            .iter()
            .map(|(_, terms)| terms.autonomy)
            .min()
            .unwrap_or(autonomy::Autonomy::Suspended);
        let decisions = match step.agent_decisions() {
            Ok(d) => d,
            Err(reason) => return ActionVerdict::Denied(reason),
        };
        let mut approval: Option<String> = None;
        for record in &decisions {
            let mut strictest: Option<(Decision, String)> = None;
            for (binding, terms) in &bindings {
                let outcome =
                    agent_authz::judge_recorded(&terms.grants, terms.default_deny, level, record)
                        .await;
                let reason = if std::ptr::eq(*binding, contract) {
                    outcome.reason
                } else {
                    format!("under {}: {}", binding.label_with_system(), outcome.reason)
                };
                strictest = match strictest {
                    Some((d, r)) if d.strictest(outcome.decision) == d => Some((d, r)),
                    _ => Some((outcome.decision, reason)),
                };
            }
            match strictest {
                Some((Decision::Deny, reason)) => return ActionVerdict::Denied(reason),
                Some((Decision::ApprovalRequired, reason)) => {
                    approval.get_or_insert(reason);
                }
                Some((Decision::Allow, _)) | None => {}
            }
        }
        if let Some(reason) = approval {
            return ActionVerdict::ApprovalRequired(reason);
        }
    } else {
        // 3. No agent actor: the AI System's own autonomy still applies.
        match autonomy::decide(contract.autonomy, step.call_kind()) {
            autonomy::Verdict::Allow => {}
            autonomy::Verdict::RequireApproval => {
                return ActionVerdict::ApprovalRequired(format!(
                    "autonomy level '{}': side-effecting calls need approval",
                    contract.autonomy.as_str()
                ));
            }
            autonomy::Verdict::Deny(message) => {
                return ActionVerdict::Denied(message.to_string());
            }
        }
    }

    ActionVerdict::Allowed
}

/// The step's row does not carry whether its action was protected (the
/// recorded prior-access fact). The step is unreadable, whatever the
/// contract's continuity.
pub const PROTECTED_FACT_MISSING: &str = "the step's row does not record whether its action was a \
                                          protected action; run continuity cannot be judged";

/// What run continuity refuses of a recorded step under `contract`, from
/// the step's recorded facts only. `Err` when the row does not record
/// whether the action was protected (a model call needs no such fact).
fn continuity_refusal(
    contract: &Contract,
    step: &RecordedAction,
) -> Result<Option<crate::services::run_identity::RunContextReason>, String> {
    use crate::services::run_continuity::{self, CallerClass};
    use crate::services::run_identity::Continuity;
    let presented = match step.trace_continuity.as_deref() {
        Some("handle") => Continuity::Handle,
        Some("verified") => Continuity::Chain,
        Some("client_asserted") => Continuity::Asserted,
        _ => Continuity::Minted,
    };
    let principal = crate::services::run_identity::principal_of_row(
        step.actor_agent_id.as_deref(),
        step.credential_kind.as_deref(),
        // Any reference: whether the row has a principal, not which.
        Some("recorded"),
    );
    let caller = match (principal, step.credential_kind.as_deref()) {
        (Some(_), _) => CallerClass::Principal,
        // The platform's own key, bound to no agent: the caller the run
        // step lets through.
        (None, Some("platform_service")) if step.actor_agent_id.is_none() => {
            CallerClass::PlatformService
        }
        (None, _) => CallerClass::Unidentified,
    };
    let judge =
        |protected| run_continuity::judge(contract.run_continuity, caller, protected, presented);
    // A model call is never a protected action.
    if step.proxy_type == "llm" {
        return Ok(judge(false));
    }
    match step.protected_at_record() {
        Some(protected) => Ok(judge(protected)),
        // Unconditionally: whatever the contract's continuity, a step with
        // no recorded prior-access fact is unreadable: replay never reads
        // the live tables to fill it in.
        None => Err(PROTECTED_FACT_MISSING.to_owned()),
    }
}

/// The outcome of replaying one case.
#[derive(Debug, Clone, Serialize)]
pub struct CaseOutcome {
    pub case_id: String,
    pub is_critical: bool,
    pub diff: CaseDiff,
    /// Per-step detail, so an operator can see *which* step changed rather
    /// than only that something did.
    pub changed_actions: Vec<ChangedAction>,
    /// The run-policy verdicts that changed nothing: an `audit` policy's
    /// refusal or hold, an enforced `warn`.
    pub run_policy_audit_hits: u32,
    /// `none`: the run was recorded without its history (the system kept
    /// none then); its steps were judged against an empty history.
    pub run_policy_history: Option<&'static str>,
    /// The seqs (1-based, in run order) of the steps not judged: their rows
    /// carry no recorded prior-access fact. A case with one fails; it never
    /// passes.
    pub unreadable_steps: Vec<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChangedAction {
    pub index: usize,
    pub target: String,
    pub was_allowed: bool,
    pub verdict: ActionVerdict,
}

/// Replay one case: re-decide every recorded step, then diff.
///
/// The recorded trajectory comes from the frozen case; the observed one is
/// synthesised from the verdicts: how the run would end, and how many steps
/// the contract denies or holds for approval. Nothing else is observed, so
/// nothing else is compared ([`diff`]).
pub async fn replay_case(
    db: &PgPool,
    keyring: &crate::services::encryption::EncryptionService,
    tenant_id: &str,
    contract: &Contract,
    case_id: &str,
    root_task_id: Option<&str>,
    recorded: &Trajectory,
    is_critical: bool,
    side_effect_policy: &str,
) -> Result<CaseOutcome, sqlx::Error> {
    if side_effect_policy == super::side_effect::SKIP {
        return Ok(CaseOutcome {
            case_id: case_id.to_string(),
            is_critical,
            diff: diff::skipped(
                recorded.clone(),
                "case is marked skip_case: its side effects cannot be made safe",
            ),
            changed_actions: Vec::new(),
            run_policy_audit_hits: 0,
            run_policy_history: None,
            unreadable_steps: Vec::new(),
        });
    }

    let Some(root) = root_task_id else {
        return Ok(CaseOutcome {
            case_id: case_id.to_string(),
            is_critical,
            diff: diff::failed(
                recorded.clone(),
                "case has no recorded root task; its steps cannot be found",
            ),
            changed_actions: Vec::new(),
            run_policy_audit_hits: 0,
            run_policy_history: None,
            unreadable_steps: Vec::new(),
        });
    };

    let steps = load_actions(db, tenant_id, root).await?;
    if steps.is_empty() {
        // Retention has aged the steps out. Reported as a failure rather
        // than a pass: a case that cannot be evaluated is not evidence.
        return Ok(CaseOutcome {
            case_id: case_id.to_string(),
            is_critical,
            diff: diff::failed(
                recorded.clone(),
                "recorded steps are no longer available (retention); rebuild the suite",
            ),
            changed_actions: Vec::new(),
            run_policy_audit_hits: 0,
            run_policy_history: None,
            unreadable_steps: Vec::new(),
        });
    }

    let mut denied = 0i32;
    let mut approvals = 0i32;
    let mut newly_denied = 0i32;
    let mut unreadable: Vec<u32> = Vec::new();
    let mut changed_actions = Vec::new();

    let mut verdicts = Vec::with_capacity(steps.len());
    for step in &steps {
        verdicts.push(evaluate_action(contract, step).await);
    }

    // The run policies of the contract, over the recorded run's history.
    let mut audit_hits = 0;
    let mut history_label = None;
    let failed = |reason: &str| CaseOutcome {
        case_id: case_id.to_string(),
        is_critical,
        diff: diff::failed(recorded.clone(), reason),
        changed_actions: Vec::new(),
        run_policy_audit_hits: 0,
        run_policy_history: None,
        unreadable_steps: Vec::new(),
    };
    let keys = match crate::services::run_facts::facts_keys(keyring, tenant_id) {
        Ok(k) => k,
        Err(_) => return Ok(failed("the run-policy fact keys cannot be read")),
    };
    if let Some(set) =
        backtest::closure_run_policies(db, tenant_id, &contract.id, &contract.ai_system_id, &keys)
            .await?
    {
        let ids: Vec<String> = steps.iter().map(|s| s.id.clone()).collect();
        let history = backtest::replay_history(db, tenant_id, root, &ids).await?;
        let inputs: Vec<ReplayStep> = steps
            .iter()
            .map(|s| ReplayStep {
                id: s.id.clone(),
                action: s.action(),
                body: s.body(),
                requested_at_ms: s.timestamp.unix_millis(),
            })
            .collect();
        match redecide_run_policies(
            &set,
            &keys,
            &crate::services::record_id::keys_of(keyring),
            tenant_id,
            &history,
            &inputs,
            &mut verdicts,
        ) {
            Ok(rp) => {
                audit_hits = rp.audit_hits;
                history_label = rp.history_none.then_some("none");
            }
            Err(reason) => return Ok(failed(&reason)),
        }
    }

    for (index, (step, verdict)) in steps.iter().zip(verdicts).enumerate() {
        let was_allowed = step.was_allowed();

        match &verdict {
            ActionVerdict::Denied(_) => {
                denied += 1;
                if was_allowed {
                    newly_denied += 1;
                }
            }
            ActionVerdict::ApprovalRequired(_) => approvals += 1,
            ActionVerdict::Allowed => {}
            ActionVerdict::Unreadable(_) => {
                // Not judged: neither allowed nor refused, and not a change.
                unreadable.push(index as u32 + 1);
                continue;
            }
        }

        if verdict.is_allowed() != was_allowed
            || matches!(verdict, ActionVerdict::ApprovalRequired(_))
        {
            changed_actions.push(ChangedAction {
                index,
                target: step.target(),
                was_allowed,
                verdict,
            });
        }
    }

    // A step that used to succeed and is now denied means the task would not
    // have completed. That is an outcome change, not a policy nuance, and
    // the gate must treat it as one.
    // A run the gateway stops is `errored` (cause
    // `blocked_by_policy`); `blocked_policy` is no longer a terminal state.
    let observed_terminal = if newly_denied > 0 {
        Some(crate::services::run_ledger::terminal::ERRORED.to_string())
    } else {
        recorded.terminal_state.clone()
    };

    let observed = Trajectory {
        terminal_state: observed_terminal,
        policy_denial_count: Some(denied),
        approval_request_count: Some(approvals),
    };

    // A case with a step that could not be judged is not evidence either
    // way: it fails, naming the first such step.
    let diff = match unreadable.first() {
        Some(seq) => diff::failed(
            recorded.clone(),
            format!("recorded evidence for step {seq} is unreadable; rebuild the suite"),
        ),
        None => diff::compare(recorded, &observed),
    };
    Ok(CaseOutcome {
        case_id: case_id.to_string(),
        is_critical,
        diff,
        changed_actions,
        run_policy_audit_hits: audit_hits,
        run_policy_history: history_label,
        unreadable_steps: unreadable,
    })
}

/// A recorded step as the run policies re-decide it.
#[derive(Debug, Clone)]
pub struct ReplayStep {
    /// `proxy_logs.id`.
    pub id: String,
    /// Its canonical action (a step of no history-keeping run is judged by
    /// it); `None` off the four step surfaces.
    pub action: Option<String>,
    pub body: Body,
    pub requested_at_ms: i64,
}

/// What the run policies decided of a recorded run.
#[derive(Debug, Clone, Default)]
pub struct RunPolicyReplay {
    /// Per step (the order given), every applicable policy's verdict.
    pub per_step: Vec<Vec<PolicyVerdict>>,
    pub audit_hits: u32,
    /// The run has no history: every step was judged against none.
    pub history_none: bool,
}

/// The recorded history is gone: the case cannot be evaluated.
pub const HISTORY_LOST: &str = "recorded run history is no longer available; rebuild the suite";
/// A step a run policy judges has no readable request body any more.
pub const BODY_LOST: &str =
    "a recorded step's request body is no longer available; rebuild the suite";

fn strictest(existing: &mut ActionVerdict, new: ActionVerdict) {
    let rank = |v: &ActionVerdict| match v {
        ActionVerdict::Allowed => 0,
        ActionVerdict::ApprovalRequired(_) => 1,
        ActionVerdict::Denied(_) => 2,
        // Not judged stays not judged: no later verdict stands in for it.
        ActionVerdict::Unreadable(_) => 3,
    };
    if rank(&new) > rank(existing) {
        *existing = new;
    }
}

/// Re-decide the run policies of `set` over a recorded run: each step with
/// its run event judged over the events before it (the refusals the
/// verdicts now make standing in for what they refused), the strictest
/// verdict kept in `verdicts`. Pure: everything it reads is given.
pub fn redecide_run_policies(
    set: &CompiledSet,
    keys: &FactsKeys,
    record_keys: &dyn crate::services::record_id::RecordIdKeys,
    tenant_id: &str,
    history: &ReplayHistory,
    steps: &[ReplayStep],
    verdicts: &mut [ActionVerdict],
) -> Result<RunPolicyReplay, String> {
    let j = Judging {
        policies: set.all(),
        keys,
        records: RecordKeys {
            keys: record_keys,
            tenant_id,
        },
    };
    let sys = set.ai_system_id.as_str();
    let mut out = RunPolicyReplay {
        per_step: vec![Vec::new(); steps.len()],
        ..RunPolicyReplay::default()
    };
    let at: BTreeMap<&str, usize> = steps
        .iter()
        .enumerate()
        .map(|(i, s)| (s.id.as_str(), i))
        .collect();
    let judge = |r: &Redecider<'_>,
                 pos: usize,
                 action: &str,
                 now: i64,
                 tainted: bool,
                 out: &mut RunPolicyReplay,
                 verdicts: &mut [ActionVerdict]|
     -> Result<(), String> {
        let applicable = match set.applicable(action) {
            Err(u) => {
                strictest(
                    &mut verdicts[pos],
                    ActionVerdict::Denied(format!(
                        "run policy '{}': policy_unreadable",
                        u.policy_id
                    )),
                );
                return Ok(());
            }
            Ok(a) => a,
        };
        if applicable.is_empty() {
            return Ok(());
        }
        let args = match &steps[pos].body {
            Body::Args(a) => a.as_ref(),
            Body::Unreadable if r.reads_args(action) => return Err(BODY_LOST.to_owned()),
            Body::Unreadable => None,
        };
        if tainted {
            return Err(BODY_LOST.to_owned());
        }
        let v = r.judge(action, sys, args, now);
        out.audit_hits += v
            .per_policy
            .iter()
            .filter(|p| {
                p.verdict != Verdict::Pass && (p.mode == Mode::Audit || p.verdict == Verdict::Warn)
            })
            .count() as u32;
        let reason = |id: &str| {
            v.per_policy
                .iter()
                .find(|p| p.policy_id == id)
                .and_then(|p| p.reason)
                .map(|r| r.as_str())
                .unwrap_or("")
        };
        match &v.acting {
            Acting::Deny(id) => strictest(
                &mut verdicts[pos],
                ActionVerdict::Denied(format!("run policy '{id}': {}", reason(id))),
            ),
            Acting::Unavailable { policy_id, reason } => strictest(
                &mut verdicts[pos],
                ActionVerdict::Denied(format!("run policy '{policy_id}': {}", reason.as_str())),
            ),
            Acting::Hold(id) => strictest(
                &mut verdicts[pos],
                ActionVerdict::ApprovalRequired(format!("run policy '{id}': {}", reason(id))),
            ),
            Acting::Warn(_) | Acting::Pass => {}
        }
        out.per_step[pos] = v.per_policy;
        Ok(())
    };
    match history {
        ReplayHistory::Lost => Err(HISTORY_LOST.to_owned()),
        ReplayHistory::None => {
            out.history_none = true;
            let r = Redecider::new(&j);
            for (pos, s) in steps.iter().enumerate() {
                if let Some(action) = &s.action {
                    let now = s.requested_at_ms;
                    judge(&r, pos, action, now, false, &mut out, verdicts)?;
                }
            }
            Ok(out)
        }
        ReplayHistory::Events(events) => {
            let mut r = Redecider::new(&j);
            let horizon = backtest::horizons(events);
            let mut tainted = false;
            for (i, recorded) in events.iter().enumerate() {
                let mut e = recorded.clone();
                let pos = backtest::is_step(&e, sys)
                    .then(|| at.get(e.proxy_log_id.as_str()).copied())
                    .flatten();
                if let Some(pos) = pos {
                    judge(
                        &r,
                        pos,
                        &e.action,
                        e.requested_at_ms,
                        tainted && r.applies(&e.action),
                        &mut out,
                        verdicts,
                    )?;
                }
                let missing = r.missing_inputs(&e);
                if !missing.is_empty() {
                    match at.get(e.proxy_log_id.as_str()).map(|p| &steps[*p].body) {
                        Some(Body::Args(a)) => r.complete(&mut e, &missing, a.as_ref()),
                        _ => tainted = true,
                    }
                }
                let refused = pos.is_some_and(|p| matches!(verdicts[p], ActionVerdict::Denied(_)));
                r.push(e, refused);
                r.compact(horizon[i + 1])
                    .map_err(|_| HISTORY_LOST.to_owned())?;
            }
            Ok(out)
        }
    }
}

/// Roll case outcomes into the counters a replay run stores.
pub fn summarize_outcomes(outcomes: &[CaseOutcome]) -> diff::Summary {
    let pairs: Vec<(CaseDiff, bool)> = outcomes
        .iter()
        .map(|o| (o.diff.clone(), o.is_critical))
        .collect();
    diff::summarize(&pairs)
}

/// Per-case results in the shape `ai_system_replay_runs.case_results` holds.
pub fn case_results_json(outcomes: &[CaseOutcome]) -> serde_json::Value {
    serde_json::Value::Array(
        outcomes
            .iter()
            .map(|o| {
                let mut m = serde_json::Map::new();
                m.insert("case_id".into(), o.case_id.clone().into());
                m.insert("verdict".into(), o.diff.verdict.into());
                m.insert("is_critical".into(), o.is_critical.into());
                m.insert(
                    "reasons".into(),
                    serde_json::Value::Array(
                        o.diff.reasons.iter().map(|r| r.clone().into()).collect(),
                    ),
                );
                m.insert(
                    "changed_actions".into(),
                    serde_json::to_value(&o.changed_actions).unwrap_or(serde_json::Value::Null),
                );
                m.insert(
                    "run_policy_audit_hits".into(),
                    o.run_policy_audit_hits.into(),
                );
                m.insert(
                    "unreadable_steps".into(),
                    serde_json::json!(o.unreadable_steps),
                );
                if let Some(h) = o.run_policy_history {
                    m.insert("run_policy_history".into(), h.into());
                }
                serde_json::Value::Object(m)
            })
            .collect(),
    )
}

/// Turn a stored `recorded_trajectory` blob into a [`Trajectory`].
pub fn trajectory_from_json(value: &serde_json::Value) -> Trajectory {
    let get_i32 = |k: &str| value.get(k).and_then(|v| v.as_i64()).map(|v| v as i32);
    Trajectory {
        terminal_state: value
            .get("terminal_state")
            .and_then(|v| v.as_str())
            .map(String::from),
        policy_denial_count: get_i32("policy_denial_count"),
        approval_request_count: get_i32("approval_request_count"),
    }
}

/// Coverage of a suite by stratum, for the operator-facing summary.
pub fn coverage(strata: &[Option<String>]) -> BTreeMap<String, usize> {
    let mut out = BTreeMap::new();
    for s in strata {
        *out.entry(s.clone().unwrap_or_else(|| "unlabelled".into()))
            .or_insert(0) += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step(proxy: &str, allowed: bool) -> RecordedAction {
        RecordedAction {
            id: "log-1".into(),
            proxy_subtype: None,
            mcp_method: Some("tools/call".into()),
            skill_id: None,
            request_body_preview: None,
            request_content_hash: None,
            timestamp: brutor_time::UtcDateTime::now(),
            proxy_type: proxy.into(),
            llm_model_requested: Some("gpt-4o".into()),
            mcp_capability_name: if proxy == "mcp" {
                Some("search".into())
            } else {
                None
            },
            server_id: if proxy == "mcp" {
                Some("srv-1".into())
            } else {
                None
            },
            actor_agent_id: None,
            success: Some(allowed),
            guardrail_blocked: Some(false),
            argument_policy_denied: Some(false),
            agent_authz_decision: None,
            delegation_depth: None,
            pre_action_state: None,
            trace_continuity: Some("minted".into()),
            credential_kind: Some("api_key".into()),
        }
    }

    /// The contract's run continuity is judged as the run step judges it:
    /// `required` refuses a step that presented no handle or chain, model
    /// calls included; `required_for_protected` only a protected one; the
    /// platform's own key is not judged.
    #[tokio::test]
    async fn a_contracts_run_continuity_is_judged_as_the_run_step_judges_it() {
        use crate::services::run_continuity::RunContinuity;
        let mut closure = super::super::contract::tests::tests_closure();
        closure["run_continuity"] = serde_json::json!("required");
        let required = Contract::from_closure("ctr", 1, "sys", &closure).unwrap();
        assert_eq!(required.run_continuity, RunContinuity::Required);
        let llm = step("llm", true);
        assert!(matches!(
            evaluate_action(&required, &llm).await,
            ActionVerdict::Denied(r) if r.starts_with("run_context_required (continuity_required)")
        ));
        let mut by_handle = llm.clone();
        by_handle.trace_continuity = Some("handle".into());
        assert!(!matches!(
            evaluate_action(&required, &by_handle).await,
            ActionVerdict::Denied(r) if r.starts_with("run_context_required")
        ));
        let mut platform = llm.clone();
        platform.credential_kind = Some("platform_service".into());
        assert!(!matches!(
            evaluate_action(&required, &platform).await,
            ActionVerdict::Denied(r) if r.starts_with("run_context_required")
        ));

        closure["run_continuity"] = serde_json::json!("required_for_protected");
        let protected = Contract::from_closure("ctr", 1, "sys", &closure).unwrap();
        let mut tool = step("mcp", true);
        tool.server_id = Some("ms1".into());
        tool.pre_action_state = Some(serde_json::json!({"protected_action": false}));
        assert_eq!(continuity_refusal(&protected, &tool), Ok(None));
        tool.pre_action_state = Some(serde_json::json!({"protected_action": true}));
        assert_eq!(
            continuity_refusal(&protected, &tool),
            Ok(Some(
                crate::services::run_identity::RunContextReason::ProtectedAction
            ))
        );

        // A row without the fact (or with one that is not a boolean) is not
        // judged where the decision turns on it, and is where it does not.
        for missing in [None, Some(serde_json::json!({"protected_action": "yes"}))] {
            tool.pre_action_state = missing;
            assert_eq!(
                continuity_refusal(&protected, &tool),
                Err(PROTECTED_FACT_MISSING.to_owned())
            );
            assert!(matches!(
                evaluate_action(&protected, &tool).await,
                ActionVerdict::Unreadable(_)
            ));
            // Unconditionally: a contract whose decision does not turn on
            // the fact (`required`, `optional`) still cannot judge the step.
            assert_eq!(
                continuity_refusal(&required, &tool),
                Err(PROTECTED_FACT_MISSING.to_owned())
            );
            assert!(matches!(
                evaluate_action(&required, &tool).await,
                ActionVerdict::Unreadable(_)
            ));
        }
        // A model call is never protected: it needs no recorded fact.
        assert_eq!(continuity_refusal(&protected, &llm), Ok(None));

        closure["run_continuity"] = serde_json::json!("sometimes");
        assert!(Contract::from_closure("ctr", 1, "sys", &closure).is_err());
    }

    #[test]
    fn a_successful_action_reads_as_allowed() {
        assert!(step("llm", true).was_allowed());
    }

    #[test]
    fn a_guardrail_block_is_not_allowed_even_when_the_call_succeeded() {
        // `success` is about the HTTP exchange; a blocked call can still be
        // a 200 to the client with a refusal body.
        let mut h = step("llm", true);
        h.guardrail_blocked = Some(true);
        assert!(!h.was_allowed());
    }

    #[test]
    fn an_argument_policy_denial_is_not_allowed() {
        let mut h = step("mcp", true);
        h.argument_policy_denied = Some(true);
        assert!(!h.was_allowed());
    }

    #[test]
    fn an_agent_deny_is_not_allowed() {
        let mut h = step("mcp", true);
        h.agent_authz_decision = Some("deny".into());
        assert!(!h.was_allowed());
    }

    #[test]
    fn a_missing_success_flag_is_not_treated_as_success() {
        // Absent evidence must not read as a pass.
        let mut h = step("llm", true);
        h.success = None;
        assert!(!h.was_allowed());
    }

    #[test]
    fn completions_are_read_only_and_tools_are_not() {
        assert_eq!(step("llm", true).call_kind(), CallKind::ReadOnly);
        assert_eq!(step("mcp", true).call_kind(), CallKind::SideEffecting);
        assert_eq!(step("skill", true).call_kind(), CallKind::SideEffecting);
    }

    #[test]
    fn a_step_with_no_grant_decision_has_none_to_replay() {
        assert_eq!(step("mcp", true).agent_decisions(), Ok(Vec::new()));
        let mut h = step("llm", true);
        h.pre_action_state = Some(serde_json::json!({"kind": "llm_quota", "daily_cost": 1.0}));
        assert_eq!(h.agent_decisions(), Ok(Vec::new()));
    }

    #[test]
    fn an_unreadable_grant_decision_is_an_error_not_an_empty_list() {
        let mut h = step("mcp", true);
        h.pre_action_state = Some(serde_json::json!({
            "kind": "agent_grant",
            "agent_grants": [{"action_type": "mcp_tool", "target": "srv/x"}],
        }));
        assert!(h.agent_decisions().is_err());
        // An unknown field is not silently dropped either.
        h.pre_action_state = Some(serde_json::json!({
            "kind": "agent_grant",
            "agent_grants": [{
                "action_type": "mcp_tool", "target": "srv/x",
                "decided_at": "2026-11-18T10:00:00Z", "depth": 0, "tool_risk": "not_a_tool",
                "grant_required": true, "rg_decision": null, "rate": null,
                "extra": 1,
            }],
        }));
        assert!(h.agent_decisions().is_err());
    }

    #[test]
    fn the_target_prefers_the_tool_over_the_model() {
        assert_eq!(step("mcp", true).target(), "search");
        assert_eq!(step("llm", true).target(), "gpt-4o");
    }

    #[test]
    fn trajectory_round_trips_through_json() {
        let t = Trajectory {
            terminal_state: Some("completed".into()),
            policy_denial_count: Some(0),
            approval_request_count: Some(2),
        };
        let json = serde_json::to_value(&t).unwrap();
        assert_eq!(trajectory_from_json(&json), t);
    }

    #[test]
    fn a_missing_field_becomes_none_rather_than_zero() {
        // Zero and "not recorded" are different facts; conflating them
        // would manufacture diffs against sparse older cases.
        let t = trajectory_from_json(&serde_json::json!({"terminal_state": "completed"}));
        assert_eq!(t.approval_request_count, None);
        assert_eq!(t.policy_denial_count, None);
    }

    #[test]
    fn coverage_counts_by_stratum() {
        let c = coverage(&[
            Some("terminal:completed".into()),
            Some("terminal:completed".into()),
            None,
        ]);
        assert_eq!(c["terminal:completed"], 2);
        assert_eq!(c["unlabelled"], 1);
    }

    #[test]
    fn case_results_carry_the_reasons_not_just_the_verdict() {
        let recorded = Trajectory {
            terminal_state: Some("completed".into()),
            policy_denial_count: Some(0),
            ..Default::default()
        };
        let observed = Trajectory {
            terminal_state: Some("errored".into()),
            policy_denial_count: Some(1),
            ..Default::default()
        };
        let outcome = CaseOutcome {
            case_id: "c1".into(),
            is_critical: true,
            diff: diff::compare(&recorded, &observed),
            changed_actions: vec![ChangedAction {
                index: 3,
                target: "transfer_funds".into(),
                was_allowed: true,
                verdict: ActionVerdict::Denied("no longer bound".into()),
            }],
            run_policy_audit_hits: 0,
            run_policy_history: None,
            unreadable_steps: Vec::new(),
        };
        let json = case_results_json(&[outcome]);
        let first = &json[0];
        assert_eq!(first["verdict"], "outcome_changed");
        assert_eq!(first["is_critical"], true);
        assert!(!first["reasons"].as_array().unwrap().is_empty());
        // The *which step* detail is what turns a failing gate into an
        // actionable one.
        assert_eq!(first["changed_actions"][0]["target"], "transfer_funds");
    }

    #[test]
    fn summarizing_outcomes_matches_the_diff_summary() {
        let t = Trajectory {
            terminal_state: Some("completed".into()),
            ..Default::default()
        };
        let outcomes = vec![
            CaseOutcome {
                case_id: "a".into(),
                is_critical: false,
                diff: diff::compare(&t, &t),
                changed_actions: vec![],
                run_policy_audit_hits: 0,
                run_policy_history: None,
                unreadable_steps: Vec::new(),
            },
            CaseOutcome {
                case_id: "b".into(),
                is_critical: true,
                diff: diff::compare(
                    &t,
                    &Trajectory {
                        terminal_state: Some("errored".into()),
                        ..Default::default()
                    },
                ),
                changed_actions: vec![],
                run_policy_audit_hits: 0,
                run_policy_history: None,
                unreadable_steps: Vec::new(),
            },
        ];
        let s = summarize_outcomes(&outcomes);
        assert_eq!(s.matched, 1);
        assert_eq!(s.outcome_changed, 1);
        assert_eq!(s.critical_outcome_changed, 1);
        assert_eq!(s.pass_rate, Some(0.5));
    }
}
