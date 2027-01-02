// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # The action gate
//!
//! One function composes the per-call governance steps of a tool, skill or
//! agent call in one order, on every surface: identity (a precondition), the
//! run step, autonomy and grants, argument policy, data scope, run policy,
//! approval, then dispatch. A surface asks the gate; it never orders the
//! steps itself (`tests/action_gate_order_guard.rs`).
//!
//! ## The order ([`ORDER`])
//!
//! 1. **Identity.** A precondition, not a lookup: the gate takes the caller
//!    as [`Judged`], which can only be made from a context whose identity
//!    verdict the identity judge stored and did not refuse.
//! 2. **Policy attachments** (`policy_attachments`): the policies attached
//!    to the step's AI System, judged by the extension that holds them; a
//!    Community gateway has none and skips the step. Every later step
//!    judges what they let through: transformed arguments replace the
//!    call's for the argument policy, the data scope and the approval's
//!    binding, and the surface forwards them ([`Proceed::transformed_arguments`]).
//! 3. **Run** (`run_controls::check`, read-only): continuity, the handle's
//!    AI System, the run admission, the run's caps, an operator's abort, the
//!    principal hold, the price requirement. First, so a stopped run cannot
//!    even queue an approval. Nothing is admitted here.
//! 4. **Autonomy and grants**: for an agent its grants
//!    (`agent_authz::decide_for_agent`, whose last step is its AI System's
//!    autonomy); for any other caller its group's autonomy
//!    (`autonomy::enforce_for_group`). Then the surface's own access plane
//!    for the call ([`Access`]): the MCP capability filter, the A2A policy,
//!    a skill's execution mode. Either can refuse; either can ask for a
//!    person.
//! 5. **Argument policy** on the call's arguments: `deny` refuses, a band
//!    asks for a person, `warn` is reported.
//! 6. **Data scope**: the call's records against its run's declared scope.
//!    Only calls the grants allow reach it, so an access is recorded only
//!    for a call that could run.
//! 7. **Run policy** (`run_controls::judge_step`): the step's AI System's
//!    run policies over the run's history. `deny` refuses
//!    (`RUN_POLICY_DENIED`), `approval_required` joins the one hold, `warn`
//!    is reported; a history that cannot be read for an enforced policy
//!    refuses `503 RUN_HISTORY_UNAVAILABLE`.
//! 8. **Approval**: everything that asked for a person on this call (the
//!    grant, the access plane, an argument band, an attachment, a run
//!    policy) is ONE hold (`agent_approval::require_or_enqueue`): a valid
//!    one-time token is redeemed and the call proceeds, otherwise the hold's
//!    envelope is the answer.
//! 9. **Dispatch** (`run_controls::admit_step`): the step's ONE admission on
//!    its run's counters (new and open runs, the action, its price), then its
//!    event in the run's history, appended only if the history the run
//!    policies read did not move (else the step goes back to step 7, at most
//!    [`run_controls::JUDGE_ATTEMPTS`] times). The surface sends the call,
//!    commits the admission ([`Proceed::admitted`]) when it does, and
//!    completes the event ([`Proceed::event`]) with the call's outcome. A
//!    model call ([`StepKind::ModelCall`]) is not admitted here: its run's
//!    dimensions join the call's own admission ([`AdmitPlan`]), after which
//!    [`model_call_admitted`] records it.
//!
//! A step of a history-keeping AI System that the gate refuses or holds
//! after the run step is recorded in the run's history before the answer is
//! returned; its row takes the id its event names and the decisions of the
//! policies that judged it ([`StepRecord::apply_to_row`]).
//!
//! Each refusal stops the call and is returned with the step's own value
//! ([`GateRefusal`]); the surface answers it in its own wire shape and audit
//! row, as it did before the gate existed.
//!
//! ## Enforce and Evaluate ([`GateEffect`])
//!
//! Every surface of the gateway enforces: it passes [`GateEffect::Enforce`]
//! and the gate acts on what it decides (it admits, records, holds, redeems).
//! [`GateEffect::Evaluate`] decides the same call on the same state with no
//! side effect at all: no counter is charged or read-and-moved, no access or
//! decision is recorded, no hold is raised and no approval token is read. It
//! answers [`GateOutcome::Evaluated`]: what `Enforce` would have answered
//! ([`WouldBe`]), stopping at the same step, or that the step cannot be
//! decided without acting ([`WouldBe::Undetermined`]). Its caller is an
//! extension that reports would-be verdicts; no Community surface evaluates.
//!
//! Every effect of a step is in a function that takes an [`Enforcing`],
//! which only [`GateInput::enforcing`] makes, and only for `Enforce`; the
//! evaluation path calls only reads (`tests/action_gate_effect_guard.rs`).
//!
//! ## Extending the gate
//!
//! A new step is one [`GateStep`] variant, its place in [`ORDER`] and its
//! arm in [`decide`]'s loop (the match is exhaustive, so a step cannot be
//! listed without being run). A new member of the question a surface asks
//! is one member of [`GateInput`]. The guard reads both from this file.

use serde_json::Value;

use crate::models::auth::AuthContext;
use crate::models::db::ResourceGroup;
use crate::services::SharedState;
use crate::services::a2a_governance;
use crate::services::agent_approval::{
    self, ApprovalContext, ApprovalOutcome, Downstream, DownstreamHold, DownstreamRefusal,
    RequestApprovals,
};
use crate::services::agent_authz::{self, Decision, GrantRequirement, ToolRisk};
use crate::services::argument_policy::{
    self, JudgingPolicy, evaluator::Violation, policy::Severity,
};
use crate::services::autonomy::{self, CallKind};
use crate::services::data_scope;
use crate::services::run_budget::{BookingSurface, RunCapBlock};
pub use crate::services::run_controls::StepRecord;
use crate::services::run_controls::{
    self, AdmittedStep, PolicyAsk, PolicyJudged, PolicyRefusal, Recorded, RunChecked, RunRefusal,
    RunScope, StepAdmission, StepAdmitted, StepKind,
};
use crate::services::run_history::{Decision as EventDecision, DelegateEvent, StepEvent};
use crate::services::usage::{CapabilityAccess, CapabilityAccessResolution};

/// One step of the gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateStep {
    Identity,
    PolicyAttachments,
    Run,
    AutonomyAndGrants,
    ArgumentPolicy,
    DataScope,
    RunPolicy,
    Approval,
    Dispatch,
}

impl GateStep {
    pub const fn as_str(self) -> &'static str {
        match self {
            GateStep::Identity => "identity",
            GateStep::PolicyAttachments => "policy_attachments",
            GateStep::Run => "run",
            GateStep::AutonomyAndGrants => "autonomy_and_grants",
            GateStep::ArgumentPolicy => "argument_policy",
            GateStep::DataScope => "data_scope",
            GateStep::RunPolicy => "run_policy",
            GateStep::Approval => "approval",
            GateStep::Dispatch => "dispatch",
        }
    }
}

/// The order every surface's calls are governed in. [`decide`] walks it.
pub const ORDER: [GateStep; 9] = [
    GateStep::Identity,
    GateStep::PolicyAttachments,
    GateStep::Run,
    GateStep::AutonomyAndGrants,
    GateStep::ArgumentPolicy,
    GateStep::DataScope,
    GateStep::RunPolicy,
    GateStep::Approval,
    GateStep::Dispatch,
];

/// The surface that asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateSurface {
    /// A tool, resource or prompt of a registered MCP server.
    Mcp,
    /// A tool of one of the gateway's own system servers.
    System,
    /// A skill execution.
    Skill,
    /// An agent-to-agent message or task, either protocol version.
    A2a,
    /// A model call (chat, responses, completions, messages, Gemini,
    /// embeddings, media, a batch job's submission): the LLM preflight's
    /// step, action `llm:<model>`.
    Llm,
    /// A surface an extension adds (its name, `^[a-z][a-z_]{1,31}$`).
    Extension(&'static str),
}

impl GateSurface {
    /// The name the surface goes by in logs, holds and metrics.
    pub const fn as_str(self) -> &'static str {
        match self {
            GateSurface::Mcp => "mcp",
            GateSurface::System => "system",
            GateSurface::Skill => "skill",
            GateSurface::A2a => "a2a",
            GateSurface::Llm => "llm",
            GateSurface::Extension(name) => name,
        }
    }

    /// The surface an action is booked under on its run (`actions.<surface>`,
    /// beside the run's total and the action's own count): an extension's
    /// under its name. `None` for an extension whose name is not a surface
    /// name (`^[a-z][a-z_]{1,31}$`, none of the gateway's own): its step is
    /// refused (fail closed). A model call is no action: `None` (its run
    /// terms are in its own admission).
    pub fn booking(self) -> Option<BookingSurface> {
        match self {
            GateSurface::Mcp => Some(BookingSurface::Mcp),
            GateSurface::System => Some(BookingSurface::System),
            GateSurface::Skill => Some(BookingSurface::Skill),
            GateSurface::A2a => Some(BookingSurface::A2a),
            // A model call is booked by the preflight's admission, never by
            // the gate: a gate step on it is refused (fail closed).
            GateSurface::Llm => None,
            GateSurface::Extension(name) => BookingSurface::extension(name),
        }
    }

    /// The surface an approval is asked on (the approval queue's `surface`):
    /// a system server's tool is an MCP tool to the person who answers.
    pub const fn approval_surface(self) -> &'static str {
        match self {
            GateSurface::Mcp | GateSurface::System => "mcp",
            other => other.as_str(),
        }
    }
}

/// A caller whose identity the identity judge has decided and not refused.
///
/// The gate's first step is this type: it can only be made by [`Judged::of`]
/// from a context that carries the judge's stored verdict
/// (`identity_policy::judge_call`), so no surface can govern a call whose
/// credential was never judged.
#[derive(Debug, Clone, Copy)]
pub struct Judged<'a>(&'a AuthContext);

/// Why a context is not [`Judged`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotJudged {
    /// No verdict is stored: the surface did not ask the identity judge.
    Unjudged,
    /// The stored verdict refused the credential.
    Refused,
}

impl NotJudged {
    /// The answer: a gateway that governs an unjudged call has a defect, so
    /// the call is refused (fail closed).
    pub fn message(self) -> &'static str {
        match self {
            NotJudged::Unjudged => {
                "Refused: the caller's credential was not judged by the identity policy"
            }
            NotJudged::Refused => {
                "Refused: the caller's credential is refused by the identity policy"
            }
        }
    }
}

impl<'a> Judged<'a> {
    pub fn of(auth: &'a AuthContext) -> Result<Self, NotJudged> {
        use crate::services::identity_policy::Outcome;
        match auth.identity_verdict {
            Some(verdict) if verdict.outcome != Outcome::Refused => Ok(Self(auth)),
            Some(_) => Err(NotJudged::Refused),
            None => Err(NotJudged::Unjudged),
        }
    }

    pub fn auth(&self) -> &'a AuthContext {
        self.0
    }
}

/// What the caller's own plane is asked: an agent's grants, or the autonomy
/// of a caller that is not an agent.
pub struct GrantAsk<'a> {
    /// The grant's action type, and the autonomy gate's action
    /// (`mcp_tool`, `skill_exec`, `a2a_call`).
    pub action_type: &'a str,
    /// The grant's target: the capability, the skill id, the card id.
    pub target: &'a str,
    /// The MCP server whose capability `target` is: an `mcp_tool` grant
    /// names the server and the capability (`<server id>/<capability>`,
    /// `agent_authz::mcp_target`), so a grant on one server's tool never
    /// decides a tool of the same name on another. `None` for every other
    /// action type; an `mcp_tool` ask without it is refused (fail closed).
    pub server_id: Option<&'a str>,
    /// The target's risk classes (an MCP tool's), for `deny_tool_risk` and
    /// for telling a read from a write.
    pub tool_risk: &'a ToolRisk,
    /// The group whose AI System's autonomy judges a caller that is not an
    /// agent.
    pub autonomy_group: Option<&'a str>,
}

/// The surface's own access plane for the call, judged with the grants.
pub enum Access<'a> {
    /// The surface has none for this call.
    None,
    /// The capability filter of the caller's groups on an MCP server.
    McpCapability {
        server_id: &'a str,
        capability_type: &'a str,
        capability_name: &'a str,
        groups: &'a [ResourceGroup],
    },
    /// The A2A policy of the caller's group chain and of the card.
    A2aPolicy {
        policy: &'a a2a_governance::Policy,
        subject: a2a_governance::Subject<'a>,
    },
    /// A hold the surface's own policy states for the call (a skill's
    /// execution mode `approval_required`), with its window and what the
    /// person who answers is told.
    Hold {
        window: Option<i32>,
        metadata: Option<Value>,
    },
    /// A model call: the model access the preflight resolved before the
    /// gate is its access plane, so nothing more is read here. What the
    /// grants step reads differently for it: whether the agent's
    /// `llm_call` grant is required (the platform's own embedding call of
    /// the configured model needs none), and every group whose AI System's
    /// autonomy judges a caller that is not an agent (strictest wins). A
    /// grant that asks for a person holds the call as any other hold of a
    /// model call: one approval, bound to the run and to the exact request.
    Model {
        grant: GrantRequirement,
        autonomy_groups: &'a [String],
    },
}

/// The argument policy's question.
pub struct ArgumentAsk<'a> {
    pub surface: argument_policy::policy::Surface,
    /// The group whose policies apply.
    pub group_id: &'a str,
    /// The tool or skill the policies name.
    pub target: &'a str,
    /// The MCP server whose tool `target` is, on `mcp_input`: a policy there
    /// names the server and the tool (`<server id>/<tool>`), so it judges
    /// that server's calls only. `None` on every other surface.
    pub server_id: Option<&'a str>,
    pub arguments: argument_policy::Arguments<'a>,
}

/// The data scope's question. The rule name is [`GateInput::data_scope_name`].
pub struct ScopeAsk<'a> {
    /// The AI System (group) whose data scope applies: the caller's.
    pub group_id: &'a str,
    /// The call's arguments; several for a multi-part A2A message.
    pub arguments: &'a [&'a Value],
    /// Keys this request tried to re-declare (`data_scope::capture`).
    pub conflicts: &'a [String],
}

/// What a hold of this call carries.
pub struct HoldSpec<'a> {
    pub scope_ref: &'a str,
    pub capability_type: &'a str,
    pub capability_name: &'a str,
    pub groups: &'a [ResourceGroup],
    /// The arguments the approval is bound to.
    pub call_arguments: Option<&'a Value>,
    /// What the approval is bound to when that is not `call_arguments`.
    pub binding: Option<&'a agent_approval::ContentBinding>,
    /// What the call acts on beyond its arguments, when the action's name
    /// does not say it all: a skill execution's version, content hash and
    /// script. A person is shown it beside the arguments
    /// (`{"subject": ..., "arguments": ...}`, [`held_call`]) and the
    /// approval is bound to both, so a token for one script or one content
    /// cannot run another. A surface with a `binding` binds the subject into
    /// it too.
    pub subject: Option<&'a Value>,
    /// The run the hold names and the step that raises it.
    pub run: RunScope,
    /// The gates the request reaches after this one (a skill behind an A2A
    /// task or behind a script run), whose holds are raised with this one.
    pub downstream: Option<&'a dyn Downstream>,
}

/// Which reading of a call the gate makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pass {
    /// The call itself: every data-scope access is recorded, a grant's rate
    /// is admitted, a hold is raised.
    Execute,
    /// The preview a surface in front of a skill takes of the skill's gates:
    /// it admits nothing (only a refused data-scope access is recorded, as
    /// the request ends there), consumes no rate and raises no hold; the
    /// hold it would raise is returned ([`GateOutcome::WouldHold`]).
    Preview,
}

/// Whether the gate acts on what it decides.
///
/// No `Default`: every caller names the effect, and every Community surface
/// names [`GateEffect::Enforce`] (`tests/action_gate_effect_guard.rs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateEffect {
    /// Decide and act: admit, record, hold, redeem.
    Enforce,
    /// Decide only, writing nothing: [`GateOutcome::Evaluated`].
    Evaluate,
}

/// Proof that the call is enforced: the parameter of every function of the
/// gate that acts. Made only by [`GateInput::enforcing`].
#[derive(Debug, Clone, Copy)]
pub struct Enforcing(());

/// Why an evaluation could not decide a step without acting.
pub const GRANT_RATE_UNREADABLE: &str = "grant_rate_unreadable";
/// Why an evaluation could not decide a step without acting: the run's
/// history is not in the hot copy, which an evaluation never rebuilds.
pub const HISTORY_UNAVAILABLE: &str = "history_unavailable";

/// One call, as the gate is asked about it.
pub struct GateInput<'a> {
    pub state: &'a SharedState,
    pub auth: Judged<'a>,
    /// The call's run, when it has one (every step has one; an A2A v1
    /// reading verb that names no task does not).
    pub run: Option<&'a RunScope>,
    /// What the call is to its run, `None` for a call that is no step of it
    /// (an A2A v1 reading verb): the run step is not asked.
    pub step: Option<StepKind>,
    /// The skill activation handle the call presents
    /// (`skill_activation::presented`): judged in the run step, where a bad
    /// one refuses. Whatever it says, every activation that binds the
    /// caller in the run scopes the step.
    pub activation: &'a crate::services::skill_activation::Presented,
    pub tenant_id: &'a str,
    /// The governing group: its chain names the AI System, its run
    /// continuity and its ceilings.
    pub group_id: Option<&'a str>,
    pub surface: GateSurface,
    /// What the step costs (`tool_pricing`): its resolved declared price,
    /// or `NotPriceable`. The dispatch step admits a priced step's price
    /// against the run's cost ceiling with the action, and the run step
    /// refuses an unpriced one when the run requires a price for its kind.
    /// Every caller states one.
    pub price: crate::services::tool_pricing::StepPrice<'a>,
    /// The canonical action, keyed by the stable id of what the call acts
    /// on (`run_budget::canonical_action`).
    pub action: &'a str,
    /// The action as a person reads it: the same action, by name
    /// (`run_budget::display_action`). Run policies name actions so
    /// (`mcp:<server name>/<tool>`, `skill:<skill name>`, `a2a:<card
    /// name>`, `llm:<model>`): the run-policy step judges, records and
    /// protects the step under this name.
    pub action_name: &'a str,
    /// The name the AI System's data scope knows the action by.
    pub data_scope_name: Option<&'a str>,
    /// The arguments the run policies read (correlations, recorded inputs):
    /// an MCP call's `params.arguments`, a skill's input, an A2A message's
    /// data.
    pub policy_args: Option<&'a Value>,
    /// The step delegates to the agent card its action names: `true` on the
    /// outbound A2A route only (`tests/consumes_origin_guard.rs`). A
    /// history-keeping system's step through a card it declared as a shared
    /// service then carries its delegate event ([`Proceed::delegate`]).
    pub delegates: bool,
    /// Whether the call can change the world.
    pub call_kind: CallKind,
    /// The caller's own plane; `None` on a surface that has none.
    pub grant: Option<GrantAsk<'a>>,
    pub access: Access<'a>,
    /// What the policy attachments are asked about the call; `None` on a
    /// surface that asks them nothing (an extension's own, which judged them
    /// before the gate).
    pub attachment: Option<crate::services::policy_attachments::AttachmentAsk<'a>>,
    /// A hold an extension's own policies asked for, judged before the gate
    /// (an ACS escalation at `pre_tool_call`): `(policy ref, reason)`. Raised
    /// as the gate's one hold, as a policy attachment's is, so one approval
    /// lifts it with every other reason the call is held for. Only an
    /// extension's surface ([`GateSurface::Extension`]) names one: a step of
    /// any other surface naming one is refused (fail closed).
    pub extension_hold: Option<(&'a str, &'a str)>,
    /// A refusal an extension's own policies gave, judged before the gate
    /// (an ACS deny at `pre_tool_call`). The gate refuses the step with it,
    /// as a policy attachment's refusal, once the run step has checked the
    /// step: a history-keeping system's refused step is recorded in its
    /// run's history before its answer, as any refusal after the run step
    /// is. Only an extension's surface ([`GateSurface::Extension`]) names
    /// one: a step of any other surface naming one is refused as policies
    /// that cannot be judged (fail closed).
    pub extension_refusal: Option<&'a crate::services::policy_attachments::AttachmentRefusal>,
    pub argument: Option<ArgumentAsk<'a>>,
    pub scope: Option<ScopeAsk<'a>>,
    /// The request's approvals: one object for every gate of the request.
    pub approvals: &'a RequestApprovals,
    pub hold: HoldSpec<'a>,
    pub pass: Pass,
    pub correlation_id: &'a str,
    /// Who saw the step happen, as its run event records it. Every gateway
    /// surface passes `GatewayObserved`; only an extension's surface
    /// ([`GateSurface::Extension`]) may report another (a host's
    /// `HostReported`), and a step of any other surface naming another is
    /// refused at the run step (fail closed).
    pub provenance: crate::services::run_history::Provenance,
    /// Whether the gate acts on what it decides. [`GateEffect::Evaluate`]
    /// takes precedence over [`Self::pass`]: an evaluation reads the call
    /// in full and acts on nothing.
    pub effect: GateEffect,
}

impl GateInput<'_> {
    /// The proof the call is enforced, `None` for an evaluation.
    pub fn enforcing(&self) -> Option<Enforcing> {
        match self.effect {
            GateEffect::Enforce => Some(Enforcing(())),
            GateEffect::Evaluate => None,
        }
    }
}

/// What the gate reports on a call it did not refuse for it.
#[derive(Debug, Clone)]
pub enum Warning {
    /// The agent is observed only (dry run) and its grants would have
    /// refused or held the call: the would-block the surface records.
    GrantShadow(agent_authz::Outcome),
    /// An argument policy's `warn`.
    ArgumentWarn(Box<Violation>),
    /// A policy attachment's warning.
    AttachmentWarn(crate::services::policy_attachments::AttachmentWarning),
    /// Enforced run policies whose verdict is `warn`.
    RunPolicyWarn(Vec<String>),
}

/// Why the caller's own plane or the access plane refused.
#[derive(Debug, Clone)]
pub enum GrantRefusal {
    /// The agent's grants refuse the call.
    Denied(Box<agent_authz::Outcome>),
    /// The agent's grants cannot be read (fail closed).
    Unavailable,
    /// The caller is not an agent and its AI System's autonomy stops it.
    Autonomy {
        reason: String,
        resolution: autonomy::Resolution,
    },
    /// The capability filter disables the capability for the caller's groups.
    CapabilityDisabled { message: String },
    /// The A2A policy refuses the call.
    A2aPolicy(String),
}

/// Why the approval step refused.
#[derive(Debug, Clone)]
pub enum ApprovalRefusal {
    /// A token was presented and is not an approval of this call.
    TokenRefused(String),
    /// The request for an approval could not be made.
    HoldFailed {
        reason: String,
        /// The grant decision that asked, for the row.
        grant: Option<agent_authz::Outcome>,
    },
    /// A gate the request reaches after this one would refuse it: nothing
    /// held, no token redeemed.
    RefusedLater(DownstreamRefusal),
}

/// A refusal, carrying the refusing step's own value.
#[derive(Debug, Clone)]
pub enum GateRefusal {
    Identity(NotJudged),
    /// A policy attachment refused the call, or the attachments cannot be
    /// judged (`POLICY_ATTACHMENTS_UNAVAILABLE`).
    PolicyAttachment(crate::services::policy_attachments::AttachmentRefusal),
    Run(RunRefusal),
    Grants(GrantRefusal),
    ArgumentPolicy(Box<Violation>),
    DataScope(data_scope::Refusal),
    /// A run policy refused the step, or its history cannot be read or
    /// written (`RUN_POLICY_DENIED`, `RUN_HISTORY_UNAVAILABLE`).
    RunPolicy(Box<PolicyRefusal>),
    Approval(ApprovalRefusal),
}

impl GateRefusal {
    /// The step that refused.
    pub fn step(&self) -> GateStep {
        match self {
            GateRefusal::Identity(_) => GateStep::Identity,
            GateRefusal::PolicyAttachment(_) => GateStep::PolicyAttachments,
            GateRefusal::Run(_) => GateStep::Run,
            GateRefusal::Grants(_) => GateStep::AutonomyAndGrants,
            GateRefusal::ArgumentPolicy(_) => GateStep::ArgumentPolicy,
            GateRefusal::DataScope(_) => GateStep::DataScope,
            GateRefusal::RunPolicy(_) => GateStep::RunPolicy,
            GateRefusal::Approval(_) => GateStep::Approval,
        }
    }
}

/// A call held for a person.
#[derive(Debug)]
pub struct GateHold {
    pub status: axum::http::StatusCode,
    /// The approval envelope, returned verbatim.
    pub envelope: Value,
    /// The grant decision that asked, when the grant asked.
    pub grant: Option<agent_authz::Outcome>,
    /// The argument band that asked, when one did.
    pub band: Option<Box<Violation>>,
    /// The run policy that asked, when one did.
    pub run_policy: Option<String>,
    /// The agent grant the call passed the grant step on (whether or not it
    /// is what asked for the person).
    pub matched: Option<MatchedGrant>,
    /// Every argument policy that judged the call, at its revision.
    pub argument_policies: Vec<JudgingPolicy>,
}

/// The agent grant that matched a call the grant step did not refuse: the
/// grant the call proceeded on (or was held, or observed, on), named on every
/// later answer of the gate so a receipt can say which grant let it through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedGrant {
    /// `agent_grants.id`.
    pub id: String,
    /// `agent_grants.revision`: the version of the grant that decided.
    pub revision: Option<i32>,
    /// What the grant decided (`allow`, `approval_required`, or a would-be
    /// `deny` of an observed agent).
    pub decision: Decision,
}

impl MatchedGrant {
    /// The grant an agent's decision matched, if it matched one.
    fn of(outcome: &agent_authz::Outcome) -> Option<Self> {
        outcome.matched_grant_id.as_ref().map(|id| Self {
            id: id.clone(),
            revision: outcome.matched_grant_revision,
            decision: outcome.decision,
        })
    }
}

/// A call the gate let through.
pub struct Proceed {
    /// The run step's admission: committed when the call is dispatched,
    /// given back if the surface refuses it after the gate.
    pub admitted: StepAdmitted,
    /// A person approved the call: the request's token was redeemed.
    pub approved: bool,
    pub warnings: Vec<Warning>,
    /// The arguments a policy attachment transformed the call's into: what
    /// the surface forwards in place of the original. `None`: forward the
    /// call as it came.
    pub transformed_arguments: Option<Value>,
    /// The policy attachments whose transform `transformed_arguments`
    /// carries (never empty when it is `Some`, each with its `policy_ref`):
    /// the surface names them where it forwards the transformed call
    /// (`policy_attachments::name_transform`).
    pub transformed_by: Vec<crate::services::policy_attachments::AttachmentRef>,
    /// The step's event in its run's history, for a history-keeping AI
    /// System: completed with the call's outcome before the reply.
    pub event: Option<StepEvent>,
    /// An outbound delegation's delegate event, completed with the
    /// delegate's reported outcome in the same script as `event`.
    pub delegate: Option<DelegateEvent>,
    /// The step's id and decisions, for its row.
    pub record: StepRecord,
    /// A model call ([`StepKind::ModelCall`]) only: what the call's own
    /// admission must hold. The gate admits nothing for a model call; the
    /// preflight admits the plan's dimensions with the call's, then hands
    /// the plan back ([`model_call_admitted`]) to record the step.
    pub plan: Option<AdmitPlan>,
    /// A recorded model call of a history-keeping AI System: what its
    /// response's tool calls are judged in (`apply_response_governance`).
    pub model_calls: Option<run_controls::ModelCallsCtx>,
    /// The agent grant the call proceeded on; `None` for a caller that is
    /// not an agent, or a surface that asks no grant.
    pub grant: Option<MatchedGrant>,
    /// Every argument policy that judged the call, at its revision.
    pub argument_policies: Vec<JudgingPolicy>,
}

/// The rest of a model call's gate, carried into its own admission: the
/// run's dimensions the admission must include (the principal's new and
/// open runs) and the caps the run step judged the call against. Handed
/// back to [`model_call_admitted`] once that admission holds, which records
/// the call in its run's history, checked against the history its run
/// policies read (judged again if it moved), or to [`model_call_refused`]
/// when the admission refuses the call.
///
/// Not `Clone`: one admission, one record.
#[must_use = "a model call's plan is admitted with the call, then handed back to model_call_admitted"]
pub struct AdmitPlan {
    /// The run's dimensions of the call, first in its admission.
    pub dims: Vec<crate::services::limits::LimitDim>,
    caps: crate::services::run_budget::RunCaps,
    /// The call's event as the history dimension among [`AdmitPlan::dims`]
    /// appends it: what the admission's answer is read against.
    history: Option<crate::services::run_history::AppendPlan>,
    /// Made only by an enforced walk: the record it hands back acts.
    proof: Enforcing,
    walk: Progress,
}

impl AdmitPlan {
    /// The caps the run step judged the call against (its system's, with
    /// the run's strictest cost ceiling and the principal's ceilings): the
    /// admission holds the call's run terms against these.
    pub fn run_caps(&self) -> &crate::services::run_budget::RunCaps {
        &self.caps
    }

    /// The AI System the call is attributed to keeps a history: the call
    /// is recorded once admitted.
    pub fn records(&self) -> bool {
        self.walk.judged.is_some()
    }
}

/// What a dispatched step carries to its answer: its event, completed with
/// the call's outcome before the reply, and its record, applied to the
/// step's rows (the id its event names, its decisions).
#[derive(Debug, Default)]
pub struct Dispatched {
    pub event: Option<StepEvent>,
    /// An outbound delegation's delegate event, completed with the
    /// delegate's reported outcome in the same script as `event`.
    pub delegate: Option<DelegateEvent>,
    pub record: StepRecord,
}

/// What asked for a person on a call an evaluation would hold.
#[derive(Debug, Clone)]
pub enum HoldReason {
    /// The agent's grant (or the autonomy its decision ends with).
    Grant(agent_authz::Outcome),
    /// The surface's access plane: the capability filter, the A2A policy, a
    /// skill's execution mode.
    Access {
        window: Option<i32>,
        metadata: Option<Value>,
    },
    /// An argument policy's approval band.
    ArgumentBand(Box<Violation>),
    /// A policy attachment.
    Attachment { policy_ref: String, reason: String },
    /// A run policy (`approval_required`).
    RunPolicy(String),
}

impl HoldReason {
    /// The step that asked.
    pub fn step(&self) -> GateStep {
        match self {
            HoldReason::Attachment { .. } => GateStep::PolicyAttachments,
            HoldReason::Grant(_) | HoldReason::Access { .. } => GateStep::AutonomyAndGrants,
            HoldReason::ArgumentBand(_) => GateStep::ArgumentPolicy,
            HoldReason::RunPolicy(_) => GateStep::RunPolicy,
        }
    }
}

/// What [`GateEffect::Enforce`] would have answered.
#[derive(Debug, Clone)]
pub enum WouldBe {
    Proceed,
    /// The step and refusal `Enforce` would return.
    Refused(GateRefusal),
    /// The call would be held for a person, for these reasons (one hold).
    Hold {
        reasons: Vec<HoldReason>,
    },
    /// The step cannot be decided without acting ([`GRANT_RATE_UNREADABLE`],
    /// [`HISTORY_UNAVAILABLE`]). The evaluation stops there.
    Undetermined {
        step: GateStep,
        reason: &'static str,
    },
}

/// An evaluation's answer ([`GateEffect::Evaluate`]).
#[derive(Debug, Clone)]
pub struct Evaluation {
    pub would: WouldBe,
    /// Everything that asked for a person before the evaluation stopped,
    /// whatever it stopped at (a later refusal is still the answer).
    pub holds: Vec<HoldReason>,
    /// What the gate reports on a call it did not refuse for it, as
    /// [`Proceed::warnings`] carries them.
    pub warnings: Vec<Warning>,
    /// Every run policy's verdict, when the run-policy step judged any.
    pub run_policy: Option<crate::services::run_policy::RunVerdict>,
    /// The arguments a policy attachment would transform the call's into.
    pub transformed_arguments: Option<Value>,
    /// The policy attachments that would transform it.
    pub transformed_by: Vec<crate::services::policy_attachments::AttachmentRef>,
    /// The policy attachments whose transform is evaluate-only: it was
    /// evaluated, and an enforced call would not apply it.
    pub evaluated_transforms: Vec<crate::services::policy_attachments::AttachmentRef>,
    /// The agent grant the evaluation passed the grant step on, when it got
    /// that far.
    pub grant: Option<MatchedGrant>,
    /// Every argument policy that judged the call, when it got that far.
    pub argument_policies: Vec<JudgingPolicy>,
}

/// The gate's answer.
///
/// [`GateEffect::Enforce`] answers `Proceed`, `Refused`, `Held` or (a
/// preview) `WouldHold`; [`GateEffect::Evaluate`] answers `Evaluated`, and
/// only it does.
pub enum GateOutcome {
    Proceed(Box<Proceed>),
    Refused {
        refusal: GateRefusal,
        warnings: Vec<Warning>,
        /// The refused step's id and decisions, for its row.
        record: StepRecord,
        /// The agent grant the call passed the grant step on, for a refusal
        /// of a later step (a refusal of the grant step names its own
        /// decision in [`GrantRefusal::Denied`]).
        grant: Option<MatchedGrant>,
        /// Every argument policy that judged the call, when the walk got
        /// that far (the refusing one among them).
        argument_policies: Vec<JudgingPolicy>,
    },
    Held {
        hold: GateHold,
        warnings: Vec<Warning>,
        /// The held step's id and decisions, for its row.
        record: StepRecord,
    },
    /// [`Pass::Preview`] only: the hold the call would be given.
    WouldHold(Box<DownstreamHold>),
    /// [`GateEffect::Evaluate`] only.
    Evaluated(Evaluation),
}

impl GateOutcome {
    /// The outcome of a call whose caller is not [`Judged`].
    pub fn not_judged(reason: NotJudged) -> Self {
        GateOutcome::Refused {
            refusal: GateRefusal::Identity(reason),
            warnings: Vec::new(),
            record: StepRecord::default(),
            grant: None,
            argument_policies: Vec::new(),
        }
    }

    /// The step's record (the id its event names, its decisions), for the
    /// row of a refused or held step; a proceeding step's is on [`Proceed`].
    pub fn record(&self) -> Option<&StepRecord> {
        match self {
            GateOutcome::Refused { record, .. } | GateOutcome::Held { record, .. } => Some(record),
            GateOutcome::Proceed(_) | GateOutcome::WouldHold(_) | GateOutcome::Evaluated(_) => None,
        }
    }

    /// The would-block of an observed agent, whatever the outcome.
    pub fn shadow(&self) -> Option<&agent_authz::Outcome> {
        let warnings = match self {
            GateOutcome::Proceed(p) => &p.warnings,
            GateOutcome::Refused { warnings, .. } | GateOutcome::Held { warnings, .. } => warnings,
            GateOutcome::Evaluated(e) => &e.warnings,
            GateOutcome::WouldHold(_) => return None,
        };
        warnings.iter().find_map(|w| match w {
            Warning::GrantShadow(o) => Some(o),
            Warning::ArgumentWarn(_) | Warning::AttachmentWarn(_) | Warning::RunPolicyWarn(_) => {
                None
            }
        })
    }
}

/// What the steps found so far.
#[derive(Default)]
struct Progress {
    /// The run step's read-only verdict, admitted at dispatch.
    checked: Option<RunChecked>,
    /// The agent grant the call passed the grant step on.
    grant: Option<MatchedGrant>,
    /// Every argument policy that judged the call.
    argument_policies: Vec<JudgingPolicy>,
    admitted: Option<StepAdmitted>,
    /// The run-policy step's judgement of a history-keeping system's step.
    judged: Option<PolicyJudged>,
    /// A run policy asked for a person.
    policy_hold: Option<String>,
    /// The step's event and record, once dispatched.
    event: Option<StepEvent>,
    delegate: Option<DelegateEvent>,
    record: StepRecord,
    /// The judgement has been made again after the history moved.
    attempts: u32,
    /// A model call's plan, made at dispatch instead of an admission.
    plan: Option<ModelPlan>,
    /// A model call's own admission answered: dispatch records the call
    /// from the answer of its history dimension.
    model_answer: Option<(
        Option<crate::services::run_history::AppendPlan>,
        ModelAdmission,
    )>,
    warnings: Vec<Warning>,
    /// The agent's grant asked for a person.
    grant_hold: Option<agent_authz::Outcome>,
    /// The access plane's verdict.
    access: AccessVerdict,
    /// An argument band asked for a person.
    band: Option<Violation>,
    approved: bool,
    /// The run-policy step's verdicts, for an evaluation.
    run_policy: Option<crate::services::run_policy::RunVerdict>,
    /// The arguments a policy attachment transformed the call's into.
    transformed: Option<Value>,
    /// The policy attachments that transformed them.
    transformed_by: Vec<crate::services::policy_attachments::AttachmentRef>,
    /// Evaluate-only transforms (an evaluation only).
    evaluated_transforms: Vec<crate::services::policy_attachments::AttachmentRef>,
    /// A policy attachment asked for a person: its policy and reason.
    attachment_hold: Option<(String, String)>,
    /// An extension's own policies refused the step
    /// ([`GateInput::extension_refusal`]): given once the run step has
    /// checked it.
    extension_refusal: Option<crate::services::policy_attachments::AttachmentRefusal>,
    /// The policy attachments refused the step (a policy's refusal, or
    /// attachments that cannot be judged): given once the run step has
    /// checked it, so a history-keeping system records the refused step;
    /// the answer is this refusal even where the run step refuses too.
    attachment_refusal: Option<crate::services::policy_attachments::AttachmentRefusal>,
    /// The run step's skill activations: what scopes the step and what it
    /// is attributed to.
    activations: Option<crate::services::skill_activation::StepActivations>,
}

/// What stops the walk.
enum Stop {
    Refused(Box<GateRefusal>),
    Held(Box<GateHold>),
    WouldHold(Box<DownstreamHold>),
    /// An evaluation's: the call would be held.
    WouldBeHeld(Vec<HoldReason>),
    /// An evaluation's: the step cannot be decided without acting.
    Undetermined {
        step: GateStep,
        reason: &'static str,
    },
    /// The history the run policies read moved before the step's event was
    /// appended: walk again from the run-policy step.
    Rejudge,
}

impl Stop {
    /// A refusal stops the walk (boxed: it keeps every step's `Result` small).
    fn refused(refusal: GateRefusal) -> Stop {
        Stop::Refused(Box::new(refusal))
    }

    /// A hold stops the walk (boxed: it keeps every step's `Result` small).
    fn held(hold: GateHold) -> Stop {
        Stop::Held(Box::new(hold))
    }
}

type StepResult = Result<(), Stop>;

/// What the access plane says about a call it does not refuse.
#[derive(Debug, Clone, Default, PartialEq)]
struct AccessVerdict {
    /// The plane asks for a person.
    hold: bool,
    /// The window the hold takes, if the plane states one.
    window: Option<i32>,
    /// What the plane tells the person who answers.
    metadata: Option<Value>,
}

/// Govern one call: walk [`ORDER`], each refusal stopping the call. A step
/// whose history moved under its judgement walks again from the run-policy
/// step (the steps before it are not asked twice).
pub async fn decide(input: GateInput<'_>) -> GateOutcome {
    Box::pin(walk(&input, Progress::default(), 0)).await
}

/// A model call whose own admission holds the plan's dimensions: its
/// dispatch step, which records it in its run's history. A history that
/// moved under its judgement sends it back to the run-policy step (at most
/// [`run_controls::JUDGE_ATTEMPTS`] times), as for any step; a refusal then
/// is the call's answer (the preflight gives its admission back).
///
/// `input` is the question the plan was answered for.
pub async fn model_call_admitted(
    input: GateInput<'_>,
    plan: AdmitPlan,
    admission: ModelAdmission,
) -> GateOutcome {
    let mut progress = plan.walk;
    progress.model_answer = Some((plan.history, admission));
    Box::pin(walk(&input, progress, position(GateStep::Dispatch))).await
}

/// What a model call's own admission answered for the plan's dimensions
/// ([`AdmitPlan::dims`]), handed back with the plan.
#[derive(Debug)]
pub enum ModelAdmission {
    /// Every dimension admitted: the history dimension's answer (empty
    /// for a call its AI System does not record).
    Admitted(Vec<String>),
    /// The history dimension refused the whole admission (the history the
    /// call was judged on moved, the set changed, a published limit): its
    /// answer. Nothing was admitted; the call is judged again, and a
    /// [`GateOutcome::Proceed`] with a new [`Proceed::plan`] is admitted
    /// again.
    HistoryRefused(Vec<String>),
}

/// A model call's plan before it is handed out (see [`AdmitPlan`]).
struct ModelPlan {
    dims: Vec<crate::services::limits::LimitDim>,
    caps: crate::services::run_budget::RunCaps,
    history: Option<crate::services::run_history::AppendPlan>,
}

/// A model call its own admission refused after the gate let it through:
/// recorded in its run's history as refused before its answer, like any
/// step a gate refuses. The record is the refusal row's.
pub async fn model_call_refused(state: &SharedState, plan: AdmitPlan) -> StepRecord {
    let AdmitPlan { walk, proof, .. } = plan;
    let mut record = match walk.judged.as_ref() {
        Some(judged) => record_refused(state, judged, EventDecision::Refused, proof).await,
        None => StepRecord::default(),
    };
    stamp_activation(&mut record, &walk);
    record
}

/// What a model call's walk hands its plan ([`AdmitPlan`]): the run's
/// judgement and record, the approval, the transform and every warning.
/// The walk that resumes from it ([`model_call_admitted`]) answers with
/// all of the call's warnings, the first walk's included: the steps before
/// the run-policy step are not asked again, and the run-policy step
/// replaces only its own when it judges again.
fn carried(progress: &mut Progress) -> Progress {
    Progress {
        checked: progress.checked.take(),
        judged: progress.judged.take(),
        policy_hold: progress.policy_hold.clone(),
        record: std::mem::take(&mut progress.record),
        attempts: progress.attempts,
        approved: progress.approved,
        transformed: progress.transformed.clone(),
        transformed_by: progress.transformed_by.clone(),
        warnings: progress.warnings.clone(),
        grant: progress.grant.clone(),
        argument_policies: progress.argument_policies.clone(),
        activations: progress.activations.clone(),
        ..Progress::default()
    }
}

/// The step's scopes, as its policies read them (none before the run
/// step).
fn scopes_of(progress: &Progress) -> &[crate::services::run_policy::scoped::ScopeActivation] {
    progress
        .activations
        .as_ref()
        .map_or(&[], |a| a.scopes.as_slice())
}

/// Name the step's skill activation on its row.
fn stamp_activation(record: &mut StepRecord, progress: &Progress) {
    if let Some(a) = progress.activations.as_ref() {
        record.skill_activation_id = a.bound.as_ref().map(|b| b.id.clone());
        record.skill_attribution = Some(a.attribution);
    }
}

/// Where `step` is in [`ORDER`].
fn position(step: GateStep) -> usize {
    ORDER.iter().position(|s| *s == step).unwrap_or(0)
}

/// The walk of [`ORDER`] from `from`, with what the steps before it found.
///
/// Its future is large (each step's own future): its two callers await it
/// boxed, so that its state is on the heap, not inline in every surface's
/// gate (a debug build's request overflowed a 2 MiB thread stack with it
/// inline).
async fn walk(input: &GateInput<'_>, mut progress: Progress, mut from: usize) -> GateOutcome {
    loop {
        let mut again = false;
        for step in ORDER {
            if position(step) < from {
                continue;
            }
            let result = match step {
                GateStep::Identity => identity_step(input),
                GateStep::PolicyAttachments => attachments_step(input, &mut progress).await,
                GateStep::Run => run_step(input, &mut progress).await,
                GateStep::AutonomyAndGrants => autonomy_and_grants_step(input, &mut progress).await,
                GateStep::ArgumentPolicy => argument_policy_step(input, &mut progress).await,
                GateStep::DataScope => data_scope_step(input, &mut progress).await,
                GateStep::RunPolicy => run_policy_step(input, &mut progress).await,
                GateStep::Approval => approval_step(input, &mut progress).await,
                GateStep::Dispatch => dispatch_step(input, &mut progress).await,
            };
            match result {
                Ok(()) => {}
                Err(Stop::Rejudge) => {
                    again = true;
                    from = position(GateStep::RunPolicy);
                    break;
                }
                Err(stop) => {
                    return match input.enforcing() {
                        Some(proof) => enforced(input, &mut progress, stop, proof).await,
                        None => {
                            let warnings = std::mem::take(&mut progress.warnings);
                            let holds = match &stop {
                                Stop::WouldBeHeld(reasons) => reasons.clone(),
                                _ => hold_reasons(&mut progress),
                            };
                            GateOutcome::Evaluated(Evaluation {
                                would: evaluated(input, stop),
                                holds,
                                warnings,
                                run_policy: progress.run_policy.take(),
                                transformed_arguments: progress.transformed.take(),
                                transformed_by: std::mem::take(&mut progress.transformed_by),
                                evaluated_transforms: std::mem::take(
                                    &mut progress.evaluated_transforms,
                                ),
                                grant: progress.grant.take(),
                                argument_policies: std::mem::take(&mut progress.argument_policies),
                            })
                        }
                    };
                }
            }
        }
        if !again {
            break;
        }
    }
    match input.enforcing() {
        Some(proof) => {
            let model_call = input.step == Some(StepKind::ModelCall);
            let plan = progress.plan.take().map(|plan| AdmitPlan {
                dims: plan.dims,
                caps: plan.caps,
                history: plan.history,
                proof,
                walk: carried(&mut progress),
            });
            let model_calls = match (model_call, plan.is_none()) {
                (true, true) => progress.judged.as_ref().map(PolicyJudged::model_calls),
                _ => None,
            };
            let mut record = std::mem::take(&mut progress.record);
            stamp_activation(&mut record, &progress);
            GateOutcome::Proceed(Box::new(Proceed {
                admitted: progress.admitted.take().unwrap_or_default(),
                approved: progress.approved,
                warnings: progress.warnings,
                transformed_arguments: progress.transformed,
                transformed_by: progress.transformed_by,
                event: progress.event.take(),
                delegate: progress.delegate.take(),
                record,
                plan,
                model_calls,
                grant: progress.grant,
                argument_policies: progress.argument_policies,
            }))
        }
        None => GateOutcome::Evaluated(Evaluation {
            would: WouldBe::Proceed,
            holds: Vec::new(),
            warnings: progress.warnings,
            run_policy: progress.run_policy.take(),
            transformed_arguments: progress.transformed,
            transformed_by: progress.transformed_by,
            evaluated_transforms: progress.evaluated_transforms,
            grant: progress.grant,
            argument_policies: progress.argument_policies,
        }),
    }
}

/// The answer of an enforced call a step stopped. A step of a
/// history-keeping system that the run step let through is recorded before
/// its answer (refused or held), with the decisions of the policies that
/// judged it.
async fn enforced(
    input: &GateInput<'_>,
    progress: &mut Progress,
    stop: Stop,
    proof: Enforcing,
) -> GateOutcome {
    let warnings = std::mem::take(&mut progress.warnings);
    let grant = progress.grant.take();
    let argument_policies = std::mem::take(&mut progress.argument_policies);
    let decision = match &stop {
        Stop::Held(_) => Some(EventDecision::Held),
        Stop::Refused(r) if matches!(&**r, GateRefusal::RunPolicy(p) if p.refusal.status == 503) => {
            None
        }
        Stop::Refused(_) => Some(EventDecision::Refused),
        Stop::WouldHold(_) | Stop::Rejudge | Stop::WouldBeHeld(_) | Stop::Undetermined { .. } => {
            None
        }
    };
    let mut record = std::mem::take(&mut progress.record);
    if input.pass == Pass::Execute
        && let Some(decision) = decision
    {
        if progress.judged.is_none() {
            progress.judged = judge_unreached(input, progress, proof).await;
        }
        if let Some(judged) = progress.judged.as_ref() {
            record = record_refused(input.state, judged, decision, proof).await;
        }
    }
    stamp_activation(&mut record, progress);
    match stop {
        Stop::Refused(refusal) => {
            tracing::warn!(
                tenant_id = input.tenant_id,
                surface = input.surface.as_str(),
                action = input.action_name,
                step = refusal.step().as_str(),
                "action gate refused the call",
            );
            let refusal = match *refusal {
                GateRefusal::RunPolicy(mut r) => {
                    if r.record.log_id.is_none() {
                        r.record = Box::new(record.clone());
                    }
                    GateRefusal::RunPolicy(r)
                }
                // The step's row names the policy that refused it.
                GateRefusal::PolicyAttachment(r) => {
                    record.name_refusing_policy(&r.policy_ref);
                    GateRefusal::PolicyAttachment(r)
                }
                // A later gate's refusal the step's gate foresaw (the skill's
                // preview): the row names the policies that would refuse it.
                GateRefusal::Approval(ApprovalRefusal::RefusedLater(r)) => {
                    for policy_ref in &r.attachment_policy_refs {
                        record.name_refusing_policy(policy_ref);
                    }
                    GateRefusal::Approval(ApprovalRefusal::RefusedLater(r))
                }
                other => other,
            };
            GateOutcome::Refused {
                refusal,
                warnings,
                record,
                grant,
                argument_policies,
            }
        }
        Stop::Held(hold) => GateOutcome::Held {
            hold: *hold,
            warnings,
            record,
        },
        Stop::WouldHold(hold) => GateOutcome::WouldHold(hold),
        // Only an evaluation stops this way; an enforced call reaching here
        // is a defect of the gate, refused (fail closed).
        Stop::WouldBeHeld(_) | Stop::Undetermined { .. } | Stop::Rejudge => {
            tracing::error!(
                tenant_id = input.tenant_id,
                surface = input.surface.as_str(),
                "an enforced call stopped as an evaluation does; refusing (fail closed)",
            );
            GateOutcome::Refused {
                refusal: GateRefusal::Approval(ApprovalRefusal::HoldFailed {
                    reason: "the call could not be governed".to_owned(),
                    grant: None,
                }),
                warnings,
                record,
                grant: None,
                argument_policies,
            }
        }
    }
}

/// A refused or held step, recorded in its run's history before its answer.
async fn record_refused(
    state: &SharedState,
    judged: &PolicyJudged,
    decision: EventDecision,
    _: Enforcing,
) -> StepRecord {
    run_controls::record_stopped(state, judged, decision).await
}

/// The policy set of a step refused before the run-policy step judged it:
/// read only to know whether its system keeps a history (its refusal is
/// recorded; no policy judged it, so it has no decisions).
async fn judge_unreached(
    input: &GateInput<'_>,
    progress: &Progress,
    _: Enforcing,
) -> Option<PolicyJudged> {
    let (Some(run), Some(checked)) = (input.run, progress.checked.as_ref()) else {
        return None;
    };
    let mut judged = // A refused step delegated nothing.
    run_controls::judge_step(
        input.state,
        &policy_ask(input, run, checked, false, scopes_of(progress)),
    )
        .await
        .ok()
        .flatten()?;
    judged.unjudged();
    Some(judged)
}

/// What the run-policy step asks about `input`'s step.
fn policy_ask<'a>(
    input: &GateInput<'a>,
    run: &'a RunScope,
    checked: &'a RunChecked,
    delegates: bool,
    scopes: &'a [crate::services::run_policy::scoped::ScopeActivation],
) -> PolicyAsk<'a> {
    let auth = input.auth.auth();
    PolicyAsk {
        tenant_id: input.tenant_id,
        ai_system_id: checked.ai_system_id(),
        run,
        action: input.action_name,
        args: input.policy_args,
        // The card a delegating step names in its canonical action
        // (`a2a:<card id>`).
        delegates: delegates
            .then(|| input.action.strip_prefix("a2a:"))
            .flatten(),
        principal: run.principal_ref.as_deref().map(|principal_ref| {
            crate::services::cel_profile::PrincipalInput {
                kind: principal_ref
                    .split_once(':')
                    .map_or(principal_ref, |(kind, _)| kind)
                    .to_owned(),
                principal_ref: principal_ref.to_owned(),
                agent_id: auth.actor_agent_id.clone(),
                credential_kind: Some(auth.credential_kind.as_str().to_owned()),
                credential_assurance: auth.credential_assurance.map(|l| l.as_str().to_owned()),
            }
        }),
        chain: Some((i64::from(run.depth), run.continuity.as_str())),
        // The step's provenance (refused before here unless it is its
        // surface's): its event records who reports its outcome.
        provenance: input.provenance,
        scopes,
    }
}

/// What an evaluation a step stopped would have been.
fn evaluated(input: &GateInput<'_>, stop: Stop) -> WouldBe {
    match stop {
        Stop::Refused(refusal) => {
            tracing::debug!(
                tenant_id = input.tenant_id,
                surface = input.surface.as_str(),
                action = input.action_name,
                step = refusal.step().as_str(),
                "action gate evaluation: would refuse",
            );
            WouldBe::Refused(*refusal)
        }
        Stop::WouldBeHeld(reasons) => WouldBe::Hold { reasons },
        Stop::Undetermined { step, reason } => WouldBe::Undetermined { step, reason },
        // An evaluation appends nothing, so its history never moves under it.
        Stop::Rejudge => WouldBe::Undetermined {
            step: GateStep::RunPolicy,
            reason: HISTORY_UNAVAILABLE,
        },
        // Only an enforced call stops this way; an evaluation reaching here
        // is a defect of the gate: it cannot say what it would be.
        Stop::Held(_) | Stop::WouldHold(_) => {
            tracing::error!(
                tenant_id = input.tenant_id,
                surface = input.surface.as_str(),
                "an evaluation stopped as an enforced call does",
            );
            WouldBe::Undetermined {
                step: GateStep::Approval,
                reason: "gate_defect",
            }
        }
    }
}

/// 1. Identity: the [`Judged`] caller is the precondition; nothing is read.
fn identity_step(input: &GateInput<'_>) -> StepResult {
    // The type is the check: a `Judged` exists only for a stored verdict
    // that did not refuse. Re-read it so a context mutated after it was
    // judged cannot pass.
    Judged::of(input.auth.auth())
        .map(|_| ())
        .map_err(|e| Stop::refused(GateRefusal::Identity(e)))
}

/// The policy attachments of the step's AI System. Skipped when the
/// installed seam asks nothing (a Community gateway), on an extension's own
/// surface (it judged them before the gate: a hold they asked for is its
/// [`GateInput::extension_hold`]), on a surface that asks nothing, and for a
/// step that has no AI System.
async fn attachments_step(input: &GateInput<'_>, progress: &mut Progress) -> StepResult {
    use crate::services::policy_attachments::{AttachmentQuestion, AttachmentRefusal};
    // An extension's own policies, judged before the gate, asked for a
    // person: the gate's one hold carries it, as an attachment's.
    if let Some((policy_ref, reason)) = input.extension_hold {
        if !matches!(input.surface, GateSurface::Extension(_)) {
            tracing::error!(
                tenant_id = input.tenant_id,
                surface = input.surface.as_str(),
                action = input.action_name,
                "a gateway surface named an extension's hold; refusing (fail closed)",
            );
            return refused_after_run(progress, AttachmentRefusal::unavailable());
        }
        progress.attachment_hold = Some((policy_ref.to_owned(), reason.to_owned()));
    }
    // An extension's own policies, judged before the gate, refused the
    // step: the gate refuses it with that refusal once the run step has
    // checked it (`run_step`), so a history-keeping system records it.
    if let Some(refusal) = input.extension_refusal {
        if !matches!(input.surface, GateSurface::Extension(_)) {
            tracing::error!(
                tenant_id = input.tenant_id,
                surface = input.surface.as_str(),
                action = input.action_name,
                "a gateway surface named an extension's refusal; refusing (fail closed)",
            );
            return refused_after_run(progress, AttachmentRefusal::unavailable());
        }
        progress.extension_refusal = Some(refusal.clone());
    }
    let seam = &input.state.policy_attachments;
    if !seam.asks() || matches!(input.surface, GateSurface::Extension(_)) {
        return Ok(());
    }
    let Some(ask) = input.attachment else {
        return Ok(());
    };
    let subject =
        crate::services::run_continuity::subject(input.state, input.tenant_id, input.group_id)
            .await;
    let Some(ai_system_id) = subject.ai_system_id.as_deref() else {
        return Ok(());
    };
    let q = AttachmentQuestion {
        tenant_id: input.tenant_id,
        group_id: input.group_id,
        ai_system_id,
        auth: &input.auth,
        run: input.run,
        surface: input.surface,
        point: ask.point,
        action: input.action,
        arguments: ask.arguments,
        messages: ask.messages,
        model: ask.model,
        can_transform: ask.can_transform,
        effect: input.effect,
    };
    let judged = match ask_attachments(input.state, &q, input.action_name).await {
        Ok(judged) => judged,
        Err(refusal) => return refused_after_run(progress, refusal),
    };
    progress.transformed = judged.transformed;
    progress.transformed_by = judged.transformed_by;
    progress.evaluated_transforms = judged.evaluated_transforms;
    progress.attachment_hold = judged.hold;
    progress
        .warnings
        .extend(judged.warnings.into_iter().map(Warning::AttachmentWarn));
    Ok(())
}

/// The policy attachments refused the step: the walk goes on to the run
/// step, which gives the refusal once it has checked the step
/// ([`run_step`]), so an enforced step of a history-keeping system is
/// recorded in its run's history as refused before its answer
/// (`enforced`), as a refusal of any later step is. Nothing else of the
/// attachments' answer is kept.
fn refused_after_run(
    progress: &mut Progress,
    refusal: crate::services::policy_attachments::AttachmentRefusal,
) -> StepResult {
    progress.attachment_refusal = Some(refusal);
    Ok(())
}

/// What the attachments let through.
struct AttachmentsJudged {
    transformed: Option<Value>,
    transformed_by: Vec<crate::services::policy_attachments::AttachmentRef>,
    evaluated_transforms: Vec<crate::services::policy_attachments::AttachmentRef>,
    warnings: Vec<crate::services::policy_attachments::AttachmentWarning>,
    hold: Option<(String, String)>,
}

/// The one place the seam judges a request: every refusal it gives is
/// checked, a question nobody can judge refuses (fail closed), and a
/// transform where the question said the surface cannot write one back is
/// a defect of the implementation (refused).
async fn ask_attachments(
    state: &SharedState,
    q: &crate::services::policy_attachments::AttachmentQuestion<'_>,
    action_name: &str,
) -> Result<AttachmentsJudged, crate::services::policy_attachments::AttachmentRefusal> {
    use crate::services::policy_attachments::{AttachmentRefusal, AttachmentVerdict};
    let unavailable = |why: &str| {
        tracing::error!(
            tenant_id = q.tenant_id,
            surface = q.surface.as_str(),
            action = action_name,
            why,
            "policy attachments cannot be judged; refusing (fail closed)",
        );
        AttachmentRefusal::unavailable()
    };
    let verdict = state
        .policy_attachments
        .judge(state, q)
        .await
        .map_err(|_| unavailable("unavailable"))?;
    let (transformed, warnings, hold, judged) = match verdict {
        AttachmentVerdict::Refused(refusal) => {
            if !AttachmentRefusal::code_ok(refusal.code) || !refusal.docs_path.starts_with('/') {
                return Err(unavailable("a refusal with a malformed code or docs path"));
            }
            return Err(refusal);
        }
        AttachmentVerdict::Proceed {
            transformed_arguments,
            warnings,
            judged,
        } => (transformed_arguments, warnings, None, judged),
        AttachmentVerdict::Hold {
            policy_ref,
            reason,
            transformed_arguments,
            judged,
        } => (
            transformed_arguments,
            Vec::new(),
            Some((policy_ref, reason)),
            judged,
        ),
    };
    if transformed.is_some() && !q.can_transform {
        return Err(unavailable("a transform the surface cannot write back"));
    }
    // The surface names the policies whose transform it forwards: one it
    // could not name is never forwarded.
    let (transformed_by, evaluated_transforms) =
        transform_refs(&judged, q.effect, transformed.is_some()).map_err(unavailable)?;
    Ok(AttachmentsJudged {
        transformed,
        transformed_by,
        evaluated_transforms,
        warnings,
        hold,
    })
}

/// The policies a verdict's transform is named for: those it judged with
/// [`TRANSFORM_DECISION`](crate::services::policy_attachments::TRANSFORM_DECISION)
/// that acted, and, under [`GateEffect::Evaluate`], apart from them the
/// evaluate-only ones (their transform an enforced call would not apply),
/// when the verdict transformed anything. Under evaluate the first list is
/// the policies that would act under enforce. `Err` is the defect of an
/// implementation that transformed the step with no such policy, or named
/// one without a reference.
fn transform_refs(
    judged: &[crate::services::policy_attachments::AttachmentRef],
    effect: GateEffect,
    transformed: bool,
) -> Result<TransformRefs, &'static str> {
    if !transformed {
        return Ok((Vec::new(), Vec::new()));
    }
    let transforming = judged
        .iter()
        .filter(|r| r.decision == crate::services::policy_attachments::TRANSFORM_DECISION);
    let (by, evaluated): (Vec<_>, Vec<_>) = match effect {
        GateEffect::Evaluate => transforming.cloned().partition(|r| r.applied),
        _ => (
            transforming.filter(|r| !r.would_be).cloned().collect(),
            Vec::new(),
        ),
    };
    if by.is_empty() && evaluated.is_empty() {
        return Err("a transform no policy that acted is named for");
    }
    if by.iter().chain(&evaluated).any(|r| r.policy_ref.is_empty()) {
        return Err("a transforming policy without a reference");
    }
    Ok((by, evaluated))
}

/// The policies that carry a transform, and the evaluate-only ones.
type TransformRefs = (
    Vec<crate::services::policy_attachments::AttachmentRef>,
    Vec<crate::services::policy_attachments::AttachmentRef>,
);

/// 3. The run step (`run_controls::check`).
///
/// Then the refusal the policy attachments step kept: theirs is the answer
/// whatever the run step said (the order's: step 2 refused the call), and
/// an extension's own refusal the answer of a step the run step let
/// through. A step the run step let through and that is refused here is
/// recorded in its run's history (`enforced`); one the run step refused
/// is not, as no step its run refuses is.
async fn run_step(input: &GateInput<'_>, progress: &mut Progress) -> StepResult {
    let checked = match check_step(input, progress).await {
        Ok(()) => activation_step(input, progress).await,
        Err(stop) => Err(stop),
    };
    let attachment = progress.attachment_refusal.take();
    let extension = progress.extension_refusal.take();
    let refused = |r| Err(Stop::refused(GateRefusal::PolicyAttachment(r)));
    match (checked, attachment) {
        (_, Some(refusal)) => refused(refusal),
        (Ok(()), None) => extension.map_or(Ok(()), refused),
        (Err(stop), None) => Err(stop),
    }
}

/// The run step's own checks (`run_controls::check`).
async fn check_step(input: &GateInput<'_>, progress: &mut Progress) -> StepResult {
    let Some(kind) = input.step else {
        return Ok(());
    };
    let Some(run) = input.run else {
        // A step with no run cannot be judged by its run's controls: a
        // defect of the surface, refused (fail closed).
        tracing::error!(
            tenant_id = input.tenant_id,
            surface = input.surface.as_str(),
            "a step reached the action gate without its run; refusing (fail closed)",
        );
        return Err(Stop::refused(GateRefusal::Run(RunRefusal::cap_reached(
            RunCapBlock {
                term: crate::services::run_budget::TERM_RUN_USAGE_UNAVAILABLE,
                limit: 0.0,
                observed: 0.0,
                message: "Refused: this call names no run, so its run's limits cannot be checked"
                    .to_owned(),
            },
        ))));
    };
    if input.surface.booking().is_none() && kind == StepKind::Action {
        // A step of a surface that cannot be booked cannot be counted
        // against its run: refused (fail closed).
        tracing::error!(
            tenant_id = input.tenant_id,
            surface = input.surface.as_str(),
            "a step of a surface with no booking name; refusing (fail closed)",
        );
        return Err(Stop::refused(GateRefusal::Run(RunRefusal::cap_reached(
            RunCapBlock {
                term: crate::services::run_budget::TERM_RUN_USAGE_UNAVAILABLE,
                limit: 0.0,
                observed: 0.0,
                message: "Refused: this call's surface cannot be counted against its run"
                    .to_owned(),
            },
        ))));
    }
    if input.provenance != crate::services::run_history::Provenance::GatewayObserved
        && !matches!(input.surface, GateSurface::Extension(_))
    {
        tracing::error!(
            tenant_id = input.tenant_id,
            surface = input.surface.as_str(),
            provenance = input.provenance.as_str(),
            "a gateway surface reported a step it did not observe; refusing (fail closed)",
        );
        return Err(Stop::refused(GateRefusal::Run(RunRefusal::cap_reached(
            RunCapBlock {
                term: crate::services::run_budget::TERM_RUN_USAGE_UNAVAILABLE,
                limit: 0.0,
                observed: 0.0,
                message: "Refused: this call's provenance is not its surface's".to_owned(),
            },
        ))));
    }
    let checked = match input.enforcing() {
        Some(proof) => check_run(input, run, kind, proof).await,
        // The same verdicts on the state as it stands; nothing recorded.
        None => run_controls::peek(input.state, run_step_of(input, run, kind)).await,
    };
    let checked = checked.map_err(|refusal| Stop::refused(GateRefusal::Run(refusal)))?;
    if let Some(proof) = input.enforcing() {
        count_call(input, proof).await?;
    }
    progress.checked = Some(checked);
    Ok(())
}

/// The step is a governed call: the tenant's plan counts it, before anything
/// is asked or done for it (`services::governed_calls`). What an extension
/// reports or asks about is no call of the gateway's, and neither is a look
/// ahead.
async fn count_call(input: &GateInput<'_>, _: Enforcing) -> StepResult {
    if input.pass != Pass::Execute || matches!(input.surface, GateSurface::Extension(_)) {
        return Ok(());
    }
    let counted = crate::services::governed_calls::admit(
        input.state,
        input.auth.auth(),
        input.tenant_id,
        input.group_id,
        input.surface,
    );
    counted
        .await
        .map_err(|block| Stop::refused(GateRefusal::Run(RunRefusal::PlanCalls(Box::new(block)))))
}

/// The run step's skill activations (`skill_activation::assess`): a
/// presented handle is verified (a bad one refuses), a revoked skill stops
/// the run, the AI System's requirement is met, and the step's scopes and
/// attribution are found. A call that is no step of a run has none.
async fn activation_step(input: &GateInput<'_>, progress: &mut Progress) -> StepResult {
    use crate::services::skill_activation::{self, Refusal, StepAsk, Verb};
    let refused = |r: Refusal| {
        Err(Stop::refused(GateRefusal::Run(
            RunRefusal::SkillActivation(Box::new(r)),
        )))
    };
    let (Some(_), Some(run)) = (input.step, input.run) else {
        return Ok(());
    };
    let presented = match input.activation {
        Ok(p) => p.as_deref(),
        Err(invalid) => return refused(Refusal::Invalid(*invalid)),
    };
    let ask = StepAsk {
        tenant_id: input.tenant_id,
        group_id: input.group_id,
        run_id: &run.run_id,
        principal_ref: run.principal_ref.as_deref(),
        presented,
        verb: Verb::of(input.action, input.policy_args),
        enforcing: input.enforcing().is_some(),
    };
    match skill_activation::assess(input.state, &ask).await {
        Ok(a) => {
            progress.activations = Some(a);
            Ok(())
        }
        Err(r) => {
            tracing::warn!(
                tenant_id = input.tenant_id,
                surface = input.surface.as_str(),
                action = input.action_name,
                code = r.code(),
                reason = r.reason(),
                "skill activation refused the step",
            );
            refused(r)
        }
    }
}

/// What the run step asks the run controls about `input`'s step.
fn run_step_of<'a>(
    input: &GateInput<'a>,
    run: &'a RunScope,
    kind: StepKind,
) -> run_controls::Step<'a> {
    run_controls::Step {
        price: input.price,
        tenant_id: input.tenant_id,
        group_id: input.group_id,
        run,
        kind,
        surface: input.surface.booking(),
        action: Some(input.action),
        // What run policies name (and so protect): the action by name.
        named_action: Some(input.action_name),
        data_scope_name: input.data_scope_name,
        call_kind: input.call_kind,
    }
}

/// The enforced run step: its read-only verdicts, recording what the step
/// brings to its run (its ceiling, its clock, an abort's block). Nothing is
/// admitted here: the admission is the dispatch step's.
async fn check_run(
    input: &GateInput<'_>,
    run: &RunScope,
    kind: StepKind,
    _: Enforcing,
) -> Result<RunChecked, RunRefusal> {
    run_controls::check(
        input.state,
        run_controls::Step {
            price: input.price,
            tenant_id: input.tenant_id,
            group_id: input.group_id,
            run,
            kind,
            surface: input.surface.booking(),
            action: Some(input.action),
            named_action: Some(input.action_name),
            data_scope_name: input.data_scope_name,
            call_kind: input.call_kind,
        },
    )
    .await
}

/// The counters a grant's rate is judged on: admitted on a call, not judged
/// on a preview, peeked at by an evaluation.
fn counters<'a>(input: &GateInput<'a>) -> agent_authz::Counters<'a> {
    match (input.enforcing(), input.pass) {
        (Some(proof), Pass::Execute) => live_counters(input, proof),
        (Some(_), Pass::Preview) => agent_authz::Counters::Preview,
        (None, _) => agent_authz::Counters::Peek(&input.state.usage_state),
    }
}

/// The counters of an enforced call: its rate is admitted, its decision
/// recorded.
fn live_counters<'a>(input: &GateInput<'a>, _: Enforcing) -> agent_authz::Counters<'a> {
    agent_authz::Counters::Live(&input.state.usage_state, Some(input.approvals))
}

/// The target an ask's grants are matched against: `<server id>/<capability>`
/// for an MCP capability, the ask's own target for every other action type.
/// An `mcp_tool` ask that names no server keeps the bare name, which the
/// grant plane refuses (`agent_authz::target_problem`), never matches.
fn grant_target<'a>(grant: &GrantAsk<'a>) -> std::borrow::Cow<'a, str> {
    match (grant.action_type, grant.server_id) {
        (agent_authz::MCP_TOOL, Some(server)) => {
            std::borrow::Cow::Owned(agent_authz::mcp_target(server, grant.target))
        }
        _ => std::borrow::Cow::Borrowed(grant.target),
    }
}

/// 4. Autonomy and grants, then the surface's access plane.
async fn autonomy_and_grants_step(input: &GateInput<'_>, progress: &mut Progress) -> StepResult {
    let auth = input.auth.auth();
    // A model call's grant and autonomy questions (`Access::Model`).
    let model = match &input.access {
        Access::Model {
            grant,
            autonomy_groups,
        } => Some((*grant, *autonomy_groups)),
        _ => None,
    };
    if let Some(grant) = input.grant.as_ref() {
        // The delegation depth of the step making the call: its run's.
        let depth = input.run.map_or(0, |r| r.depth);
        // The target the grants match: an MCP capability names its server.
        let target = grant_target(grant);
        match auth.actor_agent_id.as_deref() {
            Some(agent_id) => match agent_authz::decide_for_agent_with(
                &input.state.db,
                input.tenant_id,
                agent_id,
                grant.action_type,
                &target,
                None,
                depth,
                counters(input),
                grant.tool_risk,
                model.map_or(GrantRequirement::Required, |(requirement, _)| requirement),
            )
            .await
            {
                Ok(o) if o.decision == Decision::Allow => progress.grant = MatchedGrant::of(&o),
                // Observed only: the would-block is reported and the call
                // goes on as if allowed.
                Ok(o) if o.dry_run => {
                    tracing::warn!(
                        agent = %agent_id,
                        action = input.action_name,
                        decision = %o.decision.as_str(),
                        reason = %o.reason,
                        "agent authz: dry-run would-block (proceeding)",
                    );
                    progress.grant = MatchedGrant::of(&o);
                    progress.warnings.push(Warning::GrantShadow(o));
                }
                // An evaluation that cannot read the rate cannot say what an
                // enforced call would get (it would be admitted, or refused).
                Ok(o) if o.rate_unreadable() && input.effect == GateEffect::Evaluate => {
                    return Err(Stop::Undetermined {
                        step: GateStep::AutonomyAndGrants,
                        reason: GRANT_RATE_UNREADABLE,
                    });
                }
                Ok(o) if o.decision == Decision::Deny => {
                    return Err(Stop::refused(GateRefusal::Grants(GrantRefusal::Denied(
                        Box::new(o),
                    ))));
                }
                Ok(o) => {
                    progress.grant = MatchedGrant::of(&o);
                    progress.grant_hold = Some(o);
                }
                Err(e) => {
                    tracing::error!(
                        error = %e,
                        agent = %agent_id,
                        action = input.action_name,
                        "agent authz lookup failed; failing closed",
                    );
                    return Err(Stop::refused(GateRefusal::Grants(
                        GrantRefusal::Unavailable,
                    )));
                }
            },
            None => {
                // Not an agent: no grant applies, and neither did the
                // autonomy gate a grant decision ends with. A suspended or
                // restricted AI System stops the call however the caller
                // authenticated.
                let verdict = match model {
                    // Every group that judges the caller: the strictest wins.
                    Some((_, groups)) => {
                        autonomy::enforce_for_groups(
                            &input.state.db,
                            input.tenant_id,
                            groups,
                            grant.action_type,
                            grant.tool_risk.classes(),
                        )
                        .await
                    }
                    None => {
                        autonomy::enforce_for_group(
                            &input.state.db,
                            input.tenant_id,
                            grant.autonomy_group,
                            grant.action_type,
                            grant.tool_risk.classes(),
                        )
                        .await
                    }
                };
                if let Some((autonomy::Verdict::Deny(reason), resolution)) = verdict {
                    tracing::warn!(
                        tenant_id = input.tenant_id,
                        group = ?grant.autonomy_group,
                        action = input.action_name,
                        level = %resolution.level.as_str(),
                        provenance = %resolution.provenance.as_str(),
                        "autonomy block on a non-agent caller — refusing",
                    );
                    return Err(Stop::refused(GateRefusal::Grants(GrantRefusal::Autonomy {
                        reason: reason.to_owned(),
                        resolution,
                    })));
                }
            }
        }
    }
    progress.access = match &input.access {
        Access::None => AccessVerdict::default(),
        Access::McpCapability {
            server_id,
            capability_type,
            capability_name,
            groups,
        } => {
            let resolution = crate::services::usage::check_mcp_capability_access_with_hold_window(
                &input.state.db,
                server_id,
                capability_type,
                capability_name,
                groups,
            )
            .await;
            mcp_capability_verdict(capability_type, capability_name, &resolution)
                .map_err(|e| Stop::refused(GateRefusal::Grants(e)))?
        }
        Access::A2aPolicy { policy, subject } => match policy.judge(subject) {
            a2a_governance::Verdict::Allow => AccessVerdict::default(),
            a2a_governance::Verdict::Refuse(reason) => {
                return Err(Stop::refused(GateRefusal::Grants(GrantRefusal::A2aPolicy(
                    reason,
                ))));
            }
            a2a_governance::Verdict::Hold { window_seconds } => AccessVerdict {
                hold: true,
                window: window_seconds,
                metadata: Some(a2a_governance::hold_metadata()),
            },
        },
        Access::Hold { window, metadata } => AccessVerdict {
            hold: true,
            window: *window,
            metadata: metadata.clone(),
        },
        // Model access was resolved before the gate was asked.
        Access::Model { .. } => AccessVerdict::default(),
    };
    Ok(())
}

/// The capability filter's verdict: `disabled` refuses; otherwise the
/// window a hold of this capability takes ([`policy_hold_window`]), whoever
/// asks for it, and whether the filter itself asks.
fn mcp_capability_verdict(
    capability_type: &str,
    capability_name: &str,
    resolution: &CapabilityAccessResolution,
) -> Result<AccessVerdict, GrantRefusal> {
    if resolution.access == CapabilityAccess::Denied {
        return Err(GrantRefusal::CapabilityDisabled {
            message: format!(
                "Access denied: {capability_type} '{capability_name}' is disabled for your group"
            ),
        });
    }
    Ok(AccessVerdict {
        hold: matches!(resolution.access, CapabilityAccess::ApprovalRequired { .. }),
        window: policy_hold_window(&resolution.access, resolution.hold_window_seconds),
        metadata: None,
    })
}

/// The window the POLICY states for a hold on an MCP capability, if any.
///
/// If the filter itself is `approval_required`, the window it states (its
/// rows' smallest `approval_timeout_seconds`, or the group-wide default's)
/// is the operator's statement for this tool. Otherwise — an
/// argument-policy band or an agent grant demanded the human, and neither
/// carries a per-action window — the filter row's `approval_timeout_seconds`
/// (which the control plane accepts on an `enabled` row too) lends its
/// window. `None` = no policy states one: the hold takes the Resource Group
/// / tenant / platform default, which `agent_approval::require_or_enqueue`
/// resolves through `approval_window::resolve` — never a literal here.
pub(crate) fn policy_hold_window(
    access: &CapabilityAccess,
    filter_hold_window: Option<i32>,
) -> Option<i32> {
    let lent = filter_hold_window.filter(|t| *t > 0);
    match access {
        CapabilityAccess::ApprovalRequired { window_seconds } => {
            window_seconds.filter(|t| *t > 0).or(lent)
        }
        _ => lent,
    }
}

/// 5. Argument policy.
async fn argument_policy_step(input: &GateInput<'_>, progress: &mut Progress) -> StepResult {
    let Some(ask) = input.argument.as_ref() else {
        return Ok(());
    };
    // What a policy attachment passed on is what is judged.
    let transformed = progress
        .transformed
        .as_ref()
        .map(argument_policy::Arguments::Whole);
    // Every applicable policy is judged; the strictest effect decides and
    // every warning is reported beside it, so a `warn` that sorts first
    // never masks a hold or a deny.
    let argument_policy::Effect {
        decisive,
        warnings,
        judged,
    } = argument_policy::enforce_view(
        &input.state.argument_policy_cache,
        &input.state.db,
        &argument_policy::ScopedCall {
            tenant_id: input.tenant_id,
            group_id: ask.group_id,
            surface: ask.surface,
            target_tool: ask.target,
            server_id: ask.server_id,
            arguments: transformed.as_ref().unwrap_or(&ask.arguments),
            // A skill-scoped policy applies while a scope names its skill;
            // before (or without) a run step the scopes are unknown and
            // every policy applies.
            scopes: progress.activations.as_ref().map(|a| a.scopes.as_slice()),
        },
    )
    .await
    .into_effect();
    progress.argument_policies = judged;
    for v in warnings {
        tracing::warn!(
            surface = input.surface.as_str(),
            policy = %v.policy_name,
            target = %v.tool,
            rule = %v.rule,
            "argument policy warn (logged, not blocked)",
        );
        progress.warnings.push(Warning::ArgumentWarn(Box::new(v)));
    }
    let Some(v) = decisive else {
        return Ok(());
    };
    match v.severity {
        // Only a stricter effect than a warning decides.
        Severity::Warn => Ok(()),
        // The band: hold the call for a person rather than refusing it,
        // with whatever else asks (one hold for the call).
        Severity::ApprovalRequired => {
            tracing::info!(
                surface = input.surface.as_str(),
                policy = %v.policy_name,
                target = %v.tool,
                rule = %v.rule,
                field = ?v.field,
                observed = ?v.observed,
                threshold = ?v.threshold,
                "argument policy requires approval",
            );
            progress.band = Some(v);
            Ok(())
        }
        Severity::Deny => {
            tracing::warn!(
                surface = input.surface.as_str(),
                policy = %v.policy_name,
                target = %v.tool,
                rule = %v.rule,
                "argument policy deny — refused",
            );
            Err(Stop::refused(GateRefusal::ArgumentPolicy(Box::new(v))))
        }
    }
}

/// 6. Data scope.
async fn data_scope_step(input: &GateInput<'_>, progress: &mut Progress) -> StepResult {
    let Some(ask) = input.scope.as_ref() else {
        return Ok(());
    };
    let (Some(tool), Some(run)) = (input.data_scope_name, input.run) else {
        // A call asked to be judged by its data scope must name its rule and
        // its run; one that does not cannot be checked (fail closed).
        tracing::error!(
            tenant_id = input.tenant_id,
            surface = input.surface.as_str(),
            "a data-scope question without its rule name or run; refusing (fail closed)",
        );
        return Err(Stop::refused(GateRefusal::DataScope(data_scope::Refusal {
            message: "Refused: the call's data scope cannot be checked".to_owned(),
            detail: serde_json::json!({"tool": input.data_scope_name, "verdict": "config_unavailable"}),
        })));
    };
    // What a policy attachment passed on is what is judged.
    let transformed = progress.transformed.as_ref().map(|v| [v]);
    let call = data_scope::Call {
        tenant_id: input.tenant_id,
        ai_system_id: ask.group_id,
        tool,
        arguments: transformed.as_ref().map_or(ask.arguments, |t| &t[..]),
        root_task_id: &run.run_id,
        conflicts: ask.conflicts,
        auth_ctx: input.auth.auth(),
        correlation_id: input.correlation_id,
    };
    let refused = match input.enforcing() {
        Some(proof) => record_data_scope(input, call, proof).await,
        None => data_scope::judge(input.state, call).await,
    };
    match refused {
        Some(refusal) => Err(Stop::refused(GateRefusal::DataScope(refusal))),
        None => Ok(()),
    }
}

/// The enforced data scope: the verdict, with the accesses it records.
async fn record_data_scope(
    input: &GateInput<'_>,
    call: data_scope::Call<'_>,
    _: Enforcing,
) -> Option<data_scope::Refusal> {
    let record = match input.pass {
        Pass::Execute => data_scope::Record::EveryAccess,
        Pass::Preview => data_scope::Record::ARefusalOnly,
    };
    data_scope::gate_recording(input.state, call, record).await
}

/// Step 7, run policy: the step's AI System's policies over its run's history
/// (`run_controls::judge_step`). A preview judges nothing (it admits nothing
/// and records nothing); a call that is no step of a run has none. An
/// evaluation reads the run's history from the hot copy only (never a
/// rebuild), writes no decision record, stops as [`HISTORY_UNAVAILABLE`]
/// where the copy cannot answer, and returns the verdicts in
/// [`Evaluation::run_policy`].
async fn run_policy_step(input: &GateInput<'_>, progress: &mut Progress) -> StepResult {
    use crate::services::run_policy::Acting;
    if input.pass == Pass::Preview || input.step.is_none() {
        return Ok(());
    }
    let (Some(run), Some(checked)) = (input.run, progress.checked.as_ref()) else {
        return Ok(());
    };
    let Some(proof) = input.enforcing() else {
        return match run_controls::evaluate_step(
            input.state,
            &policy_ask(input, run, checked, input.delegates, scopes_of(progress)),
        )
        .await
        {
            Ok(None) => Ok(()),
            Ok(Some(evaluated)) => {
                let acting = evaluated.verdict.acting.clone();
                progress.run_policy = Some(evaluated.verdict);
                match acting {
                    Acting::Pass => Ok(()),
                    Acting::Warn(ids) => {
                        progress.warnings.push(Warning::RunPolicyWarn(ids));
                        Ok(())
                    }
                    Acting::Hold(id) => {
                        progress.policy_hold = Some(id);
                        Ok(())
                    }
                    Acting::Deny(_) | Acting::Unavailable { .. } => match evaluated.refusal {
                        Some(refusal) => {
                            Err(Stop::refused(GateRefusal::RunPolicy(Box::new(refusal))))
                        }
                        None => Err(Stop::Undetermined {
                            step: GateStep::RunPolicy,
                            reason: HISTORY_UNAVAILABLE,
                        }),
                    },
                }
            }
            Err(run_controls::Unevaluated::HistoryUnavailable) => Err(Stop::Undetermined {
                step: GateStep::RunPolicy,
                reason: HISTORY_UNAVAILABLE,
            }),
            Err(run_controls::Unevaluated::Refused(refusal)) => {
                Err(Stop::refused(GateRefusal::RunPolicy(refusal)))
            }
        };
    };
    let judged = judge_policies(input, run, progress, proof).await;
    let judged = match judged {
        Ok(Some(judged)) => judged,
        Ok(None) => return Ok(()),
        Err(refusal) => return Err(Stop::refused(GateRefusal::RunPolicy(Box::new(refusal)))),
    };
    let acting = judged.acting().clone();
    let denial = match &acting {
        Acting::Deny(id) | Acting::Unavailable { policy_id: id, .. } => Some(judged.denial(id)),
        Acting::Pass | Acting::Warn(_) | Acting::Hold(_) => None,
    };
    progress
        .warnings
        .retain(|w| !matches!(w, Warning::RunPolicyWarn(_)));
    progress.policy_hold = None;
    match (acting, denial) {
        (Acting::Warn(ids), _) => {
            progress.warnings.push(Warning::RunPolicyWarn(ids));
            Ok(())
        }
        (Acting::Hold(id), _) => {
            progress.policy_hold = Some(id);
            Ok(())
        }
        (Acting::Deny(id), Some(refusal)) => {
            tracing::warn!(
                tenant_id = input.tenant_id,
                surface = input.surface.as_str(),
                action = input.action_name,
                policy_id = %id,
                "run policy deny — refused",
            );
            Err(Stop::refused(GateRefusal::RunPolicy(Box::new(
                PolicyRefusal {
                    refusal,
                    record: Box::default(),
                },
            ))))
        }
        // `judge_step` answers a history it cannot read as a refusal.
        (Acting::Unavailable { .. }, Some(refusal)) => Err(Stop::refused(GateRefusal::RunPolicy(
            Box::new(PolicyRefusal {
                refusal,
                record: Box::default(),
            }),
        ))),
        (Acting::Pass, _) | (Acting::Deny(_) | Acting::Unavailable { .. }, None) => Ok(()),
    }
}

/// The enforced judgement: the history read (repaired when it must be),
/// judged; a re-judgement keeps the history its append handed back.
async fn judge_policies<'p>(
    input: &GateInput<'_>,
    run: &RunScope,
    progress: &'p mut Progress,
    _: Enforcing,
) -> Result<Option<&'p PolicyJudged>, PolicyRefusal> {
    if let Some(judged) = progress.judged.as_mut() {
        run_controls::rejudge(input.state, judged).await?;
        return Ok(progress.judged.as_ref());
    }
    let Some(checked) = progress.checked.as_ref() else {
        return Ok(None);
    };
    progress.judged = run_controls::judge_step(
        input.state,
        &policy_ask(input, run, checked, input.delegates, scopes_of(progress)),
    )
    .await?;
    Ok(progress.judged.as_ref())
}

/// The hold's metadata with the policy attachment that asked, if one did
/// (`attachment_policy_refs`).
fn with_attachment(
    metadata: Option<Value>,
    attachment: Option<&(String, String)>,
) -> Option<Value> {
    let Some((policy_ref, reason)) = attachment else {
        return metadata;
    };
    let mut merged = match metadata {
        Some(Value::Object(m)) => m,
        _ => serde_json::Map::new(),
    };
    merged.insert(
        "attachment_policy_refs".into(),
        serde_json::json!([policy_ref]),
    );
    merged.insert("attachment_reason".into(), Value::from(reason.as_str()));
    Some(Value::Object(merged))
}

/// The hold's metadata: the band's detail, with the access plane's and the
/// holding run policy's.
fn hold_metadata(
    band: Option<&Violation>,
    access: &AccessVerdict,
    policy: Option<&str>,
) -> Option<Value> {
    let mut metadata = band.map(Violation::approval_metadata);
    if let Some(id) = policy
        && let Value::Object(extra) = crate::services::run_policy::hold_metadata(&[id.to_owned()])
    {
        let mut merged = match metadata.take() {
            Some(Value::Object(m)) => m,
            _ => serde_json::Map::new(),
        };
        merged.extend(extra);
        metadata = Some(Value::Object(merged));
    }
    if access.hold
        && let Some(Value::Object(extra)) = access.metadata.as_ref()
    {
        let mut merged = match metadata.take() {
            Some(Value::Object(m)) => m,
            _ => serde_json::Map::new(),
        };
        merged.extend(extra.clone());
        metadata = Some(Value::Object(merged));
    }
    metadata
}

/// 8. Approval: one hold for everything that asked.
async fn approval_step(input: &GateInput<'_>, progress: &mut Progress) -> StepResult {
    if progress.grant_hold.is_none()
        && progress.band.is_none()
        && !progress.access.hold
        && progress.attachment_hold.is_none()
        && progress.policy_hold.is_none()
    {
        return Ok(());
    }
    // Walked again after the history moved: a person already approved this
    // call, and the approval covers it.
    if progress.approved {
        return Ok(());
    }
    let Some(proof) = input.enforcing() else {
        // An evaluation: no hold raised, no token read.
        return Err(Stop::WouldBeHeld(hold_reasons(progress)));
    };
    let hold = &input.hold;
    let metadata = with_attachment(
        hold_metadata(
            progress.band.as_ref(),
            &progress.access,
            progress.policy_hold.as_deref(),
        ),
        progress.attachment_hold.as_ref(),
    );
    let window = progress.access.window;
    if input.pass == Pass::Preview {
        return Err(Stop::WouldHold(Box::new(DownstreamHold {
            surface: input.surface.approval_surface(),
            scope_ref: hold.scope_ref.to_owned(),
            capability_type: hold.capability_type.to_owned(),
            capability_name: hold.capability_name.to_owned(),
            groups: hold.groups.to_vec(),
            policy_window_seconds: window,
            call_arguments: held_call(
                hold.subject,
                progress.transformed.as_ref().or(hold.call_arguments),
            )
            .map(std::borrow::Cow::into_owned),
            binding: hold.binding.cloned(),
            extra_metadata: metadata,
        })));
    }
    raise_hold(input, progress, window, metadata, proof).await
}

/// The call a hold asks a person about and binds its approval to: the
/// arguments, with the hold's subject beside them when it has one
/// ([`HoldSpec::subject`]).
pub fn held_call<'v>(
    subject: Option<&Value>,
    arguments: Option<&'v Value>,
) -> Option<std::borrow::Cow<'v, Value>> {
    match subject {
        None => arguments.map(std::borrow::Cow::Borrowed),
        Some(subject) => Some(std::borrow::Cow::Owned(serde_json::json!({
            "subject": subject,
            "arguments": arguments,
        }))),
    }
}

/// Everything that asked for a person on the call.
fn hold_reasons(progress: &mut Progress) -> Vec<HoldReason> {
    let mut reasons = Vec::new();
    if let Some((policy_ref, reason)) = progress.attachment_hold.take() {
        reasons.push(HoldReason::Attachment { policy_ref, reason });
    }
    if let Some(grant) = progress.grant_hold.take() {
        reasons.push(HoldReason::Grant(grant));
    }
    if progress.access.hold {
        reasons.push(HoldReason::Access {
            window: progress.access.window,
            metadata: progress.access.metadata.clone(),
        });
    }
    if let Some(band) = progress.band.take() {
        reasons.push(HoldReason::ArgumentBand(Box::new(band)));
    }
    if let Some(policy) = progress.policy_hold.take() {
        reasons.push(HoldReason::RunPolicy(policy));
    }
    reasons
}

/// The enforced approval: the one hold, or the redemption of the request's
/// token.
async fn raise_hold(
    input: &GateInput<'_>,
    progress: &mut Progress,
    window: Option<i32>,
    metadata: Option<Value>,
    _: Enforcing,
) -> StepResult {
    let hold = &input.hold;
    // The approval is bound to what the call forwards, with what it acts on.
    let call = held_call(
        hold.subject,
        progress.transformed.as_ref().or(hold.call_arguments),
    );
    let ctx = ApprovalContext {
        db: &input.state.db,
        tenant_id: input.tenant_id,
        surface: input.surface.approval_surface(),
        scope_ref: hold.scope_ref,
        capability_type: hold.capability_type,
        capability_name: hold.capability_name,
        auth_ctx: input.auth.auth(),
        groups: hold.groups,
        policy_window_seconds: window,
        call_arguments: call.as_deref(),
        binding: hold.binding,
        run: hold.run.clone(),
        extra_metadata: metadata,
        run_clock: Some(&input.state.usage_state),
        approvals: input.approvals,
        downstream: hold.downstream,
    };
    match agent_approval::require_or_enqueue(&ctx).await {
        ApprovalOutcome::Proceed => {
            progress.approved = true;
            Ok(())
        }
        ApprovalOutcome::Envelope(status, envelope) => Err(Stop::held(GateHold {
            status,
            envelope,
            grant: progress.grant_hold.take(),
            band: progress.band.take().map(Box::new),
            run_policy: progress.policy_hold.take(),
            matched: progress.grant.clone(),
            argument_policies: progress.argument_policies.clone(),
        })),
        ApprovalOutcome::Denied(reason) => Err(Stop::refused(GateRefusal::Approval(
            ApprovalRefusal::TokenRefused(reason),
        ))),
        ApprovalOutcome::Failed(reason) => {
            tracing::error!(error = %reason, surface = input.surface.as_str(), "the approval request could not be made");
            Err(Stop::refused(GateRefusal::Approval(
                ApprovalRefusal::HoldFailed {
                    reason,
                    grant: progress.grant_hold.take(),
                },
            )))
        }
        ApprovalOutcome::Refused(refusal) => Err(Stop::refused(GateRefusal::Approval(
            ApprovalRefusal::RefusedLater(refusal),
        ))),
    }
}

/// Step 9, dispatch: the step's one admission (`run_controls::admit_step`), then
/// its event in the run's history. The surface sends the call with
/// [`Proceed::admitted`] and completes [`Proceed::event`]. An evaluation
/// dispatches nothing: it admits and records nothing.
///
/// A model call is not admitted here: its run's dimensions go to its own
/// admission ([`AdmitPlan`]), so the call has one; once that admission
/// holds ([`model_call_admitted`]) this step records it.
async fn dispatch_step(input: &GateInput<'_>, progress: &mut Progress) -> StepResult {
    if input.pass == Pass::Preview {
        return Ok(());
    }
    let Some(proof) = input.enforcing() else {
        return Ok(());
    };
    admit_and_record(input, progress, proof).await
}

/// The enforced dispatch: the admission, then the record.
async fn admit_and_record(
    input: &GateInput<'_>,
    progress: &mut Progress,
    proof: Enforcing,
) -> StepResult {
    let (Some(kind), Some(run)) = (input.step, input.run) else {
        return Ok(());
    };
    if kind == StepKind::ModelCall {
        return match progress.model_answer.take() {
            None => model_plan(input, progress, run, proof),
            Some((history, admission)) => {
                model_recorded(input, progress, history, admission, proof).await
            }
        };
    }
    // Walked again: the step was admitted on an earlier walk.
    if progress.admitted.is_some() {
        return Ok(());
    }
    let Some(checked) = progress.checked.as_ref() else {
        return Ok(());
    };
    let step = run_controls::Step {
        price: input.price,
        tenant_id: input.tenant_id,
        group_id: input.group_id,
        run,
        kind,
        surface: input.surface.booking(),
        action: Some(input.action),
        named_action: Some(input.action_name),
        data_scope_name: input.data_scope_name,
        call_kind: input.call_kind,
    };
    // One admission: the step's counters, its price and, for a
    // history-keeping AI System, its event in the run's history.
    let admission = run_controls::admit_step(input.state, checked, &step, progress.judged.as_mut())
        .await
        .map_err(|refusal| Stop::refused(GateRefusal::Run(refusal)))?;
    match admission {
        StepAdmission::Admitted(admitted_step) => {
            let AdmittedStep {
                admitted,
                event,
                delegate,
                record,
            } = *admitted_step;
            durable_decision(input, progress, event, delegate, record, proof).await?;
            progress.admitted = Some(admitted);
            Ok(())
        }
        StepAdmission::Rejudge => judge_again(progress),
        StepAdmission::PolicyRefused(refusal) => {
            Err(Stop::refused(GateRefusal::RunPolicy(refusal)))
        }
    }
}

/// A step whose history moved under its judgement: walk again from the
/// run-policy step, at most [`run_controls::JUDGE_ATTEMPTS`] times, then
/// `503 contended`.
fn judge_again(progress: &mut Progress) -> StepResult {
    progress.attempts += 1;
    let Some(judged) = progress.judged.as_ref() else {
        return Ok(());
    };
    if progress.attempts >= run_controls::JUDGE_ATTEMPTS {
        return Err(Stop::refused(GateRefusal::RunPolicy(Box::new(
            judged.contended(),
        ))));
    }
    Err(Stop::Rejudge)
}

/// The step's event and record once its admission holds. A named step's
/// decision is durable before it acts: a step whose decision cannot be
/// committed is not dispatched (`503 durable_append_failed`); its event,
/// appended with the admission, is completed `error` (no event is ever
/// removed), and the caller gives the admission back.
async fn durable_decision(
    input: &GateInput<'_>,
    progress: &mut Progress,
    event: Option<StepEvent>,
    mut delegate: Option<DelegateEvent>,
    record: Option<StepRecord>,
    _: Enforcing,
) -> StepResult {
    use crate::services::run_history_durable::{self as durable, RunEventRecord};
    if let Some(ev) = event.as_ref().filter(|e| e.named()) {
        let at = |e: &crate::services::run_history::RunEvent| {
            RunEventRecord::of(
                &ev.run().tenant_id,
                &ev.run().root_task_id,
                e,
                durable::SYNC,
            )
        };
        // The step's decision, and an outbound delegation's delegate event
        // with it, in one transaction.
        let rows: Vec<RunEventRecord> = std::iter::once(at(ev.event()))
            .chain(delegate.as_ref().and_then(|d| d.event()).map(at))
            .collect();
        if let Err(e) = durable::append_sync(&input.state.db, &rows).await {
            tracing::error!(tenant_id = input.tenant_id, action = input.action, error = %e, "a named step's decision could not be written durably before it acted; not dispatched");
            let mut record = record.unwrap_or_default();
            let (step_record, delegate_record) =
                crate::services::run_history::fail_delegated(input.state, event, delegate.as_mut())
                    .await;
            record.run_events.extend(step_record);
            record.delegate_event = delegate_record;
            progress.record = record;
            let Some(judged) = progress.judged.as_ref() else {
                return Ok(());
            };
            return Err(Stop::refused(GateRefusal::RunPolicy(Box::new(
                judged.durable_failed(),
            ))));
        }
    }
    progress.event = event;
    progress.delegate = delegate;
    if let Some(record) = record {
        progress.record = record;
    }
    Ok(())
}

/// A model call's dispatch before its own admission: the plan that
/// admission holds with the call's dimensions, in one script (core rule 9):
/// the principal's new and open runs and, for a history-keeping AI System,
/// the call's event in its run's history.
fn model_plan(
    input: &GateInput<'_>,
    progress: &mut Progress,
    run: &RunScope,
    _: Enforcing,
) -> StepResult {
    let Some(checked) = progress.checked.as_ref() else {
        return Ok(());
    };
    let caps = *checked.run_caps();
    let mut dims = run_controls::principal_dims(&caps, input.tenant_id, run);
    let mut history = None;
    if let Some(judged) = progress.judged.as_ref() {
        match run_controls::history_dim(input.state, judged) {
            Ok((dim, plan)) => {
                dims.push(dim);
                history = Some(plan);
            }
            Err(Recorded::Stored { record, .. }) => progress.record = *record,
            Err(Recorded::Refused(refusal)) => {
                return Err(Stop::refused(GateRefusal::RunPolicy(Box::new(refusal))));
            }
            // Never answered before an append.
            Err(Recorded::Rejudge) => return judge_again(progress),
        }
    }
    // The call's delegated depth binding, written by the call's admission
    // only if every other dimension admits.
    dims.extend(run.depth_binding.as_ref().map(|b| b.dim(input.tenant_id)));
    progress.plan = Some(ModelPlan {
        dims,
        caps,
        history,
    });
    Ok(())
}

/// A model call its own admission answered: recorded from the answer of
/// its history dimension, as any step's admission records it.
async fn model_recorded(
    input: &GateInput<'_>,
    progress: &mut Progress,
    history: Option<crate::services::run_history::AppendPlan>,
    admission: ModelAdmission,
    proof: Enforcing,
) -> StepResult {
    let (Some(plan), Some(judged)) = (history, progress.judged.as_mut()) else {
        return Ok(());
    };
    let (admitted, answer) = match admission {
        ModelAdmission::Admitted(answer) => (true, answer),
        ModelAdmission::HistoryRefused(answer) => (false, answer),
    };
    match run_controls::model_call_recorded(input.state, judged, &plan, admitted, &answer).await {
        Recorded::Stored { event, record } => {
            // A model call delegates to no agent card.
            durable_decision(
                input,
                progress,
                event.map(|e| *e),
                None,
                Some(*record),
                proof,
            )
            .await
        }
        Recorded::Rejudge => judge_again(progress),
        Recorded::Refused(refusal) => Err(Stop::refused(GateRefusal::RunPolicy(Box::new(refusal)))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::usage::CapabilityAccess;

    /// A state whose database is never reached: the cases below stop or
    /// pass before any step reads.
    fn offline_state() -> SharedState {
        let db = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgresql://nobody@127.0.0.1:1/nothing")
            .expect("a lazy pool");
        std::sync::Arc::new(crate::services::AppState::new(
            crate::config::AppConfig::for_test("postgresql://nobody@127.0.0.1:1/nothing".into()),
            db,
            None,
            reqwest::Client::new(),
            crate::services::upstream_send::ProviderClient::for_local_upstreams()
                .expect("a provider client"),
            crate::services::telemetry::TelemetryState {
                prometheus_handle: None,
            },
        ))
    }

    fn judged() -> AuthContext {
        use crate::models::auth::{AuthType, make_auth_context};
        use crate::services::identity_policy::{IdentityVerdict, Outcome};
        let mut auth = make_auth_context(AuthType::ApiKey, "t");
        auth.identity_verdict = Some(IdentityVerdict {
            outcome: Outcome::Met,
            reason: None,
            required: crate::models::auth::CredentialAssurance::Key,
            network: None,
        });
        auth
    }

    /// The run a surface derived from the request's call chain: every hold
    /// a case asks for names it, as a surface's does.
    fn root_run() -> RunScope {
        RunScope {
            depth_source: crate::services::run_identity::DepthSource::Root,
            run_id: "root".into(),
            parent_task_id: None,
            root_kind: None,
            depth: 0,
            principal_ref: None,
            starts_run: false,
            continuity: crate::services::run_identity::Continuity::Asserted,
            handle_ai_system_id: None,
            caller: crate::services::run_continuity::CallerClass::Principal,
            opened_by: "api".into(),
            depth_binding: None,
        }
    }

    /// How the call is shaped: one that no step reads for, one the run step
    /// refuses without reading (a step that names no run), and one whose
    /// surface holds it.
    #[derive(Clone, Copy)]
    enum Shape {
        Clear,
        RefusedByRun,
        HeldBySurface,
    }

    async fn ask(effect: GateEffect, shape: Shape) -> GateOutcome {
        ask_as(
            effect,
            shape,
            GateSurface::Extension("runtime_hooks"),
            None,
            None,
        )
        .await
    }

    async fn ask_as(
        effect: GateEffect,
        shape: Shape,
        surface: GateSurface,
        extension_hold: Option<(&str, &str)>,
        extension_refusal: Option<&crate::services::policy_attachments::AttachmentRefusal>,
    ) -> GateOutcome {
        let state = offline_state();
        let auth = judged();
        let approvals = RequestApprovals::default();
        decide(GateInput {
            state: &state,
            auth: Judged::of(&auth).expect("judged"),
            run: None,
            step: matches!(shape, Shape::RefusedByRun).then_some(StepKind::Action),
            tenant_id: "t",
            group_id: None,
            surface,
            action: "host:tool",
            action_name: "tool",
            price: crate::services::tool_pricing::StepPrice::NotPriceable,
            policy_args: None,
            data_scope_name: None,
            delegates: false,
            call_kind: CallKind::SideEffecting,
            grant: None,
            access: match shape {
                Shape::HeldBySurface => Access::Hold {
                    window: Some(60),
                    metadata: None,
                },
                Shape::Clear | Shape::RefusedByRun => Access::None,
            },
            attachment: None,
            extension_hold,
            extension_refusal,
            argument: None,
            scope: None,
            approvals: &approvals,
            hold: HoldSpec {
                scope_ref: "tool",
                capability_type: "tool",
                capability_name: "tool",
                groups: &[],
                call_arguments: None,
                binding: None,
                subject: None,
                run: root_run(),
                downstream: None,
            },
            pass: Pass::Execute,
            correlation_id: "c",
            provenance: crate::services::run_history::Provenance::GatewayObserved,
            effect,
            activation: &crate::services::skill_activation::NOT_PRESENTED,
        })
        .await
    }

    /// A gateway surface's step names what the gateway observed; one that
    /// reports another provenance is refused at the run step, before any
    /// read. Only an extension's surface may report one.
    #[tokio::test]
    async fn only_an_extension_reports_a_step_it_did_not_observe() {
        use crate::services::run_history::Provenance;
        let state = offline_state();
        let auth = judged();
        let approvals = RequestApprovals::default();
        let run = root_run();
        let outcome = decide(GateInput {
            state: &state,
            auth: Judged::of(&auth).expect("judged"),
            run: Some(&run),
            step: Some(StepKind::Action),
            tenant_id: "t",
            group_id: None,
            surface: GateSurface::Mcp,
            action: "mcp:s/t",
            action_name: "mcp:s/t",
            price: crate::services::tool_pricing::StepPrice::NotPriceable,
            policy_args: None,
            data_scope_name: None,
            delegates: false,
            call_kind: CallKind::SideEffecting,
            grant: None,
            access: Access::None,
            attachment: None,
            argument: None,
            scope: None,
            approvals: &approvals,
            hold: HoldSpec {
                scope_ref: "s",
                capability_type: "tool",
                capability_name: "t",
                groups: &[],
                call_arguments: None,
                binding: None,
                subject: None,
                run: run.clone(),
                downstream: None,
            },
            extension_hold: None,
            extension_refusal: None,
            pass: Pass::Execute,
            correlation_id: "c",
            provenance: Provenance::HostReported,
            effect: GateEffect::Enforce,
            activation: &crate::services::skill_activation::NOT_PRESENTED,
        })
        .await;
        let GateOutcome::Refused {
            refusal: GateRefusal::Run(RunRefusal::CapReached(block)),
            ..
        } = outcome
        else {
            panic!("refused at the run step");
        };
        assert_eq!(
            block.message,
            "Refused: this call's provenance is not its surface's"
        );
    }

    /// `Evaluated` is the answer iff the effect is `Evaluate`.
    #[tokio::test]
    async fn only_an_evaluation_answers_evaluated() {
        for shape in [Shape::Clear, Shape::RefusedByRun] {
            let enforced = ask(GateEffect::Enforce, shape).await;
            assert!(
                !matches!(enforced, GateOutcome::Evaluated(_)),
                "an enforced call is never answered as an evaluation"
            );
            let evaluated = ask(GateEffect::Evaluate, shape).await;
            assert!(
                matches!(evaluated, GateOutcome::Evaluated(_)),
                "an evaluation is always answered as one"
            );
        }
        let evaluated = ask(GateEffect::Evaluate, Shape::HeldBySurface).await;
        assert!(matches!(evaluated, GateOutcome::Evaluated(_)));
    }

    /// The evaluation stops where the enforced call stops, with its refusal.
    #[tokio::test]
    async fn an_evaluation_is_refused_where_the_enforced_call_is() {
        let GateOutcome::Refused { refusal, .. } =
            ask(GateEffect::Enforce, Shape::RefusedByRun).await
        else {
            panic!("the enforced call is refused");
        };
        let GateOutcome::Evaluated(e) = ask(GateEffect::Evaluate, Shape::RefusedByRun).await else {
            panic!("an evaluation");
        };
        let WouldBe::Refused(would) = e.would else {
            panic!("would be refused: {:?}", e.would);
        };
        assert_eq!(would.step(), refusal.step());
        assert_eq!(format!("{would:?}"), format!("{refusal:?}"));
        assert!(e.holds.is_empty() && e.run_policy.is_none());
    }

    #[tokio::test]
    async fn a_clear_call_would_proceed() {
        let GateOutcome::Evaluated(e) = ask(GateEffect::Evaluate, Shape::Clear).await else {
            panic!("an evaluation");
        };
        assert!(matches!(e.would, WouldBe::Proceed), "{:?}", e.would);
        assert!(matches!(
            ask(GateEffect::Enforce, Shape::Clear).await,
            GateOutcome::Proceed(_)
        ));
    }

    /// A hold is reported, not raised: the approval queue (the database,
    /// unreachable here) is never asked.
    #[tokio::test]
    async fn an_evaluation_reports_the_hold_and_raises_none() {
        let GateOutcome::Evaluated(e) = ask(GateEffect::Evaluate, Shape::HeldBySurface).await
        else {
            panic!("an evaluation");
        };
        let WouldBe::Hold { reasons } = e.would else {
            panic!("would be held: {:?}", e.would);
        };
        assert_eq!(reasons.len(), 1);
        assert!(matches!(
            reasons[0],
            HoldReason::Access {
                window: Some(60),
                ..
            }
        ));
        assert_eq!(reasons[0].step(), GateStep::AutonomyAndGrants);
        assert_eq!(e.holds.len(), 1);
    }

    /// A hold an extension's own policies asked for (an ACS escalation) is
    /// the gate's one hold, reported as a policy attachment's, at the
    /// policy attachments step.
    #[tokio::test]
    async fn an_extensions_own_hold_is_the_gates_one_hold() {
        let GateOutcome::Evaluated(e) = ask_as(
            GateEffect::Evaluate,
            Shape::Clear,
            GateSurface::Extension("runtime_hooks"),
            Some(("acs:att:p", "needs_underwriter")),
            None,
        )
        .await
        else {
            panic!("an evaluation");
        };
        let WouldBe::Hold { reasons } = e.would else {
            panic!("would be held: {:?}", e.would);
        };
        assert_eq!(reasons.len(), 1, "{reasons:?}");
        let HoldReason::Attachment { policy_ref, reason } = &reasons[0] else {
            panic!("an attachment's hold: {reasons:?}");
        };
        assert_eq!(
            (policy_ref.as_str(), reason.as_str()),
            ("acs:att:p", "needs_underwriter")
        );
        assert_eq!(reasons[0].step(), GateStep::PolicyAttachments);
        // With the surface's own hold too: still one hold, for both reasons.
        let GateOutcome::Evaluated(e) = ask_as(
            GateEffect::Evaluate,
            Shape::HeldBySurface,
            GateSurface::Extension("runtime_hooks"),
            Some(("acs:att:p", "needs_underwriter")),
            None,
        )
        .await
        else {
            panic!("an evaluation");
        };
        let WouldBe::Hold { reasons } = e.would else {
            panic!("would be held: {:?}", e.would);
        };
        assert_eq!(reasons.len(), 2, "{reasons:?}");
        assert!(
            matches!(reasons[0], HoldReason::Attachment { .. })
                && matches!(reasons[1], HoldReason::Access { .. }),
            "{reasons:?}"
        );
    }

    /// Only an extension's surface names a hold of its own policies: a
    /// gateway surface naming one is refused at the policy attachments
    /// step (fail closed), enforced or evaluated.
    #[tokio::test]
    async fn only_an_extension_names_a_hold_of_its_own_policies() {
        for effect in [GateEffect::Enforce, GateEffect::Evaluate] {
            let outcome = ask_as(
                effect,
                Shape::Clear,
                GateSurface::Mcp,
                Some(("acs:att:p", "needs_underwriter")),
                None,
            )
            .await;
            let refusal = match outcome {
                GateOutcome::Refused { refusal, .. } => refusal,
                GateOutcome::Evaluated(Evaluation {
                    would: WouldBe::Refused(refusal),
                    ..
                }) => refusal,
                _ => panic!("refused at the policy attachments step"),
            };
            assert!(
                matches!(refusal, GateRefusal::PolicyAttachment(_)),
                "{refusal:?}"
            );
        }
    }

    fn acs_denied() -> crate::services::policy_attachments::AttachmentRefusal {
        crate::services::policy_attachments::AttachmentRefusal {
            code: "ACS_POLICY_DENIED",
            sentence: "A letter must not promise an outcome".to_owned(),
            docs_path: "/runtime-hooks/acs-policies#acs_policy_denied",
            policy_ref: "acs:att:p".to_owned(),
            judged: Vec::new(),
        }
    }

    /// An extension's own policies refused the step before the gate: the
    /// gate refuses it with that refusal, as the policy attachments step's,
    /// enforced or evaluated.
    #[tokio::test]
    async fn an_extensions_own_refusal_is_the_gates_refusal() {
        let denied = acs_denied();
        for effect in [GateEffect::Enforce, GateEffect::Evaluate] {
            let outcome = ask_as(
                effect,
                Shape::Clear,
                GateSurface::Extension("runtime_hooks"),
                None,
                Some(&denied),
            )
            .await;
            let refusal = match outcome {
                GateOutcome::Refused { refusal, .. } => refusal,
                GateOutcome::Evaluated(Evaluation {
                    would: WouldBe::Refused(refusal),
                    ..
                }) => refusal,
                _ => panic!("refused with the extension's refusal"),
            };
            let GateRefusal::PolicyAttachment(r) = &refusal else {
                panic!("the policy attachments' refusal: {refusal:?}");
            };
            assert_eq!(r, &denied);
            assert_eq!(refusal.step(), GateStep::PolicyAttachments);
        }
        // Over an escalation of the same step: the refusal wins.
        let outcome = ask_as(
            GateEffect::Enforce,
            Shape::Clear,
            GateSurface::Extension("runtime_hooks"),
            Some(("acs:att:p", "needs_underwriter")),
            Some(&denied),
        )
        .await;
        assert!(
            matches!(
                &outcome,
                GateOutcome::Refused { refusal: GateRefusal::PolicyAttachment(r), .. } if r == &denied
            ),
            "refused, not held"
        );
    }

    /// The extension's refusal is given once the run step has checked the
    /// step (so that a history-keeping system records it): a step the run
    /// step refuses is refused for its run.
    #[tokio::test]
    async fn an_extensions_refusal_comes_after_the_run_step() {
        let denied = acs_denied();
        let outcome = ask_as(
            GateEffect::Enforce,
            Shape::RefusedByRun,
            GateSurface::Extension("runtime_hooks"),
            None,
            Some(&denied),
        )
        .await;
        assert!(
            matches!(
                outcome,
                GateOutcome::Refused {
                    refusal: GateRefusal::Run(_),
                    ..
                }
            ),
            "refused at the run step"
        );
    }

    /// A refused step's record names the policy attachment that refused it,
    /// for the step's row; a refusal no policy gave by name (attachments
    /// that cannot be judged) names none.
    #[tokio::test]
    async fn a_refused_steps_record_names_the_policy_that_refused_it() {
        let denied = acs_denied();
        let outcome = ask_as(
            GateEffect::Enforce,
            Shape::Clear,
            GateSurface::Extension("runtime_hooks"),
            None,
            Some(&denied),
        )
        .await;
        let GateOutcome::Refused {
            refusal: GateRefusal::PolicyAttachment(r),
            record,
            ..
        } = outcome
        else {
            panic!("refused by the policy attachments");
        };
        assert_eq!(r, denied);
        assert_eq!(record.attachment_policy_refs, vec![denied.policy_ref]);

        let outcome = ask_as(
            GateEffect::Enforce,
            Shape::Clear,
            GateSurface::Mcp,
            None,
            Some(&acs_denied()),
        )
        .await;
        let GateOutcome::Refused { record, .. } = outcome else {
            panic!("refused as attachments that cannot be judged");
        };
        assert!(record.attachment_policy_refs.is_empty(), "{record:?}");
    }

    /// Only an extension's surface names a refusal of its own policies: a
    /// gateway surface naming one is refused as policies that cannot be
    /// judged (fail closed), enforced or evaluated.
    #[tokio::test]
    async fn only_an_extension_names_a_refusal_of_its_own_policies() {
        let denied = acs_denied();
        for effect in [GateEffect::Enforce, GateEffect::Evaluate] {
            let outcome = ask_as(effect, Shape::Clear, GateSurface::Mcp, None, Some(&denied)).await;
            let refusal = match outcome {
                GateOutcome::Refused { refusal, .. } => refusal,
                GateOutcome::Evaluated(Evaluation {
                    would: WouldBe::Refused(refusal),
                    ..
                }) => refusal,
                _ => panic!("refused at the policy attachments step"),
            };
            let GateRefusal::PolicyAttachment(r) = &refusal else {
                panic!("the policy attachments' refusal: {refusal:?}");
            };
            assert_eq!(
                r,
                &crate::services::policy_attachments::AttachmentRefusal::unavailable()
            );
        }
    }

    /// The policy attachments' refusal is given once the run step has
    /// checked the step (so that a history-keeping system records it), and
    /// is the answer even where the run step refuses the step too: step 2
    /// refused it, as the order says. (An extension's own refusal yields to
    /// the run step's: `an_extensions_refusal_comes_after_the_run_step`.)
    #[tokio::test]
    async fn the_attachments_refusal_is_the_answer_over_the_run_steps() {
        for effect in [GateEffect::Enforce, GateEffect::Evaluate] {
            let outcome = ask_as(
                effect,
                Shape::RefusedByRun,
                GateSurface::Mcp,
                Some(("acs:att:p", "needs_underwriter")),
                None,
            )
            .await;
            let refusal = match outcome {
                GateOutcome::Refused { refusal, .. } => refusal,
                GateOutcome::Evaluated(Evaluation {
                    would: WouldBe::Refused(refusal),
                    ..
                }) => refusal,
                _ => panic!("refused"),
            };
            let GateRefusal::PolicyAttachment(r) = &refusal else {
                panic!("the policy attachments' refusal, not the run's: {refusal:?}");
            };
            assert_eq!(
                r,
                &crate::services::policy_attachments::AttachmentRefusal::unavailable()
            );
            assert_eq!(refusal.step(), GateStep::PolicyAttachments);
        }
    }

    #[test]
    fn the_order_is_the_one_the_docs_state() {
        assert_eq!(
            ORDER.map(GateStep::as_str),
            [
                "identity",
                "policy_attachments",
                "run",
                "autonomy_and_grants",
                "argument_policy",
                "data_scope",
                "run_policy",
                "approval",
                "dispatch",
            ]
        );
    }

    #[test]
    fn only_a_stored_verdict_that_did_not_refuse_is_judged() {
        use crate::models::auth::{AuthType, make_auth_context};
        use crate::services::identity_policy::{IdentityVerdict, Outcome};
        let mut auth = make_auth_context(AuthType::ApiKey, "t");
        assert_eq!(Judged::of(&auth).unwrap_err(), NotJudged::Unjudged);
        let verdict = |outcome| IdentityVerdict {
            outcome,
            reason: None,
            required: crate::models::auth::CredentialAssurance::Key,
            network: None,
        };
        auth.identity_verdict = Some(verdict(Outcome::Refused));
        assert_eq!(Judged::of(&auth).unwrap_err(), NotJudged::Refused);
        for outcome in [Outcome::Met, Outcome::BelowPolicy, Outcome::Exempt] {
            auth.identity_verdict = Some(verdict(outcome));
            assert!(Judged::of(&auth).is_ok(), "{outcome:?}");
        }
    }

    #[test]
    fn surfaces_book_and_hold_under_their_names() {
        assert_eq!(GateSurface::Mcp.booking(), Some(BookingSurface::Mcp));
        assert_eq!(GateSurface::System.booking(), Some(BookingSurface::System));
        assert_eq!(GateSurface::Skill.booking(), Some(BookingSurface::Skill));
        assert_eq!(GateSurface::A2a.booking(), Some(BookingSurface::A2a));
        assert_eq!(
            GateSurface::Extension("runtime_hooks").booking(),
            Some(BookingSurface::Extension("runtime_hooks"))
        );
        assert_eq!(
            GateSurface::Extension("runtime_hooks")
                .booking()
                .map(BookingSurface::as_str),
            Some("runtime_hooks")
        );
        // A name that is no surface name, or one of the gateway's own, books
        // nothing (and its step is refused).
        for bad in [
            "",
            "x",
            "Hooks",
            "run-hooks",
            "mcp",
            "a2a",
            "skill",
            "system",
            "a_name_of_thirty_three_characters",
        ] {
            assert_eq!(GateSurface::Extension(bad).booking(), None, "{bad:?}");
        }
        assert_eq!(GateSurface::System.approval_surface(), "mcp");
        assert_eq!(GateSurface::Skill.approval_surface(), "skill");
        assert_eq!(GateSurface::A2a.approval_surface(), "a2a");
        assert_eq!(
            GateSurface::Extension("runtime_hooks").approval_surface(),
            "runtime_hooks"
        );
    }

    fn res(access: CapabilityAccess, window: Option<i32>) -> CapabilityAccessResolution {
        CapabilityAccessResolution {
            access,
            hold_window_seconds: window,
        }
    }

    /// The tool stays `enabled` (no hold on its own), but the operator set
    /// approval_timeout_seconds, so a hold another plane asks for gives the
    /// approver more than the default.
    #[test]
    fn an_enabled_filter_with_a_window_lends_it_to_the_hold() {
        let v = mcp_capability_verdict("tool", "t", &res(CapabilityAccess::Allowed, Some(3600)))
            .unwrap();
        assert_eq!((v.hold, v.window), (false, Some(3600)));
    }

    /// No literal default: the hold takes the group / tenant / platform
    /// window from `approval_window::resolve`.
    #[test]
    fn an_enabled_filter_without_a_window_states_none() {
        let v = mcp_capability_verdict("tool", "t", &res(CapabilityAccess::Allowed, None)).unwrap();
        assert_eq!((v.hold, v.window), (false, None));
    }

    #[test]
    fn an_approval_required_filter_holds_on_its_own_window() {
        let v = mcp_capability_verdict(
            "tool",
            "t",
            &res(
                CapabilityAccess::ApprovalRequired {
                    window_seconds: Some(900),
                },
                Some(60),
            ),
        )
        .unwrap();
        assert_eq!((v.hold, v.window), (true, Some(900)));
    }

    #[test]
    fn a_disabled_capability_refuses_whatever_else_asks() {
        let refused =
            mcp_capability_verdict("tool", "wire", &res(CapabilityAccess::Denied, Some(3600)))
                .unwrap_err();
        match refused {
            GrantRefusal::CapabilityDisabled { message } => assert_eq!(
                message,
                "Access denied: tool 'wire' is disabled for your group"
            ),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_non_positive_window_is_not_a_window() {
        assert_eq!(
            policy_hold_window(&CapabilityAccess::Allowed, Some(0)),
            None
        );
        assert_eq!(
            policy_hold_window(&CapabilityAccess::Allowed, Some(-5)),
            None
        );
        assert_eq!(
            policy_hold_window(&CapabilityAccess::Allowed, Some(86400)),
            Some(86400)
        );
        assert_eq!(
            policy_hold_window(
                &CapabilityAccess::ApprovalRequired {
                    window_seconds: None
                },
                None
            ),
            None
        );
        assert_eq!(
            policy_hold_window(
                &CapabilityAccess::ApprovalRequired {
                    window_seconds: Some(0)
                },
                Some(30)
            ),
            Some(30)
        );
    }

    fn band() -> Violation {
        Violation {
            policy_id: "p1".into(),
            policy_revision: Some(1),
            policy_name: "payments-threshold".into(),
            tool: "pay".into(),
            argument_key: "amount".into(),
            analyzer: "json".into(),
            rule: "max_amount".into(),
            message: "amount 8000 exceeds 1000".into(),
            severity: Severity::ApprovalRequired,
            field: Some("amount".into()),
            observed: Some(8000.0),
            threshold: Some(1000.0),
            facts: Default::default(),
        }
    }

    /// One hold tells the approver everything that asked: the band's detail
    /// and the access plane's, merged; the plane's detail only when it asked.
    #[test]
    fn the_hold_carries_what_every_plane_that_asked_says() {
        let none = AccessVerdict::default();
        assert_eq!(hold_metadata(None, &none, None), None);
        assert_eq!(
            hold_metadata(Some(&band()), &none, None),
            Some(band().approval_metadata())
        );
        let mode = AccessVerdict {
            hold: true,
            window: Some(600),
            metadata: Some(serde_json::json!({"execution_mode": {"required_by": ["group"]}})),
        };
        let merged = hold_metadata(Some(&band()), &mode, None).unwrap();
        assert_eq!(merged["policy_name"], "payments-threshold");
        assert_eq!(merged["execution_mode"]["required_by"][0], "group");
        assert_eq!(
            hold_metadata(None, &mode, None),
            Some(serde_json::json!({"execution_mode": {"required_by": ["group"]}}))
        );
        let lent_only = AccessVerdict {
            hold: false,
            ..mode
        };
        assert_eq!(hold_metadata(None, &lent_only, None), None);
    }
    /// A model call's plan carries the first walk's warnings: the walk that
    /// resumes from it after the call's admission answers with every
    /// warning of the call, not only those of the steps it walks again.
    #[tokio::test]
    async fn a_model_call_keeps_its_first_walks_warnings_through_its_admission() {
        use crate::services::policy_attachments::AttachmentWarning;
        let state = offline_state();
        let auth = judged();
        let approvals = RequestApprovals::default();
        let run = root_run();
        let input = GateInput {
            state: &state,
            auth: Judged::of(&auth).expect("judged"),
            run: Some(&run),
            step: Some(StepKind::ModelCall),
            tenant_id: "t",
            group_id: None,
            surface: GateSurface::Llm,
            action: "llm:m",
            action_name: "llm:m",
            price: crate::services::tool_pricing::StepPrice::NotPriceable,
            policy_args: None,
            data_scope_name: None,
            delegates: false,
            call_kind: CallKind::SideEffecting,
            grant: None,
            access: Access::None,
            attachment: None,
            argument: None,
            scope: None,
            approvals: &approvals,
            hold: HoldSpec {
                scope_ref: "m",
                capability_type: "llm_call",
                capability_name: "m",
                groups: &[],
                call_arguments: None,
                binding: None,
                subject: None,
                run: run.clone(),
                downstream: None,
            },
            extension_hold: None,
            extension_refusal: None,
            pass: Pass::Execute,
            correlation_id: "c",
            provenance: crate::services::run_history::Provenance::GatewayObserved,
            effect: GateEffect::Enforce,
            activation: &crate::services::skill_activation::NOT_PRESENTED,
        };
        let warned = AttachmentWarning {
            policy_ref: "acs-1".into(),
            message: "the prompt names a customer".into(),
        };
        let mut first = Progress {
            warnings: vec![
                Warning::AttachmentWarn(warned.clone()),
                Warning::RunPolicyWarn(vec!["rp-1".into()]),
            ],
            ..Progress::default()
        };
        let plan = AdmitPlan {
            dims: Vec::new(),
            caps: Default::default(),
            history: None,
            proof: input.enforcing().expect("enforced"),
            walk: carried(&mut first),
        };
        let GateOutcome::Proceed(proceed) =
            model_call_admitted(input, plan, ModelAdmission::Admitted(Vec::new())).await
        else {
            panic!("the admitted call proceeds");
        };
        assert!(proceed.plan.is_none(), "admitted once");
        let attachment: Vec<_> = proceed
            .warnings
            .iter()
            .filter_map(|w| match w {
                Warning::AttachmentWarn(a) => Some(a.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(attachment, vec![warned], "{:?}", proceed.warnings);
        let run_policy: Vec<_> = proceed
            .warnings
            .iter()
            .filter_map(|w| match w {
                Warning::RunPolicyWarn(ids) => Some(ids.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(run_policy, vec![vec!["rp-1".to_string()]]);
    }

    fn transformed(policy_ref: &str) -> crate::services::policy_attachments::AttachmentRef {
        crate::services::policy_attachments::AttachmentRef {
            id: format!("att-{policy_ref}"),
            version: 1,
            policy: "p".into(),
            decision: crate::services::policy_attachments::TRANSFORM_DECISION,
            would_be: false,
            applied: true,
            policy_ref: policy_ref.into(),
        }
    }

    #[test]
    fn the_transform_is_named_by_the_policies_whose_transform_it_carries() {
        let mut shadow = transformed("vendor:shadow");
        shadow.would_be = true;
        shadow.applied = false;
        let mut allowed = transformed("vendor:allow");
        allowed.decision = "allow";
        let judged = vec![allowed, transformed("vendor:redact"), shadow.clone()];
        // Enforced: the policy that acted, not one that only evaluated, nor
        // one that let the call through unchanged.
        let (by, apart) = transform_refs(&judged, GateEffect::Enforce, true).expect("named");
        assert!(apart.is_empty());
        assert_eq!(
            by.iter().map(|r| r.policy_ref.as_str()).collect::<Vec<_>>(),
            ["vendor:redact"]
        );
        // An evaluation: what would transform the call under enforce, and
        // apart from it the evaluate-only transform.
        let (by, apart) = transform_refs(&judged, GateEffect::Evaluate, true).expect("named");
        assert_eq!(
            by.iter().map(|r| r.policy_ref.as_str()).collect::<Vec<_>>(),
            ["vendor:redact"]
        );
        assert_eq!(
            apart
                .iter()
                .map(|r| r.policy_ref.as_str())
                .collect::<Vec<_>>(),
            ["vendor:shadow"]
        );
        // Nothing transformed: nothing is named, whatever the decisions.
        assert!(
            transform_refs(&judged, GateEffect::Enforce, false)
                .unwrap()
                .0
                .is_empty()
        );
    }

    #[test]
    fn a_transform_no_policy_names_is_a_defect_of_the_implementation() {
        // Transformed arguments with no policy that transformed them.
        assert!(transform_refs(&[], GateEffect::Enforce, true).is_err());
        let mut shadow = transformed("vendor:shadow");
        shadow.would_be = true;
        assert!(transform_refs(&[shadow], GateEffect::Enforce, true).is_err());
        // A transforming policy without a reference to name it by.
        assert!(transform_refs(&[transformed("")], GateEffect::Enforce, true).is_err());
        assert!(
            transform_refs(
                &[transformed("vendor:a"), transformed("")],
                GateEffect::Enforce,
                true
            )
            .is_err()
        );
    }
}
