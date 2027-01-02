// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The run-scoped controls, as ONE verdict every governed surface asks for.
//!
//! Two controls are scoped to a run rather than to a caller: the run budget
//! (`run_budget`) and an operator's abort
//! (`run_intervention`). Both answer "may *this run* take another step", and
//! neither cares how the caller authenticated.
//!
//! They used to be called separately at each surface, and each surface put
//! them beside its autonomy gate — which lives in the NON-agent branch,
//! because for an agent principal autonomy runs inside `decide_for_agent`.
//! So an agent-keyed call skipped the run caps on MCP, the LLM path and A2A
//! v1: the callers the run budget exists for were the ones it did not reach.
//! Nothing asked for that exemption; the sites were chosen by where the
//! autonomy call happened to be.
//!
//! [`check`] is the single place those two decisions are made. Each surface
//! calls it once, before its authorization planes (so a stopped run cannot
//! even queue an approval), and maps the [`RunRefusal`] onto its own wire
//! shape and audit row. The `run_controls_parity` integration suite drives
//! every surface × {agent, non-agent} × {aborted, over budget}.
//!
//! [`check`] is also where a step is counted against its run. Each caller
//! states what its step is ([`StepKind`]): a governed step that is not a
//! model call is admitted against the run's action ceiling
//! (`run_budget::TERM_MAX_ACTIONS_PER_RUN`) there, atomically on the shared
//! counters, and the caller holds the admission ([`StepAdmitted`]) until the
//! step is dispatched. A surface cannot ask the run controls without saying
//! whether its step counts; `tests/run_step_guard.rs` lists every answer.
//!
//! A run is also something a credential STARTS, and the group's envelope may
//! cap how many one credential starts in a window
//! (`run_budget::TERM_MAX_NEW_RUNS_PER_WINDOW`): without it a caller stays
//! under every per-run ceiling by putting each step in a run of its own. The
//! caller of [`check`] says who would be starting the step's run if it is
//! new (`run_identity::RunResolution::run_scope`); whether it IS new is
//! decided by the admission that
//! counts it, in the same atomic step as the action. A model call's is in
//! the call's own admission (`llm_preflight`).
//!
//! [`RunScope`] is the other half: the run a step belongs to, carried into
//! anything that outlives the request — chiefly an approval hold, which the
//! run ledger and the live run clock find by its `originating_trace_root_id`.

use axum::http::StatusCode;

use crate::services::autonomy::{CallKind, Verdict};
use crate::services::run_budget::{BookingSurface, RunCapBlock};
use crate::services::run_continuity::CallerClass;
use crate::services::run_identity::{Continuity, RunContext, RunContextReason, RunIdentityRefusal};

/// The run a governed step belongs to, where in it, and how it joined it.
///
/// Every surface derives one from the request's run resolution
/// (`run_identity::RunResolution::run_scope`), so the run step judges the
/// step and every hold it raises can name its run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunScope {
    /// The run's `root_task_id`.
    pub run_id: String,
    /// This step's own task id — the parent of anything it spawns, including
    /// the decision row an approver's verdict writes.
    pub parent_task_id: Option<String>,
    /// `trace_root_kind` for a root step; `None` below the root.
    pub root_kind: Option<String>,
    /// The step's effective delegation depth
    /// (`run_identity::RunResolution::depth`), for the run's depth ceiling.
    pub depth: u32,
    /// Where the depth came from: a depth refusal names the floor.
    pub depth_source: crate::services::run_identity::DepthSource,
    /// The caller's principal (`run_identity::principal_ref`).
    pub principal_ref: Option<String>,
    /// Whether this step starts its run if it is new (a minted or asserted
    /// root); a step that continues its run by a chain or a handle does not.
    pub starts_run: bool,
    /// How the step joined its run.
    pub continuity: Continuity,
    /// The AI System a presented handle was opened in.
    pub handle_ai_system_id: Option<String>,
    /// Who the caller is, for continuity.
    pub caller: CallerClass,
    /// How the run was opened (`api`, `first_call`, an extension's name).
    pub opened_by: String,
    /// The binding of the principal's delegated depth floor this step makes
    /// once admitted (`run_identity::depth_binding`): a verified chain at
    /// depth 1 or more binds the principal in the chain's run at that depth.
    /// It is a dimension of the step's ONE admission, so a refused step
    /// binds nothing. `None` for any other step, and on a surface that
    /// binds after its own later refusals.
    pub depth_binding: Option<crate::services::run_identity::DepthBinding>,
}

impl RunScope {
    /// The principal that starts the step's run if it is new.
    pub fn starter(&self) -> Option<&str> {
        self.principal_ref.as_deref().filter(|_| self.starts_run)
    }
}

/// Why a run may not take another step.
#[derive(Debug, Clone, PartialEq)]
pub enum RunRefusal {
    /// The run has reached one of its declared ceilings.
    CapReached(Box<RunCapBlock>),
    /// An operator stopped the run. Carries the operator-facing message.
    Aborted(&'static str),
    /// The step would start a run, and its principal has started as many
    /// as its group allows in the window. A rate refusal: the block every
    /// rate limit of the surface answers with.
    TooManyNewRuns(Box<crate::services::usage::McpRateLimitBlock>),
    /// The step would open a run, and its principal holds as many open as
    /// its group allows (`max_open_runs_per_principal`). A run-cap refusal.
    TooManyOpenRuns(Box<RunCapBlock>),
    /// The run context: continuity the system requires and the request did
    /// not present (`428 RUN_CONTEXT_REQUIRED`), a handle of another AI
    /// System (`403 RUN_PRINCIPAL_MISMATCH`), the run admission's refusal
    /// (`403` with its code) or its silence (`503`).
    Context(RunIdentityRefusal),
    /// An operator held the step's principal and the step is
    /// side-effecting: the autonomy refusal, with its own message.
    PrincipalHeld,
    /// The run requires a declared price for this kind of call
    /// (`run_budget::TERM_REQUIRE_TOOL_PRICES`,
    /// `run_budget::TERM_REQUIRE_RESOURCE_PRICES`), and nothing prices it.
    ToolPriceRequired(Box<PriceRequired>),
    /// The step's declared price is above the tenant's maximum price per
    /// call, or above the installation's ceiling (`tool_pricing::PriceLimit`).
    ToolPriceAboveLimit(Box<PriceAboveLimit>),
    /// A priced step's price does not fit under its group's dollar budget
    /// (its own, or a budgeted ancestor's subtree) or its conversation's
    /// cost ceiling: admitted with the step, never read and compared.
    SpendLimit(Box<SpendBlock>),
    /// The skill activation layer (`skill_activation`): a presented handle
    /// that fails a check, a requirement the call does not meet, a revoked
    /// skill that stops the run, its state unreadable where it decides.
    SkillActivation(Box<crate::services::skill_activation::Refusal>),
    /// The tenant's plan has no governed call left (`governed_calls`), or its
    /// share of skill runs is in use (`tenant_limits`): it answers for the
    /// tenant, not for the run.
    PlanCalls(Box<crate::services::tenant_gate::TenantBlock>),
}

impl RunRefusal {
    /// A run ceiling was reached (boxed: it keeps every `Result` of the run
    /// controls small).
    pub fn cap_reached(block: RunCapBlock) -> Self {
        RunRefusal::CapReached(Box::new(block))
    }

    /// The principal holds as many open runs as its group allows.
    pub fn too_many_open_runs(block: RunCapBlock) -> Self {
        RunRefusal::TooManyOpenRuns(Box::new(block))
    }

    /// The principal started as many runs as its group allows in the window.
    pub fn too_many_new_runs(block: crate::services::usage::McpRateLimitBlock) -> Self {
        RunRefusal::TooManyNewRuns(Box::new(block))
    }
}

/// Which spend limit refused a priced step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpendScope {
    /// A group's dollar budget, or a budgeted ancestor's subtree budget.
    Budget,
    /// The conversation's cost ceiling (`max_cost_per_session_usd`).
    Session,
}

/// A priced step refused by a spend limit: the limit, what has been spent
/// against it (with what calls in flight hold), and the price.
#[derive(Debug, Clone, PartialEq)]
pub struct SpendBlock {
    pub scope: SpendScope,
    /// The limit's name: `daily_budget`, `monthly_budget`,
    /// `daily_budget_ancestor`, `monthly_budget_ancestor` or
    /// `max_cost_per_session_usd`.
    pub limit_type: String,
    /// The group whose budget refused (the ancestor's for a subtree budget);
    /// empty for the conversation's ceiling.
    pub owner_id: String,
    pub owner_name: String,
    /// The limit and what was spent, micro-USD.
    pub limit_micros: i64,
    pub spent_micros: i64,
    pub price_micros: i64,
    pub kind: crate::services::tool_pricing::PriceKind,
}

/// The `proxy_subtype` of a priced step refused by its group's budget, as
/// every surface records a budget refusal (`rate_limit_<scope>`).
pub const BUDGET_REFUSED_SUBTYPE: &str = "rate_limit_quota";
/// The `proxy_subtype` of a priced step refused by its conversation's ceiling.
pub const SESSION_REFUSED_SUBTYPE: &str = "rate_limit_session";

impl SpendBlock {
    /// "Refused: this group has spent $X of its $Y daily budget
    /// (daily_budget), and this tool call is priced at $P".
    pub fn message(&self) -> String {
        use crate::services::run_budget::usd6;
        let whose = match self.scope {
            SpendScope::Session => "this conversation has spent".to_owned(),
            SpendScope::Budget if self.limit_type.ends_with("_ancestor") => {
                format!("the group '{}' and its subtree have spent", self.owner_name)
            }
            SpendScope::Budget => format!("the group '{}' has spent", self.owner_name),
        };
        let what = match self.limit_type.as_str() {
            t if t.starts_with("daily_") => "daily budget",
            t if t.starts_with("monthly_") => "monthly budget",
            _ => "cost ceiling",
        };
        format!(
            "Refused: {whose} ${} of its ${} {what} ({}), and this {} is priced at ${}",
            usd6(self.spent_micros),
            usd6(self.limit_micros),
            self.limit_type,
            self.kind.noun(),
            usd6(self.price_micros),
        )
    }
}

/// What an unpriced step under a price requirement was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PriceRequired {
    pub kind: crate::services::tool_pricing::PriceKind,
    pub target_id: String,
    pub target_name: String,
    pub item: String,
}

/// The code of a refused unpriced call.
pub const TOOL_PRICE_REQUIRED_CODE: &str = "TOOL_PRICE_REQUIRED";

/// The code of a call priced above the tenant's maximum price per call.
pub const TOOL_PRICE_ABOVE_LIMIT_CODE: &str = "TOOL_PRICE_ABOVE_LIMIT";

/// What a step priced above its limit was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PriceAboveLimit {
    pub kind: crate::services::tool_pricing::PriceKind,
    pub item: String,
    pub price_micros: i64,
    pub limit: crate::services::tool_pricing::PriceLimit,
}

impl PriceAboveLimit {
    pub fn sentence(&self) -> String {
        use crate::services::tool_pricing::amount_string;
        let bound = if self.limit.ceiling_micros < self.limit.tenant_micros {
            "this installation's ceiling on prices (BRUTOR_TOOL_PRICE_CEILING_USD)"
        } else {
            "this tenant's maximum price per call"
        };
        format!(
            "Refused: {} '{}' is priced at ${}, above {bound}, ${}",
            self.kind.noun(),
            self.item,
            amount_string(self.price_micros),
            amount_string(self.limit.effective_micros()),
        )
    }

    /// The refusal in every response family: `TOOL_PRICE_ABOVE_LIMIT`, with
    /// the price kind, the item, its price and the limit beside the code.
    pub fn refusal(&self) -> crate::services::refusal_envelope::Refusal<'static> {
        use crate::services::tool_pricing::amount_string;
        crate::services::refusal_envelope::Refusal {
            status: StatusCode::FORBIDDEN,
            code: TOOL_PRICE_ABOVE_LIMIT_CODE,
            sentence: self.sentence(),
            member: None,
            detail_type: Some("type.brutor.ai/ToolPriceAboveLimit"),
            fields: vec![
                ("price_kind", serde_json::Value::from(self.kind.as_str())),
                ("item", serde_json::Value::from(self.item.clone())),
                (
                    "price_usd",
                    serde_json::Value::from(amount_string(self.price_micros)),
                ),
                (
                    "limit_usd",
                    serde_json::Value::from(amount_string(self.limit.effective_micros())),
                ),
            ],
            header: None,
        }
    }
}

impl PriceRequired {
    /// The requirement term that covers the call's kind.
    pub fn term(&self) -> &'static str {
        if crate::services::tool_pricing::KindSet::TOOL_PRICES.contains(self.kind) {
            crate::services::run_budget::TERM_REQUIRE_TOOL_PRICES
        } else {
            crate::services::run_budget::TERM_REQUIRE_RESOURCE_PRICES
        }
    }

    pub fn sentence(&self) -> String {
        let noun = self.kind.noun();
        format!(
            "Refused: this AI System requires a declared price for every {noun} ({}), and {noun} \
             '{}' on '{}' has none",
            self.term(),
            self.item,
            self.target_name,
        )
    }

    /// The refusal in every response family: `TOOL_PRICE_REQUIRED`, with the
    /// price kind, the target and the item beside the code.
    pub fn refusal(&self) -> crate::services::refusal_envelope::Refusal<'static> {
        crate::services::refusal_envelope::Refusal {
            status: StatusCode::FORBIDDEN,
            code: TOOL_PRICE_REQUIRED_CODE,
            sentence: self.sentence(),
            member: None,
            detail_type: Some("type.brutor.ai/ToolPriceRequired"),
            fields: vec![
                ("price_kind", serde_json::Value::from(self.kind.as_str())),
                ("target_id", serde_json::Value::from(self.target_id.clone())),
                ("item", serde_json::Value::from(self.item.clone())),
            ],
            header: None,
        }
    }
}

/// The `proxy_subtype` of a refused new run: `rate_limit_<scope>`, as every
/// rate refusal is recorded.
pub const NEW_RUN_REFUSED_SUBTYPE: &str = "rate_limit_credential";

impl RunRefusal {
    /// 429 for a ceiling (the run spent what it was allowed), 403 for an
    /// abort or a hold (a person said stop); 503 when the run's limits
    /// cannot be checked; the run context's own status.
    pub fn status(&self) -> StatusCode {
        match self {
            Self::CapReached(b) | Self::TooManyOpenRuns(b) => {
                crate::services::limits::refusal_status(Some(b.term))
            }
            Self::TooManyNewRuns(b) => crate::services::limits::refusal_status(Some(b.limit_type)),
            Self::Aborted(_)
            | Self::PrincipalHeld
            | Self::ToolPriceRequired(_)
            | Self::ToolPriceAboveLimit(_) => StatusCode::FORBIDDEN,
            Self::Context(r) => r.status(),
            Self::SpendLimit(_) => StatusCode::TOO_MANY_REQUESTS,
            Self::SkillActivation(r) => {
                StatusCode::from_u16(r.status()).unwrap_or(StatusCode::FORBIDDEN)
            }
            Self::PlanCalls(b) => b.refusal().status,
        }
    }

    /// The `proxy_subtype` the refusal's audit row carries (sealed `denied`).
    pub fn subtype(&self) -> &'static str {
        match self {
            Self::CapReached(_) | Self::TooManyOpenRuns(_) => {
                crate::constants::proxy_subtype::RUN_CAP_REACHED
            }
            Self::Aborted(_) => crate::constants::proxy_subtype::RUN_ABORTED,
            Self::TooManyNewRuns(_) => NEW_RUN_REFUSED_SUBTYPE,
            Self::Context(_) | Self::SkillActivation(_) => {
                crate::constants::proxy_subtype::ACCESS_DENIED
            }
            Self::PrincipalHeld => crate::constants::proxy_subtype::AUTONOMY_BLOCK,
            Self::ToolPriceRequired(_) => crate::constants::proxy_subtype::TOOL_PRICE_REQUIRED,
            Self::ToolPriceAboveLimit(_) => crate::constants::proxy_subtype::TOOL_PRICE_ABOVE_LIMIT,
            Self::SpendLimit(b) => match b.scope {
                SpendScope::Budget => BUDGET_REFUSED_SUBTYPE,
                SpendScope::Session => SESSION_REFUSED_SUBTYPE,
            },
            Self::PlanCalls(_) => BUDGET_REFUSED_SUBTYPE,
        }
    }

    /// The `error_type` the refusal's audit row carries, where it has one.
    pub fn error_type(&self) -> Option<&'static str> {
        match self {
            Self::Context(r) => Some(r.error_type()),
            Self::PrincipalHeld => Some(crate::services::run_intervention::HELD_ERROR_TYPE),
            Self::SkillActivation(r) => Some(r.error_type()),
            Self::PlanCalls(b) => Some(b.code),
            _ => None,
        }
    }

    /// The rate-limit block of a refused new run, for a surface whose rate
    /// refusals have a shape of their own (JSON-RPC error, `Retry-After`).
    pub fn rate_block(&self) -> Option<&crate::services::usage::McpRateLimitBlock> {
        match self {
            Self::TooManyNewRuns(block) => Some(block),
            _ => None,
        }
    }

    /// The run-context refusal, for a surface's envelope.
    pub fn context(&self) -> Option<&RunIdentityRefusal> {
        match self {
            Self::Context(r) => Some(r),
            _ => None,
        }
    }

    pub fn message(&self) -> String {
        match self {
            Self::CapReached(b) | Self::TooManyOpenRuns(b) => b.message.clone(),
            Self::Aborted(m) => (*m).to_owned(),
            Self::TooManyNewRuns(b) => b.message.clone(),
            Self::Context(r) => r.message(),
            Self::PrincipalHeld => crate::services::run_intervention::HELD_MESSAGE.to_owned(),
            Self::ToolPriceRequired(p) => p.refusal().message(),
            Self::ToolPriceAboveLimit(p) => p.refusal().message(),
            Self::SpendLimit(b) => b.message(),
            Self::SkillActivation(r) => r.message(),
            Self::PlanCalls(b) => b.message.clone(),
        }
    }

    /// A short machine reason, for surfaces whose error envelope carries one.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::CapReached(_) => "run_cap_reached",
            Self::Aborted(_) => "run_aborted",
            Self::TooManyNewRuns(_) => "too_many_new_runs",
            Self::TooManyOpenRuns(_) => "too_many_open_runs",
            Self::Context(r) => r.code(),
            Self::PrincipalHeld => crate::services::run_intervention::HELD_ERROR_TYPE,
            Self::ToolPriceRequired(_) => crate::constants::proxy_subtype::TOOL_PRICE_REQUIRED,
            Self::ToolPriceAboveLimit(_) => crate::constants::proxy_subtype::TOOL_PRICE_ABOVE_LIMIT,
            Self::SpendLimit(b) => match b.scope {
                SpendScope::Budget => "budget_reached",
                SpendScope::Session => "session_cap_reached",
            },
            Self::SkillActivation(r) => r.code(),
            Self::PlanCalls(b) => b.code,
        }
    }

    /// The spend limit a refused priced step did not fit under.
    pub fn spend_limit(&self) -> Option<&SpendBlock> {
        match self {
            Self::SpendLimit(b) => Some(b),
            _ => None,
        }
    }

    /// The price requirement a refused unpriced call broke.
    pub fn price_required(&self) -> Option<&PriceRequired> {
        match self {
            Self::ToolPriceRequired(p) => Some(p),
            _ => None,
        }
    }

    /// The coded refusal of a refusal that has one (a run context, a price
    /// requirement): every response family carries its code and members.
    pub fn coded(&self) -> Option<crate::services::refusal_envelope::Refusal<'static>> {
        match self {
            Self::Context(r) => Some(r.refusal()),
            Self::ToolPriceRequired(p) => Some(p.refusal()),
            Self::ToolPriceAboveLimit(p) => Some(p.refusal()),
            Self::SkillActivation(r) => Some(r.to_refusal()),
            Self::PlanCalls(b) => Some(b.refusal()),
            _ => None,
        }
    }

    /// The answer to the JSON-RPC request `id`, where the tenant's plan is the
    /// reason: `services::tenant_gate` answers those.
    pub fn of_the_plan(&self, id: Option<&serde_json::Value>) -> Option<axum::response::Response> {
        match self {
            Self::PlanCalls(b) => Some(b.rpc_answer(id.cloned().unwrap_or_default())),
            _ => None,
        }
    }

    /// The refusal in the canonical envelope, for a surface whose envelope
    /// is the canonical one (MCP over HTTP): `None` for a refusal with no
    /// code, which the surface answers as it always has.
    pub fn canonical(&self) -> Option<axum::response::Response> {
        self.coded()
            .map(|r| crate::services::refusal_envelope::canonical(&r))
    }

    /// The surface's own refusal `envelope` (built with [`Self::status`] and
    /// [`Self::message`]), carrying a run-context refusal's code, member and
    /// header; any other refusal's envelope as it is.
    pub async fn respond(&self, envelope: axum::response::Response) -> axum::response::Response {
        match self.coded() {
            Some(r) => crate::services::refusal_envelope::respond(&r, envelope).await,
            None => envelope,
        }
    }

    /// Put the refusal on its audit row: the subtype and the `error_type`.
    pub fn apply_to_row(&self, log: &mut crate::models::db::ProxyLogInsert) {
        log.proxy_subtype = Some(self.subtype().to_owned());
        if let Some(error_type) = self.error_type() {
            log.error_type = Some(error_type.to_owned());
        }
        // The unpriced item is what the row is about.
        if let Some(p) = self.price_required() {
            log.mcp_capability_name = Some(p.item.clone());
        }
        if let Self::ToolPriceAboveLimit(p) = self {
            log.mcp_capability_name = Some(p.item.clone());
        }
        // The limit that refused, as a model call's budget refusal names it.
        if let Some(b) = self.spend_limit() {
            log.error_type = Some(match b.scope {
                SpendScope::Budget => format!("budget:{}", b.limit_type),
                SpendScope::Session => format!("session_cap:{}", b.limit_type),
            });
        }
    }
}

/// What a step that asks the run controls is, for the run's counters.
///
/// Every caller of [`check`] states one. The run's action ceiling counts a
/// request the gateway governs that is not a model call, once, on the surface
/// that received it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepKind {
    /// A governed step that is not a model call, asked by the surface that
    /// received the request: an MCP capability call, a system server's tool,
    /// a skill execution, an agent-to-agent hop. Booked on its run (every
    /// action, whether or not a ceiling is declared) and admitted against
    /// the run's action ceiling and its principal's ceilings.
    Action,
    /// A model call (chat, responses, messages, embeddings, media). Counted
    /// in the call's own admission, and never as an action: a chat,
    /// responses or messages call by the run's model-call, token and cost
    /// terms, an embedding or media call by its cost term only
    /// (`run_budget::RunAccounting`). Its principal's ceilings are admitted
    /// in that admission too.
    ModelCall,
    /// Work done for a step the receiving surface has already admitted (a
    /// skill run by a system server's tool or for an agent-to-agent task).
    /// One request is one action: nothing is booked again.
    PartOfAction,
}

/// A step the run controls let through.
///
/// For a [`StepKind::Action`] it holds the unit the step was admitted
/// against. The unit stays spent only once the step is dispatched
/// ([`Self::commit`], or the guard handed to the surface's other holds with
/// [`Self::into_hold`]); dropped before that (a later gate refused or held
/// the step) it goes back, as the surface's rate and quota holds do.
#[must_use = "an admitted action is given back unless it is committed when the step is dispatched"]
#[derive(Default)]
pub struct StepAdmitted {
    action: Option<crate::services::cache::usage_state::HoldGuard>,
    /// The caps the step was judged against (`run_budget::run_caps`): its
    /// system's own, with the run's strictest cost ceiling.
    caps: crate::services::run_budget::RunCaps,
    /// The price the step was admitted with, for every row it writes after
    /// it is dispatched.
    charge: crate::services::tool_pricing::ToolCharge,
}

impl StepAdmitted {
    /// The step is dispatched: its action stays counted.
    pub async fn commit(self) {
        if let Some(hold) = self.action {
            hold.commit().await;
        }
    }

    /// The action's hold, for a surface that ends all of a request's holds
    /// together at dispatch.
    pub fn into_hold(self) -> Option<crate::services::cache::usage_state::HoldGuard> {
        self.action
    }

    /// The caps the step was judged against: its system's own, with the
    /// run's strictest cost ceiling, and its principal's ceilings. A model
    /// call admits its run terms against these.
    pub fn run_caps(&self) -> &crate::services::run_budget::RunCaps {
        &self.caps
    }

    /// The price the step was admitted with.
    pub fn charge(&self) -> crate::services::tool_pricing::ToolCharge {
        self.charge
    }

    /// Split the step for a surface that ends its holds together at
    /// dispatch: the hold to end there, and the step's [`StepCharge`]. A
    /// step whose price is above 0 keeps its hold in the charge, which
    /// settles it on the call's answer.
    pub fn split(
        self,
    ) -> (
        Option<crate::services::cache::usage_state::HoldGuard>,
        StepCharge,
    ) {
        if self.charge.held_micros() > 0 {
            (
                None,
                StepCharge {
                    charge: self.charge,
                    hold: self.action,
                    ..Default::default()
                },
            )
        } else {
            (
                self.action,
                StepCharge {
                    charge: self.charge,
                    hold: None,
                    ..Default::default()
                },
            )
        }
    }
}

/// What a dispatched priced step is charged, settled once its answer is
/// known.
///
/// It holds the step's admission while the call is in flight. When the call
/// leaves it is marked dispatched: from then on a charge dropped without
/// an answer keeps everything (an over-count, never an under-count). A call
/// that never left (`unsent`) gives its price back; an answered one
/// (`answered`) keeps the price when its price is charged on dispatch or its
/// answer was a success, and gives it back otherwise. Every count the step
/// was admitted with (its action unit, its new run) stays either way.
#[derive(Default)]
pub struct StepCharge {
    charge: crate::services::tool_pricing::ToolCharge,
    hold: Option<crate::services::cache::usage_state::HoldGuard>,
    /// How the call went, once settled.
    outcome: Option<crate::services::tool_pricing::Answer>,
    /// The call never ran: nothing is charged and no row records a price.
    unsent: bool,
}

impl StepCharge {
    /// The charge of a step that is not priceable.
    pub fn none() -> Self {
        Self::default()
    }

    pub fn charge(&self) -> crate::services::tool_pricing::ToolCharge {
        self.charge
    }

    /// The call left for the upstream.
    pub fn dispatched(&self) {
        crate::services::governed_calls::passed_on();
        if let Some(hold) = &self.hold {
            hold.mark_dispatched();
        }
    }

    /// The call never reached the upstream (its circuit was open): the price
    /// goes back.
    pub async fn unsent(&mut self) {
        if self.outcome.is_some() {
            return;
        }
        self.unsent = true;
        crate::services::governed_calls::never_left().await;
        if let Some(hold) = self.hold.take() {
            hold.settle_cost(0).await;
        }
    }

    /// The call's answer is `answer`: settle the price (once) and give the
    /// price columns of the row the answer writes.
    pub async fn answered(
        &mut self,
        answer: crate::services::tool_pricing::Answer,
    ) -> crate::services::tool_pricing::PriceColumns {
        if self.unsent {
            return Default::default();
        }
        let answer = *self.outcome.get_or_insert(answer);
        if let Some(hold) = self.hold.take() {
            hold.settle_cost(self.charge.kept_micros(answer)).await;
        }
        self.charge.columns(answer)
    }

    /// The price columns of a row the call writes: what it was settled at;
    /// for a call dispatched and not yet answered, as charged on dispatch;
    /// none for a call that never ran.
    pub fn columns(&self) -> crate::services::tool_pricing::PriceColumns {
        if self.unsent {
            return Default::default();
        }
        self.charge.columns(
            self.outcome
                .unwrap_or(crate::services::tool_pricing::Answer::Success),
        )
    }
}

/// One step asking the run controls.
#[derive(Clone, Copy)]
pub struct Step<'a> {
    /// What the step costs (`tool_pricing`): a priceable call's resolved
    /// price, or `NotPriceable`. A priced call's price is admitted against
    /// the run's cost ceiling with the action; an unpriced one is refused
    /// when the run requires a price for its kind.
    pub price: crate::services::tool_pricing::StepPrice<'a>,
    pub tenant_id: &'a str,
    /// The governing resource group: its chain names the AI System and its
    /// run continuity, its envelope the run's and the principal's ceilings.
    pub group_id: Option<&'a str>,
    /// The step's run and how it joined it.
    pub run: &'a RunScope,
    pub kind: StepKind,
    /// The surface an [`StepKind::Action`] is booked under.
    pub surface: Option<BookingSurface>,
    /// The canonical action (`run_budget::canonical_action`), for booking.
    pub action: Option<&'a str>,
    /// The action as run policies name it (`mcp:<server name>/<tool>`,
    /// `llm:<model>`, …): what an enforced run policy protects.
    pub named_action: Option<&'a str>,
    /// The name the AI System's data scope knows the action by (an MCP
    /// tool's `<server id>/<tool>`, `skill:<name>`, `a2a:<card>`): what
    /// makes it protected. `None` for a model call. Never what a price
    /// refusal names: that is the priced item (`StepPrice::Priced`).
    pub data_scope_name: Option<&'a str>,
    /// Whether the step can change the world (a held principal's
    /// side-effecting steps are refused).
    pub call_kind: CallKind,
}

/// May this run take another step?
///
/// In order, each refusal stopping the step (the read-only verdicts first,
/// the admission last):
///
/// 1. **Continuity**: the run continuity in force for the step's AI System
///    (`run_continuity`) and whether the action is protected.
/// 2. **The handle's AI System**: a handle opened in another AI System (or
///    in one, presented where none governs) is refused.
/// 3. **The run admission** (`AppState::run_admission`), for every step.
/// 4. **The run's caps**: its group's envelope, with the cost ceiling the
///    strictest of every AI System that has taken a step in the run.
/// 5. **Abort**: an operator stopped the run (recorded on the intervention).
/// 6. **The principal hold**: an operator held the caller's principal; a
///    side-effecting step is refused, and a hold that cannot be read is held.
/// 7. **The price requirement**: an unpriced call of a kind the run
///    requires a price for.
///
/// Read-only: nothing is admitted here. The admission of the step (its
/// principal's new and open runs, the run's action, surface and per-action
/// counters, its price) is [`admit_step`], made at the action gate's
/// dispatch step, so nothing is admitted for a step a later gate refuses. A
/// model call's are in its own admission (`llm_preflight`), against the caps
/// this returns.
///
/// What cannot be read refuses (fail closed).
pub async fn check(
    state: &crate::services::SharedState,
    step: Step<'_>,
) -> Result<RunChecked, RunRefusal> {
    verdicts(state, &step, Effect::Record).await
}

/// [`check`]'s verdicts on the state as it stands, writing nothing: the run
/// step of an evaluation (`action_gate::GateEffect::Evaluate`). The run's
/// ceiling is not lowered, its clock not started, an abort not recorded on
/// its intervention and the run not released from its opener's open runs.
/// Nothing is admitted at either (the admission is the gate's dispatch
/// step), so a ceiling only the admission judges (the run's actions, its
/// principal's new and open runs) is not reported.
pub async fn peek(
    state: &crate::services::SharedState,
    step: Step<'_>,
) -> Result<RunChecked, RunRefusal> {
    verdicts(state, &step, Effect::Read).await
}

/// Whether the run step records what it finds ([`check`]) or only reads it
/// ([`peek`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Effect {
    Record,
    Read,
}

/// [`check`]'s verdicts, in order.
async fn verdicts(
    state: &crate::services::SharedState,
    step: &Step<'_>,
    effect: Effect,
) -> Result<RunChecked, RunRefusal> {
    let Step {
        tenant_id,
        group_id,
        run,
        kind,
        ..
    } = *step;
    let run_id = run.run_id.as_str();

    // 1. Continuity, and 2. the handle's AI System.
    let subject = crate::services::run_continuity::subject(state, tenant_id, group_id).await;
    let protected = subject.protects(step.data_scope_name, step.named_action, kind);
    // The fact goes on the step's evidence row, so a replay judges
    // continuity from what was decided here, not from the live tables.
    if effect == Effect::Record && kind != StepKind::ModelCall {
        crate::middleware::run_end::record_protected_action(protected);
    }
    let context = |reason: RunContextReason| RunContext {
        reason,
        ai_system_id: subject.ai_system_id.clone(),
        ai_system_name: subject.ai_system_name.clone(),
        group_id: group_id.map(str::to_owned),
        group_name: subject.group_name.clone(),
        run_continuity: Some(subject.effective.value.as_str().to_owned()),
        action: step.data_scope_name.map(str::to_owned),
        presented: run.continuity,
    };
    if let Some(reason) = crate::services::run_continuity::judge(
        subject.effective.value,
        run.caller,
        protected,
        run.continuity,
    ) {
        tracing::warn!(
            tenant_id,
            group_id = group_id.unwrap_or(""),
            run = %run_id,
            reason = reason.as_str(),
            "run context required — refusing the step",
        );
        return Err(RunRefusal::Context(RunIdentityRefusal::Context(Box::new(
            context(reason),
        ))));
    }
    if run.continuity == Continuity::Handle
        && let Some(sys) = run.handle_ai_system_id.as_deref()
        && subject.ai_system_id.as_deref() != Some(sys)
    {
        tracing::warn!(tenant_id, run = %run_id, "a run handle of another AI System — refusing the step");
        let mut c = context(RunContextReason::AiSystemMismatch);
        c.presented = Continuity::Handle;
        return Err(RunRefusal::Context(RunIdentityRefusal::Context(Box::new(
            c,
        ))));
    }

    // 3. The run admission.
    if state.run_admission.asks() {
        let question = crate::services::run_admission::AdmissionQuestion {
            tenant_id,
            group_id,
            ai_system_id: subject.ai_system_id.as_deref(),
            principal_ref: run.principal_ref.as_deref(),
            caller: run.caller,
            root_task_id: run_id,
            continuity: run.continuity,
            opened_by: &run.opened_by,
            opening: false,
            kind,
        };
        if let Err(refusal) = state.run_admission.admit(state, &question).await {
            return Err(RunRefusal::Context(RunIdentityRefusal::of_admission(
                &refusal,
                context(RunContextReason::NotAdmitted),
            )));
        }
    }

    // 4. The run's caps.
    use crate::services::run_budget;
    let caps = match effect {
        Effect::Record => run_budget::run_caps(state, tenant_id, group_id, run_id).await,
        Effect::Read => run_budget::peek_run_caps(state, tenant_id, group_id, run_id).await,
    }
    .map_err(RunRefusal::cap_reached)?;
    let block = match effect {
        Effect::Record => {
            run_budget::check_run_caps(state, tenant_id, &caps, run_id, run.depth).await
        }
        Effect::Read => {
            run_budget::peek_check_run_caps(state, tenant_id, &caps, run_id, run.depth).await
        }
    };
    if let Some(block) = block {
        tracing::warn!(
            tenant_id = %tenant_id,
            group_id = group_id.unwrap_or(""),
            run = %run_id,
            term = block.term,
            "run cap reached — refusing the next step",
        );
        let mut block = block;
        if block.term == crate::services::run_budget::TERM_MAX_DEPTH_PER_RUN {
            block
                .message
                .push_str(crate::services::run_identity::depth_source_note(
                    run.depth_source,
                ));
        }
        // A priced step refused because the run's spend already reached its
        // cost ceiling is refused as the admission of its price would refuse
        // it (`price_refusal`): naming the term, the spend and the price.
        // Which of the two refuses depends only on whether the steps before
        // it were counted when it was read, so the refusal must not.
        if let crate::services::tool_pricing::StepPrice::Priced {
            kind: price_kind,
            price,
            ..
        } = step.price
            && price.micros > 0
            && block.term == run_budget::TERM_MAX_COST_PER_RUN
            && let Some(limit_micros) = caps.max_cost_micros()
        {
            block = run_budget::price_refusal_block(
                limit_micros,
                block.observed * 1_000_000.0,
                price_kind,
                price.micros,
            );
        }
        return Err(RunRefusal::cap_reached(block));
    }

    // 5. Abort.
    if let Some(Verdict::Deny(reason)) = crate::services::run_intervention::check(
        &state.db,
        Some(&state.run_abort_cache),
        tenant_id,
        run_id,
    )
    .await
    {
        if effect == Effect::Record {
            crate::services::run_intervention::record_block(&state.db, tenant_id, run_id).await;
            // An aborted run holds no place in its opener's open runs.
            crate::services::run_identity::release_open_run(
                &state.db,
                &state.usage_state,
                tenant_id,
                run_id,
            )
            .await;
        }
        tracing::warn!(
            tenant_id = %tenant_id,
            run = %run_id,
            "run aborted by an operator — refusing the next step",
        );
        return Err(RunRefusal::Aborted(reason));
    }

    // 6. The principal hold.
    if step.call_kind == CallKind::SideEffecting
        && let Some(principal) = run.principal_ref.as_deref()
    {
        let held = crate::services::run_intervention::principal_held(
            &state.db,
            &state.usage_state,
            &state.principal_hold_cache,
            tenant_id,
            principal,
        )
        .await
        .unwrap_or_else(|e| {
            tracing::error!(tenant_id, error = %e, "whether the principal is held cannot be read; refusing (fail closed)");
            true
        });
        if held {
            tracing::warn!(tenant_id, run = %run_id, "the principal is held — refusing a side-effecting step");
            return Err(RunRefusal::PrincipalHeld);
        }
    }

    // 7. The admission of an action. A model call's dimensions join the
    // call's own admission.
    // A call priced above the tenant's maximum price per call (or the
    // installation's ceiling): refused here, before anything is admitted. A
    // maximum that cannot be read refuses a priced call (fail closed).
    if let crate::services::tool_pricing::StepPrice::Priced {
        kind: price_kind,
        price,
        item,
    } = step.price
        && price.micros > 0
    {
        let limit = match crate::services::tenant_features::status(state, tenant_id).await {
            Ok(status) => crate::services::tool_pricing::PriceLimit::new(
                // A tenant that does not exist may price nothing.
                status.map_or(0, |s| s.max_price_per_call_micros),
                state.config.tool_price_ceiling_usd,
            ),
            Err(e) => {
                tracing::error!(tenant_id, error = %e, "the tenant's maximum price per call cannot be read; refusing a priced step (fail closed)");
                return Err(RunRefusal::cap_reached(RunCapBlock {
                    term: crate::services::run_budget::TERM_RUN_USAGE_UNAVAILABLE,
                    limit: 0.0,
                    observed: 0.0,
                    message:
                        "Refused: this tenant's maximum price per call cannot be read, so this \
                              priced call cannot be checked against it"
                            .to_owned(),
                }));
            }
        };
        if !limit.admits(price.micros) {
            tracing::warn!(
                tenant_id,
                run = %run_id,
                price_kind = price_kind.as_str(),
                item,
                price_micros = price.micros,
                limit_micros = limit.effective_micros(),
                "the call is priced above the tenant's maximum price per call — refusing the step",
            );
            return Err(RunRefusal::ToolPriceAboveLimit(Box::new(PriceAboveLimit {
                kind: price_kind,
                item: item.to_owned(),
                price_micros: price.micros,
                limit,
            })));
        }
    }
    // A call nothing prices, of a kind the run requires a price for: refused
    // here, before anything is admitted, so nothing is held for it.
    if let crate::services::tool_pricing::StepPrice::Unpriced {
        kind: price_kind,
        target_id,
        target_name,
        item,
    } = step.price
        && caps.required_kinds.contains(price_kind)
    {
        tracing::warn!(
            tenant_id,
            run = %run_id,
            price_kind = price_kind.as_str(),
            target_id,
            item,
            "the run requires a declared price and the call has none — refusing the step",
        );
        return Err(RunRefusal::ToolPriceRequired(Box::new(PriceRequired {
            kind: price_kind,
            target_id: target_id.to_owned(),
            target_name: target_name.to_owned(),
            item: item.to_owned(),
        })));
    }

    Ok(RunChecked {
        caps,
        ai_system_id: subject.ai_system_id.clone(),
    })
}

/// A step the run's read-only controls let through ([`check`]): the caps it
/// was judged against and the AI System it is attributed to. Admits nothing.
#[derive(Debug, Clone)]
pub struct RunChecked {
    caps: crate::services::run_budget::RunCaps,
    ai_system_id: Option<String>,
}

impl RunChecked {
    /// The caps the step was judged against: its system's own, with the
    /// run's strictest cost ceiling, and its principal's ceilings. A model
    /// call admits its run terms against these.
    pub fn run_caps(&self) -> &crate::services::run_budget::RunCaps {
        &self.caps
    }

    /// The AI System the step is attributed to (the nearest AI System
    /// ancestor of its group): whose run policies judge it.
    pub fn ai_system_id(&self) -> Option<&str> {
        self.ai_system_id.as_deref()
    }
}

/// A step every dimension admitted, the step's event in its run's history
/// with them (a history-keeping AI System): the event the surface
/// completes and the step's record for its row.
pub struct AdmittedStep {
    pub admitted: StepAdmitted,
    pub event: Option<crate::services::run_history::StepEvent>,
    /// An outbound delegation's delegate event (seq `s + 1`).
    pub delegate: Option<crate::services::run_history::DelegateEvent>,
    pub record: Option<StepRecord>,
}

/// What the one admission of a step decided. Returned once per step and
/// moved straight into the gate's progress.
pub enum StepAdmission {
    /// Every dimension admitted: see [`AdmittedStep`]. Boxed, so the
    /// answer stays small whichever way the admission went.
    Admitted(Box<AdmittedStep>),
    /// The history the step was judged on moved (or its policy set
    /// changed): nothing was admitted; judge the step again.
    Rejudge,
    /// The run policies refuse the step at its append (a published limit,
    /// the hot copy behind its compaction, the history unreadable for an
    /// enforced policy). Nothing was admitted.
    PolicyRefused(Box<PolicyRefusal>),
}

/// Admit one step the controls checked: for a [`StepKind::Action`] its
/// principal's new and open runs, the run's action, surface and per-action
/// counters and its price, and — for a step of a history-keeping AI System
/// — its event in the run's history, in ONE atomic admission on the shared
/// counters, so a step one of them refuses is counted by none and recorded
/// nowhere ("judge, count, then append" is one decision; core rule 9). Work
/// done for a step another surface admitted ([`StepKind::PartOfAction`])
/// admits its own price only, when it has one (a skill a system tool runs is
/// still one priced invocation). A model call admits nothing here but its
/// history.
///
/// Called once per walk of the gate, by its dispatch step and nowhere else
/// (`tests/action_gate_order_guard.rs`).
pub async fn admit_step(
    state: &crate::services::SharedState,
    checked: &RunChecked,
    step: &Step<'_>,
    judged: Option<&mut PolicyJudged>,
) -> Result<StepAdmission, RunRefusal> {
    let caps = checked.caps;
    // The envelope's per-action and per-surface call ceilings are the limits
    // of the action's booking counters: one counter each, in this one
    // admission. They apply to every AI System, history-keeping or not;
    // unreadable, the step is refused.
    let calls = match (step.kind, step.group_id) {
        (StepKind::Action, Some(gid)) => {
            crate::services::run_budget::call_caps_for_group(&state.db, step.tenant_id, gid)
                .await
                .map_err(|e| {
                    tracing::error!(tenant_id = step.tenant_id, group_id = gid, error = %e, "per-action call ceilings unreadable; refusing (fail closed)");
                    usage_unavailable()
                })?
        }
        _ => std::sync::Arc::new(crate::services::run_budget::BookedCallCaps::default()),
    };
    let calls = calls.as_ref();
    // A per-action term that names nothing in the tenant cannot say which
    // steps it caps: every step of its surface is refused (fail closed),
    // never left uncapped.
    if step.kind == StepKind::Action
        && let Some(surface) = step.surface
        && let Some(block) = calls.unresolved_for(surface)
    {
        tracing::warn!(tenant_id = step.tenant_id, group_id = ?step.group_id, reason = %block.message, "step refused: an envelope term names nothing");
        return Err(RunRefusal::cap_reached(block));
    }
    let mut dims = match step.kind {
        StepKind::Action => step_dims(&caps, step, calls),
        StepKind::PartOfAction if step.price.held_micros() > 0 => step_dims(&caps, step, calls),
        StepKind::ModelCall | StepKind::PartOfAction => Vec::new(),
    };
    if step.kind != StepKind::ModelCall {
        dims.extend(spend_dims(state, &caps, step).await?);
    }
    let hold = !dims.is_empty();
    let history = match judged {
        Some(judged) => match history_dim(state, judged) {
            Ok(dim) => Some((judged, dim)),
            Err(recorded) => match recorded {
                Recorded::Refused(r) => return Ok(StepAdmission::PolicyRefused(Box::new(r))),
                Recorded::Rejudge => return Ok(StepAdmission::Rejudge),
                Recorded::Stored { record, .. } => {
                    // Unrecorded (no shared store, no enforced policy).
                    let admitted = admit_action(state, step, caps, dims, hold, calls).await?;
                    return Ok(StepAdmission::Admitted(Box::new(AdmittedStep {
                        admitted: admitted.0,
                        event: None,
                        delegate: None,
                        record: Some(*record),
                    })));
                }
            },
        },
        None => None,
    };
    let Some((judged, (dim, plan))) = history else {
        let (admitted, _) = admit_action(state, step, caps, dims, hold, calls).await?;
        return Ok(StepAdmission::Admitted(Box::new(AdmittedStep {
            admitted,
            event: None,
            delegate: None,
            record: None,
        })));
    };
    dims.push(dim);
    match admit_action(state, step, caps, dims, hold, calls).await {
        Ok((admitted, answer)) => {
            let appended =
                crate::services::run_history::parse_append_answer(&answer, &plan.read_set);
            match recorded_from(state, judged, &plan, appended).await {
                Recorded::Stored { event, record } => {
                    Ok(StepAdmission::Admitted(Box::new(AdmittedStep {
                        admitted,
                        event: event.map(|e| *e),
                        delegate: judged.appended_delegate.take(),
                        record: Some(*record),
                    })))
                }
                // An admitted step whose append answered anything else
                // (only a step no policy applies to, past a limit) is
                // admitted unrecorded; the other answers come as refusals.
                Recorded::Rejudge | Recorded::Refused(_) => {
                    Ok(StepAdmission::Admitted(Box::new(AdmittedStep {
                        admitted,
                        event: None,
                        delegate: None,
                        record: Some(judged.record_for(None)),
                    })))
                }
            }
        }
        Err(AdmitError::History(answer)) => {
            let appended =
                crate::services::run_history::parse_append_answer(&answer, &plan.read_set);
            Ok(match recorded_from(state, judged, &plan, appended).await {
                Recorded::Rejudge => StepAdmission::Rejudge,
                Recorded::Refused(r) => StepAdmission::PolicyRefused(Box::new(r)),
                // A refusal never stores.
                Recorded::Stored { .. } => StepAdmission::Rejudge,
            })
        }
        Err(AdmitError::Run(refusal)) => Err(refusal),
    }
}

/// The history dimension of a judged step, and its append plan; or what the
/// step comes to without one (no shared store: refused when an enforced
/// policy applies, else admitted unrecorded). A model call's plan carries
/// it into the call's own admission (`action_gate::AdmitPlan`).
pub fn history_dim(
    state: &crate::services::SharedState,
    judged: &PolicyJudged,
) -> Result<
    (
        crate::services::limits::LimitDim,
        crate::services::run_history::AppendPlan,
    ),
    Recorded,
> {
    use crate::services::cache::usage_state::{Dim, DimKind, Measure};
    use crate::services::run_history::{AppendPlan, Decision, HistoryStore, Limits};
    if state.redis.is_none() {
        return Err(if judged.enforced() {
            Recorded::Refused(history_refusal(
                judged,
                crate::services::run_policy::Reason::Unavailable,
            ))
        } else {
            tracing::error!(tenant_id = %judged.tenant_id, ai_system_id = %judged.ai_system_id, action = %judged.action, "a dispatched step could not be recorded in its run's history: no shared store");
            Recorded::Stored {
                event: None,
                record: Box::new(judged.record_for(None)),
            }
        });
    }
    // An outbound delegation appends its delegate event with its step, in
    // the one script (seqs `s` and `s + 1`).
    let plan = match judged.delegation {
        Some(_) => AppendPlan::outbound(
            judged.event(Decision::Allowed),
            judged.history.read_set.clone(),
            Some(judged.set.epoch),
            !judged.applicable.is_empty(),
        ),
        None => AppendPlan {
            events: vec![judged.event(Decision::Allowed)],
            read_set: judged.history.read_set.clone(),
            epoch: Some(judged.set.epoch),
            policy_applies: !judged.applicable.is_empty(),
        },
    };
    let limits = state
        .redis
        .clone()
        .map(|r| HistoryStore::new(r).limits())
        .unwrap_or_else(Limits::published);
    let spec =
        crate::services::run_history::append_spec(&judged.run, &plan, limits, judged.enforced());
    let dim = crate::services::limits::LimitDim {
        dim: Dim {
            kind: DimKind::History {
                meta_key: judged.run.meta_key(),
                epoch_key: crate::services::run_policy::epoch_key(
                    &judged.tenant_id,
                    &judged.ai_system_id,
                ),
                spec,
            },
            measure: Measure::One,
            cooldown_on_refuse: None,
            founded: false,
        },
        refusal: crate::services::limits::DimRefusal::History,
    };
    Ok((dim, plan))
}

/// A model call whose own admission held its plan's history dimension
/// (`admitted`) or was refused by it: what the dimension's `answer` comes
/// to, as [`admit_step`] reads it for any other step. Admitted with an
/// answer other than stored (only a call no policy applies to, past a
/// limit): admitted unrecorded. Refused: nothing was admitted, so a stored
/// answer cannot be one; the call is judged again.
pub async fn model_call_recorded(
    state: &crate::services::SharedState,
    judged: &mut PolicyJudged,
    plan: &crate::services::run_history::AppendPlan,
    admitted: bool,
    answer: &[String],
) -> Recorded {
    let appended = crate::services::run_history::parse_append_answer(answer, &plan.read_set);
    let recorded = recorded_from(state, judged, plan, appended).await;
    match (admitted, recorded) {
        (true, Recorded::Rejudge | Recorded::Refused(_)) => Recorded::Stored {
            event: None,
            record: Box::new(judged.record_for(None)),
        },
        (false, Recorded::Stored { .. }) => Recorded::Rejudge,
        (_, recorded) => recorded,
    }
}

/// Why one admission did not admit.
enum AdmitError {
    Run(RunRefusal),
    /// The history dimension refused: its answer.
    History(Vec<String>),
}

impl From<AdmitError> for RunRefusal {
    fn from(e: AdmitError) -> Self {
        match e {
            AdmitError::Run(r) => r,
            // Only reached for an admission without a history dimension.
            AdmitError::History(_) => usage_unavailable(),
        }
    }
}

/// The refusal of a step whose run usage cannot be read (fail closed).
fn usage_unavailable() -> RunRefusal {
    RunRefusal::cap_reached(RunCapBlock {
        term: crate::services::run_budget::TERM_RUN_USAGE_UNAVAILABLE,
        limit: 0.0,
        observed: 0.0,
        message: "Refused: this run's usage cannot be read, so its limits cannot be checked"
            .to_owned(),
    })
}

/// The dimensions of one step's admission: for an action, the new run it
/// may start and the principal's open runs, the action unit and its
/// booking; for a step whose price is above 0, the price on the run's cost
/// counter. The admission's flat amount is reserved once on each
/// cost-measured dimension: here the run's cost, and the step's spend
/// limits ([`spend_dims`]) that join it.
pub fn step_dims(
    caps: &crate::services::run_budget::RunCaps,
    step: &Step<'_>,
    calls: &crate::services::run_budget::BookedCallCaps,
) -> Vec<crate::services::limits::LimitDim> {
    use crate::services::run_budget;
    let (tenant_id, run_id) = (step.tenant_id, step.run.run_id.as_str());
    let mut dims = Vec::new();
    if step.kind == StepKind::Action {
        dims.extend(principal_dims(caps, tenant_id, step.run));
        dims.push(run_budget::action_dim_for(caps, tenant_id, run_id));
        match (step.surface, step.action) {
            (Some(surface), Some(action)) => {
                // A skill's step is counted by the skill's name: every
                // version of it is one action to a per-action cap.
                let counted = run_budget::counted_action(surface, action, step.named_action);
                dims.extend(run_budget::booking_dims_with(
                    tenant_id, run_id, surface, counted, calls,
                ));
            }
            _ => {
                // Every action names its surface and action
                // (`tests/run_step_guard.rs`); one that does not is still
                // counted against its run.
                tracing::error!(
                    tenant_id,
                    run_id,
                    "an action reached the run step without its surface and action; booked on the run's total only"
                );
            }
        }
    }
    dims.extend(run_budget::price_dim_for(
        caps,
        tenant_id,
        run_id,
        step.price.held_micros(),
    ));
    dims
}

/// The spend limits a priced step's price is admitted against beside its
/// run's cost ceiling: its group's dollar budgets (its own day and month,
/// every budgeted ancestor's subtree, its own subtree's account;
/// `usage::spend_dims`) and, in a conversation whose system declares one,
/// the conversation's cost ceiling (`session_budget`). Each is a counter of
/// the step's one admission, reserving the price and settled with it (a
/// price given back on an error answer comes back to every one). None for a
/// free or unpriceable step, and no budget for a step without a group.
///
/// `Err` (fail closed) when the group, its limits or the conversation's
/// counter cannot be read.
async fn spend_dims(
    state: &crate::services::SharedState,
    caps: &crate::services::run_budget::RunCaps,
    step: &Step<'_>,
) -> Result<Vec<crate::services::limits::LimitDim>, RunRefusal> {
    if step.price.held_micros() <= 0 {
        return Ok(Vec::new());
    }
    let Some(group_id) = step.group_id else {
        return Ok(Vec::new());
    };
    let unreadable = |what: &str, e: &dyn std::fmt::Display| {
        tracing::error!(tenant_id = step.tenant_id, group_id, what, error = %e, "a priced step's spend limits cannot be read; refusing (fail closed)");
        RunRefusal::cap_reached(RunCapBlock {
            term: crate::services::run_budget::TERM_RUN_USAGE_UNAVAILABLE,
            limit: 0.0,
            observed: 0.0,
            message: "Refused: this call's spend limits cannot be read, so they cannot be checked"
                .to_owned(),
        })
    };
    let group = match state
        .group_cache
        .try_get_effective_group(step.tenant_id, group_id)
        .await
    {
        Ok(Some(g)) => g,
        Ok(None) => return Err(unreadable("group", &"the step's group is not active")),
        Err(e) => return Err(unreadable("group", &e)),
    };
    let mut dims = crate::services::usage::spend_dims(&state.db, step.tenant_id, &group.group)
        .await
        .map_err(|e| unreadable("budgets", &e))?;
    if caps.session.max_cost_usd.is_some()
        && let Some(session) = crate::middleware::run_end::resolved_session()
    {
        let admission = crate::services::session_budget::admission_with(
            &state.db,
            &state.usage_state,
            step.tenant_id,
            &session,
            caps.session,
        )
        .await
        .map_err(|e| unreadable("conversation ceiling", &e))?;
        dims.extend(admission.into_iter().flat_map(|a| a.dims));
    }
    Ok(dims)
}

/// The refusal of a priced step whose price did not fit under one of its
/// spend limits ([`spend_dims`]).
fn spend_refusal(
    refused: &crate::services::limits::Refused,
    price: crate::services::tool_pricing::StepPrice<'_>,
) -> Option<RunRefusal> {
    use crate::services::limits::DimRefusal;
    use crate::services::tool_pricing::StepPrice;
    let StepPrice::Priced { kind, price, .. } = price else {
        return None;
    };
    let (scope, limit_type, owner_id, owner_name, limit) = match &refused.refusal {
        DimRefusal::Quota {
            owner_id,
            owner_name,
            limit_type,
            limit,
            ..
        } => (
            SpendScope::Budget,
            limit_type.clone(),
            owner_id.clone(),
            owner_name.clone(),
            *limit,
        ),
        DimRefusal::Session { term, limit } => (
            SpendScope::Session,
            (*term).to_owned(),
            String::new(),
            String::new(),
            *limit,
        ),
        _ => return None,
    };
    Some(RunRefusal::SpendLimit(Box::new(SpendBlock {
        scope,
        limit_type,
        owner_id,
        owner_name,
        limit_micros: limit,
        spent_micros: refused.current.max(0.0).round() as i64,
        price_micros: price.micros,
        kind,
    })))
}

/// The principal dimensions of a step (`ModelCall` and `Action`): its new
/// run and its open-run entry, for a caller with a principal. New runs
/// first: inside the one admission they are reported before open runs.
pub fn principal_dims(
    caps: &crate::services::run_budget::RunCaps,
    tenant_id: &str,
    run: &RunScope,
) -> Vec<crate::services::limits::LimitDim> {
    use crate::services::run_budget::{self, OpenEntry};
    let Some(principal) = run.principal_ref.as_deref() else {
        return Vec::new();
    };
    let mut dims = Vec::with_capacity(2);
    if run.starts_run {
        dims.push(run_budget::new_runs_dim_for(
            caps,
            tenant_id,
            principal,
            &run.run_id,
        ));
    }
    // A run continued by the principal's own handle is a run it holds; one
    // continued on a delegation chain is its caller's.
    let entry = if run.starts_run {
        OpenEntry::Start
    } else if run.continuity == Continuity::Handle {
        OpenEntry::Resume
    } else {
        OpenEntry::Continue
    };
    dims.push(run_budget::open_runs_dim_for(
        caps,
        tenant_id,
        principal,
        &run.run_id,
        entry,
    ));
    dims
}

/// The refusal of an admission that refused a run or principal dimension.
pub fn refusal_of(refused: &crate::services::limits::Refused) -> Option<RunRefusal> {
    use crate::services::limits::DimRefusal;
    use crate::services::run_budget::{self, TERM_MAX_OPEN_RUNS_PER_PRINCIPAL};
    match &refused.refusal {
        DimRefusal::Run { term, limit, .. } if *term == TERM_MAX_OPEN_RUNS_PER_PRINCIPAL => {
            Some(RunRefusal::too_many_open_runs(run_budget::refusal_block(
                term,
                *limit,
                refused.current,
            )))
        }
        DimRefusal::Run { term, limit, .. } => Some(RunRefusal::cap_reached(
            run_budget::refusal_block(term, *limit, refused.current),
        )),
        DimRefusal::Rate { .. } => refused.rate_block().map(RunRefusal::too_many_new_runs),
        _ => None,
    }
}

/// Admit one action of the step's run: its principal's new and open runs,
/// the run's action (against the action ceiling, where one is declared),
/// and its surface and per-action counters.
/// The refusal of a priced step whose price did not fit under the run's
/// cost ceiling.
/// The refusal of an admission that a per-action or per-surface call
/// ceiling refused: its message names the action (as the envelope writes
/// it) or the surface, and its limit.
fn call_cap_refusal(
    refused: &crate::services::limits::Refused,
    step: &Step<'_>,
    calls: &crate::services::run_budget::BookedCallCaps,
) -> Option<RunRefusal> {
    use crate::services::limits::DimRefusal;
    let DimRefusal::Run { term, .. } = &refused.refusal else {
        return None;
    };
    let surface = step.surface?;
    let counted =
        crate::services::run_budget::counted_action(surface, step.action?, step.named_action);
    let r = calls.refusal(term, counted, surface)?;
    Some(RunRefusal::cap_reached(r.block(refused.current)))
}

fn price_refusal(
    refused: &crate::services::limits::Refused,
    price: crate::services::tool_pricing::StepPrice<'_>,
) -> Option<RunRefusal> {
    use crate::services::limits::DimRefusal;
    use crate::services::run_budget::{self, TERM_MAX_COST_PER_RUN};
    use crate::services::tool_pricing::StepPrice;
    match (&refused.refusal, price) {
        (DimRefusal::Run { term, limit, .. }, StepPrice::Priced { kind, price, .. })
            if *term == TERM_MAX_COST_PER_RUN =>
        {
            Some(RunRefusal::cap_reached(run_budget::price_refusal_block(
                *limit,
                refused.current,
                kind,
                price.micros,
            )))
        }
        _ => None,
    }
}

async fn admit_action(
    state: &crate::services::SharedState,
    step: &Step<'_>,
    caps: crate::services::run_budget::RunCaps,
    mut dims: Vec<crate::services::limits::LimitDim>,
    hold: bool,
    calls: &crate::services::run_budget::BookedCallCaps,
) -> Result<(StepAdmitted, Vec<String>), AdmitError> {
    use crate::services::cache::usage_state::Shape;
    use crate::services::limits;
    use crate::services::run_budget::TERM_RUN_USAGE_UNAVAILABLE;

    let (tenant_id, run_id) = (step.tenant_id, step.run.run_id.as_str());
    let unavailable = || {
        RunRefusal::cap_reached(RunCapBlock {
            term: TERM_RUN_USAGE_UNAVAILABLE,
            limit: 0.0,
            observed: 0.0,
            message: "Refused: this run's usage cannot be read, so its limits cannot be checked"
                .to_owned(),
        })
    };
    // The step's delegated depth binding, written only if every other
    // dimension admits: a refused step never raises its principal's floor.
    dims.extend(step.run.depth_binding.as_ref().map(|b| b.dim(tenant_id)));
    if dims.is_empty() {
        return Ok((
            StepAdmitted {
                action: None,
                caps,
                charge: step.price.charge(),
            },
            Vec::new(),
        ));
    }
    // The action's units, and the price, are held until the step is
    // dispatched. New and open runs and the history are final, so an
    // admission of only those holds nothing; every action has its run
    // counter, so there is always a hold for one.
    let hold_id = limits::HoldId::new(tenant_id, "run-action");
    let shape = Shape::count().priced(step.price.held_micros());
    match limits::admit(&state.usage_state, hold.then_some(&hold_id), dims, shape).await {
        Ok(Ok(admitted)) => Ok((
            StepAdmitted {
                action: admitted.hold.map(|h| state.usage_state.adopt_hold(h)),
                caps,
                charge: step.price.charge(),
            },
            admitted.history,
        )),
        Ok(Err(refused)) if refused.refusal == limits::DimRefusal::History => {
            Err(AdmitError::History(refused.history))
        }
        // The price would cross the run's cost ceiling, its group's budget
        // or its conversation's ceiling: the refusal names the spend, the
        // limit and the price. A per-action or per-surface call ceiling
        // names its own. Otherwise a run or principal term refused.
        Ok(Err(refused)) => match price_refusal(&refused, step.price)
            .or_else(|| spend_refusal(&refused, step.price))
            .or_else(|| call_cap_refusal(&refused, step, calls))
            .or_else(|| refusal_of(&refused))
        {
            Some(refusal) => {
                tracing::warn!(
                    tenant_id = %tenant_id,
                    group_id = step.group_id.unwrap_or(""),
                    run = %run_id,
                    reason = refusal.reason(),
                    "run admission refused the step",
                );
                Err(AdmitError::Run(refusal))
            }
            None => Err(AdmitError::Run(unavailable())),
        },
        Err(e) => {
            tracing::error!(tenant_id, run_id, error = %e, "run counters unreachable; refusing (fail closed)");
            Err(AdmitError::Run(unavailable()))
        }
    }
}

// ---------------------------------------------------------------------------
// Run policies: the action gate's run-policy step and the step's record
// ---------------------------------------------------------------------------

/// How many times a step is judged again because its run's history moved
/// between its read and its append; then `503 RUN_HISTORY_UNAVAILABLE`,
/// reason `contended`.
pub const JUDGE_ATTEMPTS: u32 = 3;

/// What the run-policy step is asked about one step.
pub struct PolicyAsk<'a> {
    pub tenant_id: &'a str,
    /// The AI System the step is attributed to ([`RunChecked::ai_system_id`]).
    pub ai_system_id: Option<&'a str>,
    pub run: &'a RunScope,
    /// The canonical action.
    pub action: &'a str,
    /// The step's arguments (MCP `params.arguments`, a skill's input, an A2A
    /// message's data).
    pub args: Option<&'a serde_json::Value>,
    /// The step's caller, as the policies' conditions read it (`None`: no
    /// principal).
    pub principal: Option<crate::services::cel_profile::PrincipalInput>,
    /// The step's verified chain depth and its continuity, as the policies'
    /// conditions read them.
    pub chain: Option<(i64, &'a str)>,
    /// The agent card (by id) the step delegates to: the outbound A2A
    /// route's step, and only it (`None` for every other step). With a
    /// declared `shared_service` dependency through that card, the step's
    /// delegate event is appended with it. By id: the step's policy action
    /// names the card by its name, the dependency by its id.
    pub delegates: Option<&'a str>,
    /// Who reports the step's outcome: the gateway that carries the call
    /// (`gateway_observed`), or the extension surface's host
    /// (`host_reported`). Its event carries it, so only a rule that lists
    /// the provenance reads it, and only its reporter completes it.
    pub provenance: crate::services::run_history::Provenance,
    /// The skill activations that scope the step
    /// (`skill_activation::StepActivations::scopes`): which skill-scoped
    /// policies apply, and what the step's event records.
    pub scopes: &'a [crate::services::run_policy::scoped::ScopeActivation],
}

/// The run-policy step's finding on a step of a history-keeping AI System.
pub struct PolicyJudged {
    set: std::sync::Arc<crate::services::run_policy::CompiledSet>,
    applicable: Vec<std::sync::Arc<crate::services::run_policy::CompiledPolicy>>,
    keys: crate::services::run_facts::FactsKeys,
    history: crate::services::run_history::RunHistory,
    state: crate::services::run_policy::HistoryState,
    /// The step's judgement.
    pub verdict: crate::services::run_policy::RunVerdict,
    run: crate::services::run_history::RunRef,
    tenant_id: String,
    ai_system_id: String,
    action: String,
    args: Option<serde_json::Value>,
    starts_run: bool,
    now_ms: i64,
    /// The id the step's event, its decision records and its row share.
    log_id: String,
    /// Re-read the history before judging again (an append found it moved
    /// past what it can hand back).
    reread: bool,
    /// What the policies' conditions read of the caller and the chain.
    principal: Option<crate::services::cel_profile::PrincipalInput>,
    chain: Option<(i64, String)>,
    /// The delegation an outbound step makes, resolved from the set's
    /// declared dependencies (`None`: no delegate event).
    delegation: Option<crate::services::run_history::Delegation>,
    /// Its delegate event, once appended with the step.
    appended_delegate: Option<crate::services::run_history::DelegateEvent>,
    /// The step's provenance, as its event records it.
    provenance: crate::services::run_history::Provenance,
    /// The skill activations that scope the step.
    scopes: Vec<crate::services::run_policy::scoped::ScopeActivation>,
}

impl PolicyJudged {
    /// The step as the policies read it.
    fn step_ctx<'a>(
        &'a self,
        records: &'a dyn crate::services::record_id::RecordIdKeys,
    ) -> crate::services::run_policy::StepCtx<'a> {
        crate::services::run_policy::StepCtx {
            action: &self.action,
            ai_system_id: &self.ai_system_id,
            args: self.args.as_ref(),
            now_ms: self.now_ms,
            keys: &self.keys,
            records: crate::services::run_policy::RecordKeys {
                keys: records,
                tenant_id: &self.tenant_id,
            },
            live: &self.scopes,
        }
    }
}

/// A run-policy refusal: the rendered answer, the decision records of the
/// refused step (none for a 503) and the id its row takes.
#[derive(Debug, Clone)]
pub struct PolicyRefusal {
    pub refusal: crate::services::run_policy::RunPolicyRefusal,
    pub record: Box<StepRecord>,
}

impl PolicyRefusal {
    /// The refused step's row: `denied` (`access_denied`), `error_type`
    /// `run_policy` (503: `run_history`), the sentence, the id its event
    /// names and its decisions. The status is the refusal's (an MCP tool
    /// result answered with HTTP 200 is logged 403).
    pub fn apply_to_row(&self, log: &mut crate::models::db::ProxyLogInsert) {
        log.proxy_subtype = Some(crate::constants::proxy_subtype::ACCESS_DENIED.to_string());
        log.error_type = Some(self.refusal.row_error_type().to_string());
        log.error_message = Some(self.refusal.message());
        log.http_status_code = Some(i32::from(self.refusal.status));
        log.success = false;
        self.record.apply_to_row(log);
    }

    /// The answer on an MCP route: a `RUN_POLICY_DENIED` is a JSON-RPC
    /// result the model sees (`isError: true`, HTTP 200, the requirement
    /// header); a `RUN_HISTORY_UNAVAILABLE` is the canonical 503 with
    /// `Retry-After` (a retry, not something the model should act on).
    pub fn mcp_response(&self, id: Option<&serde_json::Value>) -> axum::response::Response {
        use axum::response::IntoResponse;
        let id = id.cloned().unwrap_or(serde_json::Value::Null);
        match self.refusal.mcp_tool_result(&id) {
            Some(body) => {
                let mut response = (StatusCode::OK, axum::Json(body)).into_response();
                if let Some((name, value)) = self.refusal.requirement_header() {
                    response.headers_mut().insert(name, value);
                }
                response
            }
            None => self.refusal.canonical(),
        }
    }

    /// The canonical envelope (every other surface's answer).
    pub fn canonical(&self) -> axum::response::Response {
        self.refusal.canonical()
    }

    /// The coded refusal, for a surface that renders its own family.
    pub fn coded(&self) -> crate::services::refusal_envelope::Refusal<'static> {
        self.refusal.to_refusal()
    }
}

/// What a step leaves for its row: the id the step's event names, the
/// decision records of the policies that judged it, and the warning
/// policies. Applied to the step's row with [`StepRecord::apply_to_row`].
#[derive(Debug, Clone, Default)]
pub struct StepRecord {
    pub log_id: Option<String>,
    pub decisions: Vec<crate::services::run_policy::DecisionRecord>,
    /// Enforced `warn` policies (`Brutor-Run-Policy-Warning`).
    pub warnings: Vec<String>,
    /// The run's history level after the step's append (0, 80, 100).
    pub history_level: u8,
    /// The events the run's history holds after the step's append.
    pub history_events: Option<u32>,
    /// The step's event as its durable row records it (set once its
    /// outcome is known, or at its decision for a refused or held step),
    /// and any earlier step's event its answer completed (an A2A task);
    /// written by the background writer with the step's row.
    pub run_events: Vec<crate::services::run_history_durable::RunEventRecord>,
    /// An outbound delegation's delegate event as its durable row records
    /// it (set once the delegation's outcome is known): the row's
    /// `delegate_event`, written by the background writer with the row.
    pub delegate_event: Option<crate::services::run_history_durable::RunEventRecord>,
    /// A cold read of the run found a lost row it could not rule out.
    pub history_incomplete: bool,
    /// The policy attachments that refused the step, by `policy_ref` (the
    /// one that refused it, or those whose transform its surface could not
    /// carry); empty when none refused it by name. The step's row names
    /// them (`policy_attachments::ROW_POLICY_REFS_KEY`).
    pub attachment_policy_refs: Vec<String>,
    /// The skill activation the step is bound to (the row's
    /// `custom_metadata.skill_activation`, `skill_activation::stamp_row`).
    pub skill_activation_id: Option<String>,
    /// How the step's row names the skill it acted under
    /// (`skill_activation::attribution`);
    /// `None` for a call that was no step of a run.
    pub skill_attribution: Option<&'static str>,
}

impl StepRecord {
    /// The row of the step: its id (the one its event names) and its
    /// decisions, sealed and as records.
    pub fn apply_to_row(&self, log: &mut crate::models::db::ProxyLogInsert) {
        if let Some(id) = &self.log_id {
            log.id = id.clone();
        }
        if !self.decisions.is_empty() {
            crate::services::run_policy::attach_decisions(log, &self.decisions);
        }
        // The run's history crossed a level: the writer sets the run's two
        // columns from the row (non-column fields, as `run_end_state`).
        if self.history_level > 0 {
            log.run_history_level = Some(self.history_level);
            log.run_history_events = self.history_events.map(|n| n as i32);
        }
        log.run_events.extend(self.run_events.iter().cloned());
        if self.delegate_event.is_some() {
            log.delegate_event = self.delegate_event.clone();
        }
        log.run_history_incomplete |= self.history_incomplete;
        crate::services::policy_attachments::stamp_policy_refs(
            log,
            self.attachment_policy_refs.iter().map(String::as_str),
        );
        if let Some(attribution) = self.skill_attribution {
            crate::services::skill_activation::stamp_row(
                log,
                self.skill_activation_id.as_deref(),
                attribution,
            );
        }
    }

    /// The record of a step that rides on another step's row (a skill
    /// execution a system tool ran): its event joins the row's, its
    /// decisions the row's decisions (sealed again together, in `(seq,
    /// policy_id)` order), and the policy attachments that refused it are
    /// named on the row. The row keeps its own id.
    pub fn fold_into_row(&self, log: &mut crate::models::db::ProxyLogInsert) {
        log.run_events.extend(self.run_events.iter().cloned());
        if !self.decisions.is_empty() {
            let mut all = log.run_policy_decision_records.clone();
            all.extend(self.decisions.iter().cloned());
            all.sort_by(|a, b| (a.seq, &a.policy_id).cmp(&(b.seq, &b.policy_id)));
            crate::services::run_policy::attach_decisions(log, &all);
        }
        log.run_history_incomplete |= self.history_incomplete;
        crate::services::policy_attachments::stamp_policy_refs(
            log,
            self.attachment_policy_refs.iter().map(String::as_str),
        );
    }

    /// [`Self::fold_into_row`] before the row is built: `other` is the
    /// record of a step that rides on this step's row (a skill an inbound
    /// agent task ran), so every row this record is applied to carries its
    /// events, its decisions and the policies that refused it. This
    /// record's id, warnings and history level are the row's.
    pub fn fold(&mut self, other: StepRecord) {
        self.run_events.extend(other.run_events);
        if !other.decisions.is_empty() {
            self.decisions.extend(other.decisions);
            self.decisions
                .sort_by(|a, b| (a.seq, &a.policy_id).cmp(&(b.seq, &b.policy_id)));
        }
        self.history_incomplete |= other.history_incomplete;
        for r in &other.attachment_policy_refs {
            self.name_refusing_policy(r);
        }
    }

    /// Name `policy_ref` among the policy attachments that refused the step
    /// (once; an empty reference names nothing).
    pub fn name_refusing_policy(&mut self, policy_ref: &str) {
        if !policy_ref.is_empty() && !self.attachment_policy_refs.iter().any(|r| r == policy_ref) {
            self.attachment_policy_refs.push(policy_ref.to_owned());
        }
    }

    /// The warning header's value, when an enforced `warn` policy applied.
    pub fn warning_header(&self) -> Option<String> {
        (!self.warnings.is_empty())
            .then(|| crate::services::run_policy::warning_header(&self.warnings))
    }
}

fn now_ms() -> i64 {
    brutor_time::UtcDateTime::now().unix_millis()
}

/// The policy set of `ai_system_id`: from the shared cache, epoch-checked
/// against the shared store; on a gateway without one, kept for its TTL.
async fn policy_set(
    state: &crate::services::AppState,
    tenant_id: &str,
    ai_system_id: &str,
    keys: &crate::services::run_facts::FactsKeys,
) -> Result<
    std::sync::Arc<crate::services::run_policy::CompiledSet>,
    crate::services::run_policy::SetError,
> {
    let sets = crate::services::run_policy::sets();
    match state.redis.clone() {
        Some(mut redis) => {
            sets.get(
                &state.db,
                &mut redis,
                tenant_id,
                ai_system_id,
                state.run_provenances.as_slice(),
                keys,
            )
            .await
        }
        None => {
            sets.get_unshared(
                &state.db,
                tenant_id,
                ai_system_id,
                state.run_provenances.as_slice(),
                keys,
            )
            .await
        }
    }
}

/// The run-policy set of `ai_system_id` (cached, as the run-policy step
/// reads it), for what run continuity reads of it: whether an enforced
/// policy denies or holds, and which actions it makes protected. `Err`
/// when it cannot be read (the caller fails closed).
pub async fn run_policy_set(
    state: &crate::services::AppState,
    tenant_id: &str,
    ai_system_id: &str,
) -> Result<std::sync::Arc<crate::services::run_policy::CompiledSet>, PolicyRefusal> {
    let keys = match crate::services::run_facts::facts_keys(&state.encryption, tenant_id) {
        Ok(keys) => keys,
        Err(e) => {
            tracing::error!(tenant_id, ai_system_id, error = %e, "the run-fact keys cannot be derived, so the run policies cannot be read");
            return Err(unreadable_refusal(ai_system_id));
        }
    };
    match policy_set(state, tenant_id, ai_system_id, &keys).await {
        Ok(set) => Ok(set),
        Err(e) => {
            tracing::error!(tenant_id, ai_system_id, error = %e, "the run policies cannot be read");
            Err(unreadable_refusal(ai_system_id))
        }
    }
}

fn unreadable_refusal(policy_id: &str) -> PolicyRefusal {
    use crate::services::run_policy::{Kind, Reason, RefusalCtx, RunPolicyRefusal};
    PolicyRefusal {
        refusal: RunPolicyRefusal::render(&RefusalCtx {
            policy_id: policy_id.to_owned(),
            policy_version: 1,
            kind: Kind::Requires,
            reason: Reason::PolicyUnreadable,
            message: String::new(),
            missing_action: None,
            clause: None,
            limit: None,
            lost_row: false,
        }),
        record: Box::default(),
    }
}

/// The run-policy step (inside the run controls): the step's AI System's
/// policy set (cached), and for a history-keeping system the history the
/// policies that apply to the step read, judged (`run_policy::judge_step`).
///
/// `Ok(None)`: the system keeps no history; nothing is judged or recorded.
/// A set that cannot be read refuses the step `503`, reason
/// `policy_unreadable`: never "no policies". A history that cannot be read
/// refuses a step an enforced policy applies to; a step only audit
/// policies apply to is judged on no history (`history_unavailable`) and
/// proceeds.
pub async fn judge_step(
    state: &crate::services::SharedState,
    ask: &PolicyAsk<'_>,
) -> Result<Option<PolicyJudged>, PolicyRefusal> {
    let Some(ai_system_id) = ask.ai_system_id else {
        return Ok(None);
    };
    let keys = match crate::services::run_facts::facts_keys(&state.encryption, ask.tenant_id) {
        Ok(keys) => keys,
        Err(e) => {
            tracing::error!(tenant_id = ask.tenant_id, ai_system_id, error = %e, "the run-fact keys cannot be derived, so the run policies cannot be read; refusing (fail closed)");
            return Err(unreadable_refusal(ai_system_id));
        }
    };
    let set = match policy_set(state, ask.tenant_id, ai_system_id, &keys).await {
        Ok(set) => set,
        Err(e) => {
            tracing::error!(tenant_id = ask.tenant_id, ai_system_id, error = %e, "the run policies cannot be read; refusing (fail closed)");
            return Err(unreadable_refusal(ai_system_id));
        }
    };
    if !set.keeps_history() {
        return Ok(None);
    }
    let applicable: Vec<String> = match set.applicable(ask.action) {
        Err(u) => return Err(unreadable_refusal(&u.policy_id)),
        Ok(app) => app.iter().map(|p| p.id.clone()).collect(),
    };
    let applicable = set
        .policies
        .iter()
        .filter(|p| applicable.contains(&p.id))
        .cloned()
        .collect();
    let mut judged = PolicyJudged {
        run: crate::services::run_history::RunRef::new(ask.tenant_id, ask.run.run_id.as_str()),
        set,
        applicable,
        keys,
        history: Default::default(),
        state: crate::services::run_policy::HistoryState::Ok,
        verdict: crate::services::run_policy::RunVerdict {
            per_policy: Vec::new(),
            acting: crate::services::run_policy::Acting::Pass,
            alerts: Vec::new(),
        },
        tenant_id: ask.tenant_id.to_owned(),
        ai_system_id: ai_system_id.to_owned(),
        action: ask.action.to_owned(),
        args: ask.args.cloned(),
        starts_run: ask.run.starts_run,
        now_ms: now_ms(),
        log_id: ulid::Ulid::new().to_string(),
        reread: true,
        principal: ask.principal.clone(),
        chain: ask
            .chain
            .map(|(depth, continuity)| (depth, continuity.to_owned())),
        delegation: None,
        appended_delegate: None,
        provenance: ask.provenance,
        scopes: ask.scopes.to_vec(),
    };
    // An outbound step whose card the system declared as a shared service
    // records the delegate's outcome as its own event.
    if let Some(card) = ask.delegates {
        judged.delegation = judged.set.delegations.get(card).cloned();
    }
    rejudge(state, &mut judged).await?;
    Ok(Some(judged))
}

/// Judge `judged` again: on its history as it stands (absorbed from an
/// append that found it moved), or read afresh when it must be.
pub async fn rejudge(
    state: &crate::services::SharedState,
    judged: &mut PolicyJudged,
) -> Result<(), PolicyRefusal> {
    use crate::services::run_policy::{self, Acting, HistoryState};
    judged.now_ms = now_ms();
    if judged.applicable.is_empty() {
        // The skip path: no read, no judgement; the step is recorded.
        judged.verdict = run_policy::RunVerdict {
            per_policy: Vec::new(),
            acting: Acting::Pass,
            alerts: Vec::new(),
        };
        return Ok(());
    }
    let mut stop_reason = None;
    if judged.reread {
        match read_history(state, judged).await {
            Ok(history) => {
                judged.history = history;
                judged.state = HistoryState::Ok;
            }
            Err(e) => {
                judged.history = Default::default();
                judged.state = match &e {
                    crate::services::run_history::HistoryError::Incomplete => {
                        HistoryState::Incomplete
                    }
                    crate::services::run_history::HistoryError::LimitReached(l) => {
                        HistoryState::LimitReached(*l)
                    }
                    other => {
                        stop_reason = Some(other.clone());
                        HistoryState::Unavailable
                    }
                };
            }
        }
        judged.reread = false;
    }
    let pols: Vec<&run_policy::CompiledPolicy> =
        judged.applicable.iter().map(|p| p.as_ref()).collect();
    let record_keys = crate::services::record_id::keys(state);
    let ctx = judged.step_ctx(&record_keys);
    let cstep = run_policy::ConditionStep {
        principal: judged.principal.as_ref(),
        chain: judged.chain.as_ref().map(|(d, c)| (*d, c.as_str())),
    };
    let mut verdict =
        run_policy::judge_step_with(&ctx, &cstep, &judged.history, &pols, judged.state);
    raise_alerts(state, judged, &verdict.alerts);
    // A history being rebuilt or compacted is a retry with its own reason.
    if let (Acting::Unavailable { reason, .. }, Some(e)) = (&mut verdict.acting, &stop_reason) {
        *reason = match e {
            crate::services::run_history::HistoryError::Rebuilding { .. } => {
                run_policy::Reason::Rebuilding
            }
            crate::services::run_history::HistoryError::Compacting => {
                run_policy::Reason::Compacting
            }
            _ => run_policy::Reason::Unavailable,
        };
    }
    if let Acting::Unavailable { policy_id, reason } = &verdict.acting {
        let lost_row = matches!(
            stop_reason,
            Some(crate::services::run_history::HistoryError::Rebuilding { lost_row: true })
        );
        let refusal = refusal_for(judged, policy_id, *reason, lost_row);
        tracing::warn!(tenant_id = %judged.tenant_id, ai_system_id = %judged.ai_system_id, action = %judged.action, reason = reason.as_str(), "the run's history cannot be read for an enforced run policy; refusing the step");
        return Err(PolicyRefusal {
            refusal,
            record: Box::default(),
        });
    }
    judged.verdict = verdict;
    Ok(())
}

/// One read of the history the applicable policies need, building the hot
/// copy first when it is absent or behind.
async fn read_history(
    state: &crate::services::SharedState,
    judged: &PolicyJudged,
) -> Result<crate::services::run_history::RunHistory, crate::services::run_history::HistoryError> {
    let pols: Vec<&crate::services::run_policy::CompiledPolicy> =
        judged.applicable.iter().map(|p| p.as_ref()).collect();
    let record_keys = crate::services::record_id::keys(state);
    let ctx = judged.step_ctx(&record_keys);
    let ckeys = |p: &crate::services::run_policy::CompiledPolicy| {
        crate::services::run_policy::step_ckeys(p, &ctx)
    };
    read_for(
        state,
        &HistoryReader {
            run: &judged.run,
            set: &judged.set,
            tenant_id: &judged.tenant_id,
            ai_system_id: &judged.ai_system_id,
            starts_run: judged.starts_run,
            now_ms: judged.now_ms,
        },
        &pols,
        &ckeys,
        crate::services::run_history::ReadMode::Repair,
    )
    .await
}

/// Whose history is read, and under which set.
struct HistoryReader<'a> {
    run: &'a crate::services::run_history::RunRef,
    set: &'a crate::services::run_policy::CompiledSet,
    tenant_id: &'a str,
    ai_system_id: &'a str,
    starts_run: bool,
    now_ms: i64,
}

/// One read of what `pols` need (their action lists, and per clause the
/// correlation keys `ckeys` gives): repaired first when the hot copy is
/// absent or behind (`ReadMode::Repair`), or as it stands
/// (`ReadMode::HotOnly`, an evaluation's).
async fn read_for(
    state: &crate::services::SharedState,
    r: &HistoryReader<'_>,
    pols: &[&crate::services::run_policy::CompiledPolicy],
    ckeys: &(dyn Fn(&crate::services::run_policy::CompiledPolicy) -> Vec<String> + Sync),
    mode: crate::services::run_history::ReadMode,
) -> Result<crate::services::run_history::RunHistory, crate::services::run_history::HistoryError> {
    use crate::services::run_history::{self, HistoryError, HistoryStore, ReadPlan, ReadRequest};
    use crate::services::run_policy::{self, CompiledSet};
    let Some(redis) = state.redis.clone() else {
        return Err(HistoryError::Unavailable(
            "no shared store holds the run's history".into(),
        ));
    };
    let store = HistoryStore::new(redis);
    // A `confines` reads no history: it has no clause to read.
    let pols: Vec<&run_policy::CompiledPolicy> = pols
        .iter()
        .copied()
        .filter(|p| p.kind.reads_history())
        .collect();
    let pols = pols.as_slice();
    let plan = ReadPlan {
        actions: CompiledSet::referenced_actions(pols),
        clauses: pols
            .iter()
            .map(|p| (p.cfp.clone(), p.kind, ckeys(p)))
            .collect(),
    };
    let epoch_key = run_policy::epoch_key(r.tenant_id, r.ai_system_id);
    let clauses = r.set.history_clauses();
    run_history::read(
        &store,
        ReadRequest {
            run: r.run,
            epoch_key: &epoch_key,
            plan: &plan,
            pool: &state.db,
            clauses: &clauses,
            named: &r.set.named,
            now_ms: r.now_ms,
            starts_run: r.starts_run,
        },
        mode,
    )
    .await
}

/// An evaluation's judgement of a step (`action_gate::GateEffect::Evaluate`):
/// the verdict, and the refusal an enforced call would get.
pub struct EvaluatedStep {
    pub verdict: crate::services::run_policy::RunVerdict,
    pub refusal: Option<PolicyRefusal>,
}

/// Why an evaluation cannot judge a step's run policies.
pub enum Unevaluated {
    /// The hot copy cannot answer as it stands, and an evaluation repairs
    /// nothing: an enforced policy applies, so the verdict is unknown.
    HistoryUnavailable,
    /// The set cannot be read: an enforced call is refused so too.
    Refused(Box<PolicyRefusal>),
}

/// [`judge_step`] on the state as it stands, writing nothing: the history
/// is read from the hot copy only (`ReadMode::HotOnly`, never rebuilt,
/// backfilled or locked), no event is appended and no decision recorded.
/// `Ok(None)`: the system keeps no history. A step only audit policies apply
/// to is judged on no history where the copy cannot answer.
pub async fn evaluate_step(
    state: &crate::services::SharedState,
    ask: &PolicyAsk<'_>,
) -> Result<Option<EvaluatedStep>, Unevaluated> {
    use crate::services::run_history::{HistoryError, ReadMode};
    use crate::services::run_policy::{self, Acting, HistoryState, StepCtx};
    let Some(ai_system_id) = ask.ai_system_id else {
        return Ok(None);
    };
    let keys = match crate::services::run_facts::facts_keys(&state.encryption, ask.tenant_id) {
        Ok(keys) => keys,
        Err(_) => {
            return Err(Unevaluated::Refused(Box::new(unreadable_refusal(
                ai_system_id,
            ))));
        }
    };
    let set = match policy_set(state, ask.tenant_id, ai_system_id, &keys).await {
        Ok(set) => set,
        Err(_) => {
            return Err(Unevaluated::Refused(Box::new(unreadable_refusal(
                ai_system_id,
            ))));
        }
    };
    let applicable = match set.applicable(ask.action) {
        Ok(app) => app.iter().map(|p| p.id.clone()).collect::<Vec<_>>(),
        Err(u) => {
            return Err(Unevaluated::Refused(Box::new(unreadable_refusal(
                &u.policy_id,
            ))));
        }
    };
    if !set.keeps_history() {
        return Ok(None);
    }
    let applicable: Vec<_> = set
        .policies
        .iter()
        .filter(|p| applicable.contains(&p.id))
        .cloned()
        .collect();
    let pols: Vec<&run_policy::CompiledPolicy> = applicable.iter().map(|p| p.as_ref()).collect();
    if pols.is_empty() {
        return Ok(Some(EvaluatedStep {
            verdict: run_policy::RunVerdict {
                per_policy: Vec::new(),
                acting: Acting::Pass,
                alerts: Vec::new(),
            },
            refusal: None,
        }));
    }
    let now = now_ms();
    let run = crate::services::run_history::RunRef::new(ask.tenant_id, ask.run.run_id.as_str());
    let record_keys = crate::services::record_id::keys(state);
    let ctx = StepCtx {
        action: ask.action,
        ai_system_id,
        args: ask.args,
        now_ms: now,
        keys: &keys,
        records: run_policy::RecordKeys {
            keys: &record_keys,
            tenant_id: ask.tenant_id,
        },
        live: ask.scopes,
    };
    let ckeys = |p: &run_policy::CompiledPolicy| run_policy::step_ckeys(p, &ctx);
    let enforced = pols.iter().any(|p| p.mode == run_policy::Mode::Enforce);
    let (history, history_state) = match read_for(
        state,
        &HistoryReader {
            run: &run,
            set: &set,
            tenant_id: ask.tenant_id,
            ai_system_id,
            starts_run: ask.run.starts_run,
            now_ms: now,
        },
        &pols,
        &ckeys,
        ReadMode::HotOnly,
    )
    .await
    {
        Ok(history) => (history, HistoryState::Ok),
        Err(HistoryError::Incomplete) => (Default::default(), HistoryState::Incomplete),
        Err(HistoryError::LimitReached(l)) => (Default::default(), HistoryState::LimitReached(l)),
        Err(_) if enforced => return Err(Unevaluated::HistoryUnavailable),
        Err(_) => (Default::default(), HistoryState::Unavailable),
    };
    let cstep = run_policy::ConditionStep {
        principal: ask.principal.as_ref(),
        chain: ask.chain,
    };
    let verdict = run_policy::judge_step_with(&ctx, &cstep, &history, &pols, history_state);
    let limit = match history_state {
        HistoryState::LimitReached(l) => Some(l),
        _ => None,
    };
    let refusal = match &verdict.acting {
        Acting::Deny(id) => {
            let reason = verdict
                .per_policy
                .iter()
                .find(|v| &v.policy_id == id)
                .and_then(|v| v.reason)
                .unwrap_or(run_policy::Reason::NoEvent);
            Some(PolicyRefusal {
                refusal: render_refusal(&applicable, &verdict, id, reason, limit, false),
                record: Box::default(),
            })
        }
        _ => None,
    };
    Ok(Some(EvaluatedStep { verdict, refusal }))
}

/// Raise the system alerts a judgement met: a sealed record of the run
/// names a record-id key version the keyring cannot give, so the policy
/// refuses the steps it correlates (counted, and alerted at most once per
/// tenant per hour from this replica).
fn raise_alerts(
    state: &crate::services::SharedState,
    judged: &PolicyJudged,
    alerts: &[&'static str],
) {
    for alert in alerts {
        tracing::error!(
            tenant_id = %judged.tenant_id,
            ai_system_id = %judged.ai_system_id,
            alert,
            "a run policy met a sealed record whose key version the gateway cannot read; the step is refused",
        );
        if *alert == crate::services::record_id::KEY_UNAVAILABLE_ALERT {
            crate::services::record_id::record_key_unavailable(
                state,
                &judged.tenant_id,
                &crate::services::record_id::KeyUnavailable::Unavailable(
                    "a run policy met a sealed record of a key version the keyring cannot give"
                        .into(),
                ),
            );
        }
    }
}

/// The refusal of `policy_id` for `reason` on `judged`'s step.
fn refusal_for(
    judged: &PolicyJudged,
    policy_id: &str,
    reason: crate::services::run_policy::Reason,
    lost_row: bool,
) -> crate::services::run_policy::RunPolicyRefusal {
    let limit = match judged.state {
        crate::services::run_policy::HistoryState::LimitReached(l) => Some(l),
        _ => None,
    };
    render_refusal(
        &judged.applicable,
        &judged.verdict,
        policy_id,
        reason,
        limit,
        lost_row,
    )
}

/// The refusal of `policy_id` (one of `applicable`) for `reason`, with what
/// `verdict` found for it.
fn render_refusal(
    applicable: &[std::sync::Arc<crate::services::run_policy::CompiledPolicy>],
    verdict: &crate::services::run_policy::RunVerdict,
    policy_id: &str,
    reason: crate::services::run_policy::Reason,
    limit: Option<crate::services::run_history::Limit>,
    lost_row: bool,
) -> crate::services::run_policy::RunPolicyRefusal {
    use crate::services::run_policy::{Kind, RefusalCtx, RunPolicyRefusal};
    let pol = applicable.iter().find(|p| p.id == policy_id);
    let verdict = verdict.per_policy.iter().find(|v| v.policy_id == policy_id);
    RunPolicyRefusal::render(&RefusalCtx {
        policy_id: policy_id.to_owned(),
        policy_version: pol.map_or(1, |p| p.version),
        kind: pol.map_or(Kind::Requires, |p| p.kind),
        reason,
        message: pol.map(|p| p.message.clone()).unwrap_or_default(),
        missing_action: verdict
            .and_then(|v| v.missing.clone())
            .or_else(|| pol.map(|p| p.event.action.clone())),
        clause: verdict.and_then(|v| v.clause.clone()),
        limit,
        lost_row,
    })
}

impl PolicyJudged {
    /// The enforced verdict the gate acts on.
    pub fn acting(&self) -> &crate::services::run_policy::Acting {
        &self.verdict.acting
    }

    /// The refusal of a step the judgement denies (`RUN_POLICY_DENIED`).
    pub fn denial(&self, policy_id: &str) -> crate::services::run_policy::RunPolicyRefusal {
        let reason = self
            .verdict
            .per_policy
            .iter()
            .find(|v| v.policy_id == policy_id)
            .and_then(|v| v.reason)
            .unwrap_or(crate::services::run_policy::Reason::NoEvent);
        refusal_for(self, policy_id, reason, false)
    }

    /// The step was stopped before the run-policy step: no policy judged
    /// it, so its record carries no decisions.
    pub fn unjudged(&mut self) {
        self.applicable.clear();
        self.verdict = crate::services::run_policy::RunVerdict {
            per_policy: Vec::new(),
            acting: crate::services::run_policy::Acting::Pass,
            alerts: Vec::new(),
        };
    }

    /// The `503` of a named step whose decision could not be written
    /// durably before it acted (`durable_append_failed`).
    pub fn durable_failed(&self) -> PolicyRefusal {
        history_refusal(
            self,
            crate::services::run_policy::Reason::DurableAppendFailed,
        )
    }

    /// The `503` of a step whose history kept moving under its judgement.
    pub fn contended(&self) -> PolicyRefusal {
        history_refusal(self, crate::services::run_policy::Reason::Contended)
    }

    /// The policies an enforced `warn` names.
    pub fn warnings(&self) -> Vec<String> {
        match &self.verdict.acting {
            crate::services::run_policy::Acting::Warn(ids) => ids.clone(),
            _ => Vec::new(),
        }
    }

    /// Whether a policy that acts applies to the step.
    fn enforced(&self) -> bool {
        self.applicable
            .iter()
            .any(|p| p.mode == crate::services::run_policy::Mode::Enforce)
    }

    fn records(&self, seq: u32) -> Vec<crate::services::run_policy::DecisionRecord> {
        self.verdict
            .per_policy
            .iter()
            .map(|v| {
                crate::services::run_policy::DecisionRecord::of(
                    seq,
                    &self.ai_system_id,
                    self.now_ms,
                    v,
                )
            })
            .collect()
    }

    fn event(
        &self,
        decision: crate::services::run_history::Decision,
    ) -> crate::services::run_history::RunEvent {
        use crate::services::run_history::{FactsState, Phase, RunEvent, State};
        let allowed = decision == crate::services::run_history::Decision::Allowed;
        let mut e = RunEvent {
            seq: 0,
            action: self.action.clone(),
            ai_system_id: self.ai_system_id.clone(),
            decision,
            phase: Phase::Request,
            // A refused or held step is final at its decision; a dispatched
            // one is pending until its outcome is seen.
            state: if allowed {
                State::Pending
            } else {
                State::Final
            },
            provenance: self.provenance,
            requested_at_ms: self.now_ms,
            completed_at_ms: (!allowed).then_some(self.now_ms),
            inputs_hmac_kid: None,
            inputs: crate::services::run_facts::record_inputs(
                &self.set.input_pointers(&self.action),
                self.args.as_ref(),
                &self.keys,
            ),
            facts: Default::default(),
            facts_state: FactsState::None,
            proxy_log_id: self.log_id.clone(),
            facts_hmac_kid: None,
            final_reason: None,
            activation_ids: self.scopes.iter().map(|s| s.id.clone()).collect(),
        };
        e.inputs_hmac_kid = crate::services::run_facts::hmac_kid(&e.inputs, &self.keys);
        e
    }

    fn record_for(&self, seq: Option<u32>) -> StepRecord {
        StepRecord {
            log_id: Some(self.log_id.clone()),
            decisions: seq.map(|s| self.records(s)).unwrap_or_default(),
            warnings: self.warnings(),
            history_incomplete: self.state == crate::services::run_policy::HistoryState::Incomplete
                || self.history.incomplete,
            ..Default::default()
        }
    }
}

/// What recording an allowed step found.
pub enum Recorded {
    /// In the history: the event the surface completes with the step's
    /// outcome, and the step's record for its row.
    Stored {
        event: Option<Box<crate::services::run_history::StepEvent>>,
        record: Box<StepRecord>,
    },
    /// The history moved under the judgement: judge the step again.
    Rejudge,
    /// The step is refused (a published limit reached, the hot copy behind
    /// its compaction, the history unreadable for an enforced policy).
    Refused(PolicyRefusal),
}

/// What a dispatched step's append answered (inside its admission, the
/// `History` dimension), for the gate: stored (the event the surface
/// completes), judge again (the history moved, the set changed, a limit
/// reached a step a policy applies to), or refused.
async fn recorded_from(
    state: &crate::services::SharedState,
    judged: &mut PolicyJudged,
    plan: &crate::services::run_history::AppendPlan,
    appended: Result<
        crate::services::run_history::Appended,
        crate::services::run_history::HistoryError,
    >,
) -> Recorded {
    use crate::services::run_history::Appended;
    let policy_applies = plan.policy_applies;
    let unrecorded = |judged: &PolicyJudged, why: &str| {
        tracing::error!(tenant_id = %judged.tenant_id, ai_system_id = %judged.ai_system_id, action = %judged.action, why, "a dispatched step could not be recorded in its run's history");
        Recorded::Stored {
            event: None,
            record: Box::new(judged.record_for(None)),
        }
    };
    match appended {
        Ok(Appended::Stored {
            first_seq,
            compact_due,
            raise,
            ..
        }) => {
            if compact_due && let Some(store) = store(state) {
                spawn_compaction(store, judged);
            }
            let ctx = crate::services::run_history::OutcomeCtx {
                set: judged.set.clone(),
                keys: judged.keys.clone(),
            };
            let mut stored = plan
                .stored(&judged.run, first_seq, judged.set.is_named(&judged.action))
                .into_iter();
            let event = stored.next().map(|e| e.with_ctx(ctx, state));
            // The delegate event, numbered right after its step.
            let delegate = stored.next().and_then(|e| {
                judged
                    .delegation
                    .clone()
                    .map(|d| crate::services::run_history::DelegateEvent::new(e, d, state))
            });
            let last = first_seq + plan.events.len().saturating_sub(1) as u32;
            let mut record = judged.record_for(Some(first_seq));
            if let Some(level) = raise {
                record.history_level = level;
                record.history_events = Some(last);
            }
            // The delegate event waits on the judgement for its admission.
            judged.appended_delegate = delegate;
            Recorded::Stored {
                event: event.map(Box::new),
                record: Box::new(record),
            }
        }
        Ok(Appended::Moved {
            events,
            versions,
            reread,
        }) => {
            if reread {
                judged.reread = true;
            } else {
                judged.history.absorb(events, versions);
            }
            Recorded::Rejudge
        }
        Ok(Appended::EpochMoved { .. }) => {
            // The set changed since it was cached: judge on the new one.
            crate::services::run_policy::sets()
                .invalidate(&judged.tenant_id, Some(&judged.ai_system_id))
                .await;
            match judged_again(state, judged).await {
                Ok(()) => Recorded::Rejudge,
                Err(refusal) => Recorded::Refused(refusal),
            }
        }
        Ok(Appended::Limit { limit, .. }) if policy_applies => {
            judged.state = crate::services::run_policy::HistoryState::LimitReached(limit);
            Recorded::Rejudge
        }
        // A step no policy applies to proceeds unrecorded past a limit.
        Ok(Appended::Limit { .. }) => unrecorded(judged, "a published limit is reached"),
        Ok(Appended::Backlog) => {
            if let Some(store) = store(state) {
                spawn_compaction(store, judged);
            }
            Recorded::Refused(history_refusal(
                judged,
                crate::services::run_policy::Reason::Compacting,
            ))
        }
        Err(e) if judged.enforced() => {
            tracing::error!(tenant_id = %judged.tenant_id, error = %e, "the run's history cannot be written for an enforced run policy; refusing (fail closed)");
            Recorded::Refused(history_refusal(
                judged,
                crate::services::run_policy::Reason::Unavailable,
            ))
        }
        Err(_) => unrecorded(judged, "the history cannot be written"),
    }
}

/// Reload the set of a judgement whose set changed, keeping its step.
async fn judged_again(
    state: &crate::services::SharedState,
    judged: &mut PolicyJudged,
) -> Result<(), PolicyRefusal> {
    let set = policy_set(state, &judged.tenant_id, &judged.ai_system_id, &judged.keys)
        .await
        .map_err(|_| unreadable_refusal(&judged.ai_system_id))?;
    let applicable = set
        .applicable(&judged.action)
        .map_err(|u| unreadable_refusal(&u.policy_id))?
        .iter()
        .map(|p| p.id.clone())
        .collect::<Vec<_>>();
    judged.applicable = set
        .policies
        .iter()
        .filter(|p| applicable.contains(&p.id))
        .cloned()
        .collect();
    judged.set = set;
    judged.reread = true;
    Ok(())
}

/// Record a step the gate refused or held (after the run step let it
/// through) before its answer is returned: its event, final at its
/// decision, and the decisions of the policies that judged it. Nothing is
/// checked: a refusal is recorded whatever the history became.
pub async fn record_stopped(
    state: &crate::services::SharedState,
    judged: &PolicyJudged,
    decision: crate::services::run_history::Decision,
) -> StepRecord {
    use crate::services::run_history::{AppendPlan, Appended};
    use crate::services::run_history_durable::{self as durable, RunEventRecord};
    let Some(store) = store(state) else {
        return judged.record_for(None);
    };
    let plan = AppendPlan {
        events: vec![judged.event(decision)],
        read_set: Default::default(),
        epoch: None,
        policy_applies: !judged.applicable.is_empty(),
    };
    let epoch_key = crate::services::run_policy::epoch_key(&judged.tenant_id, &judged.ai_system_id);
    match store.append(&judged.run, &epoch_key, &plan).await {
        Ok(Appended::Stored {
            first_seq,
            compact_due,
            raise,
            ..
        }) => {
            if compact_due {
                spawn_compaction(store, judged);
            }
            let mut record = judged.record_for(Some(first_seq));
            if let Some(level) = raise {
                record.history_level = level;
                record.history_events = Some(first_seq);
            }
            let mut event = plan.events[0].clone();
            event.seq = first_seq;
            let (tenant, root) = (&judged.run.tenant_id, &judged.run.root_task_id);
            // A named step's refusal or hold is durable before its answer.
            if judged.set.is_named(&judged.action) {
                let row = RunEventRecord::of(tenant, root, &event, durable::SYNC);
                if let Err(e) = durable::append_sync(&state.db, &[row]).await {
                    tracing::error!(tenant_id = %tenant, action = %judged.action, error = %e, "a named step's refusal could not be written durably before its answer; the background writer writes it with the row");
                }
            }
            record
                .run_events
                .push(RunEventRecord::of(tenant, root, &event, durable::ASYNC));
            record
        }
        Ok(Appended::Limit { .. }) => {
            tracing::warn!(tenant_id = %judged.tenant_id, action = %judged.action, "a refused step was not recorded in its run's history: a published limit is reached");
            let mut record = judged.record_for(None);
            record.history_level = 100;
            record
        }
        Ok(other) => {
            tracing::warn!(tenant_id = %judged.tenant_id, action = %judged.action, answer = ?other, "a refused step was not recorded in its run's history");
            judged.record_for(None)
        }
        Err(e) => {
            tracing::error!(tenant_id = %judged.tenant_id, action = %judged.action, error = %e, "a refused step could not be recorded in its run's history");
            judged.record_for(None)
        }
    }
}

fn store(
    state: &crate::services::SharedState,
) -> Option<crate::services::run_history::HistoryStore> {
    state
        .redis
        .clone()
        .map(crate::services::run_history::HistoryStore::new)
}

/// The 503 of a history the step cannot be recorded in.
fn history_refusal(
    judged: &PolicyJudged,
    reason: crate::services::run_policy::Reason,
) -> PolicyRefusal {
    let policy_id = judged
        .applicable
        .iter()
        .find(|p| p.mode == crate::services::run_policy::Mode::Enforce)
        .or(judged.applicable.first())
        .map_or_else(|| judged.ai_system_id.clone(), |p| p.id.clone());
    PolicyRefusal {
        refusal: refusal_for(judged, &policy_id, reason, false),
        record: Box::default(),
    }
}

/// Fold the run's oldest final events into its summaries, off the reply
/// path.
fn spawn_compaction(store: crate::services::run_history::HistoryStore, judged: &PolicyJudged) {
    let run = judged.run.clone();
    let set = judged.set.clone();
    tokio::spawn(async move {
        if let Err(e) = store.compact(&run, &set.history_clauses(), now_ms()).await {
            tracing::warn!(error = %e, "the run's history could not be compacted; the next append retries");
        }
    });
}

// ---------------------------------------------------------------------------
// Model calls: the call's event, and the tool calls its response asks for
// ---------------------------------------------------------------------------

impl PolicyJudged {
    /// What the response governance judges the tool calls of this model
    /// call's response with (`run_policy::judge_model_calls`): the call's
    /// AI System, its run, and the row the call's events name.
    pub fn model_calls(&self) -> ModelCallsCtx {
        ModelCallsCtx {
            tenant_id: self.tenant_id.clone(),
            ai_system_id: self.ai_system_id.clone(),
            run: self.run.clone(),
            keys: self.keys.clone(),
            starts_run: self.starts_run,
            log_id: self.log_id.clone(),
            scopes: self.scopes.clone(),
        }
    }
}

/// A recorded model call's step, kept by its request until the response:
/// its event, completed with the call's answer as every surface completes
/// its step's (`run_history::complete`), and the step its row is kept
/// under.
pub struct ModelStep {
    event: Box<crate::services::run_history::StepEvent>,
    state: crate::services::SharedState,
    tenant_id: String,
    step_id: String,
}

impl ModelStep {
    /// The step of `event`, sent: the preflight let the call through, so
    /// from here only the request's end completes it (a step the request
    /// drops without its end stays pending, counted, which never loosens a
    /// rule). `None` when no shared store holds histories (the event was
    /// not stored either).
    pub fn new(
        state: &crate::services::SharedState,
        mut event: crate::services::run_history::StepEvent,
        step_id: &str,
    ) -> Option<Self> {
        state.redis.as_ref()?;
        event.mark_sent();
        Some(Self {
            tenant_id: event.run().tenant_id.clone(),
            step_id: step_id.to_owned(),
            state: state.clone(),
            event: Box::new(event),
        })
    }

    /// The call's outcome: `answered` when the model answered and the
    /// answer was returned (phase `response`), otherwise `error` (the
    /// provider failed, a later control refused the answer, or the call
    /// was never sent). In the hot copy, durably before the reply for a
    /// named call, and on the call's row (or, once that row has left,
    /// upserted beside it). A failed write is logged and counted; the
    /// event then stays pending, which never loosens a rule.
    pub async fn complete(self, answered: bool) {
        complete_model_step(self, answered).await;
    }
}

/// A model call whose work outlives its request (a batch job's), parked
/// with what holds it: `{parked, due_ms}`, where `due_ms` is when it ends
/// `error` if its holder never finishes it ([`finish_parked_model_step`]).
pub fn park_model_step(step: ModelStep, due_ms: i64) -> serde_json::Value {
    serde_json::json!({ "parked": step.event.park(), "due_ms": due_ms })
}

/// Finish a model call parked by [`park_model_step`]: answered (`true`:
/// its work's results were fetched), failed, or expired at its `due_ms`
/// (`final_reason` `batch_expired`).
pub async fn finish_parked_model_step(
    state: &crate::services::SharedState,
    parked: &serde_json::Value,
    end: ParkedModelEnd,
) -> Result<crate::services::run_history_durable::RunEventRecord, String> {
    use crate::services::run_history::{self, FinalReason, ParkedEnd, Surface};
    let due_ms = parked
        .get("due_ms")
        .and_then(serde_json::Value::as_i64)
        .ok_or("a parked model call without its due time")?;
    let event: run_history::Parked = serde_json::from_value(
        parked
            .get("parked")
            .cloned()
            .ok_or("a parked model call without its event")?,
    )
    .map_err(|e| e.to_string())?;
    let end = match end {
        ParkedModelEnd::Answered => ParkedEnd::Answered(true),
        ParkedModelEnd::Failed => ParkedEnd::Answered(false),
        ParkedModelEnd::Expired => ParkedEnd::Expired {
            reason: FinalReason::BatchExpired,
            at_ms: due_ms,
        },
    };
    run_history::finish_parked(state, event, Surface::Llm, end)
        .await
        .map_err(|e| format!("{e:?}"))
}

/// How a parked model call ends ([`finish_parked_model_step`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParkedModelEnd {
    Answered,
    Failed,
    Expired,
}

/// [`ModelStep::complete`]: the model call's event completed as every
/// surface completes its step's (`run_history::complete`), its record on
/// the call's row.
pub async fn complete_model_step(step: ModelStep, answered: bool) {
    use crate::services::run_history::{Answer, Reply, Surface};
    let reply = if answered {
        Reply::Body {
            body: &serde_json::Value::Null,
            result_frame: true,
        }
    } else {
        Reply::Failed
    };
    let record = crate::services::run_history::complete(
        &step.state,
        *step.event,
        Answer {
            surface: Surface::Llm,
            replies: &[reply],
            // A model's answer is no operator-vouched source: it yields
            // no facts.
            source: None,
            result: crate::services::run_facts::Relayed::NotJson,
            task_id: None,
        },
    )
    .await;
    complete_model_row(&step.state, &step.tenant_id, &step.step_id, record);
}

/// A model call's row, as its run's history names it: the id its event and
/// its response's tool calls' events name, the decisions the row carries,
/// and what the response's tool calls are judged in. Kept per step (the
/// call's `(tenant, current_task_id)`) for as long as the call's rows may
/// still be built: a stream's outcome row and its tool calls' judgement come
/// after the handler returned, off the request's task.
struct ModelRow {
    log_id: String,
    decisions: std::sync::Mutex<Vec<crate::services::run_policy::DecisionRecord>>,
    /// The durable records of the call's event (pending at its decision,
    /// final once completed) and of its response's tool calls: written by
    /// the background writer with the row.
    events: std::sync::Mutex<Vec<crate::services::run_history_durable::RunEventRecord>>,
    /// The run's history level the call's appends crossed (0, 80, 100) and
    /// the events it then held; a cold read found a lost row it could not
    /// rule out.
    history: std::sync::Mutex<(u8, Option<u32>, bool)>,
    /// The id was given to a row (`stamp_model_row`): any later row of the
    /// step is another row and gets its own.
    taken: std::sync::atomic::AtomicBool,
    calls: Option<ModelCallsCtx>,
}

/// How long a model call's row stays findable: longer than any stream the
/// gateway relays.
const MODEL_ROW_TTL: std::time::Duration = std::time::Duration::from_secs(30 * 60);

fn model_rows() -> &'static moka::sync::Cache<(String, String), std::sync::Arc<ModelRow>> {
    static ROWS: std::sync::OnceLock<
        moka::sync::Cache<(String, String), std::sync::Arc<ModelRow>>,
    > = std::sync::OnceLock::new();
    ROWS.get_or_init(|| {
        moka::sync::Cache::builder()
            .max_capacity(200_000)
            .time_to_live(MODEL_ROW_TTL)
            .build()
    })
}

fn model_row(tenant_id: &str, step_id: &str) -> Option<std::sync::Arc<ModelRow>> {
    model_rows().get(&(tenant_id.to_owned(), step_id.to_owned()))
}

/// Keep a recorded model call's row (`record`: its id, decisions and
/// events; `event`: the call's pending event) for the rows the call builds,
/// and what its response's tool calls are judged in. A record with no id
/// (nothing judged) keeps nothing.
pub fn keep_model_row(
    tenant_id: &str,
    step_id: &str,
    record: &StepRecord,
    event: Option<&crate::services::run_history::StepEvent>,
    calls: Option<ModelCallsCtx>,
) {
    use crate::services::run_history_durable::{ASYNC, RunEventRecord};
    let Some(log_id) = record.log_id.clone() else {
        return;
    };
    let mut events = record.run_events.clone();
    if let Some(e) = event {
        events.push(RunEventRecord::of(
            &e.run().tenant_id,
            &e.run().root_task_id,
            e.event(),
            ASYNC,
        ));
    }
    model_rows().insert(
        (tenant_id.to_owned(), step_id.to_owned()),
        std::sync::Arc::new(ModelRow {
            log_id,
            decisions: std::sync::Mutex::new(record.decisions.clone()),
            events: std::sync::Mutex::new(events),
            history: std::sync::Mutex::new((
                record.history_level,
                record.history_events,
                record.history_incomplete,
            )),
            taken: std::sync::atomic::AtomicBool::new(false),
            calls,
        }),
    );
}

/// What the tool calls of the model call `step_id`'s response are judged
/// in; `None`: the call's AI System keeps no history.
pub fn model_calls_of(tenant_id: &str, step_id: &str) -> Option<ModelCallsCtx> {
    model_row(tenant_id, step_id).and_then(|row| row.calls.clone())
}

/// Add the decisions of the call's response's tool calls to its row.
pub fn add_model_row_decisions(
    tenant_id: &str,
    step_id: &str,
    records: &[crate::services::run_policy::DecisionRecord],
) {
    if let Some(row) = model_row(tenant_id, step_id)
        && let Ok(mut decisions) = row.decisions.lock()
    {
        decisions.extend(records.iter().cloned());
    }
}

/// Add the durable records of the call's response's tool calls to its row,
/// and the level their append raised the run's history to.
pub fn add_model_row_events(
    tenant_id: &str,
    step_id: &str,
    records: &[crate::services::run_history_durable::RunEventRecord],
    raise: Option<(u8, u32)>,
) {
    let Some(row) = model_row(tenant_id, step_id) else {
        return;
    };
    if let Ok(mut events) = row.events.lock() {
        events.extend(records.iter().cloned());
    }
    if let Some((level, events)) = raise
        && let Ok(mut history) = row.history.lock()
        && level >= history.0
    {
        history.0 = level;
        history.1 = Some(events);
    }
}

/// The call's event completed: its final record replaces the pending one
/// on the row, or, when the row has already left for the writer, is
/// upserted beside it (off the reply path). The upsert never takes a final
/// row back to pending, so either order converges on the final record.
fn complete_model_row(
    state: &crate::services::SharedState,
    tenant_id: &str,
    step_id: &str,
    record: crate::services::run_history_durable::RunEventRecord,
) {
    let row = model_row(tenant_id, step_id);
    if let Some(row) = row.as_ref()
        && let Ok(mut events) = row.events.lock()
        && !row.taken.load(std::sync::atomic::Ordering::Acquire)
    {
        events.retain(|e| {
            (e.root_task_id.as_str(), e.seq) != (record.root_task_id.as_str(), record.seq)
        });
        events.push(record);
        return;
    }
    let pool = state.db.clone();
    tokio::spawn(async move {
        if let Err(e) = crate::services::run_history_durable::upsert_async(&pool, &record).await {
            metrics::counter!("brutor_run_history_durable_failed_total", "phase" => "outcome")
                .increment(1);
            tracing::warn!(error = %e, "a model call's outcome could not be written durably; its row keeps its decision");
        }
    });
}

fn put_decisions(log: &mut crate::models::db::ProxyLogInsert, row: &ModelRow) {
    if let Ok(decisions) = row.decisions.lock()
        && !decisions.is_empty()
    {
        crate::services::run_policy::attach_decisions(log, &decisions);
    }
    if let Ok(events) = row.events.lock() {
        // The row's own records, as they now stand (a restamp replaces).
        log.run_events.retain(|e| e.proxy_log_id != row.log_id);
        log.run_events.extend(events.iter().cloned());
    }
    if let Ok(history) = row.history.lock() {
        // As `StepRecord::apply_to_row` sets them for any step's row.
        if history.0 > 0 {
            log.run_history_level = Some(history.0);
            log.run_history_events = history.1.map(|n| n as i32);
        }
        log.run_history_incomplete |= history.2;
    }
}

fn row_key(log: &crate::models::db::ProxyLogInsert) -> Option<std::sync::Arc<ModelRow>> {
    if log.proxy_type != crate::constants::proxy::LLM {
        return None;
    }
    model_row(&log.tenant_id, log.current_task_id.as_deref()?)
}

/// A model call's row placed in its run (`proxy_logger::apply_call_chain`):
/// the first row of the step takes the id the call's events name, with its
/// decisions; a later row of the step is another row.
pub fn stamp_model_row(log: &mut crate::models::db::ProxyLogInsert) {
    if let Some(row) = row_key(log)
        && !row.taken.swap(true, std::sync::atomic::Ordering::AcqRel)
    {
        log.id = row.log_id.clone();
        put_decisions(log, &row);
    }
}

/// The call's outcome row, built before its response's tool calls were
/// judged and written after: it carries their decisions too.
pub fn restamp_model_row(log: &mut crate::models::db::ProxyLogInsert) {
    if let Some(row) = row_key(log)
        && row.log_id == log.id
    {
        put_decisions(log, &row);
    }
}

/// The refusal row of a model call's response (its outcome row is not
/// written): it is the call's row, whatever row was built for the step
/// before it.
pub fn claim_model_row(log: &mut crate::models::db::ProxyLogInsert) {
    if let Some(row) = row_key(log) {
        row.taken.store(true, std::sync::atomic::Ordering::Release);
        log.id = row.log_id.clone();
        put_decisions(log, &row);
    }
}

/// A row written beside the call (a shadow hit): if it took the call's id,
/// it gives it back for the call's own row.
pub fn model_row_aside(log: &mut crate::models::db::ProxyLogInsert) {
    if let Some(row) = row_key(log)
        && row.log_id == log.id
    {
        log.id = ulid::Ulid::new().to_string();
        log.run_policy_decisions = None;
        log.run_policy_decision_records = Vec::new();
        log.run_events.retain(|e| e.proxy_log_id != row.log_id);
        row.taken.store(false, std::sync::atomic::Ordering::Release);
    }
}

/// The context a model call's response governance judges the response's
/// tool calls in.
#[derive(Debug, Clone)]
pub struct ModelCallsCtx {
    tenant_id: String,
    ai_system_id: String,
    run: crate::services::run_history::RunRef,
    keys: crate::services::run_facts::FactsKeys,
    starts_run: bool,
    /// The model call's row: every event and decision of its response's
    /// calls names it.
    log_id: String,
    /// The skill activations that scope the model call (and so its
    /// response's calls, attributed `unknown`).
    scopes: Vec<crate::services::run_policy::scoped::ScopeActivation>,
}

impl ModelCallsCtx {
    /// The skill activations that scope the calls.
    pub fn scopes(&self) -> &[crate::services::run_policy::scoped::ScopeActivation] {
        &self.scopes
    }

    pub fn ai_system_id(&self) -> &str {
        &self.ai_system_id
    }

    pub fn keys(&self) -> &crate::services::run_facts::FactsKeys {
        &self.keys
    }

    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    pub fn log_id(&self) -> &str {
        &self.log_id
    }
}

/// What a response's tool calls are judged on: the policies that apply to
/// any of them, the history those read, and the clock of the judgement.
pub struct ModelCallsRead {
    set: std::sync::Arc<crate::services::run_policy::CompiledSet>,
    policies: Vec<std::sync::Arc<crate::services::run_policy::CompiledPolicy>>,
    pub history: crate::services::run_history::RunHistory,
    pub state: crate::services::run_policy::HistoryState,
    pub now_ms: i64,
    /// Read again before the next judgement (an append found the history
    /// moved past what it could hand back).
    reread: bool,
}

impl ModelCallsRead {
    /// The policies the calls are judged against.
    pub fn policies(&self) -> Vec<&crate::services::run_policy::CompiledPolicy> {
        self.policies.iter().map(|p| p.as_ref()).collect()
    }

    /// The seq the response's first call is numbered from in the
    /// judgement: after every event it read (the append numbers them for
    /// good).
    pub fn first_seq(&self) -> u32 {
        self.history
            .hot
            .iter()
            .map(|e| e.seq)
            .max()
            .unwrap_or(0)
            .max(self.history.compacted_through)
            + 1
    }

    fn enforced(&self) -> bool {
        self.policies
            .iter()
            .any(|p| p.mode == crate::services::run_policy::Mode::Enforce)
    }

    /// The `RUN_POLICY_DENIED` of the response whose call `call` the
    /// policy `policy_id` denied.
    pub fn denial(
        &self,
        call: &crate::services::run_policy::ModelCallVerdict,
        policy_id: &str,
    ) -> PolicyRefusal {
        let reason = call
            .verdict
            .per_policy
            .iter()
            .find(|v| v.policy_id == policy_id)
            .and_then(|v| v.reason)
            .unwrap_or(crate::services::run_policy::Reason::NoEvent);
        let limit = match self.state {
            crate::services::run_policy::HistoryState::LimitReached(l) => Some(l),
            _ => None,
        };
        PolicyRefusal {
            refusal: render_refusal(
                &self.policies,
                &call.verdict,
                policy_id,
                reason,
                limit,
                false,
            ),
            record: Box::default(),
        }
    }

    /// The `503` of a response whose history kept moving under its
    /// judgement, or could not be read or written for an enforced policy.
    pub fn unavailable(&self, reason: crate::services::run_policy::Reason) -> PolicyRefusal {
        let policy_id = self
            .policies
            .iter()
            .find(|p| p.mode == crate::services::run_policy::Mode::Enforce)
            .or(self.policies.first())
            .map_or_else(String::new, |p| p.id.clone());
        PolicyRefusal {
            refusal: render_refusal(
                &self.policies,
                &crate::services::run_policy::RunVerdict {
                    per_policy: Vec::new(),
                    acting: crate::services::run_policy::Acting::Pass,
                    alerts: Vec::new(),
                },
                &policy_id,
                reason,
                None,
                false,
            ),
            record: Box::default(),
        }
    }
}

/// Read what the run policies of a model call's AI System need to judge the
/// tool calls `functions` of its response (`model:<function>`, in order).
/// `Ok(None)`: the system keeps no history. `previous`: the read an append
/// handed back (judged again on it unless it must be read afresh).
///
/// A set that cannot be read refuses `503 policy_unreadable`; a history
/// that cannot be read refuses for an enforced policy and is judged as
/// unavailable (recorded `history_unavailable`) for audit ones.
pub async fn read_model_calls(
    state: &crate::services::SharedState,
    ctx: &ModelCallsCtx,
    calls: &[crate::services::run_policy::ModelCall],
    previous: Option<ModelCallsRead>,
) -> Result<Option<ModelCallsRead>, PolicyRefusal> {
    use crate::services::run_history::HistoryError;
    use crate::services::run_policy::HistoryState;
    if let Some(mut read) = previous
        && !read.reread
    {
        read.now_ms = now_ms();
        return Ok(Some(read));
    }
    let set = match policy_set(state, &ctx.tenant_id, &ctx.ai_system_id, &ctx.keys).await {
        Ok(set) => set,
        Err(e) => {
            tracing::error!(tenant_id = %ctx.tenant_id, ai_system_id = %ctx.ai_system_id, error = %e, "the run policies cannot be read for a model's tool calls; refusing (fail closed)");
            return Err(unreadable_refusal(&ctx.ai_system_id));
        }
    };
    // A system that keeps no history: its model calls' tool calls are not
    // judged by run policies (it has none) and nothing is recorded.
    let keeps_history = set.keeps_history();
    if !keeps_history {
        return Ok(None);
    }
    let actions: Vec<String> = calls
        .iter()
        .map(|c| format!("model:{}", c.function))
        .collect();
    let mut ids: Vec<String> = Vec::new();
    for action in &actions {
        let app = set
            .applicable(action)
            .map_err(|u| unreadable_refusal(&u.policy_id))?;
        for p in app {
            if !ids.contains(&p.id) {
                ids.push(p.id.clone());
            }
        }
    }
    let policies: Vec<_> = set
        .policies
        .iter()
        .filter(|p| ids.contains(&p.id))
        .cloned()
        .collect();
    let now = now_ms();
    let mut read = ModelCallsRead {
        set: set.clone(),
        policies,
        history: Default::default(),
        state: HistoryState::Ok,
        now_ms: now,
        reread: false,
    };
    if read.policies.is_empty() {
        // Nothing applies: no read; the calls are recorded.
        return Ok(Some(read));
    }
    let pols = read.policies();
    let record_keys = crate::services::record_id::keys(state);
    let ckeys = |p: &crate::services::run_policy::CompiledPolicy| {
        let mut keys: Vec<String> = Vec::new();
        for c in calls {
            let action = format!("model:{}", c.function);
            let step = crate::services::run_policy::StepCtx {
                action: &action,
                ai_system_id: &ctx.ai_system_id,
                args: c.args.as_ref(),
                now_ms: now,
                keys: &ctx.keys,
                records: crate::services::run_policy::RecordKeys {
                    keys: &record_keys,
                    tenant_id: &ctx.tenant_id,
                },
                live: &ctx.scopes,
            };
            for k in crate::services::run_policy::step_ckeys(p, &step) {
                if !keys.contains(&k) {
                    keys.push(k);
                }
            }
        }
        keys
    };
    let got = read_for(
        state,
        &HistoryReader {
            run: &ctx.run,
            set: &set,
            tenant_id: &ctx.tenant_id,
            ai_system_id: &ctx.ai_system_id,
            starts_run: ctx.starts_run,
            now_ms: now,
        },
        &pols,
        &ckeys,
        crate::services::run_history::ReadMode::Repair,
    )
    .await;
    drop(pols);
    match got {
        Ok(history) => read.history = history,
        Err(HistoryError::Incomplete) => read.state = HistoryState::Incomplete,
        Err(HistoryError::LimitReached(l)) => read.state = HistoryState::LimitReached(l),
        Err(e) => {
            if read.enforced() {
                tracing::warn!(tenant_id = %ctx.tenant_id, ai_system_id = %ctx.ai_system_id, error = %e, "the run's history cannot be read for an enforced run policy on a model's tool calls; refusing the response");
                return Err(read.unavailable(match e {
                    HistoryError::Rebuilding { .. } => {
                        crate::services::run_policy::Reason::Rebuilding
                    }
                    HistoryError::Compacting => crate::services::run_policy::Reason::Compacting,
                    _ => crate::services::run_policy::Reason::Unavailable,
                }));
            }
            read.state = HistoryState::Unavailable;
        }
    }
    Ok(Some(read))
}

/// What recording a response's tool calls found.
pub enum ModelCallsRecorded {
    /// In the history (or unrecorded where no enforced policy needs it):
    /// the decision records of every call, for the model call's row.
    Stored {
        records: Vec<crate::services::run_policy::DecisionRecord>,
        /// The calls' events as their durable rows record them, for the
        /// model call's row (empty when unrecorded).
        events: Vec<crate::services::run_history_durable::RunEventRecord>,
        /// The run's history crossed a level with the append: the level
        /// and the events the history then holds.
        raise: Option<(u8, u32)>,
    },
    /// The history moved under the judgement: judge the calls again on the
    /// read handed back.
    Rejudge(ModelCallsRead),
    /// The response is refused (a published limit, the hot copy behind its
    /// compaction, the history unwritable for an enforced policy).
    Refused(Box<PolicyRefusal>),
}

/// Record the judged tool calls of one response in one append, checked
/// against the history the judgement read (and the set it was judged by).
/// Model calls are final at their decision (the gateway never sees them
/// run): `allowed`, or `refused` for a call an enforced policy denied.
pub async fn record_model_calls(
    state: &crate::services::SharedState,
    ctx: &ModelCallsCtx,
    mut read: ModelCallsRead,
    verdict: &crate::services::run_policy::ModelCallsVerdict,
) -> ModelCallsRecorded {
    use crate::services::run_history::{AppendPlan, Appended};
    let records_from = |first_seq: u32, read: &ModelCallsRead| {
        verdict
            .calls
            .iter()
            .enumerate()
            .flat_map(|(i, c)| {
                c.verdict.per_policy.iter().map(move |v| {
                    crate::services::run_policy::DecisionRecord::of(
                        first_seq + i as u32,
                        &ctx.ai_system_id,
                        read.now_ms,
                        v,
                    )
                })
            })
            .collect::<Vec<_>>()
    };
    let policy_applies = !read.policies.is_empty();
    let unrecorded = |read: &ModelCallsRead, why: &str| {
        tracing::error!(tenant_id = %ctx.tenant_id, ai_system_id = %ctx.ai_system_id, why, "a model's tool calls could not be recorded in their run's history");
        ModelCallsRecorded::Stored {
            records: records_from(read.first_seq(), read),
            events: Vec::new(),
            raise: None,
        }
    };
    let Some(store) = store(state) else {
        return if read.enforced() {
            ModelCallsRecorded::Refused(Box::new(
                read.unavailable(crate::services::run_policy::Reason::Unavailable),
            ))
        } else {
            unrecorded(&read, "no shared store")
        };
    };
    let plan = AppendPlan {
        events: verdict.calls.iter().map(|c| c.event.clone()).collect(),
        read_set: read.history.read_set.clone(),
        epoch: Some(read.set.epoch),
        policy_applies,
    };
    let epoch_key = crate::services::run_policy::epoch_key(&ctx.tenant_id, &ctx.ai_system_id);
    match store.append(&ctx.run, &epoch_key, &plan).await {
        Ok(Appended::Stored {
            first_seq,
            compact_due,
            raise,
            ..
        }) => {
            use crate::services::run_history_durable::{self as durable, RunEventRecord};
            if compact_due {
                let (run, set) = (ctx.run.clone(), read.set.clone());
                tokio::spawn(async move {
                    if let Err(e) = store.compact(&run, &set.history_clauses(), now_ms()).await {
                        tracing::warn!(error = %e, "the run's history could not be compacted; the next append retries");
                    }
                });
            }
            let (tenant, root) = (&ctx.run.tenant_id, &ctx.run.root_task_id);
            let mut events = Vec::with_capacity(plan.events.len());
            let mut named = Vec::new();
            for (i, e) in plan.events.iter().enumerate() {
                let mut e = e.clone();
                e.seq = first_seq + i as u32;
                if read.set.is_named(&e.action) {
                    named.push(RunEventRecord::of(tenant, root, &e, durable::SYNC));
                }
                events.push(RunEventRecord::of(tenant, root, &e, durable::ASYNC));
            }
            // The named calls of one response are durable before the
            // response is returned: one multi-row commit. A response whose
            // named calls cannot be committed is not returned (`503
            // durable_append_failed`); their events, final at append, are
            // still written by the background writer with the row.
            if !named.is_empty()
                && let Err(e) = durable::append_sync(&state.db, &named).await
            {
                tracing::error!(tenant_id = %ctx.tenant_id, ai_system_id = %ctx.ai_system_id, error = %e, "the named tool calls of a model's response could not be written durably; the response is refused");
                return ModelCallsRecorded::Refused(Box::new(PolicyRefusal {
                    record: Box::new(StepRecord {
                        run_events: events,
                        ..Default::default()
                    }),
                    ..read.unavailable(crate::services::run_policy::Reason::DurableAppendFailed)
                }));
            }
            ModelCallsRecorded::Stored {
                records: records_from(first_seq, &read),
                events,
                raise: raise.map(|level| {
                    (
                        level,
                        first_seq + plan.events.len().saturating_sub(1) as u32,
                    )
                }),
            }
        }
        Ok(Appended::Moved {
            events,
            versions,
            reread,
        }) => {
            if reread {
                read.reread = true;
            } else {
                read.history.absorb(events, versions);
            }
            ModelCallsRecorded::Rejudge(read)
        }
        Ok(Appended::EpochMoved { .. }) => {
            crate::services::run_policy::sets()
                .invalidate(&ctx.tenant_id, Some(&ctx.ai_system_id))
                .await;
            read.reread = true;
            ModelCallsRecorded::Rejudge(read)
        }
        // Judged again as at the limit (an enforced policy refuses the
        // response); a response judged so already is not stored.
        Ok(Appended::Limit { limit, .. })
            if policy_applies
                && !matches!(
                    read.state,
                    crate::services::run_policy::HistoryState::LimitReached(_)
                ) =>
        {
            read.state = crate::services::run_policy::HistoryState::LimitReached(limit);
            ModelCallsRecorded::Rejudge(read)
        }
        Ok(Appended::Limit { .. }) => unrecorded(&read, "a published limit is reached"),
        Ok(Appended::Backlog) => {
            let (run, set) = (ctx.run.clone(), read.set.clone());
            tokio::spawn(async move {
                if let Err(e) = store.compact(&run, &set.history_clauses(), now_ms()).await {
                    tracing::warn!(error = %e, "the run's history could not be compacted; the next append retries");
                }
            });
            ModelCallsRecorded::Refused(Box::new(
                read.unavailable(crate::services::run_policy::Reason::Compacting),
            ))
        }
        Err(e) if read.enforced() => {
            tracing::error!(tenant_id = %ctx.tenant_id, error = %e, "the run's history cannot be written for an enforced run policy on a model's tool calls; refusing (fail closed)");
            ModelCallsRecorded::Refused(Box::new(
                read.unavailable(crate::services::run_policy::Reason::Unavailable),
            ))
        }
        Err(_) => unrecorded(&read, "the history cannot be written"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cap() -> RunRefusal {
        RunRefusal::cap_reached(RunCapBlock {
            term: crate::services::run_budget::TERM_MAX_CALLS_PER_RUN,
            limit: 1.0,
            observed: 1.0,
            message: "ceiling".to_string(),
        })
    }

    #[test]
    fn refusals_map_to_the_codes_and_subtypes_surfaces_already_used() {
        assert_eq!(cap().status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            cap().subtype(),
            crate::constants::proxy_subtype::RUN_CAP_REACHED
        );
        assert_eq!(cap().message(), "ceiling");
        let aborted = RunRefusal::Aborted(crate::services::run_intervention::ABORTED_MESSAGE);
        assert_eq!(aborted.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            aborted.subtype(),
            crate::constants::proxy_subtype::RUN_ABORTED
        );
        assert_eq!(aborted.reason(), "run_aborted");
    }

    /// A refused new run is a rate refusal: 429, recorded as
    /// `rate_limit_<scope>` like every rate limit, with its block for the
    /// surfaces whose rate refusals have a shape of their own.
    #[test]
    fn a_refused_new_run_is_a_rate_refusal() {
        use crate::services::cache::usage_state::{Shape, UsageState};
        use crate::services::limits;
        let us = UsageState::new(None);
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let admit = |run: &str| {
            let dim = limits::new_runs_dim("t", "key:k1", run, 1, 3600, "max_new_runs_per_window");
            rt.block_on(limits::admit(&us, None, vec![dim], Shape::count()))
                .unwrap()
                .map_err(Box::new)
        };
        assert!(admit("run-1").is_ok());
        assert!(admit("run-1").is_ok(), "a run already started continues");
        let refused = admit("run-2").expect_err("one run too many");
        let block = refused.rate_block().expect("a rate refusal");
        assert_eq!(
            (block.scope, block.limit_type),
            (limits::NEW_RUNS_SCOPE, limits::NEW_RUNS_LIMIT_TYPE)
        );
        assert!(
            block.message.contains("max_new_runs_per_window"),
            "{}",
            block.message
        );
        assert!(block.message.contains("(1/1)"), "{}", block.message);
        assert!((1..=3600).contains(&block.retry_after_secs));

        let refusal = RunRefusal::too_many_new_runs(block.clone());
        assert_eq!(refusal.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(refusal.subtype(), NEW_RUN_REFUSED_SUBTYPE);
        assert_eq!(
            refusal.subtype(),
            format!(
                "{}{}",
                crate::services::llm_refusal::RATE_LIMIT_PREFIX,
                limits::NEW_RUNS_SCOPE
            )
        );
        assert_eq!(refusal.message(), block.message);
        assert_eq!(refusal.rate_block(), Some(&block));
        assert_eq!(cap().rate_block(), None);
    }

    #[test]
    fn a_scope_starts_its_run_only_for_a_principal_that_starts_one() {
        let scope = |principal: Option<&str>, starts_run| RunScope {
            run_id: "r".into(),
            parent_task_id: None,
            root_kind: None,
            depth: 0,
            depth_source: crate::services::run_identity::DepthSource::Root,
            principal_ref: principal.map(str::to_owned),
            starts_run,
            continuity: Continuity::Minted,
            handle_ai_system_id: None,
            caller: CallerClass::Principal,
            opened_by: "first_call".into(),
            depth_binding: None,
        };
        assert_eq!(scope(Some("agent:a1"), true).starter(), Some("agent:a1"));
        assert_eq!(scope(Some("agent:a1"), false).starter(), None);
        assert_eq!(scope(None, true).starter(), None);
    }

    /// A run-context refusal keeps its own status and code, is recorded
    /// `access_denied` with its `error_type`; a held principal is the
    /// autonomy refusal with the hold's message.
    #[test]
    fn the_new_refusals_have_their_rows() {
        let held = RunRefusal::PrincipalHeld;
        assert_eq!(held.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            held.subtype(),
            crate::constants::proxy_subtype::AUTONOMY_BLOCK
        );
        assert_eq!(held.error_type(), Some("principal_held"));
        assert_eq!(
            held.message(),
            crate::services::run_intervention::HELD_MESSAGE
        );
        let context = RunRefusal::Context(RunIdentityRefusal::AdmissionUnavailable);
        assert_eq!(context.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            context.subtype(),
            crate::constants::proxy_subtype::ACCESS_DENIED
        );
        assert_eq!(context.error_type(), Some("run_admission"));
    }
}
