// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # Policy attachments
//!
//! The seam an extension judges a governed step through against policies
//! attached to the step's AI System, before the gateway's own steps judge
//! it. A Community gateway has none ([`NoPolicyAttachments`]: it asks
//! nothing and the action gate skips the step).
//!
//! ## Request side
//!
//! The action gate asks [`PolicyAttachments::judge`] right after identity
//! (`action_gate::GateStep::PolicyAttachments`), so every later step judges
//! what the attachments let through:
//!
//! - [`AttachmentVerdict::Refused`]: the call is refused with the
//!   extension's code (`403`), and nothing after it runs: nothing admitted,
//!   no hold, no data-scope record.
//! - [`AttachmentVerdict::Hold`]: one more reason for the call's one hold;
//!   one approval token lifts every reason.
//! - [`AttachmentVerdict::Proceed`] with transformed arguments: they replace
//!   the call's arguments for every later step (argument policy, data scope,
//!   the approval's binding) and the surface forwards them in place of the
//!   original. A transform where the question says the surface cannot write
//!   one back is a defect of the extension: the call is refused
//!   ([`AttachmentUnavailable`]).
//!   The verdict names the policies whose transform it carries (each
//!   [`AttachmentRef`] with [`TRANSFORM_DECISION`] and its `policy_ref`);
//!   the gate hands them on (`Proceed::transformed_by`), and the surface
//!   that forwards the transformed call names them ([`name_transform`]) in
//!   the response's [`TRANSFORMED_HEADER`]. A transform no acting policy is
//!   named for, or named by a policy without a reference, is a defect of
//!   the extension: refused the same way.
//! - [`AttachmentUnavailable`]: `503 POLICY_ATTACHMENTS_UNAVAILABLE` (fail
//!   closed).
//!
//! Under `GateEffect::Evaluate` the question says so, and the implementation
//! must write nothing.
//!
//! ## Response side
//!
//! Where a surface runs its output guardrails on what came back, it first
//! asks [`PolicyAttachments::judge_response`]; a refusal is the surface's
//! output refusal with the extension's code, a transform replaces the value
//! for the output guardrails, the facts and the reply. A streamed model
//! response is held whole while [`PolicyAttachments::response_hold`] says so
//! (the stream guard's hold posture), within the bounds the extension gives.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde_json::Value;

use crate::services::AppState;
use crate::services::action_gate::{GateEffect, GateSurface, Judged};
use crate::services::run_controls::RunScope;

/// The code a call is refused with when the attachments cannot be judged.
pub const UNAVAILABLE_CODE: &str = "POLICY_ATTACHMENTS_UNAVAILABLE";
/// The response header a refusal names its policy in.
pub const POLICY_HEADER: &str = "brutor-policy-attachment";
/// The response header a call the gateway forwarded transformed names the
/// policies that transformed it in ([`transformed_header`]).
pub const TRANSFORMED_HEADER: &str = "brutor-arguments-transformed";
/// The decision of an [`AttachmentRef`] whose policy transformed the step.
pub const TRANSFORM_DECISION: &str = "transform";
/// The docs page of a refusal for unavailable attachments.
pub const UNAVAILABLE_DOCS_PATH: &str = "/governance/action-gate/#policy-attachments";
/// The code a transform the surface cannot write back is refused with,
/// unless the installed implementation names its own
/// ([`PolicyAttachments::inexpressible`]).
pub const TRANSFORM_UNSUPPORTED_CODE: &str = "POLICY_TRANSFORM_UNSUPPORTED";
/// The reason a transform the surface cannot write back carries.
pub const INEXPRESSIBLE: &str = "inexpressible";
/// The docs page of a refusal for a transform the surface cannot carry.
pub const TRANSFORM_DOCS_PATH: &str =
    "/governance/action-gate/#what-each-surface-asks-and-how-a-rewrite-is-written-back";
/// The SSE comment a held stream sends while it is held.
pub const HOLD_KEEPALIVE: &str = "brutor-hold";
/// How often a held stream sends [`HOLD_KEEPALIVE`].
pub const HOLD_KEEPALIVE_EVERY: Duration = Duration::from_secs(10);

#[async_trait::async_trait]
pub trait PolicyAttachments: Send + Sync {
    /// `false` lets the gate and every response path skip the seam on every
    /// request.
    fn asks(&self) -> bool {
        true
    }

    /// Judge a step's request. Must write nothing when
    /// `q.effect == GateEffect::Evaluate`.
    async fn judge(
        &self,
        state: &AppState,
        q: &AttachmentQuestion<'_>,
    ) -> Result<AttachmentVerdict, AttachmentUnavailable>;

    /// Judge what came back for a step the request side let through.
    async fn judge_response(
        &self,
        _state: &AppState,
        _q: &ResponseQuestion<'_>,
    ) -> Result<ResponseVerdict, AttachmentUnavailable> {
        Ok(ResponseVerdict::Proceed {
            transformed: None,
            warnings: Vec::new(),
            judged: Vec::new(),
        })
    }

    /// Whether a streamed model response of this step is held whole until
    /// it is judged, and within which bounds. A lookup only (no I/O on the
    /// stream's path).
    fn response_hold(&self, _state: &AppState, _q: &ResponseScope<'_>) -> Option<ResponseHold> {
        None
    }

    /// The refusal of a transform the surface cannot write back in its own
    /// format (reason [`INEXPRESSIBLE`]). It is never forwarded unjudged and
    /// never dropped: the step is refused.
    fn inexpressible(&self, q: &Inexpressible<'_>) -> AttachmentRefusal {
        AttachmentRefusal {
            code: TRANSFORM_UNSUPPORTED_CODE,
            sentence: format!(
                "A policy attached to this AI System changed the {} into something the {} surface cannot carry ({})",
                q.what,
                q.surface.as_str(),
                q.detail
            ),
            docs_path: TRANSFORM_DOCS_PATH,
            policy_ref: String::new(),
            judged: Vec::new(),
        }
    }
}

/// A transform a surface cannot write back in its own format.
#[derive(Debug, Clone, Copy)]
pub struct Inexpressible<'a> {
    pub surface: GateSurface,
    /// `pre_tool_call`, `post_model_call`, ... ([`AttachmentPoint::as_str`],
    /// [`ResponsePoint::as_str`]).
    pub point: &'static str,
    /// What was transformed, as a person reads it ("request", "response",
    /// "message", "reply event").
    pub what: &'static str,
    /// Always [`INEXPRESSIBLE`].
    pub reason: &'static str,
    /// Why the surface cannot carry it.
    pub detail: &'a str,
}

/// Where on the request a question is asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachmentPoint {
    /// A tool, skill or agent call, by its arguments.
    PreToolCall,
    /// A model call, by its canonical chat view.
    PreModelCall,
    /// An inbound agent-to-agent message.
    Input,
}

impl AttachmentPoint {
    pub const fn as_str(self) -> &'static str {
        match self {
            AttachmentPoint::PreToolCall => "pre_tool_call",
            AttachmentPoint::PreModelCall => "pre_model_call",
            AttachmentPoint::Input => "input",
        }
    }
}

/// What a surface asks the attachments about, in its `GateInput`.
#[derive(Debug, Clone, Copy)]
pub struct AttachmentAsk<'a> {
    pub point: AttachmentPoint,
    /// The call's arguments (`PreToolCall`; an A2A hop: `{"message": …}`).
    pub arguments: Option<&'a Value>,
    /// The canonical chat view (`PreModelCall`, `Input`).
    pub messages: Option<&'a Value>,
    /// The model (`PreModelCall`).
    pub model: Option<&'a str>,
    /// Whether the surface writes a transform back into what it forwards.
    pub can_transform: bool,
}

/// One question the gate asks.
pub struct AttachmentQuestion<'a> {
    pub tenant_id: &'a str,
    pub group_id: Option<&'a str>,
    /// The step's AI System: the step is not asked without one.
    pub ai_system_id: &'a str,
    /// The verified caller.
    pub auth: &'a Judged<'a>,
    /// The step's run, when it has one.
    pub run: Option<&'a RunScope>,
    pub surface: GateSurface,
    pub point: AttachmentPoint,
    /// The canonical action.
    pub action: &'a str,
    pub arguments: Option<&'a Value>,
    pub messages: Option<&'a Value>,
    pub model: Option<&'a str>,
    pub can_transform: bool,
    pub effect: GateEffect,
}

/// A policy that judged the step, as the step's record names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentRef {
    pub id: String,
    pub version: i32,
    pub policy: String,
    /// The policy's decision on the step; [`TRANSFORM_DECISION`] for a
    /// policy whose transform is in the transformed arguments.
    pub decision: &'static str,
    /// Judged by an evaluation (nothing acted on it).
    pub would_be: bool,
    /// Under enforce this policy's transform would be applied to the call.
    /// `false` for one the installed implementation holds as evaluate-only:
    /// an evaluation lists it apart ([`Evaluation::evaluated_transforms`])
    /// from the policies whose transform an enforced call carries. Read
    /// only under [`GateEffect::Evaluate`]; an enforced call is judged by
    /// `would_be`.
    pub applied: bool,
    /// The policy's stable reference, as the installed implementation names
    /// it everywhere (a refusal's and a warning's `policy_ref`,
    /// [`POLICY_HEADER`], [`TRANSFORMED_HEADER`]). Required of a policy
    /// that transformed the step.
    pub policy_ref: String,
}

/// A policy reference as a response header names it: every byte outside
/// `A-Z a-z 0-9 - . _ ~ : / @` percent-encoded, so a reference is always a
/// valid header value and one member of a comma-separated list.
pub fn header_ref(policy_ref: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(policy_ref.len());
    for b in policy_ref.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~:/@".contains(&b) {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// The [`TRANSFORMED_HEADER`] value naming `refs` ([`header_ref`], each
/// once, in order, separated by `", "`); `None` when there are none.
pub fn transformed_header(refs: &[String]) -> Option<axum::http::HeaderValue> {
    let mut named: Vec<String> = Vec::new();
    for r in refs {
        let r = header_ref(r);
        if !named.contains(&r) {
            named.push(r);
        }
    }
    if named.is_empty() {
        return None;
    }
    axum::http::HeaderValue::from_str(&named.join(", ")).ok()
}

/// Name the policies that transformed a call the surface now forwards in
/// place of the original (the gate's `transformed_by`): the request's
/// response names them in [`TRANSFORMED_HEADER`], whatever it answers
/// (`run_end`). Called once the transform is written into what is
/// forwarded; a call refused before that names none.
pub fn name_transform(transformed_by: &[AttachmentRef]) {
    crate::middleware::run_end::add_transformed_by(
        transformed_by.iter().map(|r| r.policy_ref.clone()),
    );
}

/// The key of a refused step's row (`proxy_logs.custom_metadata`, sealed in
/// the audit chain) that names the policies whose refusal it records: the
/// attachment that refused it, or those whose transform the surface could
/// not carry. A JSON array of `policy_ref`s; absent when none refused it by
/// name (attachments that cannot be judged).
pub const ROW_POLICY_REFS_KEY: &str = "attachment_policy_refs";

/// Name `refs` on a refused step's row ([`ROW_POLICY_REFS_KEY`]), beside
/// what the row's metadata already holds, each once and in order. Nothing
/// is written for an empty list or empty references.
pub fn stamp_policy_refs<'a>(
    log: &mut crate::models::db::ProxyLogInsert,
    refs: impl IntoIterator<Item = &'a str>,
) {
    let mut meta = match log.custom_metadata.take() {
        Some(Value::Object(m)) => m,
        // A gateway-written field holds an object or nothing; anything else
        // is kept under its own key rather than dropped.
        Some(other) => {
            let mut m = serde_json::Map::new();
            m.insert("value".into(), other);
            m
        }
        None => serde_json::Map::new(),
    };
    let mut named: Vec<Value> = match meta.remove(ROW_POLICY_REFS_KEY) {
        Some(Value::Array(a)) => a,
        _ => Vec::new(),
    };
    for r in refs.into_iter().filter(|r| !r.is_empty()) {
        if !named.iter().any(|n| n.as_str() == Some(r)) {
            named.push(Value::from(r));
        }
    }
    if !named.is_empty() {
        meta.insert(ROW_POLICY_REFS_KEY.into(), Value::Array(named));
    }
    log.custom_metadata = (!meta.is_empty()).then_some(Value::Object(meta));
}

/// A step the gate let through that its policy attachments refuse before
/// it leaves: their transform is one its surface finds it cannot write back
/// (`refusal`, reason [`INEXPRESSIBLE`]). A refused step, as every refusal
/// of the attachments is: its event is completed `refused` before the
/// answer ([`run_history::refuse_dispatched`]), and its record, for the
/// refusal's row, names the policies whose transform it could not carry
/// (`transformed_by`), or the one the refusal names.
///
/// [`run_history::refuse_dispatched`]: crate::services::run_history::refuse_dispatched
pub async fn refused_after_gate(
    state: &crate::services::SharedState,
    mut dispatched: crate::services::action_gate::Dispatched,
    refusal: &AttachmentRefusal,
    transformed_by: &[AttachmentRef],
) -> crate::services::action_gate::StepRecord {
    let (step, delegate) = crate::services::run_history::refuse_dispatched(
        state,
        dispatched.event.take(),
        dispatched.delegate.as_mut(),
    )
    .await;
    let mut record = dispatched.record;
    record.run_events.extend(step);
    if delegate.is_some() {
        record.delegate_event = delegate;
    }
    record.name_refusing_policy(&refusal.policy_ref);
    for r in transformed_by {
        record.name_refusing_policy(&r.policy_ref);
    }
    record
}

/// A warning a policy attaches to a step it let through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentWarning {
    pub policy_ref: String,
    pub message: String,
}

/// The request side's verdict.
#[derive(Debug, Clone)]
pub enum AttachmentVerdict {
    Proceed {
        transformed_arguments: Option<Value>,
        warnings: Vec<AttachmentWarning>,
        judged: Vec<AttachmentRef>,
    },
    Hold {
        policy_ref: String,
        reason: String,
        transformed_arguments: Option<Value>,
        judged: Vec<AttachmentRef>,
    },
    Refused(AttachmentRefusal),
}

/// A refusal: `code` matches `^[A-Z][A-Z_]{2,63}$`, `sentence` is the
/// text after `"<code>: "`, `docs_path` a path under the docs site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentRefusal {
    pub code: &'static str,
    pub sentence: String,
    pub docs_path: &'static str,
    pub policy_ref: String,
    pub judged: Vec<AttachmentRef>,
}

impl AttachmentRefusal {
    /// The refusal of a step whose attachments cannot be judged.
    pub fn unavailable() -> Self {
        Self {
            code: UNAVAILABLE_CODE,
            sentence: "The policies attached to this AI System cannot be checked right now"
                .to_owned(),
            docs_path: UNAVAILABLE_DOCS_PATH,
            policy_ref: String::new(),
            judged: Vec::new(),
        }
    }

    /// The refusal as the envelope gives it.
    pub fn message(&self) -> String {
        format!("{}: {}", self.code, self.sentence)
    }

    /// `403` for a policy's refusal, `503` when the policies cannot be
    /// judged.
    pub fn status(&self) -> axum::http::StatusCode {
        if self.code == UNAVAILABLE_CODE {
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        } else {
            axum::http::StatusCode::FORBIDDEN
        }
    }

    /// The refusal as every response family carries it, with the
    /// `Brutor-Policy-Attachment` header naming the policy that refused.
    pub fn to_refusal(&self) -> crate::services::refusal_envelope::Refusal<'static> {
        crate::services::refusal_envelope::Refusal {
            status: self.status(),
            code: self.code,
            sentence: self.sentence.clone(),
            member: None,
            detail_type: None,
            fields: Vec::new(),
            header: (!self.policy_ref.is_empty())
                .then(|| axum::http::HeaderValue::from_str(&header_ref(&self.policy_ref)).ok())
                .flatten()
                .map(|v| (axum::http::HeaderName::from_static(POLICY_HEADER), v)),
        }
    }

    /// The surface's own refusal `envelope` (built with [`Self::status`] and
    /// [`Self::message`]), carrying the code and the header.
    pub async fn respond(&self, envelope: axum::response::Response) -> axum::response::Response {
        crate::services::refusal_envelope::respond(&self.to_refusal(), envelope).await
    }

    /// The refusal subtype its audit row carries: `access_denied`, or
    /// `engine_failure` when the policies cannot be judged.
    pub fn row_subtype(&self) -> &'static str {
        use crate::constants::proxy_subtype;
        if self.code == UNAVAILABLE_CODE {
            proxy_subtype::ENGINE_FAILURE
        } else {
            proxy_subtype::ACCESS_DENIED
        }
    }

    /// Put the refusal on its audit row: refused ([`Self::row_subtype`]),
    /// its `error_type` the code.
    pub fn apply_to_row(&self, log: &mut crate::models::db::ProxyLogInsert) {
        log.proxy_subtype = Some(self.row_subtype().to_owned());
        log.error_type = Some(self.code.to_owned());
        stamp_policy_refs(log, [self.policy_ref.as_str()]);
    }

    /// Whether `code` is a code a refusal may carry.
    pub fn code_ok(code: &str) -> bool {
        let b = code.as_bytes();
        (3..=64).contains(&b.len())
            && b[0].is_ascii_uppercase()
            && b.iter().all(|c| c.is_ascii_uppercase() || *c == b'_')
    }
}

/// The attachments cannot be judged: the step is refused (fail closed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttachmentUnavailable;

/// Where on the response a question is asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponsePoint {
    PostToolCall,
    PostModelCall,
    /// A reply event relayed back to an inbound agent.
    Output,
}

impl ResponsePoint {
    pub const fn as_str(self) -> &'static str {
        match self {
            ResponsePoint::PostToolCall => "post_tool_call",
            ResponsePoint::PostModelCall => "post_model_call",
            ResponsePoint::Output => "output",
        }
    }
}

/// A response question.
pub struct ResponseQuestion<'a> {
    pub request: &'a AttachmentQuestion<'a>,
    pub point: ResponsePoint,
    /// The MCP result, the skill output, an A2A reply event, or the
    /// canonical chat response.
    pub value: &'a Value,
    pub is_error: bool,
    pub can_transform: bool,
}

/// The response side's verdict.
#[derive(Debug, Clone)]
pub enum ResponseVerdict {
    Proceed {
        transformed: Option<Value>,
        warnings: Vec<AttachmentWarning>,
        judged: Vec<AttachmentRef>,
    },
    Refused(AttachmentRefusal),
}

/// What a stream's hold is asked about.
pub struct ResponseScope<'a> {
    pub tenant_id: &'a str,
    pub ai_system_id: &'a str,
    pub surface: GateSurface,
    pub point: ResponsePoint,
}

/// A held stream's bounds, given by the extension (Community code reads no
/// variable for them).
#[derive(Debug, Clone)]
pub struct ResponseHold {
    /// Upstream payload held per stream, in memory and on disk together.
    pub max_bytes: u64,
    /// Upstream payload held per stream in memory; past it the stream
    /// spills to `spill` (`stream_guard::hold_store`).
    pub memory_bytes: u64,
    /// From the first upstream byte.
    pub max_duration: Duration,
    /// The memory budget every held stream of the process reserves from.
    pub budget: Arc<HoldBudget>,
    /// The disk held streams spill to past `memory_bytes`; `None`: a stream
    /// that would spill cannot be held (`unavailable_code`).
    pub spill: Option<Arc<crate::services::stream_guard::hold_store::HoldSpill>>,
    /// What one tenant's held streams may hold at once on this instance.
    pub tenants: Arc<crate::services::stream_guard::hold_store::TenantHolds>,
    /// This stream's tenant's own limits, where the extension knows them
    /// (a limit it does not state is the installation's, in `tenants`).
    pub tenant_limits: crate::services::stream_guard::hold_store::TenantHoldLimits,
    /// The code past a per-stream bound.
    pub exceeded_code: &'static str,
    /// The code when the memory or disk budget cannot reserve.
    pub unavailable_code: &'static str,
    /// The code when the tenant holds as much as it may.
    pub tenant_code: &'static str,
}

/// A process-wide byte budget held streams reserve from as bytes arrive.
#[derive(Debug)]
pub struct HoldBudget {
    total: u64,
    used: AtomicU64,
}

impl HoldBudget {
    pub fn new(total: u64) -> Self {
        Self {
            total,
            used: AtomicU64::new(0),
        }
    }

    /// Reserve `bytes`, or `false` when the budget cannot hold them (nothing
    /// is reserved then).
    pub fn reserve(&self, bytes: u64) -> bool {
        self.used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_add(bytes).filter(|n| *n <= self.total)
            })
            .is_ok()
    }

    /// Give `bytes` back.
    pub fn release(&self, bytes: u64) {
        let _ = self
            .used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                Some(used.saturating_sub(bytes))
            });
    }

    pub fn used(&self) -> u64 {
        self.used.load(Ordering::Acquire)
    }
}

/// What a surface asks about a step it let through, borrowed: turned into a
/// [`StepScope`] only where the installed seam asks.
pub struct StepAsk<'a> {
    pub tenant_id: &'a str,
    pub group_id: Option<&'a str>,
    pub auth: &'a crate::models::auth::AuthContext,
    pub run: Option<&'a RunScope>,
    pub surface: GateSurface,
    /// The request side's point.
    pub point: AttachmentPoint,
    pub action: &'a str,
    /// What was forwarded (`PreToolCall`).
    pub arguments: Option<&'a Value>,
    /// The canonical chat view as forwarded (`PreModelCall`, `Input`).
    pub messages: Option<&'a Value>,
    pub model: Option<&'a str>,
    pub effect: GateEffect,
}

/// A step the response side asks about, owned so that it outlives the
/// request handler (a stream's task). Made by [`StepScope::of`] only when the
/// installed seam asks and the step has an AI System: a Community gateway
/// makes none, and every response path then skips the seam.
#[derive(Debug, Clone)]
pub struct StepScope {
    pub tenant_id: String,
    pub group_id: Option<String>,
    pub ai_system_id: String,
    pub auth: crate::models::auth::AuthContext,
    pub run: Option<RunScope>,
    pub surface: GateSurface,
    pub point: AttachmentPoint,
    pub action: String,
    pub arguments: Option<Value>,
    pub messages: Option<Value>,
    pub model: Option<String>,
    pub effect: GateEffect,
}

impl StepScope {
    /// The step's scope, `None` when the seam asks nothing or the step has
    /// no AI System (nothing is judged then).
    pub async fn of(state: &AppState, ask: StepAsk<'_>) -> Option<Self> {
        if !state.policy_attachments.asks() || matches!(ask.surface, GateSurface::Extension(_)) {
            return None;
        }
        let subject =
            crate::services::run_continuity::subject(state, ask.tenant_id, ask.group_id).await;
        let ai_system_id = subject.ai_system_id?;
        Some(Self {
            tenant_id: ask.tenant_id.to_owned(),
            group_id: ask.group_id.map(str::to_owned),
            ai_system_id,
            auth: ask.auth.clone(),
            run: ask.run.cloned(),
            surface: ask.surface,
            point: ask.point,
            action: ask.action.to_owned(),
            arguments: ask.arguments.cloned(),
            messages: ask.messages.cloned(),
            model: ask.model.map(str::to_owned),
            effect: ask.effect,
        })
    }

    /// The scope of the same step with what the request side forwarded.
    pub fn forwarded(mut self, arguments: Option<Value>, messages: Option<Value>) -> Self {
        if arguments.is_some() {
            self.arguments = arguments;
        }
        if messages.is_some() {
            self.messages = messages;
        }
        self
    }
}

/// What a response path does with what came back.
#[derive(Debug, Clone)]
pub enum ResponseJudgement {
    /// Return it as it came.
    Unchanged,
    /// Return this in its place: the output guardrails, the facts and the
    /// reply judge and carry it.
    Transformed(Value),
    /// Refuse it: the surface's output refusal with this code.
    Refused(AttachmentRefusal),
}

/// Judge what came back for a step: the one way every response path asks
/// the seam, before its output guardrails. `scope` is `None` on a gateway
/// whose seam asks nothing (or a step without an AI System): nothing is
/// asked and the value is returned as it came.
pub async fn judge_response(
    state: &AppState,
    scope: Option<&StepScope>,
    point: ResponsePoint,
    value: &Value,
    is_error: bool,
) -> ResponseJudgement {
    let Some(scope) = scope else {
        return ResponseJudgement::Unchanged;
    };
    let unavailable = |why: &str| {
        tracing::error!(
            tenant_id = %scope.tenant_id,
            surface = scope.surface.as_str(),
            point = point.as_str(),
            action = %scope.action,
            why,
            "policy attachments cannot judge the response; refusing (fail closed)",
        );
        ResponseJudgement::Refused(AttachmentRefusal::unavailable())
    };
    let Ok(auth) = Judged::of(&scope.auth) else {
        return unavailable("the caller was not judged");
    };
    let request = AttachmentQuestion {
        tenant_id: &scope.tenant_id,
        group_id: scope.group_id.as_deref(),
        ai_system_id: &scope.ai_system_id,
        auth: &auth,
        run: scope.run.as_ref(),
        surface: scope.surface,
        point: scope.point,
        action: &scope.action,
        arguments: scope.arguments.as_ref(),
        messages: scope.messages.as_ref(),
        model: scope.model.as_deref(),
        can_transform: true,
        effect: scope.effect,
    };
    let q = ResponseQuestion {
        request: &request,
        point,
        value,
        is_error,
        // Every surface writes a transformed response back.
        can_transform: true,
    };
    match state.policy_attachments.judge_response(state, &q).await {
        Err(AttachmentUnavailable) => unavailable("unavailable"),
        Ok(ResponseVerdict::Refused(r)) => {
            if !AttachmentRefusal::code_ok(r.code) || !r.docs_path.starts_with('/') {
                return unavailable("a refusal with a malformed code or docs path");
            }
            ResponseJudgement::Refused(r)
        }
        Ok(ResponseVerdict::Proceed {
            transformed: Some(v),
            ..
        }) => ResponseJudgement::Transformed(v),
        Ok(ResponseVerdict::Proceed {
            transformed: None, ..
        }) => ResponseJudgement::Unchanged,
    }
}

/// Whether a streamed model response of this step is held whole until it is
/// judged: the installed seam's lookup, `None` without a scope. A hold whose
/// bounds or codes are malformed holds within no bytes at all, so the stream
/// is refused rather than released unjudged (fail closed).
pub fn response_hold(state: &AppState, scope: Option<&StepScope>) -> Option<ResponseHold> {
    let scope = scope?;
    let hold = state.policy_attachments.response_hold(
        state,
        &ResponseScope {
            tenant_id: &scope.tenant_id,
            ai_system_id: &scope.ai_system_id,
            surface: scope.surface,
            point: ResponsePoint::PostModelCall,
        },
    )?;
    if AttachmentRefusal::code_ok(hold.exceeded_code)
        && AttachmentRefusal::code_ok(hold.unavailable_code)
        && AttachmentRefusal::code_ok(hold.tenant_code)
    {
        Some(hold)
    } else {
        tracing::error!(
            tenant_id = %scope.tenant_id,
            "a stream hold with malformed codes; holding within no bytes (fail closed)"
        );
        Some(ResponseHold {
            max_bytes: 0,
            memory_bytes: 0,
            exceeded_code: UNAVAILABLE_CODE,
            unavailable_code: UNAVAILABLE_CODE,
            tenant_code: UNAVAILABLE_CODE,
            ..hold
        })
    }
}

/// The refusal of a transform `surface` cannot write back (reason
/// [`INEXPRESSIBLE`]), as the installed implementation words it. A
/// malformed code is the unavailable refusal (fail closed).
pub fn inexpressible(
    state: &AppState,
    surface: GateSurface,
    point: &'static str,
    what: &'static str,
    detail: &str,
) -> AttachmentRefusal {
    let r = state.policy_attachments.inexpressible(&Inexpressible {
        surface,
        point,
        what,
        reason: INEXPRESSIBLE,
        detail,
    });
    tracing::warn!(
        surface = surface.as_str(),
        point,
        reason = INEXPRESSIBLE,
        detail,
        "a transformed value the surface cannot carry; refusing"
    );
    if AttachmentRefusal::code_ok(r.code) && r.docs_path.starts_with('/') {
        r
    } else {
        AttachmentRefusal::unavailable()
    }
}

/// Where an agent message's or reply event's text parts are, in order: the
/// artifacts' parts, an artifact update's, the status message's, a
/// message's (`message`, `msg`), and the value's own `parts`.
const TEXT_PART_LISTS: [&str; 7] = [
    "/artifacts",
    "/artifact/parts",
    "/status/message/parts",
    "/statusUpdate/status/message/parts",
    "/message/parts",
    "/msg/parts",
    "/parts",
];

fn text_part_lists(value: &Value) -> Vec<String> {
    let mut lists = Vec::new();
    for at in TEXT_PART_LISTS {
        match (at, value.pointer(at)) {
            ("/artifacts", Some(Value::Array(artifacts))) => {
                lists.extend((0..artifacts.len()).map(|i| format!("/artifacts/{i}/parts")));
            }
            (_, Some(Value::Array(_))) => lists.push(at.to_owned()),
            _ => {}
        }
    }
    lists
}

/// The text parts of an agent message or reply event, joined with `"\n"`:
/// the `content` of its canonical view.
pub fn event_text(value: &Value) -> String {
    let mut texts: Vec<&str> = Vec::new();
    for list in text_part_lists(value) {
        if let Some(Value::Array(parts)) = value.pointer(&list) {
            texts.extend(
                parts
                    .iter()
                    .filter_map(|p| p.get("text").and_then(Value::as_str)),
            );
        }
    }
    texts.join("\n")
}

/// Write a transformed inbound agent message (or reply event) back into its
/// text parts: the canonical view is one message whose `content` is the
/// text parts joined with `"\n"`. One text part takes the whole content;
/// several take the content split on `"\n"`, which must give one piece per
/// part. `role` is the role the view must keep (`external` on the request
/// side; `None` for a reply event, whose view has no role).
pub fn write_external_text(
    message: &mut Value,
    view: &Value,
    role: Option<&str>,
) -> Result<(), &'static str> {
    let object = match view {
        Value::Array(items) if items.len() == 1 => &items[0],
        Value::Object(_) => view,
        _ => return Err("the value is not one message"),
    };
    if let Some(role) = role
        && object.get("role").and_then(Value::as_str) != Some(role)
    {
        return Err("the message's role changed");
    }
    let Some(content) = object.get("content").and_then(Value::as_str) else {
        return Err("the content is not a string");
    };
    if content == event_text(message) {
        return Ok(());
    }
    let slots: Vec<String> = text_part_lists(message)
        .into_iter()
        .flat_map(|list| {
            let n = message
                .pointer(&list)
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            (0..n).map(move |i| format!("{list}/{i}"))
        })
        .filter(|at| {
            message
                .pointer(at)
                .and_then(|p| p.get("text"))
                .is_some_and(Value::is_string)
        })
        .collect();
    let pieces: Vec<&str> = match slots.len() {
        0 => return Err("the message has no text part to carry the content"),
        1 => vec![content],
        n => {
            let pieces: Vec<&str> = content.split('\n').collect();
            if pieces.len() != n {
                return Err("the content does not split into the message's text parts");
            }
            pieces
        }
    };
    for (at, piece) in slots.iter().zip(pieces) {
        if let Some(part) = message.pointer_mut(at) {
            part["text"] = Value::from(piece);
        }
    }
    Ok(())
}

/// The canonical view of an inbound agent message, as the attachments
/// are asked about it: one `external` message whose content is the
/// message's text parts, joined with `"\n"`.
pub fn external_messages(message: &Value) -> Value {
    serde_json::json!([{"role": "external", "content": event_text(message)}])
}

/// The Community default: no attachments. It asks nothing, so the gate
/// skips the step and no response path asks.
pub struct NoPolicyAttachments;

#[async_trait::async_trait]
impl PolicyAttachments for NoPolicyAttachments {
    fn asks(&self) -> bool {
        false
    }

    async fn judge(
        &self,
        _state: &AppState,
        _q: &AttachmentQuestion<'_>,
    ) -> Result<AttachmentVerdict, AttachmentUnavailable> {
        // Never called: `asks()` is false. Answering it would be a defect of
        // the caller; a question nobody can judge is refused.
        Err(AttachmentUnavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused_row() -> crate::models::db::ProxyLogInsert {
        crate::services::proxy_logger::build_proxy_log(
            "mcp",
            &crate::models::auth::make_auth_context(crate::models::auth::AuthType::ApiKey, "t"),
            "POST",
            "/v1/proxy/mcp/s",
            None,
            None,
            403,
            1.0,
            false,
            Some("refused"),
            "corr",
        )
    }

    /// A refused step's row names the policy that refused it, beside the
    /// metadata it already holds, each policy once; attachments that cannot
    /// be judged name none, and an empty reference is never written.
    #[test]
    fn a_refused_row_names_the_policies_that_refused_it() {
        let mut log = refused_row();
        let mut denied = AttachmentRefusal::unavailable();
        denied.apply_to_row(&mut log);
        assert_eq!(log.error_type.as_deref(), Some(UNAVAILABLE_CODE));
        assert_eq!(log.custom_metadata, None, "no policy refused it by name");

        log.custom_metadata = Some(serde_json::json!({"approval_request_id": "apr-1"}));
        denied.code = "ACS_POLICY_DENIED";
        denied.policy_ref = "acs:att:p".to_owned();
        denied.apply_to_row(&mut log);
        denied.apply_to_row(&mut log);
        stamp_policy_refs(&mut log, ["", "acs:att:q", "acs:att:p"]);
        assert_eq!(log.error_type.as_deref(), Some("ACS_POLICY_DENIED"));
        assert_eq!(
            log.custom_metadata,
            Some(serde_json::json!({
                "approval_request_id": "apr-1",
                ROW_POLICY_REFS_KEY: ["acs:att:p", "acs:att:q"],
            }))
        );

        let mut empty = refused_row();
        stamp_policy_refs(&mut empty, [""]);
        assert_eq!(empty.custom_metadata, None);
    }

    #[tokio::test]
    async fn the_default_asks_nothing() {
        assert!(!NoPolicyAttachments.asks());
        let state = AppState::new(
            crate::config::AppConfig::for_test(String::new()),
            sqlx::postgres::PgPoolOptions::new()
                .connect_lazy("postgresql://nobody@127.0.0.1:1/nothing")
                .expect("a lazy pool"),
            None,
            reqwest::Client::new(),
            crate::services::upstream_send::ProviderClient::for_local_upstreams()
                .expect("a provider client"),
            crate::services::telemetry::TelemetryState {
                prometheus_handle: None,
            },
        );
        let scope = ResponseScope {
            tenant_id: "t",
            ai_system_id: "s",
            surface: GateSurface::Mcp,
            point: ResponsePoint::PostModelCall,
        };
        assert!(NoPolicyAttachments.response_hold(&state, &scope).is_none());
    }

    #[test]
    fn a_refusal_names_its_code_status_and_sentence() {
        let u = AttachmentRefusal::unavailable();
        assert_eq!(u.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
        assert!(u.message().starts_with("POLICY_ATTACHMENTS_UNAVAILABLE: "));
        assert!(AttachmentRefusal::code_ok("ACS_POLICY_DENIED"));
        for bad in ["", "AB", "acs_denied", "1ACS", "ACS-DENIED"] {
            assert!(!AttachmentRefusal::code_ok(bad), "{bad}");
        }
    }

    #[test]
    fn an_inbound_message_is_its_text_parts() {
        let m = serde_json::json!({"role": "user", "parts": [
            {"kind": "text", "text": "a"}, {"kind": "data", "data": {"x": 1}}, {"text": "b"}]});
        assert_eq!(
            external_messages(&m),
            serde_json::json!([{"role": "external", "content": "a\nb"}])
        );
        assert_eq!(
            external_messages(&serde_json::json!("opaque")),
            serde_json::json!([{"role": "external", "content": ""}])
        );
    }

    #[test]
    fn a_transformed_text_is_written_back_into_the_text_parts() {
        let mut m = serde_json::json!({"role": "user", "parts": [
            {"text": "card 4242"}, {"data": {"x": 1}}]});
        write_external_text(
            &mut m,
            &serde_json::json!([{"role": "external", "content": "card [X]"}]),
            Some("external"),
        )
        .unwrap();
        assert_eq!(m["parts"][0]["text"], "card [X]");
        assert_eq!(m["parts"][1]["data"]["x"], 1);
        let role = serde_json::json!([{"role": "user", "content": "x"}]);
        assert!(write_external_text(&mut m, &role, Some("external")).is_err());
        let mut task = serde_json::json!({"artifacts": [{"parts": [{"text": "a"}]}],
            "status": {"message": {"parts": [{"text": "b"}]}}});
        assert_eq!(event_text(&task), "a\nb");
        assert!(
            write_external_text(&mut task, &serde_json::json!({"content": "one"}), None).is_err()
        );
        write_external_text(&mut task, &serde_json::json!({"content": "c\nd"}), None).unwrap();
        assert_eq!(task["artifacts"][0]["parts"][0]["text"], "c");
        assert_eq!(task["status"]["message"]["parts"][0]["text"], "d");
        let mut none = serde_json::json!({"kind": "status-update"});
        assert!(write_external_text(&mut none, &serde_json::json!({"content": ""}), None).is_ok());
        assert!(
            write_external_text(&mut none, &serde_json::json!({"content": "x"}), None).is_err()
        );
    }

    #[test]
    fn the_hold_budget_reserves_within_its_total_and_gives_back() {
        let b = HoldBudget::new(10);
        assert!(b.reserve(6));
        assert!(!b.reserve(5), "past the total: nothing reserved");
        assert_eq!(b.used(), 6);
        assert!(b.reserve(4));
        b.release(10);
        assert_eq!(b.used(), 0);
        b.release(3);
        assert_eq!(b.used(), 0, "never below zero");
    }

    #[test]
    fn a_policy_reference_is_named_as_it_is_when_it_is_plain() {
        assert_eq!(
            header_ref("vendor:att-1:redact_pii"),
            "vendor:att-1:redact_pii"
        );
        assert_eq!(header_ref("a/b@c.d~e"), "a/b@c.d~e");
    }

    #[test]
    fn a_policy_reference_never_breaks_the_list_or_the_header() {
        // The list separator, spaces, quotes, the escape itself, control
        // and non-ASCII characters are percent-encoded: a reference is one
        // list member and always a valid header value.
        assert_eq!(header_ref("a,b"), "a%2Cb");
        assert_eq!(header_ref("a b"), "a%20b");
        assert_eq!(header_ref("100%"), "100%25");
        assert_eq!(header_ref("\"q\";x"), "%22q%22%3Bx");
        assert_eq!(header_ref("line\r\nX-Evil: 1"), "line%0D%0AX-Evil:%201");
        assert_eq!(header_ref("über"), "%C3%BCber");
        for raw in ["a,b", "line\r\nX: y", "café", "\u{0}"] {
            assert!(
                axum::http::HeaderValue::from_str(&header_ref(raw)).is_ok(),
                "{raw:?}"
            );
        }
    }

    #[test]
    fn the_transformed_header_names_each_policy_once_in_order() {
        assert!(transformed_header(&[]).is_none(), "no policy, no header");
        let v = transformed_header(&[
            "vendor:b".to_owned(),
            "vendor:a,1".to_owned(),
            "vendor:b".to_owned(),
        ])
        .expect("a header");
        assert_eq!(v.to_str().unwrap(), "vendor:b, vendor:a%2C1");
        assert_eq!(TRANSFORMED_HEADER, "brutor-arguments-transformed");
    }
}
