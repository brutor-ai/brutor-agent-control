// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Surface-generic human-in-the-loop approval queue for governed *actions*.
//!
//! Extracted from the MCP tool-approval path so the identical
//! enqueue/validate/consume lifecycle can back per-agent `approval_required`
//! grants on **any** action surface — MCP tools, A2A calls, and skill
//! executions. (Approval is for actions, not raw LLM inference; the LLM
//! surface fails an `approval_required` outcome safe to 403.)
//!
//! The single storage table `tool_approval_requests` is reused verbatim. Two
//! columns are general so non-MCP surfaces fit: the
//! historically MCP-only `server_config_id` is now nullable, and
//! `requester_type` accepts `'agent'`. The `server_name`/`capability_type`/
//! `capability_name` triplet is treated as a generic
//! `(scope_ref, action_type, action_name)`:
//!
//! | surface | scope_ref        | capability_type | capability_name |
//! |---------|------------------|-----------------|-----------------|
//! | mcp     | mcp server name  | tool/resource…  | tool name       |
//! | a2a     | agent card id    | a2a_call        | capability      |
//! | skill   | skill id         | skill_exec      | skill name      |
//!
//! `request_metadata` records `{agent_id, surface}` so the resolver in
//! `routes/approvals.rs` can write a surface-correct decision audit row.
//!
//! A request can pass several gates that ask for a person. They share one
//! [`RequestApprovals`], which states the rule: one approval per question,
//! every hold of the request raised in one answer, every token carried on
//! one retry.

use brutor_time::UtcDateTime;
use serde_json::{Value, json};

use axum::http::StatusCode;

use crate::models::auth::AuthContext;
use crate::models::db::ResourceGroup;
use crate::services::db_errors::DbResultExt;

/// Everything `require_or_enqueue` needs to decide one gate of a request.
pub struct ApprovalContext<'a> {
    pub db: &'a sqlx::PgPool,
    pub tenant_id: &'a str,
    /// "mcp" | "a2a" | "skill" — see the surface table above.
    pub surface: &'a str,
    pub scope_ref: &'a str,
    pub capability_type: &'a str,
    pub capability_name: &'a str,
    pub auth_ctx: &'a AuthContext,
    pub groups: &'a [ResourceGroup],
    /// The window the POLICY that demanded a human states for this action,
    /// if it states one (a capability-filter row, the group-wide MCP
    /// default). `None` = the policy names no window, and the hold takes
    /// the Resource Group / tenant / platform default. Never a resolved
    /// number: [`require_or_enqueue`] resolves the window itself through
    /// `approval_window::resolve`, the one resolver every hold uses
    /// (guarded by `tests/approval_hold_attribution_guard.rs`).
    pub policy_window_seconds: Option<i32>,
    /// The arguments this call carries. Bound into the issued token,
    /// so approving one set cannot authorise a different one on retry.
    pub call_arguments: Option<&'a Value>,
    /// What the approval is bound to when that is not `call_arguments`
    /// ([`content_binding`]). `None`: the arguments are the binding.
    pub binding: Option<&'a ContentBinding>,
    /// The run this action belongs to and the step that takes it. Persisted
    /// as the hold's `originating_trace_root_id` / `_parent_task_id` /
    /// `_trace_root_kind` / `_delegation_depth`: the run ledger and the live
    /// run clock find a run's holds by that root, and the decision row an
    /// approver's verdict writes is placed one below the step's depth. Every
    /// action is a step of a run, so every hold names one; each surface
    /// passes the scope it derived from the request.
    pub run: crate::services::run_controls::RunScope,
    /// Merged into `request_metadata` alongside `{agent_id, surface}`.
    /// It tells the approver which policy tripped and
    /// on what number, so the queue can be acted on rather than
    /// rubber-stamped.
    pub extra_metadata: Option<Value>,
    /// The run clock behind the per-run duration ceiling. When present, a
    /// raised hold keeps the run's clock alive for the hold window, and a
    /// redeemed one pauses the clock for the time the run spent waiting on a
    /// person (see `run_budget::sync_run_pause_with`). The gate reconciles
    /// the pause from the database on its next check either way.
    pub run_clock: Option<&'a crate::services::cache::usage_state::UsageState>,
    /// The approval tokens the request carries and the questions it has
    /// already had answered: one object per request, shared by every gate of
    /// the request (see [`RequestApprovals`]).
    pub approvals: &'a RequestApprovals,
    /// The gates this request reaches AFTER this one that may ask a
    /// different question (a skill behind an A2A task or behind
    /// `skills__run_script`). `None`: this gate is the request's last.
    pub downstream: Option<&'a dyn Downstream>,
}

impl ApprovalContext<'_> {
    /// The run this action belongs to.
    pub fn run_id(&self) -> &str {
        &self.run.run_id
    }
}

/// What the caller should do next.
pub enum ApprovalOutcome {
    /// A valid token was presented and consumed — carry on with the action.
    Proceed,
    /// No token: an approval request was enqueued. Return this envelope
    /// verbatim; the proxy-log row must preview these exact bytes.
    Envelope(StatusCode, Value),
    /// A token was presented and rejected. Operator-facing reason.
    Denied(String),
    /// The enqueue itself failed. Distinct from `Denied` because it is a
    /// 500, not a 403 — the caller did nothing wrong.
    Failed(String),
    /// A gate the request reaches after this one would refuse it
    /// ([`Downstream`]). Nothing was held and no token was redeemed: the
    /// answer is that gate's refusal, now.
    Refused(DownstreamRefusal),
}

/// The refusal of a later gate of the request, as that gate would give it.
#[derive(Debug, Clone)]
pub struct DownstreamRefusal {
    pub status: StatusCode,
    pub message: String,
    /// The gate's own JSON body, when it has one.
    pub body: Option<Value>,
    /// The refusal subtype the audit row carries.
    pub subtype: Option<&'static str>,
    /// An argument policy denied the call (`proxy_logger::apply_policy_deny`).
    pub argument_policy_denied: bool,
    /// The code the refusal names (a policy attachment's), for the row's
    /// `error_type`, as the later gate's own refusal records it.
    pub error_type: Option<&'static str>,
    /// The policy attachments that would refuse the call
    /// (`proxy_logs.custom_metadata.attachment_policy_refs`, as the later
    /// gate's own refusal names them); empty for any other refusal, and for
    /// attachments that cannot be judged.
    pub attachment_policy_refs: Vec<String>,
}

/// What an approval is asked for: the exact content of one action. Two gates
/// of one request that state the same question are asking a person the same
/// thing, and one answer serves both; a gate that states another question
/// needs an answer of its own. (The requester is part of the question too:
/// it is the same for every gate of one request and is compared when a token
/// is examined.)
#[derive(Debug, Clone)]
pub struct Question {
    scope_ref: String,
    capability_type: String,
    capability_name: String,
    /// Canonical form of the arguments ([`canonical_arguments`]), or the
    /// content binding a hold is raised with.
    arguments: String,
    /// The run the call belongs to (the hold's `originating_trace_root_id`):
    /// an approval is spent only in the run it was asked in.
    run: Option<String>,
    /// The same content's bindings under the keyring's other decrypting
    /// versions: a hold raised under one of them is the same question.
    also: Vec<String>,
}

/// Two questions are the same when they ask about the same action and their
/// content agrees under one keyring version.
impl PartialEq for Question {
    fn eq(&self, other: &Self) -> bool {
        self.scope_ref == other.scope_ref
            && self.capability_type == other.capability_type
            && self.capability_name == other.capability_name
            && (self.arguments == other.arguments
                || self.also.contains(&other.arguments)
                || other.also.contains(&self.arguments))
            && self.run == other.run
    }
}

impl Question {
    pub fn of(
        scope_ref: &str,
        capability_type: &str,
        capability_name: &str,
        call_arguments: Option<&Value>,
    ) -> Self {
        Self {
            scope_ref: scope_ref.to_string(),
            capability_type: capability_type.to_string(),
            capability_name: capability_name.to_string(),
            arguments: canonical_arguments(call_arguments),
            run: None,
            also: Vec::new(),
        }
    }

    /// The same question, asked in `run`.
    pub fn in_run(mut self, run: Option<&str>) -> Self {
        self.run = run.map(str::to_owned);
        self
    }

    /// The question a call asks whose approval is bound to `binding`
    /// ([`content_binding`]): bound under the encrypting version, and the
    /// same question as a hold bound under any other decrypting one.
    pub fn bound_to_content(
        scope_ref: &str,
        capability_type: &str,
        capability_name: &str,
        call_arguments: Option<&Value>,
        binding: Option<&ContentBinding>,
    ) -> Self {
        let mut question = Self::bound_to(
            scope_ref,
            capability_type,
            capability_name,
            call_arguments,
            binding.map(|b| b.current.as_str()),
        );
        if let Some(binding) = binding {
            question.also = binding
                .others
                .iter()
                .map(|other| format!("{BOUND_PREFIX}{other}"))
                .collect();
        }
        question
    }

    /// The question of a call whose approval is bound to `binding`
    /// ([`content_binding`]) rather than to the arguments a person is shown:
    /// the content of the call before a guardrail redacted it. `None` binds
    /// the arguments themselves ([`Question::of`]).
    pub fn bound_to(
        scope_ref: &str,
        capability_type: &str,
        capability_name: &str,
        call_arguments: Option<&Value>,
        binding: Option<&str>,
    ) -> Self {
        match binding {
            None => Self::of(scope_ref, capability_type, capability_name, call_arguments),
            Some(binding) => Self {
                scope_ref: scope_ref.to_string(),
                capability_type: capability_type.to_string(),
                capability_name: capability_name.to_string(),
                arguments: format!("{BOUND_PREFIX}{binding}"),
                run: None,
                also: Vec::new(),
            },
        }
    }

    /// How a token issued for `self` fails to answer `asked`.
    fn mismatch(&self, asked: &Question) -> Mismatch {
        if self.scope_ref != asked.scope_ref {
            Mismatch::Scope
        } else if self.capability_type != asked.capability_type
            || self.capability_name != asked.capability_name
        {
            Mismatch::Capability
        } else if self.arguments != asked.arguments {
            Mismatch::Arguments
        } else {
            Mismatch::Run
        }
    }
}

/// Marks [`Question::arguments`] as a content binding. Canonical JSON never
/// starts with it, so a binding equals no argument object.
const BOUND_PREFIX: &str = "bound:";

/// The `request_metadata` key an approval's content binding is stored under.
const BOUND_TO: &str = "bound_to";

/// A call's content binding under every decrypting version of the keyring:
/// a hold is raised with `current` (the encrypting version's); a hold raised
/// under one of `others` before a rotation is answered by the same call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentBinding {
    pub current: String,
    pub others: Vec<String>,
}

/// What an approval is bound to when the arguments it shows are not what the
/// caller sent: `<kid>:<digest>`, a keyed digest (HMAC-SHA256 under `key`,
/// the keyring's approval-binding key of version `kid`, hex) of the
/// canonical form of `content`, the call as the caller sent it. The version
/// keeps decrypting for the longest a hold and its approval live (the
/// purpose's overlap), so a rotation between the hold and the retry asks
/// nobody again.
///
/// A surface whose input guardrail redacts the call before its handler runs
/// shows the approver the redacted call and gives the handler the redacted
/// call, and the redaction can differ from one evaluation to the next. The
/// approval is for the caller's call, so that is what the token is compared
/// on. The digest is keyed: the approval row holds no value from which what
/// the guardrail removed could be guessed and confirmed.
pub fn content_binding(
    kid: &str,
    key: &brutor_keyring::SecretKey,
    content: Option<&Value>,
) -> String {
    use hmac::Mac;
    let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(key.expose())
        .expect("HMAC-SHA256 accepts keys of any length");
    mac.update(b"approval-content-binding\0");
    mac.update(canonical_arguments(content).as_bytes());
    format!("{kid}:{}", hex::encode(mac.finalize().into_bytes()))
}

/// `content`'s binding under the keyring's approval-binding keys: the
/// encrypting version's, which a hold is raised with, and every other
/// decrypting version's, which a hold raised before a rotation was. A
/// keyring that cannot give its keys yields a binding no token can ever
/// match (unique to this call): the call is held, and no approval answers
/// it (fail closed).
pub fn keyring_content_binding(
    encryption: &crate::services::encryption::EncryptionService,
    content: Option<&Value>,
) -> ContentBinding {
    let purpose = brutor_keyring::Purpose::ApprovalBinding;
    let keys = encryption
        .derive(purpose, b"")
        .and_then(|current| Ok((current, encryption.derive_all(purpose, b"")?)));
    let Ok((current, all)) = keys else {
        tracing::error!("approval binding: the keyring cannot give its key; the call is held");
        return unmatched_binding("keyring-unavailable");
    };
    ContentBinding {
        current: content_binding(&current.kid, &current.key, content),
        others: all
            .iter()
            .filter(|k| k.kid != current.kid)
            .map(|k| content_binding(&k.kid, &k.key, content))
            .collect(),
    }
}

/// A binding no token can match (`<why>:<a fresh UUID>`): a hold raised
/// with it is never redeemed.
pub fn unmatched_binding(why: &str) -> ContentBinding {
    ContentBinding {
        current: format!("{why}:{}", uuid::Uuid::new_v4()),
        others: Vec::new(),
    }
}

/// How an approval differs from a question it does not answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mismatch {
    Scope,
    Capability,
    Arguments,
    /// The same call, asked in another run.
    Run,
}

impl Mismatch {
    /// How much of the question the approval does share.
    fn closeness(self) -> u8 {
        match self {
            Mismatch::Scope => 0,
            Mismatch::Capability => 1,
            Mismatch::Arguments => 2,
            Mismatch::Run => 3,
        }
    }

    fn reason(self) -> &'static str {
        match self {
            Mismatch::Scope => "Token scope mismatch",
            Mismatch::Capability => "Token capability mismatch",
            Mismatch::Arguments => {
                "Token argument mismatch: the approved call and the retried call differ"
            }
            Mismatch::Run => "Token was issued for a different run",
        }
    }
}

/// At most this many approval tokens are read from one request. No request
/// has that many gates; a longer list is refused rather than looked up.
pub const MAX_APPROVAL_TOKENS: usize = 8;

/// The approvals of ONE request: the one-time tokens it carries and the
/// questions it has had answered so far.
///
/// One rule for every surface:
///
/// * An approval is for the request's exact content. Every gate of the
///   request that asks the same question (same requester, same action, same
///   canonical arguments) is satisfied by it: the first such gate redeems the
///   token, the others find the question answered.
/// * A gate that asks a different question needs an approval of its own. A
///   request carries one token per question, each in its own
///   `X-Approval-Token` header (or comma-separated in one); each gate takes
///   the token that matches its question.
/// * When a gate has to hold the request, the holds of the request's later
///   gates ([`Downstream`]) are raised in the same answer, so the approver
///   sees them together and the caller retries once, carrying every token.
///   A token is redeemed only when no gate of the request still lacks one.
/// * A token that matches no gate of the request refuses the request; no
///   token is redeemed.
///
/// Tokens stay one-time and bound to the exact call
/// ([`require_or_enqueue`]).
///
/// It is also the request's *logical call* for an agent grant's `rate`: the
/// call is counted once, when it is first admitted, whichever replica serves
/// its retries. A hold records the call's id and the grants it was counted
/// on, and leaves one credit per grant in the shared counter store; the
/// approved retry, which carries the call's id in its token's approval,
/// takes the credit (atomically, once) instead of counting again
/// ([`agent_authz::judge`](crate::services::agent_authz::judge)).
#[derive(Debug, Default)]
pub struct RequestApprovals {
    tokens: Vec<String>,
    /// The request's token header could not be read; a gate that needs a
    /// token answers with this.
    unreadable: Option<&'static str>,
    state: std::sync::Mutex<Redeemed>,
    /// The logical call this request is, once a grant check asked.
    call: tokio::sync::OnceCell<LogicalCall>,
    /// The grants whose rate counted this logical call (or whose credit this
    /// request took), for the holds it raises.
    counted: std::sync::Mutex<Vec<String>>,
}

/// The logical call a request is: a fresh one, or the call an approval of
/// the request's tokens was raised for.
#[derive(Debug, Clone)]
pub struct LogicalCall {
    pub id: String,
    /// Whether the request is the retry of a call that was held: only then
    /// can a credit of it exist.
    pub retry: bool,
}

/// The `request_metadata` key of a hold that names its logical call.
pub const CALL_ID: &str = "call_id";
/// The `request_metadata` key of a hold that lists the grants whose rate
/// counted its logical call.
pub const RATE_COUNTED: &str = "rate_counted";

/// The shared key of the credit a held call left on `grant_id`'s rate.
pub fn rate_credit_key(grant_id: &str, call_id: &str) -> String {
    format!("agentgrant:{grant_id}:credit:{call_id}")
}

#[derive(Debug, Default)]
struct Redeemed {
    answered: Vec<Question>,
    spent: Vec<String>,
}

/// The request's approvals, read once from its `X-Approval-Token` headers
/// by the route that receives it ([`RequestApprovals::from_headers`]): the
/// way an extension's route takes them, to hand the one set to every gate
/// of the request. Never refuses: an unreadable header is carried as such.
impl<S: Send + Sync> axum::extract::FromRequestParts<S> for RequestApprovals {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        Ok(Self::from_headers(&parts.headers))
    }
}

impl RequestApprovals {
    /// A request that carries no token.
    pub fn none() -> Self {
        Self::default()
    }

    /// Every `X-Approval-Token` of the request: each header value, split at
    /// commas.
    pub fn from_headers(headers: &axum::http::HeaderMap) -> Self {
        let mut out = Self::default();
        for value in headers.get_all(crate::constants::headers::X_APPROVAL_TOKEN) {
            match value.to_str() {
                Ok(v) => out.add(v),
                Err(_) => out.unreadable = Some("Invalid X-Approval-Token header encoding"),
            }
        }
        out
    }

    /// The same with tokens that arrived outside the headers (a request
    /// body, a tool argument); `None` adds nothing.
    pub fn with(mut self, tokens: Option<&str>) -> Self {
        if let Some(tokens) = tokens {
            self.add(tokens);
        }
        self
    }

    fn add(&mut self, raw: &str) {
        for token in raw.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            if self.tokens.iter().any(|t| t == token) {
                continue;
            }
            if self.tokens.len() == MAX_APPROVAL_TOKENS {
                self.unreadable = Some("Too many approval tokens on one request");
                return;
            }
            self.tokens.push(token.to_string());
        }
    }

    /// The logical call this request is, for `agent_id`'s grants: the call
    /// every approval the request carries (approved, the agent's own, inside
    /// its validity) was raised for, when they name one call; a fresh call
    /// otherwise. Read once per request. A token that names no call, or
    /// tokens that name several, make a fresh call: it counts, which is the
    /// stricter answer. A failed read is returned.
    pub async fn logical_call(
        &self,
        db: &sqlx::PgPool,
        tenant_id: &str,
        agent_id: &str,
    ) -> Result<&LogicalCall, sqlx::Error> {
        self.call
            .get_or_try_init(|| async {
                let fresh = || LogicalCall {
                    id: ulid::Ulid::new().to_string(),
                    retry: false,
                };
                if self.tokens.is_empty() {
                    return Ok(fresh());
                }
                let ids: Vec<(Option<String>,)> = sqlx::query_as(
                    "SELECT DISTINCT request_metadata->>'call_id' FROM tool_approval_requests \
                      WHERE tenant_id = $1 AND approval_token = ANY($2) AND status = 'approved' \
                        AND requester_type = 'agent' AND request_metadata->>'agent_id' = $3 \
                        AND (resolved_at IS NULL \
                             OR resolved_at > now() - make_interval(secs => $4))",
                )
                .bind(tenant_id)
                .bind(&self.tokens)
                .bind(agent_id)
                .bind(APPROVED_TOKEN_TTL_SECS as f64)
                .fetch_all(db)
                .await?;
                Ok(match ids.as_slice() {
                    [(Some(id),)] => LogicalCall {
                        id: id.clone(),
                        retry: true,
                    },
                    _ => fresh(),
                })
            })
            .await
    }

    /// The logical call, once a grant check resolved it.
    pub fn resolved_call(&self) -> Option<&LogicalCall> {
        self.call.get()
    }

    /// `grant_id`'s rate counted this logical call (or this request took its
    /// credit).
    pub fn counted_on(&self, grant_id: &str) {
        let mut counted = self.counted.lock().unwrap_or_else(|e| e.into_inner());
        if !counted.iter().any(|g| g == grant_id) {
            counted.push(grant_id.to_string());
        }
    }

    /// The grants whose rate counted this logical call.
    pub fn counted_grants(&self) -> Vec<String> {
        self.counted
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// The tokens the request carries.
    pub fn tokens(&self) -> &[String] {
        &self.tokens
    }

    /// Whether the request carries no token at all.
    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty() && self.unreadable.is_none()
    }

    fn state(&self) -> std::sync::MutexGuard<'_, Redeemed> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether a gate of this request already had `question` answered.
    pub fn answered(&self, question: &Question) -> bool {
        self.state().answered.contains(question)
    }

    /// The tokens no gate of this request has redeemed yet.
    fn unspent(&self) -> Vec<String> {
        let state = self.state();
        self.tokens
            .iter()
            .filter(|t| !state.spent.contains(t))
            .cloned()
            .collect()
    }

    fn redeemed(&self, token: &str, question: Question) {
        let mut state = self.state();
        state.spent.push(token.to_string());
        state.answered.push(question);
    }
}

/// A hold a later gate of the same request would raise: everything
/// [`require_or_enqueue`] needs to raise it now, beside the hold of the gate
/// that is asking (the requester, the tenant and the run are the request's).
#[derive(Debug, Clone)]
pub struct DownstreamHold {
    pub surface: &'static str,
    pub scope_ref: String,
    pub capability_type: String,
    pub capability_name: String,
    pub groups: Vec<ResourceGroup>,
    pub policy_window_seconds: Option<i32>,
    pub call_arguments: Option<Value>,
    /// As [`ApprovalContext::binding`].
    pub binding: Option<ContentBinding>,
    pub extra_metadata: Option<Value>,
}

impl DownstreamHold {
    /// The question this hold asks, in the request's `run`.
    fn question(&self, run: Option<&str>) -> Question {
        Question::bound_to_content(
            &self.scope_ref,
            &self.capability_type,
            &self.capability_name,
            self.call_arguments.as_ref(),
            self.binding.as_ref(),
        )
        .in_run(run)
    }
}

/// The gates a request reaches after the one that is asking. Asked only when
/// a gate examines a token or has to hold, never on a call no gate stops.
pub trait Downstream: Sync {
    /// The holds those gates would raise for this request as it stands, or
    /// the refusal one of them would give it. A request a later gate
    /// refuses is refused here, before any hold is raised and before any
    /// token is redeemed: a hold for a call that cannot run is a question
    /// nobody can usefully answer.
    fn holds(
        &self,
    ) -> futures::future::BoxFuture<'_, Result<Vec<DownstreamHold>, DownstreamRefusal>>;
}

/// One hold to raise: the asking gate's own, or a downstream gate's.
struct HoldSpec<'h> {
    surface: &'h str,
    scope_ref: &'h str,
    capability_type: &'h str,
    capability_name: &'h str,
    groups: &'h [ResourceGroup],
    policy_window_seconds: Option<i32>,
    call_arguments: Option<&'h Value>,
    binding: Option<&'h str>,
    extra_metadata: Option<&'h Value>,
}

/// Redeem the request's approval for this gate's question, or hold the
/// request for a person.
///
/// This is the whole `approval_required` lifecycle for one gate, in one
/// place, on every surface (MCP tools, A2A calls, skill executions). The
/// rule is [`RequestApprovals`]'s:
///
/// 1. The question was answered earlier in this request: proceed.
/// 2. Every token the request still carries is examined before any is
///    redeemed: it must exist, be approved, belong to this requester, be
///    inside its validity, and answer this gate's question or a downstream
///    gate's. Otherwise the request is refused and nothing is redeemed.
/// 3. This gate and every downstream gate has its token: this gate's token
///    is claimed atomically (one-time) and the request proceeds; each
///    downstream gate claims its own when the request reaches it.
/// 4. Otherwise a hold is raised for every gate that lacks a token, all in
///    one envelope. Tokens presented for the other gates are not redeemed:
///    the caller sends them again with the new ones.
pub async fn require_or_enqueue(ctx: &ApprovalContext<'_>) -> ApprovalOutcome {
    let run = Some(ctx.run_id());
    let own = Question::bound_to_content(
        ctx.scope_ref,
        ctx.capability_type,
        ctx.capability_name,
        ctx.call_arguments,
        ctx.binding,
    )
    .in_run(run);
    if ctx.approvals.answered(&own) {
        return ApprovalOutcome::Proceed;
    }
    if let Some(reason) = ctx.approvals.unreadable {
        return ApprovalOutcome::Denied(reason.to_string());
    }

    // The request's later gates that ask something else.
    let mut downstream: Vec<DownstreamHold> = Vec::new();
    if let Some(later) = ctx.downstream {
        let holds = match later.holds().await {
            Ok(holds) => holds,
            Err(refusal) => return ApprovalOutcome::Refused(refusal),
        };
        for hold in holds {
            let question = hold.question(run);
            if question != own
                && !ctx.approvals.answered(&question)
                && !downstream.iter().any(|d| d.question(run) == question)
            {
                downstream.push(hold);
            }
        }
    }

    let asked_later: Vec<Question> = downstream.iter().map(|d| d.question(run)).collect();

    // Examine every token before redeeming any.
    let mut own_token: Option<(String, String)> = None;
    let mut covered: Vec<Question> = Vec::new();
    for token in ctx.approvals.unspent() {
        let approval = match examine_token(ctx.db, &token, ctx.tenant_id, ctx.auth_ctx).await {
            Ok(approval) => approval,
            Err(reason) => return ApprovalOutcome::Denied(reason),
        };
        if approval.question == own {
            own_token.get_or_insert((token, approval.request_id));
        } else if downstream
            .iter()
            .any(|d| d.question(run) == approval.question)
        {
            covered.push(approval.question);
        } else {
            // Say how the token differs from the question it comes
            // closest to: this gate's, or a later gate's.
            let mut reason = std::iter::once(&own)
                .chain(asked_later.iter())
                .map(|asked| approval.question.mismatch(asked))
                .max_by_key(|m| m.closeness())
                .unwrap_or(Mismatch::Scope)
                .reason()
                .to_string();
            if !downstream.is_empty() {
                reason.push_str(" (the token answers no approval this request needs)");
            }
            return ApprovalOutcome::Denied(reason);
        }
    }
    let lacking: Vec<&DownstreamHold> = downstream
        .iter()
        .filter(|d| !covered.contains(&d.question(run)))
        .collect();

    if let (Some((token, request_id)), true) = (&own_token, lacking.is_empty()) {
        if let Err(reason) = claim_token(ctx.db, request_id).await {
            return ApprovalOutcome::Denied(reason);
        }
        tracing::debug!(
            request_id,
            "Approval token consumed for {} '{}'",
            ctx.capability_type,
            ctx.capability_name
        );
        ctx.approvals.redeemed(token, own);
        // Record into the request-scoped task-local so the retried call's
        // audit row names the approval that authorised it.
        crate::middleware::run_end::record_consumed_approval(request_id);
        // The hold is over: take the time the run sat waiting on a person
        // off its clock, so the approved retry is not refused by the
        // duration ceiling for having been approved slowly.
        if let Some(clock) = ctx.run_clock {
            crate::services::run_budget::sync_run_pause_with(
                ctx.db,
                clock,
                ctx.tenant_id,
                ctx.run_id(),
                None,
                None,
            )
            .await;
        }
        return ApprovalOutcome::Proceed;
    }

    // Hold the request: one approval request per gate that lacks a token.
    let mut specs: Vec<HoldSpec<'_>> = Vec::new();
    if own_token.is_none() {
        specs.push(HoldSpec {
            surface: ctx.surface,
            scope_ref: ctx.scope_ref,
            capability_type: ctx.capability_type,
            capability_name: ctx.capability_name,
            groups: ctx.groups,
            policy_window_seconds: ctx.policy_window_seconds,
            call_arguments: ctx.call_arguments,
            binding: ctx.binding.map(|b| b.current.as_str()),
            extra_metadata: ctx.extra_metadata.as_ref(),
        });
    }
    specs.extend(lacking.iter().map(|d| HoldSpec {
        surface: d.surface,
        scope_ref: &d.scope_ref,
        capability_type: &d.capability_type,
        capability_name: &d.capability_name,
        groups: &d.groups,
        policy_window_seconds: d.policy_window_seconds,
        call_arguments: d.call_arguments.as_ref(),
        binding: d.binding.as_ref().map(|b| b.current.as_str()),
        extra_metadata: d.extra_metadata.as_ref(),
    }));
    let kept = usize::from(own_token.is_some()) + covered.len();
    let mut raised: Vec<(StatusCode, Value, i32)> = Vec::new();
    for spec in &specs {
        match raise_hold(ctx, spec).await {
            Ok(hold) => raised.push(hold),
            Err(e) => return ApprovalOutcome::Failed(e),
        }
    }
    // A hold may last up to its timeout. Keep the run's clock (and its
    // counters) alive for that long plus the normal run TTL: a `t0` that
    // lapsed mid-hold would be re-created on the retry and hand the run a
    // fresh clock — escaping the ceiling by waiting.
    if let Some(clock) = ctx.run_clock {
        let run_id = ctx.run_id();
        let longest = raised.iter().map(|(_, _, secs)| *secs).max().unwrap_or(0);
        let hold_secs = u64::try_from(longest.max(0)).unwrap_or(0);
        clock
            .run_keep_alive(
                ctx.tenant_id,
                run_id,
                hold_secs + crate::services::cache::usage_state::RUN_TTL_SECS,
            )
            .await;
        // The held run stays open for its principal while it waits: its
        // entry in the principal's open runs lasts until the approved
        // retry can come, then a run's lifetime after it.
        if let Some(principal) = crate::services::run_identity::principal_ref(ctx.auth_ctx) {
            let until_secs = hold_secs
                + u64::try_from(APPROVED_TOKEN_TTL_SECS).unwrap_or(0)
                + crate::services::cache::usage_state::RUN_TTL_SECS;
            if let Err(e) = clock
                .extend_open_run(ctx.tenant_id, &principal, run_id, until_secs)
                .await
            {
                tracing::warn!(error = %e, "a held run's open entry was not extended; it lapses at its expiry");
            }
        }
    }
    // One credit per grant whose rate counted the call, for as long as its
    // retry can come (the longest hold, then the approved token's life).
    // Without one the retry counts again: the stricter answer.
    if let (Some(store), Some(call)) = (ctx.run_clock, ctx.approvals.resolved_call()) {
        let longest = raised.iter().map(|(_, _, secs)| *secs).max().unwrap_or(0);
        let ttl = u64::try_from(longest.max(0)).unwrap_or(0)
            + u64::try_from(APPROVED_TOKEN_TTL_SECS).unwrap_or(0)
            + RATE_CREDIT_MARGIN_SECS;
        for grant in ctx.approvals.counted_grants() {
            if let Err(e) = store
                .set_rate_credit(&rate_credit_key(&grant, &call.id), ttl)
                .await
            {
                tracing::error!(grant_id = %grant, error = %e, "rate credit of a held call not kept; its retry counts again");
            }
        }
    }
    let (status, body) = held_answer(raised, kept);
    ApprovalOutcome::Envelope(status, body)
}

/// How much longer than its retry can come a held call's rate credit is kept.
const RATE_CREDIT_MARGIN_SECS: u64 = 300;

/// The answer to a held request. One hold and no token kept: that hold's
/// envelope, as it always was. Otherwise the first hold's envelope with
/// every hold listed under `approvals` and a message that says how to retry.
fn held_answer(mut raised: Vec<(StatusCode, Value, i32)>, kept: usize) -> (StatusCode, Value) {
    let bodies: Vec<Value> = raised.iter().map(|(_, body, _)| body.clone()).collect();
    let (status, mut body, _) = raised.swap_remove(0);
    if bodies.len() == 1 && kept == 0 {
        return (status, body);
    }
    let needed = bodies.len() + kept;
    let mut message = format!(
        "This call needs {needed} approvals. Retry it once with every approval token, each in \
         its own X-Approval-Token header."
    );
    if kept > 0 {
        message.push_str(&format!(
            " The {kept} token(s) sent with this call were not used and stay valid: send them \
             again."
        ));
    }
    if let Some(obj) = body.as_object_mut() {
        obj.insert("approvals".to_string(), Value::Array(bodies));
        obj.insert("approvals_needed".to_string(), json!(needed));
        obj.insert("message".to_string(), json!(message));
    }
    (status, body)
}

/// Raise one hold: resolve its window through the one resolver (policy >
/// group chain min > tenant > platform) for the group the hold is routed
/// to, and write its row. Returns the envelope and the window.
async fn raise_hold(
    ctx: &ApprovalContext<'_>,
    spec: &HoldSpec<'_>,
) -> Result<(StatusCode, Value, i32), String> {
    let hold_group = crate::services::approval_window::hold_group_id(ctx.auth_ctx, spec.groups);
    let window = crate::services::approval_window::resolve(
        ctx.db,
        ctx.tenant_id,
        hold_group.as_deref(),
        spec.policy_window_seconds,
    )
    .await;
    // Say where the window came from, beside the policy detail.
    let mut extra_metadata = spec.extra_metadata.cloned().unwrap_or_else(|| json!({}));
    if let Some(obj) = extra_metadata.as_object_mut() {
        obj.insert(
            "approval_window_source".to_string(),
            json!(window.source.as_str()),
        );
        // The logical call the hold is of, and the grants whose rate counted
        // it: the approved retry takes their credit instead of counting
        // again. A policy's detail never states either.
        obj.remove(CALL_ID);
        obj.remove(RATE_COUNTED);
        if let Some(call) = ctx.approvals.resolved_call() {
            obj.insert(CALL_ID.to_string(), json!(call.id));
            obj.insert(
                RATE_COUNTED.to_string(),
                json!(ctx.approvals.counted_grants()),
            );
        }
        // A policy's own detail never states the binding.
        obj.remove(BOUND_TO);
        if let Some(binding) = spec.binding {
            obj.insert(BOUND_TO.to_string(), json!(binding));
        }
    }
    let (status, body) = create_approval_request_with_metadata(
        ctx.db,
        ctx.tenant_id,
        spec.surface,
        spec.scope_ref,
        spec.capability_type,
        spec.capability_name,
        ctx.auth_ctx,
        hold_group.unwrap_or_default(),
        window.seconds,
        spec.call_arguments,
        &ctx.run,
        Some(extra_metadata),
    )
    .await?;
    Ok((status, body, window.seconds))
}

/// How long an approved-but-unused token stays usable.
///
/// Approval previously had no expiry at all on the approved
/// side: the sweeper only expires rows still in `pending`, so a token a human
/// granted and nobody spent stayed valid for the life of the row. A human who
/// approves "yes, refund this order" is answering a question asked *now*;
/// treating that answer as good a week later is not what they agreed to.
const APPROVED_TOKEN_TTL_SECS: i64 = 3600;

/// Who raised a hold, as its row records it. Only the same principal may
/// redeem the approval: the token used to be a bearer secret, so any
/// caller in the tenant who obtained it (a log line, a shared channel, an
/// approver's screen) could execute the approved action as their own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Requester {
    /// `agent` | `api_key` | `portal_user` (the `requester_type` column).
    pub kind: String,
    pub user_id: Option<String>,
    pub api_key_id: Option<String>,
    /// `request_metadata.agent_id`.
    pub agent_id: Option<String>,
    /// `request_metadata.requester_idp_user_id`: the IdP subject of a caller
    /// with no gateway user (an MCP client signed in through OAuth).
    pub idp_user_id: Option<String>,
    /// `request_metadata.requester_session_type`: the type of the gateway
    /// session token the requester presented (`admin`, `portal`), `None` for
    /// any other credential. An administrator's id and an end user's id are
    /// two id spaces: `user_id` is read in the one this names.
    pub session_type: Option<String>,
}

impl Requester {
    /// The principal behind `ctx`, as a hold it raises records it.
    pub fn of(ctx: &AuthContext) -> Self {
        let kind = if ctx.actor_agent_id.is_some() {
            "agent"
        } else if ctx.api_key_id.is_some() {
            "api_key"
        } else {
            "portal_user"
        };
        Self {
            kind: kind.to_string(),
            user_id: ctx.gateway_user_id.clone(),
            api_key_id: ctx.api_key_id.clone(),
            agent_id: ctx.actor_agent_id.clone(),
            idp_user_id: ctx.idp_user_id.clone(),
            session_type: ctx.session_token_type.map(str::to_owned),
        }
    }

    /// Whether the requester's `user_id` is an administrator's id (the
    /// requester presented an administrator's session) rather than an end
    /// user's.
    pub fn is_administrator(&self) -> bool {
        self.session_type.as_deref() == Some(crate::services::credential_verifier::TOKEN_TYPE_ADMIN)
    }

    /// Whether `ctx` is the principal that raised the hold. Each kind is
    /// matched on the identity that defines it; a recorded identity that is
    /// missing matches nothing.
    pub fn is(&self, ctx: &AuthContext) -> bool {
        let same = |recorded: &Option<String>, presented: &Option<String>| {
            recorded.is_some() && recorded == presented
        };
        match self.kind.as_str() {
            "agent" => same(&self.agent_id, &ctx.actor_agent_id),
            "api_key" => ctx.actor_agent_id.is_none() && same(&self.api_key_id, &ctx.api_key_id),
            "portal_user" => {
                ctx.actor_agent_id.is_none()
                    && ctx.api_key_id.is_none()
                    // An administrator's session is not the end user with
                    // the same id, nor the other way round.
                    && self.is_administrator() == Requester::of(ctx).is_administrator()
                    && if self.user_id.is_some() {
                        same(&self.user_id, &ctx.gateway_user_id)
                    } else {
                        same(&self.idp_user_id, &ctx.idp_user_id)
                    }
            }
            _ => false,
        }
    }
}

/// The `request_metadata` keys a hold records its requester under besides
/// the columns. A policy's or a surface's own metadata never replaces them.
const RECORDED_REQUESTER_KEYS: [&str; 4] = [
    "surface",
    "agent_id",
    "requester_idp_user_id",
    "requester_session_type",
];

/// Who decides a hold: the authenticated person, in their own id space.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decider {
    /// An end user deciding with their Portal session (`end_users.id`).
    EndUser(String),
    /// An administrator deciding in the Admin Console, through the control
    /// plane (`tenant_admins.id` / `system_admins.id`).
    Administrator(String),
}

/// Where the person deciding a hold stands with respect to it
/// ([`approver_standing`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApproverStanding {
    /// The decider raised the hold, by any credential: they may not
    /// approve it (separation of duties).
    pub raised_it: bool,
    /// The decider owns the agent that raised the hold
    /// (`agent_identities.owner_user_id`). The owner is accountable for the
    /// agent, not its requester: they may approve its hold, and the decision
    /// records that the agent's owner made it.
    pub owns_the_agent: bool,
}

/// Separation of duties: whether `decider` raised the hold `requester`
/// records, so may not approve it, and whether they own the agent that
/// raised it, which the decision's audit records.
///
/// A hold is raised by the person whose credential raised it:
///
/// * an administrator's own session: that administrator;
/// * an end user's Portal session or MCP-over-OAuth token: that end user
///   (by id, or, when the requester had no gateway user, every end user
///   linked to its IdP subject);
/// * an API key: the end user a user-scoped key belongs to;
/// * an agent: the end user a key it acts through belongs to (the call was
///   made with that person's credential). The agent's own key or workload
///   identity is no person and never decides (the approve routes take a
///   person's session).
///
/// The agent's owner is not among them: an agent is not its owner, and the
/// owner may approve the agent's hold.
///
/// A person is the same person under both of their accounts: an
/// administrator and an end user who sign in as the same IdP identity
/// (`tenant_admins.idp_server_id`/`idp_subject`, `end_user_idp_links`) are
/// one decider, both as the requester and as the agent's owner. The key,
/// the agent and the links are read as they are now, by their recorded ids.
/// A store error is the caller's to refuse on (`Err`): it is never read as
/// "someone else".
pub async fn approver_standing(
    db: &sqlx::PgPool,
    tenant_id: &str,
    requester: &Requester,
    decider: &Decider,
) -> Result<ApproverStanding, sqlx::Error> {
    let (decider_id, decider_is_admin) = match decider {
        Decider::Administrator(id) => (id.as_str(), true),
        Decider::EndUser(id) => {
            // An end user's id is an integer; one that is not names no end
            // user and is refused (fail closed).
            if id.parse::<i32>().is_err() {
                return Ok(ApproverStanding {
                    raised_it: true,
                    owns_the_agent: false,
                });
            }
            (id.as_str(), false)
        }
    };
    // The IdP subject is who the requester is only when it had no gateway
    // user (an MCP client signed in through OAuth with no account).
    let idp_subject = requester
        .idp_user_id
        .as_deref()
        .filter(|_| requester.kind == "portal_user" && requester.user_id.is_none());
    let (raised_it, owns_the_agent): (bool, bool) = sqlx::query_as(APPROVER_STANDING_SQL)
        .bind(tenant_id)
        .bind(requester.user_id.as_deref())
        .bind(requester.api_key_id.as_deref())
        .bind(requester.agent_id.as_deref())
        .bind(idp_subject)
        .bind(requester.is_administrator())
        .bind(decider_id)
        .bind(decider_is_admin)
        .fetch_one(db)
        .await?;
    Ok(ApproverStanding {
        raised_it,
        owns_the_agent,
    })
}

/// [`approver_standing`] in one statement: `(raised_it, owns_the_agent)`.
/// `$1` tenant, `$2` the recorded requester user id, `$3` its key, `$4` its
/// agent, `$5` its IdP subject (no gateway user), `$6` whether `$2` is an
/// administrator's id, `$7` the decider's id, `$8` whether the decider is an
/// administrator.
const APPROVER_STANDING_SQL: &str = "\
WITH behind_users AS ( \
    SELECT CASE WHEN NOT $6 AND $2::text ~ '^[0-9]{1,9}$' THEN $2::text::int END AS id \
    UNION SELECT k.user_id FROM api_keys k WHERE k.id = $3::text AND k.tenant_id = $1 \
    UNION SELECT k.user_id FROM api_keys k WHERE k.agent_id = $4::text AND k.tenant_id = $1 \
    UNION SELECT l.end_user_id FROM end_user_idp_links l \
           WHERE $5::text IS NOT NULL AND l.idp_subject = $5::text AND l.tenant_id = $1 \
), behind_identities AS ( \
    SELECT l.idp_server_id, l.idp_subject FROM end_user_idp_links l \
     WHERE l.tenant_id = $1 AND l.end_user_id IN (SELECT id FROM behind_users WHERE id IS NOT NULL) \
    UNION SELECT t.idp_server_id, t.idp_subject FROM tenant_admins t \
     WHERE $6 AND t.id = $2::text AND t.tenant_id = $1 AND t.idp_subject IS NOT NULL \
), owners AS ( \
    SELECT a.owner_user_id AS id FROM agent_identities a \
     WHERE a.id = $4::text AND a.tenant_id = $1 AND a.owner_user_id IS NOT NULL \
), owner_identities AS ( \
    SELECT l.idp_server_id, l.idp_subject FROM end_user_idp_links l \
     WHERE l.tenant_id = $1 AND l.end_user_id IN (SELECT id FROM owners) \
), decider_identities AS ( \
    SELECT l.idp_server_id, l.idp_subject FROM end_user_idp_links l \
     WHERE NOT $8 AND l.tenant_id = $1 AND l.end_user_id::text = $7::text \
    UNION SELECT t.idp_server_id, t.idp_subject FROM tenant_admins t \
     WHERE $8 AND t.id = $7::text AND t.tenant_id = $1 AND t.idp_subject IS NOT NULL \
) \
SELECT (NOT $8 AND EXISTS (SELECT 1 FROM behind_users WHERE id::text = $7::text)) \
    OR ($8 AND $6 AND $2::text = $7::text) \
    OR EXISTS (SELECT 1 FROM decider_identities d \
                 JOIN behind_identities b USING (idp_server_id, idp_subject)) \
    OR ($5::text IS NOT NULL AND EXISTS (SELECT 1 FROM decider_identities d \
                                          WHERE d.idp_subject = $5::text)), \
       (NOT $8 AND EXISTS (SELECT 1 FROM owners WHERE id::text = $7::text)) \
    OR EXISTS (SELECT 1 FROM decider_identities d \
                 JOIN owner_identities o USING (idp_server_id, idp_subject))";

/// The run the approvals a request carries were asked in, when they are
/// approved, inside their validity, raised by `caller` and name exactly one
/// run: the retry of a held call belongs to the held call's run, however
/// long the person took to answer (an approval window may outlast the
/// run's handle). `None` when they name none or several.
pub async fn held_run(
    db: &sqlx::PgPool,
    tenant_id: &str,
    tokens: &[String],
    caller: &AuthContext,
) -> Result<Option<String>, sqlx::Error> {
    if tokens.is_empty() {
        return Ok(None);
    }
    type Row = (
        String,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    );
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT originating_trace_root_id, requester_type, requester_user_id, \
                requester_api_key_id, request_metadata->>'agent_id', \
                request_metadata->>'requester_idp_user_id', \
                request_metadata->>'requester_session_type' \
           FROM tool_approval_requests \
          WHERE tenant_id = $1 AND approval_token = ANY($2) AND status = 'approved' \
            AND originating_trace_root_id IS NOT NULL \
            AND (resolved_at IS NULL OR resolved_at > now() - make_interval(secs => $3))",
    )
    .bind(tenant_id)
    .bind(tokens)
    .bind(APPROVED_TOKEN_TTL_SECS as f64)
    .fetch_all(db)
    .await?;
    let mut runs: Vec<String> = Vec::new();
    for (run, kind, user_id, api_key_id, agent_id, idp_user_id, session_type) in rows {
        let requester = Requester {
            kind,
            user_id,
            api_key_id,
            agent_id,
            idp_user_id,
            session_type,
        };
        if requester.is(caller) && !runs.contains(&run) {
            runs.push(run);
        }
    }
    Ok(match runs.as_slice() {
        [run] => Some(run.clone()),
        _ => None,
    })
}

/// Canonical form of the arguments an approval covers, for comparison.
///
/// Sorted keys, no whitespace, so the same arguments hash the same whatever
/// order a client serialises them in. `None` and `null` both mean "no
/// arguments were recorded" and compare equal, which keeps surfaces that
/// never pass arguments (A2A capability calls) working unchanged.
fn canonical_arguments(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => String::new(),
        Some(value) => {
            let mut out = String::new();
            crate::services::tool_provenance::canonical_json(value, &mut out);
            out
        }
    }
}

/// An approved token, examined and not yet redeemed.
struct ExaminedApproval {
    /// `tool_approval_requests.id`.
    request_id: String,
    /// What the approval was asked for.
    question: Question,
}

/// Examine one presented token without redeeming it: it must exist in this
/// tenant, be `approved`, have been issued to the caller presenting it, and
/// be inside its validity. Returns the approval and the question it answers;
/// whether that question is one the request asks is the caller's decision.
///
/// The question binds the arguments, not merely the tool: the request row
/// has always recorded `call_arguments`, and the approver sees them when
/// they decide, so a token granted for `send_email(to=cfo)` cannot be
/// replayed as `send_email(to=everyone)`.
async fn examine_token(
    db: &sqlx::PgPool,
    token: &str,
    tenant_id: &str,
    // The caller presenting the token.
    caller: &AuthContext,
) -> Result<ExaminedApproval, String> {
    let row: Option<(
        String,
        String,
        String,
        String,
        String,
        Option<Value>,
        Option<UtcDateTime>,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    )> = sqlx::query_as(
        r#"SELECT id, status, server_name, capability_type, capability_name,
                      call_arguments, resolved_at,
                      requester_type, requester_user_id, requester_api_key_id,
                      request_metadata->>'agent_id',
                      request_metadata->>'requester_idp_user_id',
                      request_metadata->>'requester_session_type',
                      request_metadata->>'bound_to',
                      originating_trace_root_id
               FROM tool_approval_requests
               WHERE approval_token = $1 AND tenant_id = $2"#,
    )
    .bind(token)
    .bind(tenant_id)
    .fetch_optional(db)
    .await
    .map_err(|e| format!("DB error: {}", e))?;

    let (
        request_id,
        status,
        req_scope,
        req_cap_type,
        req_cap_name,
        req_args,
        resolved_at,
        requester_type,
        requester_user_id,
        requester_api_key_id,
        requester_agent_id,
        requester_idp_user_id,
        requester_session_type,
        bound_to,
        run,
    ) = row.ok_or_else(|| "Token not found".to_string())?;
    // Every hold names its run: an approval that names none answers no
    // question.
    let Some(run) = run else {
        return Err("The approval names no run".to_string());
    };

    if status != "approved" {
        return Err(format!("Request status is '{}', not 'approved'", status));
    }
    // The approval answers the requester's question, so only the
    // requester may spend it.
    let requester = Requester {
        kind: requester_type,
        user_id: requester_user_id,
        api_key_id: requester_api_key_id,
        agent_id: requester_agent_id,
        idp_user_id: requester_idp_user_id,
        session_type: requester_session_type,
    };
    if !requester.is(caller) {
        tracing::warn!(
            request_id,
            requester_kind = %requester.kind,
            "approval token presented by a principal other than its requester"
        );
        return Err("Token was issued to a different requester".to_string());
    }

    // An approved token is not valid forever.
    if let Some(approved_at) = resolved_at {
        let age = UtcDateTime::now().duration_since(approved_at).as_secs();
        if age > APPROVED_TOKEN_TTL_SECS {
            return Err(format!(
                "Approval expired: granted {age}s ago, valid for {APPROVED_TOKEN_TTL_SECS}s"
            ));
        }
    }

    Ok(ExaminedApproval {
        request_id,
        question: Question::bound_to(
            &req_scope,
            &req_cap_type,
            &req_cap_name,
            req_args.as_ref(),
            bound_to.as_deref(),
        )
        .in_run(Some(&run)),
    })
}

/// Claim an examined token atomically (one-time use).
///
/// The status predicate puts the decision into the write: exactly one caller
/// can flip `approved` to `consumed`, and whoever sees zero rows affected
/// lost the race and is refused. A SELECT followed by an unconditional
/// UPDATE let two concurrent retries carrying the same token both proceed.
///
/// `token_used` flips in the same write, so it never disagrees with
/// `status`.
async fn claim_token(db: &sqlx::PgPool, request_id: &str) -> Result<(), String> {
    let claimed = sqlx::query(
        r#"UPDATE tool_approval_requests
              SET status = 'consumed', token_used = 'Y', approval_token = NULL
           WHERE id = $1 AND status = 'approved'"#,
    )
    .bind(request_id)
    .execute(db)
    .await
    .map_err(|e| format!("Failed to consume token: {}", e))?;

    if claimed.rows_affected() != 1 {
        return Err("Token already consumed".to_string());
    }
    Ok(())
}

/// Redeem one token for one stated question: the checks of
/// [`require_or_enqueue`] on a request with one gate and one token (examine,
/// compare the question, claim). Returns the redeemed
/// `tool_approval_requests.id`. A token that fails any check is not
/// consumed. Gates go through [`require_or_enqueue`]; this is the same
/// primitives in the order a single gate applies them, for callers that
/// hold a token outside a request.
pub async fn validate_approval_token(
    db: &sqlx::PgPool,
    token: &str,
    tenant_id: &str,
    // The caller presenting the token.
    caller: &AuthContext,
    scope_ref: &str,
    capability_type: &str,
    capability_name: &str,
    // The arguments the retried call actually carries.
    call_arguments: Option<&Value>,
    // The run the retried call belongs to.
    run_id: &str,
) -> Result<String, String> {
    let approval = examine_token(db, token, tenant_id, caller).await?;
    let asked = Question::of(scope_ref, capability_type, capability_name, call_arguments)
        .in_run(Some(run_id));
    if approval.question != asked {
        return Err(approval.question.mismatch(&asked).reason().to_string());
    }
    claim_token(db, &approval.request_id).await?;
    Ok(approval.request_id)
}

/// Create an approval request row + approver notifications and return the
/// response envelope as `(StatusCode, JSON)`. The caller wraps it into a
/// `Response` AND captures the JSON for the audit row's
/// `response_body_preview` so the proxy-log row matches the bytes the caller
/// actually saw.
///
/// - Non-interactive callers (API key or agent principal): HTTP **202** with a
///   `poll_url` to retry with `X-Approval-Token`.
/// - Interactive callers (portal JWT user): HTTP **428** Precondition Required.
///
/// `surface` ∈ {`"mcp"`, `"a2a"`, `"skill"`} selects the scope wording and, for
/// MCP only, the `server_config_id` resolution (left NULL for other surfaces).
///
/// `request_metadata` gets caller-supplied fields merged over the
/// `{surface, agent_id}` the resolver relies on (which
/// policy tripped, on which field, against what threshold).
///
/// Private on purpose: the only way to raise a hold is
/// [`require_or_enqueue`], whose [`ApprovalContext`] carries the run the
/// hold belongs to. A public row-writer taking loose `originating_*`
/// arguments is how three surfaces came to raise holds with no run at all.
#[allow(clippy::too_many_arguments)]
async fn create_approval_request_with_metadata(
    db: &sqlx::PgPool,
    tenant_id: &str,
    surface: &str,
    scope_ref: &str,
    capability_type: &str,
    capability_name: &str,
    auth_ctx: &AuthContext,
    // The group the hold is routed to (`approval_window::hold_group_id`) —
    // its members are notified, and its window was resolved.
    group_id: String,
    timeout_seconds: i32,
    call_arguments: Option<&Value>,
    // The step that raises the hold: its run, its own task id, the root
    // kind of a root step and the effective depth it acted at.
    step: &crate::services::run_controls::RunScope,
    extra_metadata: Option<Value>,
) -> Result<(StatusCode, Value), String> {
    use brutor_time::{SignedDuration, UtcDateTime};

    let request_id = ulid::Ulid::new().to_string().to_lowercase();
    let now = UtcDateTime::now();
    let expires_at = now + SignedDuration::from_secs(timeout_seconds as i64);

    // Determine requester identity. An agent principal (whether bound via API
    // key or authenticated via a workload token) is recorded as `agent`; a bare
    // API key as `api_key`; a portal session as `portal_user`. The group
    // (`group_id`, resolved by the caller) drives approver routing.

    // `Requester::of` decides the identity; redemption is checked against
    // exactly what is written here.
    let requester = Requester::of(auth_ctx);
    let requester_display = match requester.kind.as_str() {
        "agent" => auth_ctx
            .actor_agent_id
            .clone()
            .unwrap_or_else(|| "Agent".to_string()),
        "api_key" => auth_ctx
            .api_key_name
            .clone()
            .unwrap_or_else(|| "API Key".to_string()),
        _ => auth_ctx
            .gateway_username
            .clone()
            .or_else(|| auth_ctx.idp_username.clone())
            .unwrap_or_else(|| "Unknown".to_string()),
    };
    let requester_type = requester.kind.as_str();
    let requester_user_id = requester.user_id.clone();
    let requester_api_key_id = requester.api_key_id.clone();

    // Resolve server_config_id only for MCP — other surfaces have no analog and
    // the column is nullable.
    let sc_id: Option<String> = if surface == "mcp" {
        sqlx::query_as::<_, (String,)>(
            "SELECT sc.id FROM server_configs sc JOIN mcp_servers ms ON sc.mcp_server_id = ms.id \
             WHERE ms.name = $1 AND sc.tenant_id = $2 AND sc.enabled = true LIMIT 1",
        )
        .bind(scope_ref)
        .bind(tenant_id)
        .fetch_optional(db)
        .await
        // Degrade (logged and counted): metadata only; the hold is still raised.
        .or_logged(None)
        .map(|(id,)| id)
    } else {
        None
    };

    let args_json = call_arguments
        .map(|a| serde_json::to_value(a).unwrap_or(Value::Null))
        .unwrap_or(Value::Null);

    let mut request_metadata = json!({
        "surface": surface,
        "agent_id": auth_ctx.actor_agent_id,
        // Who may redeem it, when the requester has no gateway user.
        "requester_idp_user_id": requester.idp_user_id,
        // Which id space `requester_user_id` is in: who may redeem it, and
        // who may not approve it (`approver_standing`).
        "requester_session_type": requester.session_type,
    });
    // `surface`, `agent_id` and the requester's identity are load-bearing
    // (the decision resolver, redemption, separation of duties), so
    // caller-supplied fields are merged in beside them and can never replace
    // them.
    if let (Some(extra), Some(base)) = (
        extra_metadata.as_ref().and_then(|v| v.as_object()),
        request_metadata.as_object_mut(),
    ) {
        for (k, v) in extra {
            if !RECORDED_REQUESTER_KEYS.contains(&k.as_str()) {
                base.insert(k.clone(), v.clone());
            }
        }
    }

    // A depth is bounded by the absolute delegation limit, far below
    // `i32::MAX`.
    let depth = i32::try_from(step.depth)
        .map_err(|_| format!("delegation depth {} is out of range", step.depth))?;

    // token_used is 'N' until an approval token has been consumed (one-time use).
    sqlx::query(
        r#"INSERT INTO tool_approval_requests
           (id, tenant_id, server_config_id, server_name, capability_type, capability_name,
            requester_type, requester_user_id, requester_api_key_id, requester_group_id,
            requester_display, call_arguments, request_metadata, status, token_used,
            timeout_seconds, expires_at, created_at,
            originating_trace_root_id, originating_parent_task_id,
            originating_trace_root_kind, originating_delegation_depth)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, 'pending', 'N',
                   $14, $15, $16, $17, $18, $19, $20)"#,
    )
    .bind(&request_id)
    .bind(tenant_id)
    .bind(&sc_id)
    .bind(scope_ref)
    .bind(capability_type)
    .bind(capability_name)
    .bind(requester_type)
    .bind(&requester_user_id)
    .bind(&requester_api_key_id)
    .bind(&group_id)
    .bind(&requester_display)
    .bind(&args_json)
    .bind(&request_metadata)
    .bind(timeout_seconds)
    .bind(expires_at)
    .bind(now)
    .bind(&step.run_id)
    .bind(&step.parent_task_id)
    .bind(&step.root_kind)
    .bind(depth)
    .execute(db)
    .await
    .map_err(|e| format!("Failed to insert approval request: {}", e))?;

    // Notify everyone who could approve: the requester (so their own Inbox bell
    // lights up) plus all members of the resource group. Merged via UNION,
    // de-duplicated by DISTINCT.
    let mut member_ids: Vec<i32> = sqlx::query_as::<_, (i32,)>(
        r#"SELECT DISTINCT user_id FROM (
               SELECT user_id FROM resource_group_memberships WHERE group_id = $1
               UNION
               SELECT $2::int AS user_id WHERE $2::int IS NOT NULL
           ) AS approvers WHERE user_id IS NOT NULL"#,
    )
    .bind(&group_id)
    .bind(
        requester_user_id
            .as_deref()
            .and_then(|s| s.parse::<i32>().ok()),
    )
    .fetch_all(db)
    .await
    .map(|rows| rows.into_iter().map(|(uid,)| uid).collect())
    // Degrade (logged and counted): only the approver notifications are
    // lost; the hold itself is already raised.
    .or_logged_default();
    member_ids.sort_unstable();
    member_ids.dedup();

    let scope_noun = match surface {
        "a2a" => "agent",
        "skill" => "skill",
        _ => "server",
    };
    for user_id in &member_ids {
        let notif_id = ulid::Ulid::new().to_string().to_lowercase();
        let _ = sqlx::query(
            r#"INSERT INTO notifications
               (id, tenant_id, user_id, notification_type, title, body, metadata, is_read, created_at)
               VALUES ($1, $2, $3, 'tool_approval_request', $4, $5, $6, FALSE, $7)"#,
        )
        .bind(&notif_id)
        .bind(tenant_id)
        .bind(user_id)
        .bind(format!("Approval needed: {}", capability_name))
        .bind(format!(
            "{} '{}' requested by {} on {} '{}' requires approval.",
            capitalize_first(capability_type),
            capability_name,
            requester_display,
            scope_noun,
            scope_ref
        ))
        .bind(json!({
            "approval_request_id": request_id,
            "tool_name": capability_name,
            "server_name": scope_ref,
            "surface": surface,
            "requester": requester_display,
        }))
        .bind(now)
        .execute(db)
        .await;
    }

    tracing::debug!(
        request_id,
        requester_type,
        surface,
        capability_type,
        capability_name,
        scope_ref,
        timeout_seconds,
        "Created approval request"
    );

    // The row this call writes is the `awaiting_human`
    // record; naming the request on it is what lets the outcome (or the
    // sweeper's `expired` record) chain `supersedes` back to it.
    crate::services::evidence::request::record_enqueued_approval(&request_id);

    let body = json!({
        "approval_required": true,
        "approval_request_id": request_id,
        "capability_type": capability_type,
        "capability_name": capability_name,
        "server_name": scope_ref,
        "surface": surface,
        "timeout_seconds": timeout_seconds,
        "expires_at": expires_at.to_rfc3339(),
        "poll_url": format!("/v1/approvals/{}/poll", request_id),
        "message": format!(
            "{} '{}' requires approval. Submit with X-Approval-Token header after approval.",
            capitalize_first(capability_type),
            capability_name
        ),
    });

    // Non-interactive callers (API key or agent) poll; interactive portal users
    // get the synchronous 428 precondition.
    let non_interactive = auth_ctx.api_key_id.is_some() || auth_ctx.actor_agent_id.is_some();
    let status = if non_interactive {
        StatusCode::ACCEPTED
    } else {
        StatusCode::from_u16(428).unwrap_or(StatusCode::PRECONDITION_FAILED)
    };
    Ok((status, body))
}

fn capitalize_first(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        None => String::new(),
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
    }
}

#[cfg(test)]
mod tests {
    /// The keyring keeps an approval-binding version decrypting for as long
    /// as a hold can wait and its approval can be redeemed.
    #[test]
    fn the_binding_outlives_every_hold_and_its_approval() {
        let longest = i64::from(crate::services::approval_window::MAX_SECONDS)
            + super::APPROVED_TOKEN_TTL_SECS;
        assert!(longest <= brutor_keyring::purpose::APPROVAL_BINDING_LIFETIME_MAX_SECS);
        assert!(
            brutor_keyring::Purpose::ApprovalBinding.min_decrypt_only_secs()
                > brutor_keyring::purpose::APPROVAL_BINDING_LIFETIME_MAX_SECS
        );
    }

    /// A hold bound under one keyring version is the question the same call
    /// asks under another, and only that call's.
    #[test]
    fn a_binding_of_another_decrypting_version_is_the_same_question() {
        use super::{ContentBinding, Question};
        let asked = ContentBinding {
            current: "kr-new:aa".into(),
            others: vec!["kr-old:bb".into()],
        };
        let own = Question::bound_to_content("s", "skill_exec", "x", None, Some(&asked));
        assert_eq!(
            Question::bound_to("s", "skill_exec", "x", None, Some("kr-old:bb")),
            own
        );
        assert_eq!(
            Question::bound_to("s", "skill_exec", "x", None, Some("kr-new:aa")),
            own
        );
        assert_ne!(
            Question::bound_to("s", "skill_exec", "x", None, Some("kr-old:cc")),
            own
        );
        assert_ne!(
            Question::bound_to("s", "skill_exec", "y", None, Some("kr-old:bb")),
            own
        );
        let key = brutor_keyring::SecretKey::from_bytes([7u8; 32]);
        let binding = super::content_binding("kr-a", &key, Some(&serde_json::json!({"a": 1})));
        assert!(binding.starts_with("kr-a:"));
        assert_ne!(
            binding,
            super::content_binding("kr-b", &key, Some(&serde_json::json!({"a": 1})))
        );
    }

    use super::*;
    use axum::http::{HeaderMap, HeaderValue};

    /// A session of the given type for gateway user 7.
    fn session(token_type: &'static str) -> AuthContext {
        AuthContext {
            credential_kind: crate::models::auth::CredentialKind::HumanSession,
            credential_assurance: None,
            credential_ref: None,
            credential_detail: Default::default(),
            identity_verdict: None,
            auth_type: crate::models::auth::AuthType::GatewayJwt,
            tenant_id: "t1".into(),
            gateway_user_id: Some("7".into()),
            gateway_username: None,
            gateway_tenant_id: Some("t1".into()),
            idp_user_id: None,
            idp_username: None,
            idp_email: None,
            api_key_id: None,
            api_key_name: None,
            api_key_scope: None,
            api_key_group_id: None,
            api_key_is_platform: false,
            api_key_user_id: None,
            allowed_skill_ids: None,
            client_ip: None,
            session_key: None,
            session_token_type: Some(token_type),
            resolved_group_id: None,
            actor_agent_id: None,
            agent_impl: crate::services::agent_impl::request_carriers(),
            admission_hold: None,
            fallback_admission: None,
        }
    }

    /// A hold records which id space its requester's user id is in, and an
    /// administrator's session is not the end user with the same id (nor the
    /// other way round): neither redeems nor polls the other's hold.
    #[test]
    fn an_administrator_and_an_end_user_with_one_id_are_two_requesters() {
        let admin = session("admin");
        let person = session("portal");
        let by_admin = Requester::of(&admin);
        assert_eq!(by_admin.session_type.as_deref(), Some("admin"));
        assert!(by_admin.is_administrator());
        assert!(by_admin.is(&admin));
        assert!(!by_admin.is(&person));
        let by_person = Requester::of(&person);
        assert!(!by_person.is_administrator());
        assert!(by_person.is(&person));
        assert!(!by_person.is(&admin));
    }

    fn headers(values: &[&[u8]]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for v in values {
            h.append(
                crate::constants::headers::X_APPROVAL_TOKEN,
                HeaderValue::from_bytes(v).expect("header value"),
            );
        }
        h
    }

    #[test]
    fn every_header_and_every_comma_separated_value_is_a_token() {
        let a = RequestApprovals::from_headers(&headers(&[b"t1, t2", b"t3", b" ", b"t1"]))
            .with(Some("t4,t2"))
            .with(None);
        assert_eq!(a.tokens, ["t1", "t2", "t3", "t4"]);
        assert!(a.unreadable.is_none());
        assert!(!a.is_empty());
        assert!(RequestApprovals::from_headers(&HeaderMap::new()).is_empty());
    }

    #[test]
    fn a_header_that_cannot_be_read_or_too_many_tokens_is_not_an_empty_set() {
        let a = RequestApprovals::from_headers(&headers(&[b"\xff\xfe"]));
        assert!(a.unreadable.is_some());
        assert!(!a.is_empty(), "a gate must refuse, not raise a new hold");

        let many: Vec<String> = (0..=MAX_APPROVAL_TOKENS).map(|i| format!("t{i}")).collect();
        let a = RequestApprovals::none().with(Some(&many.join(",")));
        assert_eq!(a.tokens.len(), MAX_APPROVAL_TOKENS);
        assert!(a.unreadable.is_some());
    }

    #[test]
    fn a_redeemed_token_is_spent_and_its_question_answered() {
        let a = RequestApprovals::none().with(Some("t1,t2"));
        let q = Question::of("crm", "tool", "refund", Some(&json!({"b": 1, "a": 2})));
        assert!(!a.answered(&q));
        a.redeemed("t1", q.clone());
        assert_eq!(a.unspent(), ["t2"]);
        // The same content in another key order is the same question.
        assert!(a.answered(&Question::of(
            "crm",
            "tool",
            "refund",
            Some(&json!({"a": 2, "b": 1}))
        )));
        // Other content is another question.
        for other in [
            Question::of("crm", "tool", "refund", Some(&json!({"a": 3, "b": 1}))),
            Question::of("crm", "tool", "refund", None),
            Question::of("crm", "tool", "pay", Some(&json!({"a": 2, "b": 1}))),
            Question::of("erp", "tool", "refund", Some(&json!({"a": 2, "b": 1}))),
        ] {
            assert!(!a.answered(&other), "{other:?}");
        }
    }

    #[test]
    fn a_mismatch_names_the_first_part_of_the_question_that_differs() {
        let q = Question::of("crm", "tool", "refund", Some(&json!({"a": 1})));
        let m = |other: &Question| q.mismatch(other);
        assert_eq!(
            m(&Question::of(
                "erp",
                "tool",
                "refund",
                Some(&json!({"a": 1}))
            )),
            Mismatch::Scope
        );
        assert_eq!(
            m(&Question::of("crm", "tool", "pay", Some(&json!({"a": 1})))),
            Mismatch::Capability
        );
        assert_eq!(
            m(&Question::of(
                "crm",
                "tool",
                "refund",
                Some(&json!({"a": 2}))
            )),
            Mismatch::Arguments
        );
        assert!(Mismatch::Arguments.closeness() > Mismatch::Capability.closeness());
        assert!(Mismatch::Capability.closeness() > Mismatch::Scope.closeness());
    }

    fn hold(id: &str) -> (StatusCode, Value, i32) {
        (
            StatusCode::ACCEPTED,
            json!({"approval_request_id": id, "message": "one"}),
            300,
        )
    }

    #[test]
    fn one_hold_is_answered_as_it_always_was() {
        let (status, body) = held_answer(vec![hold("a")], 0);
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(body, json!({"approval_request_id": "a", "message": "one"}));
    }

    #[test]
    fn several_holds_or_a_kept_token_are_listed_and_counted() {
        let (_, body) = held_answer(vec![hold("a"), hold("b")], 0);
        assert_eq!(body["approval_request_id"], json!("a"));
        assert_eq!(body["approvals_needed"], json!(2));
        assert_eq!(body["approvals"].as_array().map(Vec::len), Some(2));
        assert!(
            !body["message"]
                .as_str()
                .unwrap_or("")
                .contains("stay valid")
        );

        let (_, body) = held_answer(vec![hold("b")], 1);
        assert_eq!(body["approvals_needed"], json!(2));
        assert_eq!(body["approvals"].as_array().map(Vec::len), Some(1));
        assert!(
            body["message"]
                .as_str()
                .unwrap_or("")
                .contains("stay valid")
        );
    }

    /// Against a real Postgres: what a raised hold stores of the step that
    /// raised it.
    #[cfg(feature = "db-tests")]
    mod stored {
        use super::*;
        use crate::models::auth::{AuthType, make_auth_context};
        use crate::services::run_controls::RunScope;
        use crate::services::run_identity::RunResolution;

        /// A step at `depth` of a fresh run, as a surface hands it over.
        fn step_at(tenant: &str, depth: u32) -> RunScope {
            RunScope {
                depth,
                ..RunResolution::root_for_tests(tenant).run_scope(None)
            }
        }

        async fn raise(pool: &sqlx::PgPool, tenant: &str, step: RunScope) -> ApprovalOutcome {
            let auth = make_auth_context(AuthType::ApiKey, tenant);
            let approvals = RequestApprovals::from_headers(&axum::http::HeaderMap::new());
            let clock = crate::services::cache::usage_state::UsageState::new(None);
            let ctx = ApprovalContext {
                db: pool,
                tenant_id: tenant,
                surface: "mcp",
                scope_ref: "payments",
                capability_type: "tool",
                capability_name: "send_payment",
                auth_ctx: &auth,
                groups: &[],
                // The policy's own window is not what these tests are about.
                policy_window_seconds: None,
                call_arguments: None,
                binding: None,
                run: step,
                extra_metadata: None,
                run_clock: Some(&clock),
                approvals: &approvals,
                downstream: None,
            };
            require_or_enqueue(&ctx).await
        }

        /// The hold stores the effective depth its step acted at, so the
        /// decision row can be placed one below it from the request alone.
        #[sqlx::test(migrations = "tests/migrations")]
        async fn a_hold_stores_the_depth_of_the_step_that_raised_it(pool: sqlx::PgPool) {
            for depth in [0u32, 3, 7] {
                let tenant = format!("t-depth-{depth}");
                let run = step_at(&tenant, depth);
                let step = run.parent_task_id.clone();
                let outcome = raise(&pool, &tenant, run).await;
                assert!(
                    matches!(outcome, ApprovalOutcome::Envelope(..)),
                    "depth {depth}: the hold is raised"
                );
                let (stored, parent): (i32, Option<String>) = sqlx::query_as(
                    "SELECT originating_delegation_depth, originating_parent_task_id \
                     FROM tool_approval_requests WHERE tenant_id = $1",
                )
                .bind(&tenant)
                .fetch_one(&pool)
                .await
                .expect("the hold's row");
                assert_eq!(stored, depth as i32, "the step's own depth is stored");
                assert_eq!(parent, step, "beside the step it belongs to");
            }
        }
    }
}
