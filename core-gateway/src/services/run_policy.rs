// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # Run policies
//!
//! A run policy refuses, holds or warns about a step because of what the
//! gateway saw earlier in the same run: "a credit report only after an
//! identity check of the same applicant in this run". This module is the
//! policy half of the feature:
//!
//! * the grammar and its validation ([`validate_rule`],
//!   [`validate_extractor`]), the same rules the control plane applies at
//!   save;
//! * compilation ([`compile`]) and an AI System's compiled set
//!   ([`CompiledSet`]), cached per system, dropped by the `run_policy`
//!   invalidation and checked against the set's Redis epoch on every use;
//! * the judgement ([`judge_step`]): pure, no clock and no I/O, over the
//!   run's history as the hot copy keeps it (the newest events whole, older
//!   ones as per-clause summaries), with the verdict a judgement over the
//!   whole history gives;
//! * model-emitted tool calls ([`judge_model_calls`]);
//! * the refusal ([`RunPolicyRefusal`]) and the decision records
//!   ([`DecisionRecord`]) the step's row carries and the audit chain seals.
//!
//! Everything fails closed: a rule the gateway cannot read refuses the
//! steps it may apply to, a history it cannot read refuses the steps an
//! enforced rule applies to, and a pending step never satisfies a
//! prerequisite while always counting against a prohibition.

use brutor_time::UtcDateTime;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use serde_json::{Map, Value, json};

pub mod backtest;
pub mod consumes;
mod freshness;
pub mod kinds;
pub mod propose;
pub mod scoped;

pub use freshness::{Deadline, Fresh};

use crate::services::jcs;
use crate::services::run_facts::{
    self, Extractor, ExtractorPhase, FactType, FactsKeys, json_int, parse_ts_ms, pointer_ok,
};
use crate::services::run_history::{
    self, ClauseFp, ClauseRead, Decision, Entry, Limit, NamedPattern, Phase, Provenance, RunEvent,
    RunHistory, SUMMARY_RETAINED, Scalar, SeqTime, State,
};

// ---------------------------------------------------------------------------
// Limits of the grammar (published)
// ---------------------------------------------------------------------------

/// Run policies per AI System.
pub const POLICIES_PER_SYSTEM: usize = 50;
/// Fact extractors per AI System.
pub const EXTRACTORS_PER_SYSTEM: usize = 32;
/// The longest `within`, in seconds.
pub const MAX_WITHIN_SECS: i64 = 86_400;
/// Correlated pairs per rule.
pub const PAIRS_MAX: usize = 3;
/// The seqs a decision names, the highest kept.
pub const RELIED_ON_MAX: usize = 64;
/// A longer correlation reference is kept as its sha256.
pub const CORRELATION_REF_MAX: usize = 512;
/// A policy set is kept this long, unless invalidated or its epoch moves.
pub const SET_CACHE_SECS: u64 = 30;
/// The docs page every refusal links.
pub const DOCS_BASE: &str = "https://docs.brutor.ai/governance/run-policies/";
/// Past a published limit, an applicable policy's verdict is `deny`,
/// whatever its effect: the run cannot be judged any more. This one switch
/// is where that reading lives; `false` would act with the policy's own
/// effect instead.
pub const PAST_LIMIT_DENIES: bool = true;

const ACTION_PREFIXES: [&str; 6] = ["mcp:", "system:", "skill:", "a2a:", "llm:", "model:"];
const FACT_SOURCE_PREFIXES: [&str; 3] = ["mcp:", "skill:", "a2a:"];
/// The action family and fact source of a tool the agent's own host runs
/// and reports (`host:<tool>`). Not a Community action: an extension that
/// receives host reports registers the provenance [`HOST_REPORTED`] (which
/// brings the family to rules, [`RuleCtx::provenances`]) and this source
/// for extractors ([`ExtractorCtx::registered_sources`]). Its events carry
/// `host_reported`, which only a rule that lists it matches.
pub const HOST_FACT_SOURCE: &str = "host:";
/// The provenance of a host's report.
pub const HOST_REPORTED: &str = "host_reported";

/// A host action, `host:<tool>`.
fn host_action_ok(s: &str) -> bool {
    s.strip_prefix(HOST_FACT_SOURCE)
        .is_some_and(|t| !t.is_empty() && s.chars().count() <= 512)
}

/// A canonical action, or a host action where the host family is registered.
fn action_ok_for(s: &str, host: bool) -> bool {
    canonical_action_ok(s) || (host && !has_meta(s) && host_action_ok(s))
}

/// [`glob_action_ok`], or a glob of the host family where it is registered.
fn glob_ok_for(s: &str, host: bool) -> bool {
    glob_action_ok(s)
        || (host
            && s.starts_with(HOST_FACT_SOURCE)
            && s.len() > HOST_FACT_SOURCE.len()
            && s.chars().count() <= 256)
}
const COMMUNITY_PROVENANCES: [&str; 2] = ["gateway_observed", "delegate_reported"];

/// The provenances beyond the Community two that this gateway's
/// composition records, which its rules may therefore name: every policy
/// set is compiled with them, and the stored extractors are read with the
/// fact sources they bring ([`registered_sources`]). Empty in the
/// Community Edition; the extension that receives host reports registers
/// [`HOST_REPORTED`] when it is installed. One list per process, so every
/// reader of the shared set cache compiles alike.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Provenances(Vec<String>);

impl Provenances {
    /// The Community Edition's: none beyond `gateway_observed` and
    /// `delegate_reported`.
    pub fn community() -> Self {
        Self::default()
    }

    /// An installed extension records steps of `provenance`. A Community
    /// provenance is not registered (it always is one), and a provenance
    /// this gateway cannot record is an error: a rule naming it could never
    /// be satisfied.
    pub fn register(&mut self, provenance: &str) -> Result<(), String> {
        if COMMUNITY_PROVENANCES.contains(&provenance) {
            return Err(format!("{provenance} is a Community provenance"));
        }
        if crate::services::run_history::Provenance::parse(provenance).is_none() {
            return Err(format!(
                "{provenance} is not a provenance a run event records"
            ));
        }
        if !self.0.iter().any(|p| p == provenance) {
            self.0.push(provenance.to_owned());
            self.0.sort();
        }
        Ok(())
    }

    pub fn as_slice(&self) -> &[String] {
        &self.0
    }
}

/// The fact sources the registered provenances bring beyond the Community
/// three: `host:` with [`HOST_REPORTED`].
pub fn registered_sources(provenances: &[String]) -> Vec<&'static str> {
    if provenances.iter().any(|p| p == HOST_REPORTED) {
        vec![HOST_FACT_SOURCE]
    } else {
        Vec::new()
    }
}

macro_rules! vocabulary {
    ($(#[$m:meta])* $name:ident { $($variant:ident => $text:literal),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum $name { $($variant),+ }
        impl $name {
            pub const ALL: &'static [$name] = &[$($name::$variant),+];
            pub fn as_str(self) -> &'static str {
                match self { $($name::$variant => $text),+ }
            }
            pub fn parse(s: &str) -> Option<Self> {
                match s { $($text => Some($name::$variant),)+ _ => None }
            }
        }
    };
}

vocabulary!(
    /// The kinds this gateway compiles. Every kind that reads the run's
    /// history has a summary definition (`run_history::Entry`): a kind
    /// without one cannot be added here, except `confines`, which reads no
    /// history (an allow-list judged on the step alone, `scoped`).
    Kind {
        Requires => "requires",
        ForbidsAfter => "forbids_after",
        AtMost => "at_most",
        SumAtMost => "sum_at_most",
        Exclusive => "exclusive",
        OncePer => "once_per",
        Consumes => "consumes",
        Confines => "confines",
    }
);

impl Kind {
    /// The capped kinds (`kinds`): atomic with the step's append.
    pub fn is_capped(self) -> bool {
        matches!(self, Self::SumAtMost | Self::Exclusive | Self::OncePer)
    }

    /// The kinds judged by this module's own matchers (event,
    /// `invalidated_by`, conditions).
    pub fn is_matcher_kind(self) -> bool {
        matches!(self, Self::Requires | Self::ForbidsAfter | Self::AtMost)
    }

    /// Whether the kind reads the run's history (every kind but
    /// `confines`).
    pub fn reads_history(self) -> bool {
        self != Self::Confines
    }
}
vocabulary!(
    /// What an enforced policy does when it is not satisfied.
    Effect { Deny => "deny", ApprovalRequired => "approval_required", Warn => "warn" }
);
vocabulary!(
    /// `audit` records the would-be verdict and never acts.
    Mode { Audit => "audit", Enforce => "enforce" }
);
vocabulary!(
    /// One policy's recorded verdict on a step.
    Verdict { Pass => "pass", Deny => "deny", ApprovalRequired => "approval_required", Warn => "warn" }
);
vocabulary!(
    /// Why a policy was not satisfied, or why it could not be decided.
    Reason {
        NoEvent => "no_event",
        OutsideWindow => "outside_window",
        Invalidated => "invalidated",
        ConditionFailed => "condition_failed",
        ForbiddenEvent => "forbidden_event",
        LimitReached => "limit_reached",
        CorrelationMissing => "correlation_missing",
        HistoryLimitReached => "history_limit_reached",
        HistoryIncomplete => "history_incomplete",
        Unavailable => "unavailable",
        Rebuilding => "rebuilding",
        Contended => "contended",
        Compacting => "compacting",
        DurableAppendFailed => "durable_append_failed",
        PolicyUnreadable => "policy_unreadable",
        HistoryUnavailable => "history_unavailable",
        ConditionError => "condition_error",
        ConditionBudget => "condition_budget",
        ArgumentMissing => "argument_missing",
        ArgumentUnreadable => "argument_unreadable",
        ArgumentNegative => "argument_negative",
        OtherSideTaken => "other_side_taken",
        NoEnablingEvent => "no_enabling_event",
        AlreadyUsed => "already_used",
        NoOutcome => "no_outcome",
        RecordMismatch => "record_mismatch",
        BasisNonconforming => "basis_nonconforming",
        VersionMismatch => "version_mismatch",
        RulesetNotAccepted => "ruleset_not_accepted",
        Expired => "expired",
        OutsideConfines => "outside_confines",
    }
);

impl Effect {
    fn verdict(self) -> Verdict {
        match self {
            Self::Deny => Verdict::Deny,
            Self::ApprovalRequired => Verdict::ApprovalRequired,
            Self::Warn => Verdict::Warn,
        }
    }
}

impl Verdict {
    fn rank(self) -> u8 {
        match self {
            Self::Pass => 0,
            Self::Warn => 1,
            Self::ApprovalRequired => 2,
            Self::Deny => 3,
        }
    }
}

impl Reason {
    /// A 503 reason: the step may be retried.
    pub fn is_unavailable(self) -> bool {
        matches!(
            self,
            Self::Unavailable
                | Self::Rebuilding
                | Self::Contended
                | Self::Compacting
                | Self::DurableAppendFailed
                | Self::PolicyUnreadable
        )
    }
}

// ---------------------------------------------------------------------------
// Actions and globs
// ---------------------------------------------------------------------------

/// The gateway's one glob (`agent_authz::glob_match`): `*` any run of
/// characters, `?` exactly one character that is not `/`.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    crate::services::agent_authz::glob_match(pattern, text)
}

fn has_meta(s: &str) -> bool {
    s.contains('*') || s.contains('?')
}

fn action_prefix(s: &str) -> Option<&'static str> {
    ACTION_PREFIXES.into_iter().find(|p| s.starts_with(p))
}

/// A canonical action: `mcp:<server>/<tool>`, `system:<tool>`,
/// `skill:<name>`, `a2a:<card>`, `llm:<model>` or `model:<function>`. (A
/// host's `host:<tool>` is one only where an extension registers it.)
pub fn canonical_action_ok(s: &str) -> bool {
    if s.is_empty() || s.chars().count() > 512 {
        return false;
    }
    let Some(p) = action_prefix(s) else {
        return false;
    };
    let rest = &s[p.len()..];
    if p == "mcp:" {
        let (server, tool) = rest.split_once('/').unwrap_or((rest, ""));
        return !server.is_empty() && !tool.is_empty();
    }
    !rest.is_empty()
}

/// An action or a glob of one whose prefix is written out, so a glob is of
/// one action family.
pub fn glob_action_ok(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    if !has_meta(s) {
        return canonical_action_ok(s);
    }
    if s.chars().count() > 256 {
        return false;
    }
    action_prefix(s).is_some_and(|p| s.len() > p.len())
}

/// A model-emitted tool call's action.
pub fn is_model_action(s: &str) -> bool {
    s.starts_with("model:")
}

fn control_chars(s: &str) -> bool {
    s.chars()
        .any(|c| (c as u32) < 0x20 || (0x7F..=0x9F).contains(&(c as u32)))
}

fn fact_name_ok(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && b[0].is_ascii_lowercase()
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

/// An operator-chosen policy id: 3–64 lower-case letters, digits and `-`,
/// starting and ending with a letter or digit.
pub fn policy_id_ok(s: &str) -> bool {
    let b = s.as_bytes();
    let edge = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    (3..=64).contains(&b.len())
        && edge(&b[0])
        && edge(&b[b.len() - 1])
        && b.iter().all(|c| edge(c) || *c == b'-')
}

/// `within`: an ISO 8601 duration in hours, minutes and seconds, from one
/// second to 24 hours.
pub fn within_secs(s: &str) -> Option<i64> {
    let rest = s.strip_prefix("PT")?;
    if rest.is_empty() {
        return None;
    }
    let mut total: i64 = 0;
    let mut order = 0u8;
    let mut num = String::new();
    for c in rest.chars() {
        if c.is_ascii_digit() {
            num.push(c);
            continue;
        }
        let (rank, mult) = match c {
            'H' => (1u8, 3600i64),
            'M' => (2, 60),
            'S' => (3, 1),
            _ => return None,
        };
        if num.is_empty() || rank <= order {
            return None;
        }
        order = rank;
        let n: i64 = num.parse().ok()?;
        total = total.checked_add(n.checked_mul(mult)?)?;
        num.clear();
    }
    if !num.is_empty() {
        return None;
    }
    (1..=MAX_WITHIN_SECS).contains(&total).then_some(total)
}

fn is_plain_scalar(v: &Value) -> bool {
    matches!(v, Value::String(_) | Value::Bool(_) | Value::Number(_))
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

/// One problem of a refused rule or extractor.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Problem {
    pub path: String,
    pub problem: &'static str,
}

/// A refused rule or extractor: the status and code the control plane
/// answers, and every problem, sorted by path then problem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationRefusal {
    pub status: u16,
    pub code: &'static str,
    pub problems: Vec<Problem>,
}

fn refusal(status: u16, code: &'static str, probs: Vec<Problem>) -> ValidationRefusal {
    let set: BTreeSet<Problem> = probs.into_iter().collect();
    ValidationRefusal {
        status,
        code,
        problems: set.into_iter().collect(),
    }
}

mod problems {
    pub const UNKNOWN_MEMBER: &str = "unknown member";
    pub const REQUIRED: &str = "required";
    pub const OBJECT: &str = "must be an object";
    pub const STRING: &str = "must be a string";
    pub const CONDITION: &str = "must be a condition of 1 to 4096 bytes";
    pub const BOOLEAN: &str = "must be a boolean";
    pub const ID: &str = "must be 3 to 64 lower-case letters, digits and '-', starting and ending with a letter or digit";
    pub const ID_PATH: &str = "must equal the policy id in the path";
    pub const KIND: &str = super::kinds::problems::KIND;
    pub const EFFECT: &str = "must be deny, approval_required or warn";
    pub const MODE: &str = "must be audit or enforce";
    pub const MESSAGE: &str = "must be 1 to 500 characters with no control characters";
    pub const ACTION: &str = "must be a canonical action: mcp:<server>/<tool>, system:<tool>, skill:<name>, a2a:<card>, llm:<model> or model:<function>";
    pub const ACTION_GLOB: &str = "must be a canonical action or a glob of one: the prefix written out, then * and ? as wildcards, at most 256 characters";
    pub const ACTION_EXACT: &str = "must be an exact action (no * or ?)";
    pub const MODEL_EFFECT: &str = "a model-emitted tool call can only be refused or warned at the inference surface; place the hold where the tool runs";
    pub const PHASE: &str = "must be request, response or error";
    pub const MODEL_PHASE: &str = "a model-emitted tool call is final when the model emits it; only phase request can match it";
    pub const PROVENANCE_LIST: &str = "must list 1 or more distinct provenances";
    pub const PROVENANCE: &str = "unknown provenance";
    pub const WHERE_COUNT: &str = "must hold 1 to 8 conditions";
    pub const COND_OPERATOR: &str = "must name exactly one of eq, ne, in, glob";
    pub const FACT_UNDECLARED: &str =
        "no fact extractor of this AI System declares this fact for this action and phase";
    pub const OPERAND_TYPE: &str = "must have the declared type of the fact";
    pub const SCALAR: &str = "must be a string, number or boolean";
    pub const IN_COUNT: &str = "must hold 1 to 32 values";
    pub const GLOB_TYPE: &str = "glob applies only to string facts";
    pub const GLOB_SENSITIVE: &str = "glob cannot be used on a sensitive fact";
    pub const GLOB_LENGTH: &str = "must be at most 256 characters";
    pub const CORRELATE_COUNT: &str = "must hold 1 to 3 pairs";
    pub const PAIR_SIDE: &str = "must name exactly one of event_fact, event_input";
    pub const POINTER: &str =
        "must be a JSON Pointer: starting with /, at most 256 characters and 16 tokens, no - token";
    pub const TIMESTAMP_CORRELATE: &str = "a timestamp fact cannot be correlated";
    pub const INVALIDATED_CORRELATE: &str = "must correlate on the same action arguments, in the same order and with the same sensitivity, as the rule's correlate";
    pub const WITHIN: &str =
        "must be an ISO 8601 duration from PT1S to PT24H in hours, minutes and seconds";
    pub const N: &str = "must be an integer from 1 to 10000";
    pub const POLICY_LIMIT: &str = "an AI System has at most 50 run policies";
    pub const FACT_NAME: &str = "must match ^[a-z][a-z0-9_]{0,63}$";
    pub const FACT_NAME_DUP: &str = "duplicate fact name";
    pub const FACT_TYPE: &str = "must be string, integer, number, boolean or timestamp";
    pub const FACTS_COUNT: &str = "must hold 1 to 16 facts";
    pub const EXTRACTOR_PHASE: &str = "must be response or error";
    pub const EXTRACTOR_LIMIT: &str = "an AI System has at most 32 fact extractors";
    pub const FACT_SOURCE: &str = "facts come only from mcp:, skill: and a2a: actions";
    /// A member only the gateway's own compilation writes.
    pub const OPERATOR_INVALID: &str = "operator_invalid";
}
use problems as pm;

/// What a rule is validated against: the system's extractors, the
/// registered provenances beyond the Community two, the id in the path of
/// an update, and how many other policies the system has.
#[derive(Debug, Clone, Default)]
pub struct RuleCtx<'a> {
    pub extractors: &'a [Extractor],
    pub provenances: &'a [String],
    pub path_id: Option<&'a str>,
    pub policy_count: usize,
}

impl RuleCtx<'_> {
    /// Whether the host family is registered: an extension that receives
    /// host reports registers their provenance.
    fn host(&self) -> bool {
        self.provenances.iter().any(|p| p == HOST_REPORTED)
    }
}

/// What an extractor is validated against: the system's other extractors,
/// and the fact sources an extension registers beyond the Community three
/// (`mcp:`, `skill:`, `a2a:`), such as [`HOST_FACT_SOURCE`].
#[derive(Debug, Clone, Default)]
pub struct ExtractorCtx<'a> {
    pub extractors: &'a [Extractor],
    pub registered_sources: &'a [&'a str],
}

struct Probs(Vec<Problem>);

impl Probs {
    fn add(&mut self, path: impl Into<String>, problem: &'static str) {
        self.0.push(Problem {
            path: path.into(),
            problem,
        });
    }
}

fn declared_fact<'a>(
    exs: &'a [Extractor],
    action: Option<&str>,
    phase: Option<&str>,
    name: &str,
) -> Option<&'a run_facts::FactDecl> {
    let (action, phase) = (action?, phase?);
    exs.iter()
        .filter(|e| e.action == action && e.phase.as_str() == phase)
        .find_map(|e| e.fact(name))
}

const COMMON_MEMBERS: [&str; 8] = [
    "id",
    "kind",
    "applies_to",
    "effect",
    "mode",
    "message",
    "condition",
    scoped::DURING,
];

fn kind_members(kind: Kind) -> &'static [&'static str] {
    match kind {
        Kind::Requires => &["event", "correlate", "within", "invalidated_by"],
        Kind::ForbidsAfter => &["event", "correlate", "within"],
        Kind::AtMost => &["event", "n", "correlate", "within"],
        Kind::Confines => &["allow"],
        k => kinds::kind_members(k.as_str()),
    }
}

/// A condition as written: a string of 1 to 4096 bytes. What it says is
/// checked by the condition compile; one that no longer compiles is kept,
/// and always resolves to the stricter value.
fn condition_text_ok(c: &Value) -> bool {
    c.as_str().is_some_and(|s| {
        !s.trim().is_empty() && s.len() <= crate::services::cel_profile::MAX_EXPRESSION_BYTES
    })
}

fn matcher_valid(m: Option<&Value>, host: bool) -> bool {
    let Some(Value::Object(m)) = m else {
        return false;
    };
    let action_ok = m
        .get("action")
        .and_then(Value::as_str)
        .is_some_and(|a| !has_meta(a) && action_ok_for(a, host));
    let phase_ok = m
        .get("phase")
        .and_then(Value::as_str)
        .is_some_and(|p| Phase::parse(p).is_some());
    action_ok && phase_ok
}

/// Validate a rule as it is written and sent: every member,
/// type, bound and unknown member, the system's extractors for the facts it
/// names. `Ok` carries the mode (`audit` when omitted).
pub fn validate_rule(rule: &Value, ctx: &RuleCtx<'_>) -> Result<Mode, ValidationRefusal> {
    let Value::Object(r) = rule else {
        return Err(refusal(
            422,
            "run_policy_invalid",
            vec![Problem {
                path: String::new(),
                problem: pm::OBJECT,
            }],
        ));
    };
    let kind_v = r.get("kind");
    let kind = kind_v.and_then(Value::as_str).and_then(Kind::parse);
    // `confines` is validated by the scoped module, the capped kinds and
    // `consumes` by their own.
    if kind == Some(Kind::Confines) {
        return scoped::validate_confines(r, ctx);
    }
    if kind.is_some_and(|k| !k.is_matcher_kind()) {
        return kinds::validate(r, ctx);
    }
    let mut p = Probs(Vec::new());
    let allowed: BTreeSet<&str> = match kind {
        Some(k) => COMMON_MEMBERS
            .iter()
            .chain(kind_members(k))
            .copied()
            .collect(),
        None => COMMON_MEMBERS
            .iter()
            .copied()
            .chain(
                Kind::ALL
                    .iter()
                    .flat_map(|k| kind_members(*k).iter().copied()),
            )
            .collect(),
    };
    for k in r.keys() {
        if !allowed.contains(k.as_str()) {
            p.add(format!("/{k}"), pm::UNKNOWN_MEMBER);
        }
    }
    if let Some(c) = r.get("condition")
        && !condition_text_ok(c)
    {
        p.add("/condition", pm::CONDITION);
    }
    scoped::validate_during(r.get(scoped::DURING), &mut p);
    let mut required = vec!["id", "kind", "applies_to", "effect"];
    if kind.is_some() {
        required.push("event");
    }
    if kind == Some(Kind::AtMost) {
        required.push("n");
    }
    for k in required {
        if !r.contains_key(k) {
            p.add(format!("/{k}"), pm::REQUIRED);
        }
    }
    if let Some(id) = r.get("id") {
        match id.as_str() {
            Some(s) if policy_id_ok(s) => {
                if ctx.path_id.is_some_and(|pid| pid != s) {
                    p.add("/id", pm::ID_PATH);
                }
            }
            _ => p.add("/id", pm::ID),
        }
    }
    if kind_v.is_some() && kind.is_none() {
        p.add("/kind", pm::KIND);
    }
    let effect = r.get("effect");
    if effect.is_some_and(|e| e.as_str().and_then(Effect::parse).is_none()) {
        p.add("/effect", pm::EFFECT);
    }
    if r.get("mode")
        .is_some_and(|m| m.as_str().and_then(Mode::parse).is_none())
    {
        p.add("/mode", pm::MODE);
    }
    if let Some(m) = r.get("message") {
        let ok = m.as_str().is_some_and(|s| {
            let n = s.chars().count();
            (1..=500).contains(&n) && !control_chars(s)
        });
        if !ok {
            p.add("/message", pm::MESSAGE);
        }
    }
    if let Some(at) = r.get("applies_to") {
        match at {
            Value::Object(at) => {
                for k in at.keys() {
                    if k != "action" {
                        p.add(format!("/applies_to/{k}"), pm::UNKNOWN_MEMBER);
                    }
                }
                match at.get("action") {
                    None => p.add("/applies_to/action", pm::REQUIRED),
                    Some(Value::String(a)) => {
                        if !glob_ok_for(a, ctx.host()) {
                            p.add("/applies_to/action", pm::ACTION_GLOB);
                        } else if is_model_action(a)
                            && effect.and_then(Value::as_str) == Some("approval_required")
                        {
                            p.add("/effect", pm::MODEL_EFFECT);
                        }
                    }
                    Some(_) => p.add("/applies_to/action", pm::STRING),
                }
            }
            _ => p.add("/applies_to", pm::OBJECT),
        }
    }
    let mut provs: BTreeSet<&str> = COMMUNITY_PROVENANCES.into_iter().collect();
    provs.extend(ctx.provenances.iter().map(String::as_str));
    let mut rule_pairs = None;
    if kind.is_some()
        && let Some(cor) = r.get("correlate")
    {
        rule_pairs = validate_correlate(cor, "/correlate", r.get("event"), ctx, &mut p);
    }
    if kind.is_some()
        && let Some(ev) = r.get("event")
    {
        validate_matcher(ev, "/event", ctx, &provs, &mut p, false);
    }
    if kind == Some(Kind::Requires)
        && let Some(ib) = r.get("invalidated_by")
    {
        validate_matcher(ib, "/invalidated_by", ctx, &provs, &mut p, true);
        if let Some(cor) = ib.as_object().and_then(|o| o.get("correlate")) {
            let ib_pairs =
                validate_correlate(cor, "/invalidated_by/correlate", Some(ib), ctx, &mut p);
            if let Some(ibp) = ib_pairs
                && (!r.contains_key("correlate")
                    || rule_pairs.as_ref().is_some_and(|rp| *rp != ibp))
            {
                p.add("/invalidated_by/correlate", pm::INVALIDATED_CORRELATE);
            }
        }
    }
    if kind.is_some()
        && let Some(w) = r.get("within")
        && w.as_str().and_then(within_secs).is_none()
    {
        p.add("/within", pm::WITHIN);
    }
    if kind == Some(Kind::AtMost)
        && let Some(n) = r.get("n")
        && !json_int(n).is_some_and(|n| (1..=10_000).contains(&n))
    {
        p.add("/n", pm::N);
    }
    if ctx.policy_count + 1 > POLICIES_PER_SYSTEM {
        p.add("", pm::POLICY_LIMIT);
    }
    if !p.0.is_empty() {
        return Err(refusal(422, "run_policy_invalid", p.0));
    }
    Ok(r.get("mode")
        .and_then(Value::as_str)
        .and_then(Mode::parse)
        .unwrap_or(Mode::Audit))
}

fn validate_matcher(
    m: &Value,
    base: &str,
    ctx: &RuleCtx<'_>,
    provs: &BTreeSet<&str>,
    p: &mut Probs,
    allow_correlate: bool,
) {
    let Value::Object(o) = m else {
        p.add(base, pm::OBJECT);
        return;
    };
    for k in o.keys() {
        let ok = matches!(
            k.as_str(),
            "action" | "phase" | "provenance" | "where" | "condition" | "fresh_until" | "max_age"
        ) || (allow_correlate && k == "correlate");
        if matches!(k.as_str(), "correlate_record" | "pending_any") {
            // The gateway writes these when it compiles a `consumes`.
            p.add(format!("{base}/{k}"), pm::OPERATOR_INVALID);
        } else if !ok {
            p.add(format!("{base}/{k}"), pm::UNKNOWN_MEMBER);
        }
    }
    if let Some(c) = o.get("condition")
        && !condition_text_ok(c)
    {
        p.add(format!("{base}/condition"), pm::CONDITION);
    }
    for k in ["action", "phase"] {
        if !o.contains_key(k) {
            p.add(format!("{base}/{k}"), pm::REQUIRED);
        }
    }
    let action = o.get("action").and_then(Value::as_str);
    let mut action_valid = false;
    if let Some(a) = o.get("action") {
        match a.as_str() {
            None => p.add(format!("{base}/action"), pm::STRING),
            Some(a) if has_meta(a) => p.add(format!("{base}/action"), pm::ACTION_EXACT),
            Some(a) if !action_ok_for(a, ctx.host()) => p.add(format!("{base}/action"), pm::ACTION),
            Some(_) => action_valid = true,
        }
    }
    let phase = o.get("phase").and_then(Value::as_str);
    if o.contains_key("phase") {
        match phase.and_then(Phase::parse) {
            None => p.add(format!("{base}/phase"), pm::PHASE),
            Some(ph) => {
                if action_valid && action.is_some_and(is_model_action) && ph != Phase::Request {
                    p.add(format!("{base}/phase"), pm::MODEL_PHASE);
                }
            }
        }
    }
    if let Some(pv) = o.get("provenance") {
        let list = pv.as_array().filter(|l| {
            !l.is_empty()
                && l.iter().all(Value::is_string)
                && l.iter()
                    .filter_map(Value::as_str)
                    .collect::<BTreeSet<_>>()
                    .len()
                    == l.len()
        });
        match list {
            None => p.add(format!("{base}/provenance"), pm::PROVENANCE_LIST),
            Some(l) => {
                for (i, x) in l.iter().enumerate() {
                    if !x.as_str().is_some_and(|s| provs.contains(s)) {
                        p.add(format!("{base}/provenance/{i}"), pm::PROVENANCE);
                    }
                }
            }
        }
    }
    if let (Some(a), Some(ph)) = (action, phase)
        && matcher_valid(Some(m), ctx.host())
    {
        freshness::validate(o, base, ctx.extractors, a, ph, p);
    }
    // `glob_any` is written by the gateway only: refused, and the rest of
    // the conditions are validated without it.
    let stripped: Option<Value> = o.get("where").and_then(|w| match w {
        Value::Array(list) => {
            let keep: Vec<Value> = list
                .iter()
                .enumerate()
                .filter(|(i, c)| {
                    let compile_only = c.get("glob_any").is_some();
                    if compile_only {
                        p.add(format!("{base}/where/{i}"), pm::OPERATOR_INVALID);
                    }
                    !compile_only
                })
                .map(|(_, c)| c.clone())
                .collect();
            (!keep.is_empty() || list.is_empty()).then_some(Value::Array(keep))
        }
        single if single.get("glob_any").is_some() => {
            p.add(format!("{base}/where"), pm::OPERATOR_INVALID);
            None
        }
        single => Some(single.clone()),
    });
    if let Some(w) = stripped.as_ref() {
        let known = matcher_valid(Some(m), ctx.host());
        match w {
            Value::Array(list) if !(1..=8).contains(&list.len()) => {
                p.add(format!("{base}/where"), pm::WHERE_COUNT);
            }
            Value::Array(list) => {
                for (i, c) in list.iter().enumerate() {
                    validate_cond(
                        c,
                        &format!("{base}/where/{i}"),
                        ctx,
                        action,
                        phase,
                        p,
                        known,
                    );
                }
            }
            single => validate_cond(
                single,
                &format!("{base}/where"),
                ctx,
                action,
                phase,
                p,
                known,
            ),
        }
    }
}

fn validate_cond(
    c: &Value,
    cp: &str,
    ctx: &RuleCtx<'_>,
    action: Option<&str>,
    phase: Option<&str>,
    p: &mut Probs,
    known: bool,
) {
    let Value::Object(o) = c else {
        p.add(cp, pm::OBJECT);
        return;
    };
    let ops: Vec<&str> = ["eq", "ne", "in", "glob"]
        .into_iter()
        .filter(|k| o.contains_key(*k))
        .collect();
    for k in o.keys() {
        if !matches!(k.as_str(), "fact" | "eq" | "ne" | "in" | "glob") {
            p.add(format!("{cp}/{k}"), pm::UNKNOWN_MEMBER);
        }
    }
    if !o.contains_key("fact") {
        p.add(format!("{cp}/fact"), pm::REQUIRED);
    }
    if ops.len() != 1 {
        p.add(cp, pm::COND_OPERATOR);
        return;
    }
    let op = ops[0];
    let f = o
        .get("fact")
        .and_then(Value::as_str)
        .and_then(|name| declared_fact(ctx.extractors, action, phase, name));
    if o.contains_key("fact") && f.is_none() && known {
        p.add(format!("{cp}/fact"), pm::FACT_UNDECLARED);
    }
    let v = &o[op];
    match op {
        "eq" | "ne" => {
            if !is_plain_scalar(v) {
                p.add(format!("{cp}/{op}"), pm::SCALAR);
            } else if f.is_some_and(|f| !f.ty.operand_ok(v)) {
                p.add(format!("{cp}/{op}"), pm::OPERAND_TYPE);
            }
        }
        "in" => match v.as_array().filter(|l| (1..=32).contains(&l.len())) {
            None => p.add(format!("{cp}/in"), pm::IN_COUNT),
            Some(l) => {
                for (j, x) in l.iter().enumerate() {
                    if !is_plain_scalar(x) {
                        p.add(format!("{cp}/in/{j}"), pm::SCALAR);
                    } else if f.is_some_and(|f| !f.ty.operand_ok(x)) {
                        p.add(format!("{cp}/in/{j}"), pm::OPERAND_TYPE);
                    }
                }
            }
        },
        _ => {
            match v.as_str() {
                None => p.add(format!("{cp}/glob"), pm::STRING),
                Some(g) if g.chars().count() > 256 => p.add(format!("{cp}/glob"), pm::GLOB_LENGTH),
                Some(_) => {}
            }
            if let Some(f) = f {
                if f.sensitive {
                    p.add(format!("{cp}/glob"), pm::GLOB_SENSITIVE);
                } else if f.ty != FactType::String {
                    p.add(format!("{cp}/glob"), pm::GLOB_TYPE);
                }
            }
        }
    }
}

/// The action sides `[(pointer, sensitive)]` when every pair is valid.
fn validate_correlate(
    cor: &Value,
    base: &str,
    matcher: Option<&Value>,
    ctx: &RuleCtx<'_>,
    p: &mut Probs,
) -> Option<Vec<(String, bool)>> {
    let (pairs, listed): (Vec<&Value>, bool) = match cor {
        Value::Array(l) => (l.iter().collect(), true),
        single => (vec![single], false),
    };
    if listed && !(1..=PAIRS_MAX).contains(&pairs.len()) {
        p.add(base, pm::CORRELATE_COUNT);
        return None;
    }
    let action = matcher
        .and_then(|m| m.get("action"))
        .and_then(Value::as_str);
    let phase = matcher.and_then(|m| m.get("phase")).and_then(Value::as_str);
    let mut out = Vec::new();
    let mut ok = true;
    for (i, pair) in pairs.iter().enumerate() {
        let pp = if listed {
            format!("{base}/{i}")
        } else {
            base.to_owned()
        };
        let Value::Object(o) = pair else {
            p.add(pp, pm::OBJECT);
            ok = false;
            continue;
        };
        for k in o.keys() {
            if !matches!(
                k.as_str(),
                "event_fact" | "event_input" | "action_arg" | "sensitive"
            ) {
                p.add(format!("{pp}/{k}"), pm::UNKNOWN_MEMBER);
                ok = false;
            }
        }
        let sides: Vec<&str> = ["event_fact", "event_input"]
            .into_iter()
            .filter(|k| o.contains_key(*k))
            .collect();
        if sides.len() != 1 {
            p.add(pp, pm::PAIR_SIDE);
            ok = false;
            continue;
        }
        match o.get("action_arg") {
            None => {
                p.add(format!("{pp}/action_arg"), pm::REQUIRED);
                ok = false;
            }
            Some(a) if !a.as_str().is_some_and(pointer_ok) => {
                p.add(format!("{pp}/action_arg"), pm::POINTER);
                ok = false;
            }
            Some(_) => {}
        }
        if o.get("sensitive").is_some_and(|s| !s.is_boolean()) {
            p.add(format!("{pp}/sensitive"), pm::BOOLEAN);
            ok = false;
        }
        let mut sens = o.get("sensitive").and_then(Value::as_bool).unwrap_or(false);
        if sides[0] == "event_fact" {
            if !matcher_valid(matcher, ctx.host()) {
                ok = false;
            } else {
                let f = o["event_fact"]
                    .as_str()
                    .and_then(|n| declared_fact(ctx.extractors, action, phase, n));
                match f {
                    None => {
                        p.add(format!("{pp}/event_fact"), pm::FACT_UNDECLARED);
                        ok = false;
                    }
                    Some(f) if f.ty == FactType::Timestamp => {
                        p.add(format!("{pp}/event_fact"), pm::TIMESTAMP_CORRELATE);
                        ok = false;
                    }
                    Some(f) => sens = sens || f.sensitive,
                }
            }
        } else if !o["event_input"].as_str().is_some_and(pointer_ok) {
            p.add(format!("{pp}/event_input"), pm::POINTER);
            ok = false;
        }
        if ok && let Some(a) = o.get("action_arg").and_then(Value::as_str) {
            out.push((a.to_owned(), sens));
        }
    }
    ok.then_some(out)
}

/// Validate a fact-extractor declaration.
pub fn validate_extractor(ex: &Value, ctx: &ExtractorCtx<'_>) -> Result<(), ValidationRefusal> {
    let Value::Object(o) = ex else {
        return Err(refusal(
            422,
            "fact_extractor_invalid",
            vec![Problem {
                path: String::new(),
                problem: pm::OBJECT,
            }],
        ));
    };
    let mut p = Probs(Vec::new());
    for k in o.keys() {
        if !matches!(k.as_str(), "action" | "phase" | "facts") {
            p.add(format!("/{k}"), pm::UNKNOWN_MEMBER);
        }
    }
    let action = o.get("action");
    match action {
        None => p.add("/action", pm::REQUIRED),
        Some(Value::String(a)) => {
            if has_meta(a) {
                p.add("/action", pm::ACTION_EXACT);
            } else if !action_ok_for(a, ctx.registered_sources.contains(&HOST_FACT_SOURCE)) {
                p.add("/action", pm::ACTION);
            } else if !FACT_SOURCE_PREFIXES
                .iter()
                .chain(ctx.registered_sources)
                .any(|pre| a.starts_with(pre))
            {
                return Err(refusal(
                    422,
                    "fact_source_unsupported",
                    vec![Problem {
                        path: "/action".into(),
                        problem: pm::FACT_SOURCE,
                    }],
                ));
            }
        }
        Some(_) => p.add("/action", pm::STRING),
    }
    let phase = o.get("phase");
    match phase {
        None => p.add("/phase", pm::REQUIRED),
        Some(ph) if ph.as_str().and_then(ExtractorPhase::parse).is_none() => {
            p.add("/phase", pm::EXTRACTOR_PHASE);
        }
        Some(_) => {}
    }
    match o.get("facts") {
        None => p.add("/facts", pm::REQUIRED),
        Some(Value::Array(facts)) if (1..=16).contains(&facts.len()) => {
            let mut seen = BTreeSet::new();
            for (i, f) in facts.iter().enumerate() {
                let base = format!("/facts/{i}");
                let Value::Object(f) = f else {
                    p.add(base, pm::OBJECT);
                    continue;
                };
                for k in f.keys() {
                    if !matches!(k.as_str(), "name" | "path" | "type" | "sensitive") {
                        p.add(format!("{base}/{k}"), pm::UNKNOWN_MEMBER);
                    }
                }
                for k in ["name", "path", "type"] {
                    if !f.contains_key(k) {
                        p.add(format!("{base}/{k}"), pm::REQUIRED);
                    }
                }
                if let Some(n) = f.get("name") {
                    match n.as_str() {
                        Some(n) if fact_name_ok(n) => {
                            if !seen.insert(n.to_owned()) {
                                p.add(format!("{base}/name"), pm::FACT_NAME_DUP);
                            }
                        }
                        _ => p.add(format!("{base}/name"), pm::FACT_NAME),
                    }
                }
                if f.get("path")
                    .is_some_and(|x| !x.as_str().is_some_and(pointer_ok))
                {
                    p.add(format!("{base}/path"), pm::POINTER);
                }
                if f.get("type")
                    .is_some_and(|t| t.as_str().and_then(FactType::parse).is_none())
                {
                    p.add(format!("{base}/type"), pm::FACT_TYPE);
                }
                if f.get("sensitive").is_some_and(|s| !s.is_boolean()) {
                    p.add(format!("{base}/sensitive"), pm::BOOLEAN);
                }
            }
        }
        Some(_) => p.add("/facts", pm::FACTS_COUNT),
    }
    if p.0.is_empty() {
        let a = action.and_then(Value::as_str);
        let ph = phase.and_then(Value::as_str);
        if ctx
            .extractors
            .iter()
            .any(|e| Some(e.action.as_str()) == a && Some(e.phase.as_str()) == ph)
        {
            return Err(refusal(409, "fact_extractor_exists", Vec::new()));
        }
        if ctx.extractors.len() + 1 > EXTRACTORS_PER_SYSTEM {
            p.add("", pm::EXTRACTOR_LIMIT);
        }
    }
    if !p.0.is_empty() {
        return Err(refusal(422, "fact_extractor_invalid", p.0));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Compiled policies
// ---------------------------------------------------------------------------

/// The event side of a correlated pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Side {
    Fact(String),
    Input(String),
}

/// One correlated pair: an event side equal to the current step's argument
/// at `arg`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pair {
    pub side: Side,
    pub arg: String,
    /// Compared as HMACs (the pair says so, or its fact is sensitive).
    pub sensitive: bool,
}

impl Pair {
    /// The event's value of this pair's event side.
    pub fn event_side<'a>(&self, e: &'a RunEvent) -> Option<&'a Scalar> {
        match &self.side {
            Side::Fact(n) => e.facts.get(n),
            Side::Input(p) => e.inputs.get(p),
        }
    }
}

/// A `where` condition with its operands prepared for comparison: typed
/// (a timestamp operand as its ms), and HMAC'd under every fact key when
/// the fact is sensitive.
#[derive(Debug, Clone, PartialEq)]
pub struct PreparedCond {
    pub fact: String,
    pub op: &'static str,
    /// The operand as written (the clause fingerprint is taken over it).
    pub operand: Value,
    values: Vec<Scalar>,
}

impl PreparedCond {
    /// Whether the condition holds for `facts`. A condition on an absent
    /// fact is false, `ne` included.
    pub fn holds(&self, facts: &BTreeMap<String, Scalar>) -> bool {
        let Some(v) = facts.get(&self.fact) else {
            return false;
        };
        let any = || self.values.iter().any(|o| v.eq_typed(o));
        match self.op {
            "eq" | "in" => any(),
            "ne" => !any(),
            _ => match (v, self.operand.as_str()) {
                (Scalar::Str(s), Some(g)) => glob_match(g, s),
                _ => false,
            },
        }
    }
}

/// An event matcher (`event`, `invalidated_by`).
#[derive(Debug, Clone, PartialEq)]
pub struct Matcher {
    pub action: String,
    pub phase: Phase,
    /// Sorted.
    pub provenance: Vec<String>,
    pub where_: Vec<PreparedCond>,
    pub pairs: Vec<Pair>,
    /// The matcher's event condition.
    pub condition: Option<Condition>,
    /// `fresh_until`, `max_age`.
    pub fresh: Fresh,
}

/// A compiled condition, or one stored that no longer compiles (it always
/// errors, so it always resolves to the stricter value).
#[derive(Debug, Clone)]
pub enum Condition {
    Compiled(Arc<crate::services::cel_profile::Compiled>),
    Broken { source_sha256: String },
}

impl Condition {
    pub fn source_sha256(&self) -> &str {
        match self {
            Self::Compiled(c) => &c.source_sha256,
            Self::Broken { source_sha256 } => source_sha256,
        }
    }

    fn compiled(&self) -> Option<&crate::services::cel_profile::Compiled> {
        match self {
            Self::Compiled(c) => Some(c),
            Self::Broken { .. } => None,
        }
    }

    fn compile(
        profile: &'static crate::services::cel_profile::Profile,
        source: &str,
        matcher: Option<crate::services::cel_profile::Matcher>,
        facts: Option<&[crate::services::cel_profile::FactDecl]>,
        policy_id: &str,
    ) -> Self {
        let input = crate::services::cel_profile::CompileInput {
            matcher,
            facts,
            sensitive_args: &[],
        };
        match crate::services::cel_profile::compile_with(profile, source, &input) {
            Ok(c) => Self::Compiled(Arc::new(c)),
            Err(errors) => {
                let sha = crate::services::cel_profile::source_sha256(source);
                tracing::warn!(
                    policy_id = %policy_id,
                    source_sha256 = %sha,
                    codes = ?errors.iter().map(|e| e.code).collect::<Vec<_>>(),
                    "run policy: a stored condition no longer compiles; it resolves to the stricter value"
                );
                Self::Broken { source_sha256: sha }
            }
        }
    }
}

impl PartialEq for Condition {
    fn eq(&self, other: &Self) -> bool {
        self.source_sha256() == other.source_sha256()
            && matches!(self, Self::Broken { .. }) == matches!(other, Self::Broken { .. })
    }
}

/// A policy as stored: its columns, `definition` being the rule without
/// `id`, `kind`, `effect` and `mode`.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredPolicy {
    pub id: String,
    pub kind: String,
    pub definition: Value,
    pub effect: String,
    pub mode: String,
    pub version: i32,
    pub enabled: bool,
}

impl StoredPolicy {
    /// The rule as written.
    pub fn rule(&self) -> Value {
        let mut r = match &self.definition {
            Value::Object(m) => m.clone(),
            _ => Map::new(),
        };
        r.insert("id".into(), Value::from(self.id.as_str()));
        r.insert("kind".into(), Value::from(self.kind.as_str()));
        r.insert("effect".into(), Value::from(self.effect.as_str()));
        r.insert("mode".into(), Value::from(self.mode.as_str()));
        Value::Object(r)
    }

    /// A policy from a rule as written plus its version and enabled flag
    /// (a test's, or the control plane's form).
    pub fn from_rule(rule: &Value, version: i32, enabled: bool) -> Self {
        let mut def = rule.as_object().cloned().unwrap_or_default();
        let take = |d: &mut Map<String, Value>, k: &str| {
            d.remove(k)
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default()
        };
        let id = take(&mut def, "id");
        let kind = take(&mut def, "kind");
        let effect = take(&mut def, "effect");
        let mode = def
            .remove("mode")
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_else(|| "audit".into());
        Self {
            id,
            kind,
            definition: Value::Object(def),
            effect,
            mode,
            version,
            enabled,
        }
    }
}

/// A compiled run policy of one AI System.
#[derive(Debug, Clone, PartialEq)]
pub struct CompiledPolicy {
    pub id: String,
    pub version: i32,
    pub kind: Kind,
    /// An action or a glob of one.
    pub applies_to: String,
    pub effect: Effect,
    pub mode: Mode,
    pub message: String,
    pub within_ms: Option<i64>,
    pub n: Option<u32>,
    pub event: Matcher,
    pub invalidated_by: Option<Matcher>,
    /// The rule condition: the policy applies to a step only where it holds.
    pub condition: Option<Condition>,
    pub enabled: bool,
    pub ai_system_id: String,
    /// The clause fingerprint.
    pub cfp: ClauseFp,
    /// A capped kind's rule (`sum_at_most`, `exclusive`, `once_per`).
    pub capped: Option<kinds::Capped>,
    /// A `consumes` policy's rule.
    pub consumes: Option<consumes::Consumes>,
    /// The skill selector (`during`): the policy applies only to a step
    /// some scope of which it names. `None`: a baseline policy.
    pub during: Option<scoped::During>,
    /// A `confines` policy's allow-list.
    pub confines: Option<scoped::Confines>,
}

impl CompiledPolicy {
    /// Whether the policy applies to a step of `action` (an `exclusive`
    /// applies to its two sides).
    pub fn applies(&self, action: &str) -> bool {
        self.enabled
            && match &self.capped {
                Some(c) => c.applies(&self.applies_to, action),
                None => glob_match(&self.applies_to, action),
            }
    }

    /// The actions whose events the policy reads.
    pub fn reads(&self) -> Vec<&str> {
        if !self.kind.reads_history() {
            return Vec::new();
        }
        if let Some(c) = &self.capped {
            return c.reads();
        }
        if self.consumes.is_some() {
            // `a2a:<card>`, the compiled event's action; none when the
            // dependency does not resolve (every step it applies to is
            // refused without a read).
            return if self.event.action.is_empty() {
                Vec::new()
            } else {
                vec![self.event.action.as_str()]
            };
        }
        let mut out = vec![self.event.action.as_str()];
        if let Some(ib) = &self.invalidated_by {
            out.push(ib.action.as_str());
        }
        out
    }

    /// Every event condition of the policy: its matchers' (`event`,
    /// `invalidated_by`, a capped kind's own).
    pub fn event_conditions(&self) -> Vec<&Condition> {
        match &self.capped {
            Some(kinds::Capped::SumAtMost(s)) => s.event.condition.iter().collect(),
            Some(kinds::Capped::Exclusive(x)) => x
                .sides
                .iter()
                .filter_map(|m| m.condition.as_ref())
                .collect(),
            Some(kinds::Capped::OncePer(o)) => o.per.condition.iter().collect(),
            None => std::iter::once(&self.event)
                .chain(self.invalidated_by.as_ref())
                .filter_map(|m| m.condition.as_ref())
                .collect(),
        }
    }

    /// The protection rules of the policy: one per action it applies to
    /// (an `exclusive` protects both its sides).
    pub fn protect_rules<'a>(&'a self) -> Vec<ProtectRule<'a>> {
        let rule = |applies_to: &'a str| ProtectRule {
            applies_to,
            effect: self.effect,
            mode: self.mode,
            enabled: self.enabled,
        };
        match &self.capped {
            Some(kinds::Capped::Exclusive(x)) => {
                x.sides.iter().map(|s| rule(s.action.as_str())).collect()
            }
            _ => vec![rule(self.applies_to.as_str())],
        }
    }
}

/// The delegate cards of an AI System's `shared_service` dependencies:
/// dependency id → the card's name (`a2a:<name>` is the delegate's action).
pub type DependencyCards = BTreeMap<String, String>;

/// A stored policy the gateway cannot compile: refuses every step it may
/// apply to (`policy_unreadable`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unreadable {
    pub id: String,
    /// Its `applies_to`, when even that cannot be read: `None`, and the
    /// policy may apply to any step of the system.
    pub applies_to: Option<String>,
    pub mode: Option<Mode>,
}

impl Unreadable {
    fn may_apply(&self, action: &str) -> bool {
        self.applies_to
            .as_deref()
            .is_none_or(|g| glob_match(g, action))
    }
}

/// Compile one stored policy of `ai_system_id` against the system's
/// extractors, with its sensitive operands HMAC'd under `keys`. A policy
/// that does not validate (a stored definition this gateway cannot read,
/// or a fact no extractor declares any more) is [`Unreadable`]: never "no
/// policy".
pub fn compile(
    stored: &StoredPolicy,
    extractors: &[Extractor],
    provenances: &[String],
    ai_system_id: &str,
    keys: &FactsKeys,
    cards: &DependencyCards,
) -> Result<CompiledPolicy, Unreadable> {
    let rule = stored.rule();
    let unreadable = || Unreadable {
        id: stored.id.clone(),
        applies_to: rule["applies_to"]["action"]
            .as_str()
            .filter(|a| glob_ok_for(a, provenances.iter().any(|p| p == HOST_REPORTED)))
            .map(str::to_owned),
        mode: Mode::parse(&stored.mode),
    };
    let ctx = RuleCtx {
        extractors,
        provenances,
        path_id: None,
        policy_count: 0,
    };
    let mode = validate_rule(&rule, &ctx).map_err(|_| unreadable())?;
    let kind = Kind::parse(&stored.kind).ok_or_else(unreadable)?;
    let effect = Effect::parse(&stored.effect).ok_or_else(unreadable)?;
    let during = scoped::During::of(&rule);
    if kind == Kind::Confines {
        return compile_confines(stored, &rule, effect, mode, ai_system_id, during)
            .ok_or_else(unreadable);
    }
    if !kind.is_matcher_kind() {
        let env = CompileEnv {
            ai_system_id,
            extractors,
            keys,
            cards,
        };
        return compile_new_kind(stored, &rule, kind, effect, mode, &env)
            .map(|mut pol| {
                pol.during = during;
                pol
            })
            .ok_or_else(unreadable);
    }
    use crate::services::cel_profile::{MatcherRole, Timing};
    let mut event = compile_matcher(&rule["event"], rule.get("correlate"), extractors, keys)
        .ok_or_else(unreadable)?;
    let (role, timing) = match kind {
        Kind::Requires => (MatcherRole::Requires, Timing::Decision),
        Kind::ForbidsAfter => (MatcherRole::ForbidsAfter, Timing::Decision),
        // An `at_most` event is judged when it is counted, over the event alone.
        Kind::AtMost => (MatcherRole::AtMost, Timing::Charge),
        Kind::SumAtMost | Kind::Exclusive | Kind::OncePer | Kind::Consumes | Kind::Confines => {
            return Err(unreadable());
        }
    };
    event.condition =
        matcher_condition(&rule["event"], &event, extractors, role, timing, &stored.id);
    let invalidated_by = match rule.get("invalidated_by") {
        None => None,
        Some(ib) => {
            let mut m = compile_matcher(ib, ib.get("correlate"), extractors, keys)
                .ok_or_else(unreadable)?;
            m.condition = matcher_condition(
                ib,
                &m,
                extractors,
                MatcherRole::InvalidatedBy,
                Timing::Decision,
                &stored.id,
            );
            Some(m)
        }
    };
    let condition = rule_condition(rule.get("condition"), &stored.id);
    let mut pol = CompiledPolicy {
        id: stored.id.clone(),
        version: stored.version,
        kind,
        applies_to: rule["applies_to"]["action"]
            .as_str()
            .ok_or_else(unreadable)?
            .to_owned(),
        effect,
        mode,
        message: rule
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        within_ms: rule
            .get("within")
            .and_then(Value::as_str)
            .and_then(within_secs)
            .map(|s| s * 1000),
        n: rule
            .get("n")
            .and_then(json_int)
            .and_then(|n| u32::try_from(n).ok()),
        event,
        invalidated_by,
        condition,
        enabled: stored.enabled,
        ai_system_id: ai_system_id.to_owned(),
        cfp: String::new(),
        capped: None,
        consumes: None,
        during,
        confines: None,
    };
    pol.cfp = cfp(&pol);
    Ok(pol)
}

/// A rule condition as written, compiled (`run_policy_rule`): one that no
/// longer compiles is kept, and resolves strictly.
fn rule_condition(src: Option<&Value>, policy_id: &str) -> Option<Condition> {
    src.and_then(Value::as_str).map(|src| {
        Condition::compile(
            &crate::services::cel_profile::RUN_POLICY_RULE,
            src,
            None,
            None,
            policy_id,
        )
    })
}

/// Compile a validated `confines` rule: an allow-list over the step's
/// action, judged on the step alone (no event, no summary).
fn compile_confines(
    stored: &StoredPolicy,
    rule: &Value,
    effect: Effect,
    mode: Mode,
    ai_system_id: &str,
    during: Option<scoped::During>,
) -> Option<CompiledPolicy> {
    let confines = scoped::Confines::of(rule)?;
    // `during` is required for a `confines` (validated); compiled without
    // one would apply to every step of the system, which no rule says.
    during.as_ref()?;
    Some(CompiledPolicy {
        id: stored.id.clone(),
        version: stored.version,
        kind: Kind::Confines,
        applies_to: rule["applies_to"]["action"].as_str()?.to_owned(),
        effect,
        mode,
        message: rule
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        within_ms: None,
        n: None,
        event: Matcher {
            action: String::new(),
            phase: Phase::Request,
            provenance: Vec::new(),
            where_: Vec::new(),
            pairs: Vec::new(),
            condition: None,
            fresh: Fresh::default(),
        },
        invalidated_by: None,
        condition: None,
        enabled: stored.enabled,
        ai_system_id: ai_system_id.to_owned(),
        cfp: String::new(),
        capped: None,
        consumes: None,
        during,
        confines: Some(confines),
    })
}

/// What a policy of one AI System compiles against: the system, its
/// extractors, the keys its sensitive operands are HMAC'd under, and its
/// dependencies' delegate cards.
#[derive(Clone, Copy)]
struct CompileEnv<'a> {
    ai_system_id: &'a str,
    extractors: &'a [Extractor],
    keys: &'a FactsKeys,
    cards: &'a DependencyCards,
}

/// Compile a validated rule of a capped kind or `consumes`. Its `event` is
/// the matcher its summary is keyed on (`sum_at_most`'s event, an
/// `exclusive`'s first side, `once_per`'s `per`, `consumes`' delegate
/// outcome), for what reads one matcher; its judgement and fold read the
/// kind's own rule.
fn compile_new_kind(
    stored: &StoredPolicy,
    rule: &Value,
    kind: Kind,
    effect: Effect,
    mode: Mode,
    env: &CompileEnv<'_>,
) -> Option<CompiledPolicy> {
    let CompileEnv {
        ai_system_id,
        extractors,
        keys,
        cards,
    } = *env;
    let applies_to = rule["applies_to"]["action"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let message = rule
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let base = |event: Matcher, within_ms, cfp| CompiledPolicy {
        id: stored.id.clone(),
        version: stored.version,
        kind,
        applies_to: applies_to.clone(),
        effect,
        mode,
        message: message.clone(),
        within_ms,
        n: None,
        event,
        invalidated_by: None,
        condition: rule_condition(rule.get("condition"), &stored.id),
        enabled: stored.enabled,
        ai_system_id: ai_system_id.to_owned(),
        cfp,
        capped: None,
        consumes: None,
        during: None,
        confines: None,
    };
    if kind == Kind::Consumes {
        let c = consumes::Consumes::compile(rule, cards)?;
        let event = Matcher {
            action: c.action().unwrap_or_default(),
            phase: Phase::Response,
            provenance: vec![consumes::DELEGATE_REPORTED.to_owned()],
            where_: Vec::new(),
            pairs: Vec::new(),
            condition: None,
            fresh: Fresh::default(),
        };
        let cfp = consumes::cfp(rule, c.card.as_deref(), ai_system_id);
        let mut pol = base(event, None, cfp);
        pol.consumes = Some(c);
        return Some(pol);
    }
    let mut c = kinds::Capped::compile(rule, extractors, keys)?;
    // Each matcher's event condition, judged where its kind says (the
    // clause fingerprint names it, so it is set before the fingerprint).
    {
        use crate::services::cel_profile::{MatcherRole as R, Timing as T};
        let set = |m: &mut Matcher, raw: &Value, role, timing| {
            m.condition = matcher_condition(raw, m, extractors, role, timing, &stored.id);
        };
        match &mut c {
            kinds::Capped::SumAtMost(s) => {
                set(&mut s.event, &rule["event"], R::SumAtMost, T::Charge)
            }
            kinds::Capped::Exclusive(x) => {
                for (i, side) in x.sides.iter_mut().enumerate() {
                    set(side, &rule["sides"][i], R::Exclusive, T::Decision);
                }
            }
            kinds::Capped::OncePer(o) => {
                set(&mut o.per, &rule["per"], R::OncePerEnabling, T::Decision);
            }
        }
    }
    let (event, within_ms) = match &c {
        kinds::Capped::SumAtMost(s) => (s.event.clone(), s.within_ms),
        kinds::Capped::Exclusive(x) => (x.sides[0].clone(), None),
        kinds::Capped::OncePer(o) => (o.per.clone(), o.within_ms),
    };
    let mut pol = base(event, within_ms, kinds::cfp(&c, ai_system_id));
    pol.capped = Some(c);
    Some(pol)
}

fn as_list(v: Option<&Value>) -> Vec<&Value> {
    match v {
        None => Vec::new(),
        Some(Value::Array(l)) => l.iter().collect(),
        Some(single) => vec![single],
    }
}

fn compile_matcher(
    m: &Value,
    cor: Option<&Value>,
    exs: &[Extractor],
    keys: &FactsKeys,
) -> Option<Matcher> {
    let action = m["action"].as_str()?.to_owned();
    let phase_s = m["phase"].as_str()?;
    let phase = Phase::parse(phase_s)?;
    let fact = |name: &str| declared_fact(exs, Some(&action), Some(phase_s), name);
    let mut pairs = Vec::new();
    for p in as_list(cor) {
        if let Some(name) = p.get("event_fact").and_then(Value::as_str) {
            let f = fact(name)?;
            pairs.push(Pair {
                side: Side::Fact(name.to_owned()),
                arg: p["action_arg"].as_str()?.to_owned(),
                sensitive: p.get("sensitive").and_then(Value::as_bool).unwrap_or(false)
                    || f.sensitive,
            });
        } else {
            pairs.push(Pair {
                side: Side::Input(p["event_input"].as_str()?.to_owned()),
                arg: p["action_arg"].as_str()?.to_owned(),
                sensitive: p.get("sensitive").and_then(Value::as_bool).unwrap_or(false),
            });
        }
    }
    let mut where_ = Vec::new();
    for c in as_list(m.get("where")) {
        let name = c["fact"].as_str()?;
        let f = fact(name)?;
        let op = ["eq", "ne", "in", "glob"]
            .into_iter()
            .find(|k| c.get(*k).is_some())?;
        let operand = canonical_operand(op, &c[op]);
        let raw: Vec<&Value> = match op {
            "in" => operand.as_array()?.iter().collect(),
            "glob" => Vec::new(),
            _ => vec![&operand],
        };
        let mut values = Vec::new();
        for x in raw {
            let typed = match f.ty {
                FactType::Timestamp => Scalar::Time(parse_ts_ms(x.as_str()?)?),
                _ => Scalar::plain(x)?,
            };
            if f.sensitive {
                values.extend(keys.seal_all(&typed).into_iter().map(Scalar::Hmac));
            } else {
                values.push(typed);
            }
        }
        where_.push(PreparedCond {
            fact: name.to_owned(),
            op,
            operand,
            values,
        });
    }
    let mut provenance: Vec<String> = match m.get("provenance") {
        Some(Value::Array(l)) => l
            .iter()
            .filter_map(|x| x.as_str().map(str::to_owned))
            .collect(),
        _ => vec![Provenance::GatewayObserved.as_str().to_owned()],
    };
    provenance.sort();
    Some(Matcher {
        action,
        phase,
        provenance,
        where_,
        pairs,
        condition: None,
        fresh: Fresh::of(m),
    })
}

/// A `where` operand as the compile keeps it: an `in` list is a set,
/// sorted by its members' JCS bytes (the order the contract closure and the
/// references keep), so its written order is no part of the clause
/// fingerprint and a reordered list compiles to the same policy.
pub(crate) fn canonical_operand(op: &str, operand: &Value) -> Value {
    match (op, operand) {
        ("in", Value::Array(l)) => {
            let mut l = l.clone();
            l.sort_by_cached_key(jcs::canonicalize);
            Value::Array(l)
        }
        _ => operand.clone(),
    }
}

/// The facts the extractors of `action` and `phase` declare, as a condition
/// compile reads them.
fn condition_facts(
    exs: &[Extractor],
    action: &str,
    phase: Phase,
) -> Vec<crate::services::cel_profile::FactDecl> {
    exs.iter()
        .filter(|e| e.action == action && e.phase.as_str() == phase.as_str())
        .flat_map(|e| e.facts.iter())
        .map(|f| crate::services::cel_profile::FactDecl {
            name: f.name.clone(),
            kind: Some(f.ty.as_str().to_owned()),
            sensitive: f.sensitive,
        })
        .collect()
}

/// The event condition of `m`, judged where `role` and `timing` say.
fn matcher_condition(
    raw: &Value,
    m: &Matcher,
    exs: &[Extractor],
    role: crate::services::cel_profile::MatcherRole,
    timing: crate::services::cel_profile::Timing,
    policy_id: &str,
) -> Option<Condition> {
    let src = raw.get("condition")?.as_str()?;
    let facts = condition_facts(exs, &m.action, m.phase);
    Some(Condition::compile(
        &crate::services::cel_profile::RUN_POLICY_EVENT,
        src,
        Some(crate::services::cel_profile::Matcher { role, timing }),
        Some(&facts),
        policy_id,
    ))
}

fn clause_matcher_obj(m: &Matcher) -> Value {
    json!({
        "action": m.action,
        "phase": m.phase.as_str(),
        "where": m.where_.iter().map(|c| {
            let mut o = Map::new();
            o.insert("fact".into(), Value::from(c.fact.as_str()));
            o.insert(c.op.into(), c.operand.clone());
            Value::Object(o)
        }).collect::<Vec<_>>(),
        "correlate": m.pairs.iter().map(|p| match &p.side {
            Side::Fact(n) => json!({"event_fact": n, "sensitive": p.sensitive}),
            Side::Input(i) => json!({"event_input": i, "sensitive": p.sensitive}),
        }).collect::<Vec<_>>(),
        "provenance": m.provenance,
    })
    .as_object()
    .cloned()
    .map(|mut o| {
        // A conditioned clause folds differently: its fingerprint names the
        // condition, so a changed condition rebuilds the summary.
        if let Some(c) = &m.condition {
            o.insert("condition".into(), Value::from(c.source_sha256()));
        }
        // So does a fresh one: its summary keeps each event's deadline.
        if m.fresh.is_set() {
            let (fu, ma) = m.fresh.clause_members();
            o.insert("fresh_until".into(), fu);
            o.insert("max_age".into(), ma);
        }
        Value::Object(o)
    })
    .unwrap_or(Value::Null)
}

/// The clause object a fingerprint is taken over. The event's condition is
/// the clause's `condition` (the SHA-256 of its text as written): a
/// conditioned clause keeps its newest candidates whole, so a rule with a
/// condition, or with another one, is another clause and is backfilled.
/// `invalidated_by` names its own condition. The rule condition is judged
/// on the step and is no part of the clause.
pub fn clause_obj(pol: &CompiledPolicy) -> Value {
    let ev = clause_matcher_obj(&pol.event);
    let mut event = json!({"action": ev["action"], "phase": ev["phase"], "where": ev["where"]});
    if pol.event.fresh.is_set() {
        event["fresh_until"] = ev["fresh_until"].clone();
        event["max_age"] = ev["max_age"].clone();
    }
    json!({
        "kind": pol.kind.as_str(),
        "ai_system_id": pol.ai_system_id,
        "event": event,
        "correlate": ev["correlate"],
        "provenance": ev["provenance"],
        "invalidated_by": pol.invalidated_by.as_ref().map_or(Value::Null, clause_matcher_obj),
        "condition": pol
            .event
            .condition
            .as_ref()
            .map_or(Value::Null, |c| Value::from(c.source_sha256())),
    })
}

/// The clause fingerprint of a compiled policy.
pub fn cfp(pol: &CompiledPolicy) -> ClauseFp {
    run_history::sha256_hex(jcs::canonicalize(&clause_obj(pol)).as_bytes())[..32].to_owned()
}

// ---------------------------------------------------------------------------
// The step and its action sides
// ---------------------------------------------------------------------------

/// The step being judged.
#[derive(Debug, Clone, Copy)]
pub struct StepCtx<'a> {
    pub action: &'a str,
    pub ai_system_id: &'a str,
    /// The step's arguments (MCP `params.arguments`, skill input, A2A
    /// message data, a model call's function arguments).
    pub args: Option<&'a Value>,
    pub now_ms: i64,
    pub keys: &'a FactsKeys,
    /// The tenant's record-id keys (a `consumes` policy correlates the
    /// step's record on the keyed hash).
    pub records: RecordKeys<'a>,
    /// The skill activations that scope the step (`scoped`): which `during`
    /// policies apply, and the events each counts. Empty: no skill scopes
    /// it, and only baseline policies apply.
    pub live: &'a [scoped::ScopeActivation],
}

/// The record-id keys of the step's tenant.
#[derive(Clone, Copy)]
pub struct RecordKeys<'a> {
    pub keys: &'a dyn crate::services::record_id::RecordIdKeys,
    pub tenant_id: &'a str,
}

impl std::fmt::Debug for RecordKeys<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecordKeys")
            .field("tenant_id", &self.tenant_id)
            .finish_non_exhaustive()
    }
}

impl RecordKeys<'_> {
    /// The correlator a judgement raises the key alert through.
    pub fn correlator(&self) -> consumes::Correlator<'_> {
        consumes::Correlator::new(self.keys, self.tenant_id)
    }
}

/// The action side of a pair: the plain value and its HMAC under every key.
struct ActionSide {
    plain: Scalar,
    hmacs: Vec<[u8; 32]>,
}

fn action_side(args: Option<&Value>, pair: &Pair, keys: &FactsKeys) -> Option<ActionSide> {
    let plain = run_facts::arg_scalar(args, &pair.arg)?;
    let hmacs = if pair.sensitive {
        keys.seal_all(&plain)
    } else {
        Vec::new()
    };
    Some(ActionSide { plain, hmacs })
}

/// The action side of `pair` as a decision compares it: the plain value,
/// or its HMAC under the primary key when the pair is sensitive; `None`
/// when the step has no scalar there.
pub fn action_side_value(pair: &Pair, args: Option<&Value>, keys: &FactsKeys) -> Option<Scalar> {
    let plain = run_facts::arg_scalar(args, &pair.arg)?;
    if pair.sensitive {
        keys.seal(&plain)
    } else {
        Some(plain)
    }
}

/// Whether `pair` holds between event `e` and the step's `args`.
pub fn pair_holds_for(pair: &Pair, e: &RunEvent, args: Option<&Value>, keys: &FactsKeys) -> bool {
    action_side(args, pair, keys).is_some_and(|s| pair_holds(e, pair, &s))
}

fn pair_holds(e: &RunEvent, pair: &Pair, side: &ActionSide) -> bool {
    let Some(ev) = pair.event_side(e) else {
        return false;
    };
    if pair.sensitive {
        matches!(ev, Scalar::Hmac(h) if side.hmacs.contains(h))
    } else {
        ev.eq_typed(&side.plain)
    }
}

/// A policy's correlation, resolved against the step.
struct Correlation {
    event: Vec<ActionSide>,
    inval: Vec<ActionSide>,
}

fn correlation(pol: &CompiledPolicy, ctx: &StepCtx<'_>) -> Option<Correlation> {
    let sides = |m: &Matcher| -> Option<Vec<ActionSide>> {
        m.pairs
            .iter()
            .map(|p| action_side(ctx.args, p, ctx.keys))
            .collect()
    };
    Some(Correlation {
        event: sides(&pol.event)?,
        inval: match &pol.invalidated_by {
            None => Vec::new(),
            Some(ib) => sides(ib)?,
        },
    })
}

/// The correlation reference a decision records: the action side's value
/// (one pair) or values (several), each sensitive one as `hmac:<hex>`
/// under the primary key, in JCS; a longer one as `sha256:<hex>`.
pub fn correlation_ref(
    pol: &CompiledPolicy,
    args: Option<&Value>,
    keys: &FactsKeys,
) -> Option<String> {
    pairs_correlation_ref(&pol.event.pairs, args, keys)
}

/// [`correlation_ref`] over a matcher's pairs.
pub fn pairs_correlation_ref(
    pairs: &[Pair],
    args: Option<&Value>,
    keys: &FactsKeys,
) -> Option<String> {
    if pairs.is_empty() {
        return None;
    }
    let mut vals = Vec::new();
    for p in pairs {
        let v = run_facts::arg_scalar(args, &p.arg)?;
        vals.push(if p.sensitive {
            Value::from(format!("hmac:{}", hex::encode(keys.primary().hmac(&v)?)))
        } else {
            v.to_json()
        });
    }
    let s = if vals.len() == 1 {
        jcs::canonicalize(&vals[0])
    } else {
        jcs::canonicalize(&Value::Array(vals))
    };
    Some(if s.chars().count() <= CORRELATION_REF_MAX {
        s
    } else {
        format!("sha256:{}", run_history::sha256_hex(s.as_bytes()))
    })
}

/// The step's summary keys for a policy's clause: per fact-key version that
/// makes a different key (the primary's first), the key of the matcher the
/// kind reads folded state of (an `exclusive`'s other side); for `consumes`,
/// `_rid_kv` and the record's key under every record-id key version the
/// keyring holds. Empty when an action side is missing (the policy then
/// needs no read).
pub fn step_ckeys(pol: &CompiledPolicy, ctx: &StepCtx<'_>) -> Vec<String> {
    if let Some(c) = &pol.consumes {
        let mut out = vec![run_history::RID_KV_FIELD.to_owned()];
        let Some(id) = consumes::id_text(ctx.args.and_then(|a| a.pointer(&c.id_arg))) else {
            return out;
        };
        let tenant = ctx.records.tenant_id;
        for k in ctx.records.keys.all(tenant, ctx.now_ms.div_euclid(1000)) {
            let sealed = crate::services::record_id::seal_record(&k, tenant, &c.record_kind, &id);
            let ck = consumes::record_ckey(&c.record_kind, sealed.as_str());
            if !out.contains(&ck) {
                out.push(ck);
            }
        }
        return out;
    }
    let m = match &pol.capped {
        Some(kinds::Capped::Exclusive(x)) => {
            let i = usize::from(ctx.action != x.sides[0].action);
            &x.sides[1 - i]
        }
        _ => &pol.event,
    };
    matcher_ckeys(m, ctx.args, ctx.keys)
}

/// [`step_ckeys`] for one matcher.
pub fn matcher_ckeys(m: &Matcher, args: Option<&Value>, keys: &FactsKeys) -> Vec<String> {
    let mut sides = Vec::new();
    for p in &m.pairs {
        match action_side(args, p, keys) {
            Some(s) => sides.push(s),
            None => return Vec::new(),
        }
    }
    let mut out: Vec<String> = Vec::new();
    for k in 0..keys.all().len() {
        let vals: Option<Vec<Scalar>> = m
            .pairs
            .iter()
            .zip(&sides)
            .map(|(p, s)| {
                if p.sensitive {
                    s.hmacs.get(k).copied().map(Scalar::Hmac)
                } else {
                    Some(s.plain.clone())
                }
            })
            .collect();
        if let Some(vals) = vals {
            let ck = run_history::ckey_of(&vals);
            if !out.contains(&ck) {
                out.push(ck);
            }
        }
    }
    out
}

fn matcher_holds(m: &Matcher, e: &RunEvent, sides: &[ActionSide], negative: bool) -> bool {
    if !m.provenance.iter().any(|p| p == e.provenance.as_str()) {
        return false;
    }
    // Under a negative rule a pending event's facts are not known yet: a fact
    // condition or a fact pair is taken to hold. Its recorded inputs are known.
    let unknown = negative && e.is_pending();
    if !unknown && !m.where_.iter().all(|c| c.holds(&e.facts)) {
        return false;
    }
    m.pairs
        .iter()
        .zip(sides)
        .all(|(p, s)| (unknown && matches!(p.side, Side::Fact(_))) || pair_holds(e, p, s))
}

// ---------------------------------------------------------------------------
// Verdicts
// ---------------------------------------------------------------------------

/// One policy's verdict on a step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyVerdict {
    pub policy_id: String,
    pub policy_version: i32,
    pub kind: Kind,
    pub mode: Mode,
    pub verdict: Verdict,
    pub reason: Option<Reason>,
    /// Ascending, at most 64 (the highest kept).
    pub relied_on: Vec<u32>,
    pub correlation_ref: Option<String>,
    /// What a refused step is missing: a `requires`' prerequisite action,
    /// a `once_per`'s enabling action, `outcome` for `consumes`.
    pub missing: Option<String>,
    pub message: String,
    /// The refusal's clause after the policy id (`sum_at_most`'s total,
    /// `consumes`' reason sentence).
    pub clause: Option<String>,
}

/// What the step's enforced verdicts do, strictest first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Acting {
    Pass,
    /// The step proceeds; the response names these policies.
    Warn(Vec<String>),
    /// The step is held for approval; the hold names the policy.
    Hold(String),
    /// The step is refused (`RUN_POLICY_DENIED`).
    Deny(String),
    /// The history cannot be read for an enforced policy: retry
    /// (`RUN_HISTORY_UNAVAILABLE`).
    Unavailable {
        policy_id: String,
        reason: Reason,
    },
}

/// The judgement of a step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunVerdict {
    /// Every applicable policy's verdict, by policy id.
    pub per_policy: Vec<PolicyVerdict>,
    pub acting: Acting,
    /// System alerts the judgement raised (`record_id_key_unavailable`: a
    /// sealed record of a key version the keyring cannot read was met).
    pub alerts: Vec<&'static str>,
}

/// Whether the run's history could be read for the judgement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryState {
    Ok,
    /// A published limit was reached.
    LimitReached(Limit),
    /// Rows of the history were lost.
    Incomplete,
    /// Redis or the database could not be read.
    Unavailable,
}

fn top(seqs: impl IntoIterator<Item = u32>) -> Vec<u32> {
    let set: BTreeSet<u32> = seqs.into_iter().collect();
    let v: Vec<u32> = set.into_iter().collect();
    v[v.len().saturating_sub(RELIED_ON_MAX)..].to_vec()
}

fn verdict_of(
    pol: &CompiledPolicy,
    verdict: Verdict,
    reason: Option<Reason>,
    relied: Vec<u32>,
    cref: Option<String>,
) -> PolicyVerdict {
    PolicyVerdict {
        policy_id: pol.id.clone(),
        policy_version: pol.version,
        kind: pol.kind,
        mode: pol.mode,
        verdict,
        reason,
        relied_on: top(relied),
        correlation_ref: cref,
        missing: (pol.kind == Kind::Requires && verdict != Verdict::Pass)
            .then(|| pol.event.action.clone()),
        message: pol.message.clone(),
        clause: None,
    }
}

/// The verdict of a capped kind or `consumes` from its judgement: `reason`
/// `None` passes.
fn new_kind_verdict(
    pol: &CompiledPolicy,
    reason: Option<&str>,
    relied: Vec<u32>,
    cref: Option<String>,
    clause: Option<String>,
) -> PolicyVerdict {
    // Every reason a kind module returns is in the vocabulary; one that is
    // not would be a defect, and is never a pass.
    let reason = reason.map(|r| Reason::parse(r).unwrap_or(Reason::PolicyUnreadable));
    let verdict = if reason.is_some() {
        pol.effect.verdict()
    } else {
        Verdict::Pass
    };
    let missing = match (reason, &pol.capped) {
        (None, _) => None,
        (Some(_), _) if pol.kind == Kind::Consumes => Some("outcome".to_owned()),
        (Some(Reason::NoEnablingEvent), Some(kinds::Capped::OncePer(o))) => {
            Some(o.per.action.clone())
        }
        _ => None,
    };
    PolicyVerdict {
        policy_id: pol.id.clone(),
        policy_version: pol.version,
        kind: pol.kind,
        mode: pol.mode,
        verdict,
        reason,
        relied_on: top(relied),
        correlation_ref: cref,
        missing,
        message: pol.message.clone(),
        clause,
    }
}

/// The folded state of a clause for the step's keys, merged across the
/// fact-key versions. With one key it is that key's entry; across versions
/// it is exact for every kind except a `requires` entry whose retained
/// matches cannot show whether an older match came after a newer
/// invalidation, which is taken as not satisfying (stricter, never looser).
/// The freshness forms merge exactly (their staircases are unions).
fn merged_entry(read: &ClauseRead) -> Option<Entry> {
    let entries = read.entry_values();
    let first = (*entries.first()?).clone();
    if entries.len() == 1 {
        return Some(first);
    }
    let union = |lists: Vec<&Vec<SeqTime>>| -> Vec<SeqTime> {
        let mut all: Vec<SeqTime> = lists.into_iter().flatten().copied().collect();
        all.sort_by_key(|x| std::cmp::Reverse(x.0));
        all.dedup_by_key(|x| x.0);
        all
    };
    match first {
        Entry::Requires { .. } => {
            let mut max_inv = 0;
            let mut em: Option<i64> = None;
            for e in &entries {
                if let Entry::Requires { inv, em: m, .. } = e {
                    max_inv = max_inv.max(*inv);
                    em = match (em, *m) {
                        (a, None) => a,
                        (None, b) => b,
                        (Some(a), Some(b)) => Some(a.max(b)),
                    };
                }
            }
            let mut lt: Option<SeqTime> = None;
            let mut nws = Vec::new();
            for e in &entries {
                let Entry::Requires {
                    inv, lt: elt, nw, ..
                } = e
                else {
                    continue;
                };
                nws.push(nw);
                let cand = if *inv == max_inv {
                    *elt
                } else if nw.len() < SUMMARY_RETAINED || nw.iter().any(|x| x.0 <= max_inv) {
                    nw.iter()
                        .filter(|x| x.0 > max_inv)
                        .max_by_key(|x| (x.1, x.0))
                        .copied()
                } else {
                    None
                };
                if let Some(c) = cand
                    && lt.is_none_or(|l| (c.1, c.0) > (l.1, l.0))
                {
                    lt = Some(c);
                }
            }
            let mut nw = union(nws);
            nw.retain(|x| x.0 > max_inv);
            nw.truncate(SUMMARY_RETAINED);
            Some(Entry::Requires {
                inv: max_inv,
                lt,
                nw,
                em,
            })
        }
        Entry::ForbidsAfter { .. } => {
            let (mut c, mut lt, mut nws) = (0, None::<SeqTime>, Vec::new());
            for e in &entries {
                if let Entry::ForbidsAfter { c: ec, lt: elt, nw } = e {
                    c += ec;
                    if let Some(x) = elt
                        && lt.is_none_or(|l| (x.1, x.0) > (l.1, l.0))
                    {
                        lt = Some(*x);
                    }
                    nws.push(nw);
                }
            }
            let mut nw = union(nws);
            nw.truncate(SUMMARY_RETAINED);
            Some(Entry::ForbidsAfter { c, lt, nw })
        }
        Entry::AtMost { .. } => {
            let (mut c, mut mt, mut nws, mut rcs) = (0, None::<i64>, Vec::new(), Vec::new());
            for e in &entries {
                if let Entry::AtMost {
                    c: ec,
                    mt: m,
                    nw,
                    rc,
                } = e
                {
                    c += ec;
                    mt = mt.max(*m);
                    nws.push(nw);
                    rcs.push(rc);
                }
            }
            let mut nw = union(nws);
            nw.truncate(SUMMARY_RETAINED);
            Some(Entry::AtMost {
                c,
                mt,
                nw,
                rc: union(rcs),
            })
        }
        Entry::FreshRequires { .. }
        | Entry::FreshForbidsAfter { .. }
        | Entry::FreshAtMost { .. } => run_history::merge_fresh(&entries),
        // The capped kinds and `consumes` read every entry of the step's
        // keys themselves.
        Entry::SumAtMost(_) | Entry::Exclusive(_) | Entry::OncePer(_) | Entry::Consumes(_) => None,
    }
}

/// A capped policy over the hot events of the step's system and its
/// clause's read.
fn judge_capped(
    pol: &CompiledPolicy,
    rule: &kinds::Capped,
    hot: &[&RunEvent],
    read: Option<&ClauseRead>,
    ctx: &StepCtx<'_>,
    cc: Option<CondCtx<'_>>,
) -> PolicyVerdict {
    let st = kinds::Step {
        action: ctx.action,
        args: ctx.args,
        now_ms: ctx.now_ms,
        keys: ctx.keys,
    };
    let entries = read.map(ClauseRead::entry_values).unwrap_or_default();
    let folded = match rule {
        _ if entries.is_empty() => kinds::Folded::None,
        kinds::Capped::SumAtMost(_) => kinds::Folded::Sum(
            entries
                .iter()
                .filter_map(|e| match e {
                    Entry::SumAtMost(s) => Some(s),
                    _ => None,
                })
                .collect(),
        ),
        kinds::Capped::Exclusive(_) => kinds::Folded::Exclusive(
            entries
                .iter()
                .filter_map(|e| match e {
                    Entry::Exclusive(s) => Some(s),
                    _ => None,
                })
                .collect(),
        ),
        kinds::Capped::OncePer(_) => kinds::Folded::OncePer(
            entries
                .iter()
                .filter_map(|e| match e {
                    Entry::OncePer(s) => Some(s),
                    _ => None,
                })
                .collect(),
        ),
    };
    let j = match cc {
        // No step to read (an unreadable history's verdict): a
        // decision-time condition cannot decide.
        None => kinds::judge(rule, hot, &folded, &st),
        Some(cc) => {
            let charge = matches!(rule, kinds::Capped::SumAtMost(_));
            let mut budget = cc.share;
            kinds::judge_with(rule, hot, &folded, &st, &mut |m, e| {
                use kinds::{Cond, cond_reasons};
                let Some(c) = &m.condition else {
                    return Cond::Holds;
                };
                if charge {
                    return kinds::charge_cond(c, e);
                }
                let cost = c
                    .compiled()
                    .map_or(1, crate::services::cel_profile::Compiled::candidate_cost);
                if budget < cost {
                    return Cond::Undecided(cond_reasons::BUDGET);
                }
                budget -= cost;
                match event_condition(c, cc.scope, e) {
                    Some(true) => Cond::Holds,
                    Some(false) => Cond::Fails,
                    None => Cond::Undecided(cond_reasons::ERROR),
                }
            })
        }
    };
    new_kind_verdict(pol, j.reason, j.relied_on, j.correlation_ref, j.clause)
}

/// A `consumes` policy over the hot events of the step's system and its
/// clause's read. A step without the record argument is
/// `correlation_missing`; the decision records no correlation reference
/// (the action side is the clear record id).
fn judge_consumes(
    pol: &CompiledPolicy,
    c: &consumes::Consumes,
    hot: &[&RunEvent],
    read: Option<&ClauseRead>,
    ctx: &StepCtx<'_>,
    cor: &consumes::Correlator<'_>,
) -> PolicyVerdict {
    if c.card.is_some() && ctx.args.and_then(|a| a.pointer(&c.id_arg)).is_none() {
        return new_kind_verdict(
            pol,
            Some(Reason::CorrelationMissing.as_str()),
            Vec::new(),
            None,
            None,
        );
    }
    let summary = read.and_then(ClauseRead::consumes);
    let j = consumes::judge(c, hot, summary.as_ref(), ctx.args, ctx.now_ms, cor);
    let (reason, clause) = match j.refusal {
        Some((r, cl)) => (Some(r), Some(cl)),
        None => (None, None),
    };
    new_kind_verdict(pol, reason, j.relied_on, None, clause)
}

/// One policy over the hot events and its clause's summary read (`None`:
/// nothing was folded). Equal to the judgement over the whole history in
/// verdict, reason, `missing` and correlation reference; `relied_on` names
/// the retained seqs (the satisfying event of a pass included).
pub fn judge_policy(
    pol: &CompiledPolicy,
    hot: &[RunEvent],
    read: Option<&ClauseRead>,
    ctx: &StepCtx<'_>,
) -> PolicyVerdict {
    let cor = ctx.records.correlator();
    judge_policy_with(
        pol,
        hot,
        &HotIndex::of(hot, ctx.ai_system_id),
        read,
        ctx,
        &cor,
        None,
    )
}

/// What a decision-time event condition of a capped kind reads: the step's
/// scope, and the cost units its policy may spend.
#[derive(Clone, Copy)]
struct CondCtx<'a> {
    scope: &'a crate::services::cel_profile::StepScope,
    share: u64,
}

/// The hot window a step's policies read, indexed once per decision: the
/// events of the step's AI System that were not held, per action, in seq
/// order. A policy reads only its event's and its invalidation's actions.
pub(crate) struct HotIndex<'a> {
    /// Each event with its place in the window.
    by_action: std::collections::HashMap<&'a str, Vec<(usize, &'a RunEvent)>>,
}

impl<'a> HotIndex<'a> {
    pub(crate) fn of(hot: &'a [RunEvent], ai_system_id: &str) -> Self {
        let mut by_action: std::collections::HashMap<&'a str, Vec<(usize, &'a RunEvent)>> =
            std::collections::HashMap::new();
        for (i, e) in hot.iter().enumerate() {
            if e.ai_system_id == ai_system_id && e.decision != Decision::Held {
                by_action.entry(e.action.as_str()).or_default().push((i, e));
            }
        }
        Self { by_action }
    }

    /// The events of `pol`'s event action and invalidation action, in the
    /// window's order (each once): what a scan of the whole window for
    /// those actions finds, in the same order.
    fn for_policy(&self, pol: &CompiledPolicy) -> Vec<&'a RunEvent> {
        let empty = Vec::new();
        let a = self
            .by_action
            .get(pol.event.action.as_str())
            .unwrap_or(&empty);
        let b = match &pol.invalidated_by {
            Some(ib) if ib.action != pol.event.action => {
                self.by_action.get(ib.action.as_str()).unwrap_or(&empty)
            }
            _ => &empty,
        };
        let mut out = Vec::with_capacity(a.len() + b.len());
        let (mut i, mut j) = (0, 0);
        while i < a.len() || j < b.len() {
            if j >= b.len() || (i < a.len() && a[i].0 < b[j].0) {
                out.push(a[i].1);
                i += 1;
            } else {
                out.push(b[j].1);
                j += 1;
            }
        }
        out
    }
}

/// [`judge_policy`] over the decision's [`HotIndex`] (`hot` is the whole
/// window, which a capped or consumes policy reads across its actions).
fn judge_policy_with(
    pol: &CompiledPolicy,
    hot: &[RunEvent],
    index: &HotIndex<'_>,
    read: Option<&ClauseRead>,
    ctx: &StepCtx<'_>,
    rcor: &consumes::Correlator<'_>,
    cc: Option<CondCtx<'_>>,
) -> PolicyVerdict {
    if pol.capped.is_some() || pol.consumes.is_some() {
        let mine: Vec<&RunEvent> = hot
            .iter()
            .filter(|e| e.ai_system_id == ctx.ai_system_id && e.decision != Decision::Held)
            .collect();
        if let Some(rule) = &pol.capped {
            return judge_capped(pol, rule, &mine, read, ctx, cc);
        }
        if let Some(c) = &pol.consumes {
            return judge_consumes(pol, c, &mine, read, ctx, rcor);
        }
    }
    let cref = correlation_ref(pol, ctx.args, ctx.keys);
    let Some(cor) = correlation(pol, ctx) else {
        return verdict_of(
            pol,
            pol.effect.verdict(),
            Some(Reason::CorrelationMissing),
            Vec::new(),
            None,
        );
    };
    // Every read below is of the policy's event or invalidation action.
    let hot: Vec<&RunEvent> = index.for_policy(pol);
    let ev = &pol.event;
    let ent = read.and_then(merged_entry);
    let cut = pol.within_ms.map(|w| ctx.now_ms - w);
    let win = |t: i64| cut.is_none_or(|c| t >= c);
    let now = ctx.now_ms;
    let fail = |reason, relied| {
        verdict_of(
            pol,
            pol.effect.verdict(),
            Some(reason),
            relied,
            cref.clone(),
        )
    };
    match pol.kind {
        Kind::Requires => {
            let s1: Vec<&RunEvent> = hot
                .iter()
                .copied()
                .filter(|e| e.action == ev.action && e.satisfies(ev.phase))
                .collect();
            let s2: Vec<&RunEvent> = s1
                .iter()
                .copied()
                .filter(|e| matcher_holds(ev, e, &cor.event, false))
                .collect();
            // A match stale by a freshness member is outside the window.
            let s3: Vec<&RunEvent> = s2
                .iter()
                .copied()
                .filter(|e| win(e.time()) && ev.fresh.holds(e, now, false))
                .collect();
            let invs: Vec<&RunEvent> = match &pol.invalidated_by {
                None => Vec::new(),
                Some(ib) => hot
                    .iter()
                    .copied()
                    .filter(|i| {
                        i.action == ib.action
                            && i.counts_for_negative(ib.phase)
                            && matcher_holds(ib, i, &cor.inval, true)
                            && ib.fresh.holds(i, now, true)
                    })
                    .collect(),
            };
            // What the summary says, for the step's key: the highest live
            // invalidation, the folded match that would satisfy (in the
            // window, fresh, after every live invalidation), the newest
            // matches, whether a correlating match was folded at all and
            // whether one is in the window and fresh.
            let fresh_form = matches!(ent, Some(Entry::FreshRequires { .. }));
            // The folded matches still in the window and fresh: what the
            // freshness form may name in `relied_on` (its newest list
            // keeps expired matches too).
            let f_live: Vec<u32> = match &ent {
                Some(Entry::FreshRequires { m, .. }) => m
                    .iter()
                    .filter(|(_, t, d)| win(*t) && d.live(now))
                    .map(|(s, _, _)| *s)
                    .collect(),
                _ => Vec::new(),
            };
            let (f_inv, f_cand, f_nw, f_s2, f_s3) = match &ent {
                Some(Entry::Requires { inv, lt, nw, em }) => {
                    // A non-fresh entry read for a fresh clause cannot show
                    // a match fresh: it does not satisfy (stricter).
                    let stale = ev.fresh.is_set();
                    (
                        *inv,
                        lt.filter(|l| win(l.1) && !stale),
                        if stale { Vec::new() } else { nw.clone() },
                        em.is_some(),
                        em.is_some_and(win) && !stale,
                    )
                }
                Some(Entry::FreshRequires { m, iv, e, x, nw }) => {
                    // The staircase keeps every match that can still
                    // satisfy, so a hot invalidation is judged against
                    // each by seq (exact, a pending one below the fold
                    // included).
                    let live_iv = |seq: u32| {
                        iv.iter().any(|(s, d)| *s > seq && d.live(now))
                            || invs.iter().any(|i| i.seq > seq)
                    };
                    let cand = m
                        .iter()
                        .filter(|(seq, t, d)| win(*t) && d.live(now) && !live_iv(*seq))
                        .map(|(seq, t, _)| (*seq, *t))
                        .max_by_key(|x| (x.1, x.0));
                    let inv = iv
                        .iter()
                        .filter(|(_, d)| d.live(now))
                        .map(|(s, _)| *s)
                        .max()
                        .unwrap_or(0);
                    (
                        inv,
                        cand,
                        nw.clone(),
                        *x,
                        e.iter().any(|(t, d)| win(*t) && d.live(now)),
                    )
                }
                _ => (0, None, Vec::new(), false, false),
            };
            // A hot invalidation is later than every folded match, except a
            // pending one left below the fold: it is taken to invalidate
            // them all (stricter, never looser).
            let folded_invalidated = !invs.is_empty() && !fresh_form;
            let f_s4 = !folded_invalidated && f_cand.is_some();
            let s4: Vec<&RunEvent> = s3
                .iter()
                .copied()
                .filter(|e| !invs.iter().any(|i| i.seq > e.seq))
                .collect();
            if !s4.is_empty() || f_s4 {
                let mut cands: Vec<SeqTime> = s4.iter().map(|e| (e.seq, e.time())).collect();
                if f_s4 && let Some(l) = f_cand {
                    cands.push(l);
                }
                let sat = cands
                    .into_iter()
                    .max_by_key(|x| (x.1, x.0))
                    .expect("a candidate");
                return verdict_of(pol, Verdict::Pass, None, vec![sat.0], cref);
            }
            let seen = read.is_some_and(|r| r.any.seen) || !s1.is_empty();
            let reason = if !seen {
                Reason::NoEvent
            } else if !(f_s2 || !s2.is_empty()) {
                Reason::ConditionFailed
            } else if !(f_s3 || !s3.is_empty()) {
                Reason::OutsideWindow
            } else {
                Reason::Invalidated
            };
            if fresh_form {
                // Only events the whole history relies on: the matches in
                // the window and fresh, an invalidation later than one of
                // them, and a hot one later than every folded event while
                // a folded match is in the window and fresh.
                let known: Vec<u32> = s3.iter().map(|e| e.seq).chain(f_live).collect();
                let mut relied = known.clone();
                if f_inv != 0 && known.iter().any(|k| *k < f_inv) {
                    relied.push(f_inv);
                }
                let through = read.map_or(0, |r| r.through);
                for i in &invs {
                    if known.iter().any(|k| i.seq > *k) || (f_s3 && i.seq > through) {
                        relied.push(i.seq);
                    }
                }
                return fail(reason, relied);
            }
            let nw_in: Vec<u32> = f_nw.iter().filter(|x| win(x.1)).map(|x| x.0).collect();
            let mut relied: Vec<u32> = s3.iter().map(|e| e.seq).collect();
            relied.extend(&nw_in);
            if f_inv != 0 && f_s3 && f_cand.is_none() {
                relied.push(f_inv);
            }
            let known: Vec<u32> = s3.iter().map(|e| e.seq).chain(nw_in).collect();
            for i in &invs {
                if f_s3 || known.iter().any(|k| i.seq > *k) {
                    relied.push(i.seq);
                }
            }
            fail(reason, relied)
        }
        Kind::ForbidsAfter | Kind::AtMost => {
            let hits: Vec<u32> = hot
                .iter()
                .filter(|e| {
                    e.action == ev.action
                        && e.counts_for_negative(ev.phase)
                        && matcher_holds(ev, e, &cor.event, true)
                        && win(e.time())
                        && ev.fresh.holds(e, now, true)
                })
                .map(|e| e.seq)
                .collect();
            // The folded matches that still count, for a fresh clause.
            let live_in = |lv: &[run_history::FreshMatch]| -> Vec<u32> {
                lv.iter()
                    .filter(|(_, t, d)| win(*t) && d.live(now))
                    .map(|(s, _, _)| *s)
                    .collect()
            };
            if pol.kind == Kind::ForbidsAfter {
                let (f_hit, folded_seqs) = match &ent {
                    Some(Entry::ForbidsAfter { c, lt, nw }) => (
                        if cut.is_none() {
                            *c > 0
                        } else {
                            lt.is_some_and(|l| win(l.1))
                        },
                        nw.iter().filter(|x| win(x.1)).map(|x| x.0).collect(),
                    ),
                    Some(Entry::FreshForbidsAfter { lv, .. }) => {
                        let seqs = live_in(lv);
                        (!seqs.is_empty(), seqs)
                    }
                    _ => (false, Vec::new()),
                };
                let mut relied = hits.clone();
                relied.extend(folded_seqs);
                if !hits.is_empty() || f_hit {
                    return fail(Reason::ForbiddenEvent, relied);
                }
                return verdict_of(pol, Verdict::Pass, None, Vec::new(), cref);
            }
            let (f_count, f_seqs): (u64, Vec<u32>) = match &ent {
                Some(Entry::AtMost { c, nw, rc, .. }) => {
                    if cut.is_none() {
                        (*c, nw.iter().map(|x| x.0).collect())
                    } else {
                        let f_in: Vec<u32> = rc.iter().filter(|x| win(x.1)).map(|x| x.0).collect();
                        (f_in.len() as u64, f_in)
                    }
                }
                Some(Entry::FreshAtMost { lv, .. }) => {
                    let seqs = live_in(lv);
                    (seqs.len() as u64, seqs)
                }
                _ => (0, Vec::new()),
            };
            let mut relied = hits.clone();
            relied.extend(f_seqs);
            let n = u64::from(pol.n.unwrap_or(1));
            if hits.len() as u64 + f_count >= n {
                return fail(Reason::LimitReached, relied);
            }
            verdict_of(pol, Verdict::Pass, None, relied, cref)
        }
        // Dispatched above (a `confines` is judged on the step alone,
        // `judge_confines`).
        Kind::SumAtMost | Kind::Exclusive | Kind::OncePer | Kind::Consumes | Kind::Confines => {
            verdict_of(
                pol,
                pol.effect.verdict(),
                Some(Reason::PolicyUnreadable),
                Vec::new(),
                None,
            )
        }
    }
}

/// Strictest wins over the enforced verdicts: deny, then hold, then warn;
/// the acting policy is the lowest id (byte order) among the strictest.
pub fn compose(per: &[PolicyVerdict]) -> Acting {
    let enforced: Vec<&PolicyVerdict> = per.iter().filter(|v| v.mode == Mode::Enforce).collect();
    let best = enforced
        .iter()
        .map(|v| v.verdict)
        .max_by_key(|v| v.rank())
        .unwrap_or(Verdict::Pass);
    let ids = |target: Verdict| -> Vec<String> {
        let mut ids: Vec<String> = enforced
            .iter()
            .filter(|v| v.verdict == target)
            .map(|v| v.policy_id.clone())
            .collect();
        ids.sort();
        ids
    };
    match best {
        Verdict::Pass => Acting::Pass,
        Verdict::Warn => Acting::Warn(ids(Verdict::Warn)),
        Verdict::ApprovalRequired => Acting::Hold(ids(Verdict::ApprovalRequired).remove(0)),
        Verdict::Deny => Acting::Deny(ids(Verdict::Deny).remove(0)),
    }
}

/// What a condition reads of the step beyond [`StepCtx`]: its caller and
/// its chain. Unknown members are absent, and a condition that reads one
/// errors (and resolves to the stricter value).
#[derive(Debug, Clone, Default)]
pub struct ConditionStep<'a> {
    pub principal: Option<&'a crate::services::cel_profile::PrincipalInput>,
    pub chain: Option<(i64, &'a str)>,
}

/// The surface of a canonical action.
fn surface_of(action: &str) -> &str {
    action.split_once(':').map_or("", |(p, _)| p)
}

/// A recorded event as a condition reads it: facts by name, inputs rebuilt
/// as one object from their pointers.
fn event_json(e: &RunEvent) -> (Map<String, Value>, Value) {
    let facts: Map<String, Value> = e
        .facts
        .iter()
        .map(|(k, v)| (k.clone(), v.to_json()))
        .collect();
    let mut inputs = Value::Object(Map::new());
    for (ptr, v) in &e.inputs {
        let segs: Vec<String> = ptr
            .split('/')
            .skip(1)
            .map(|s| s.replace("~1", "/").replace("~0", "~"))
            .collect();
        let mut node = &mut inputs;
        for (i, seg) in segs.iter().enumerate() {
            let Value::Object(m) = node else { break };
            if i + 1 == segs.len() {
                m.insert(seg.clone(), v.to_json());
                break;
            }
            node = m
                .entry(seg.clone())
                .or_insert_with(|| Value::Object(Map::new()));
        }
    }
    (facts, inputs)
}

/// Evaluate `cond` over `e`: `Some(true|false)`, `None` where it cannot
/// decide (an error, a non-boolean, a stored condition that no longer
/// compiles).
fn event_condition(
    cond: &Condition,
    scope: &crate::services::cel_profile::StepScope,
    e: &RunEvent,
) -> Option<bool> {
    let c = cond.compiled()?;
    let (facts, inputs) = event_json(e);
    let input = crate::services::cel_profile::EventInput {
        seq: u64::from(e.seq),
        action: &e.action,
        phase: e.phase.as_str(),
        decision: e.decision.as_str(),
        provenance: e.provenance.as_str(),
        ts: e.time().div_euclid(1000),
        facts: Some(&facts),
        inputs: Some(&inputs),
    };
    crate::services::cel_profile::evaluate_bool(c, &scope.with_event(&input)).ok()
}

/// A charge-time condition over `e` alone (`at_most.event`,
/// `sum_at_most.event`): no pending step, the event's own time as `time`.
/// The same pure evaluation at a decision and at a fold.
fn charge_condition(cond: &Condition, e: &RunEvent) -> Option<bool> {
    let c = cond.compiled()?;
    let scope =
        crate::services::cel_profile::StepScope::without_step(e.time().div_euclid(1000), &c.refs);
    event_condition(cond, &scope, e)
}

/// A policy judged with its event condition. `share` is the cost units its
/// matcher may spend (an equal part of the decision's budget).
fn judge_conditioned(
    pol: &CompiledPolicy,
    cond: &Condition,
    hot: &[RunEvent],
    read: Option<&ClauseRead>,
    ctx: &StepCtx<'_>,
    scope: &crate::services::cel_profile::StepScope,
    share: u64,
) -> PolicyVerdict {
    let plain = CompiledPolicy {
        event: Matcher {
            condition: None,
            ..pol.event.clone()
        },
        ..pol.clone()
    };
    let cost = cond
        .compiled()
        .map_or(1, crate::services::cel_profile::Compiled::candidate_cost);
    let Some(cor) = correlation(pol, ctx) else {
        return judge_policy(&plain, hot, read, ctx);
    };
    let ev = &pol.event;
    let cut = pol.within_ms.map(|w| ctx.now_ms - w);
    let win = |t: i64| cut.is_none_or(|c| t >= c);
    let mine = |e: &&RunEvent| e.ai_system_id == ctx.ai_system_id && e.decision != Decision::Held;
    fn newest_first(mut v: Vec<&RunEvent>) -> Vec<&RunEvent> {
        v.sort_by_key(|e| std::cmp::Reverse((e.time(), e.seq)));
        v
    }
    match pol.kind {
        Kind::Requires => {
            // Newest first, the first candidate it holds for satisfies; one
            // it errors on does not; those past the budget do not. Folded
            // events cannot be evaluated: they do not satisfy.
            let cands = newest_first(
                hot.iter()
                    .filter(mine)
                    .filter(|e| {
                        e.action == ev.action
                            && e.satisfies(ev.phase)
                            && matcher_holds(ev, e, &cor.event, false)
                            && win(e.time())
                            && ev.fresh.holds(e, ctx.now_ms, false)
                    })
                    .collect(),
            );
            let (mut budget, mut keep, mut erred, mut out) = (share, None, false, false);
            for e in &cands {
                if budget < cost {
                    out = true;
                    break;
                }
                budget -= cost;
                match event_condition(cond, scope, e) {
                    Some(true) => {
                        keep = Some(e.seq);
                        break;
                    }
                    Some(false) => {}
                    None => erred = true,
                }
            }
            let dropped: BTreeSet<u32> = cands
                .iter()
                .map(|e| e.seq)
                .filter(|s| Some(*s) != keep)
                .collect();
            let kept: Vec<RunEvent> = hot
                .iter()
                .filter(|e| !dropped.contains(&e.seq))
                .cloned()
                .collect();
            let mut v = judge_policy(&plain, &kept, None, ctx);
            if v.verdict == Verdict::Pass {
                return v;
            }
            if !cands.is_empty() && v.reason == Some(Reason::NoEvent) {
                v.reason = Some(Reason::ConditionFailed);
                v.relied_on = top(cands.iter().map(|e| e.seq));
            }
            if out {
                v.reason = Some(Reason::ConditionBudget);
            } else if erred {
                v.reason = Some(Reason::ConditionError);
            }
            v
        }
        Kind::ForbidsAfter => {
            // Newest first, the first candidate it holds for, or errors on,
            // forbids; candidates past the budget, and folded ones it cannot
            // evaluate, forbid too.
            let hits = newest_first(
                hot.iter()
                    .filter(mine)
                    .filter(|e| {
                        e.action == ev.action
                            && e.counts_for_negative(ev.phase)
                            && matcher_holds(ev, e, &cor.event, true)
                            && win(e.time())
                            && ev.fresh.holds(e, ctx.now_ms, true)
                    })
                    .collect(),
            );
            let cref = correlation_ref(pol, ctx.args, ctx.keys);
            let deny = |relied: Vec<u32>, reason: Reason| {
                let mut v = verdict_of(
                    pol,
                    pol.effect.verdict(),
                    Some(Reason::ForbiddenEvent),
                    relied,
                    cref.clone(),
                );
                if reason != Reason::ForbiddenEvent {
                    v.reason = Some(reason);
                }
                v
            };
            let mut budget = share;
            for e in &hits {
                if budget < cost {
                    return deny(Vec::new(), Reason::ConditionBudget);
                }
                budget -= cost;
                match event_condition(cond, scope, e) {
                    Some(true) => return deny(vec![e.seq], Reason::ForbiddenEvent),
                    Some(false) => {}
                    None => return deny(vec![e.seq], Reason::ConditionError),
                }
            }
            let folded = match read.and_then(merged_entry) {
                Some(Entry::ForbidsAfter { c, lt, .. }) => {
                    if cut.is_none() {
                        c > 0
                    } else {
                        lt.is_some_and(|l| win(l.1))
                    }
                }
                Some(Entry::FreshForbidsAfter { lv, .. }) => {
                    lv.iter().any(|(_, t, d)| win(*t) && d.live(ctx.now_ms))
                }
                _ => false,
            };
            if folded {
                return deny(Vec::new(), Reason::ConditionBudget);
            }
            verdict_of(pol, Verdict::Pass, None, Vec::new(), cref)
        }
        Kind::SumAtMost | Kind::Exclusive | Kind::OncePer | Kind::Consumes | Kind::Confines => {
            // The capped kinds judge their own matchers' conditions
            // (`judge_capped`, routed there by `judge_one`); `consumes` and
            // `confines` take none.
            judge_policy(&plain, hot, read, ctx)
        }
        Kind::AtMost => {
            // Judged per event, over the event alone (when it is counted): an
            // event it does not hold for is not counted; one it cannot decide
            // is. Folded events stay counted (stricter).
            let counted: Vec<RunEvent> = hot
                .iter()
                .filter(|e| {
                    e.action != ev.action
                        || cond.compiled().is_none()
                        || charge_condition(cond, e) != Some(false)
                })
                .cloned()
                .collect();
            judge_policy(&plain, &counted, read, ctx)
        }
    }
}

/// Judge a step against `policies` (those not applying to the step are
/// skipped) over `history`. Pure: no clock, no I/O. Conditions read the step
/// as `ctx` gives it, with no caller and no chain ([`judge_step_with`]).
///
/// A history whose summaries do not cover what was folded for an
/// applicable clause is judged as unreadable (never as an empty summary).
pub fn judge_step(
    ctx: &StepCtx<'_>,
    history: &RunHistory,
    policies: &[&CompiledPolicy],
    state: HistoryState,
) -> RunVerdict {
    judge_step_with(ctx, &ConditionStep::default(), history, policies, state)
}

/// Whether a policy applies under the step's scopes: a baseline one always;
/// a `during` one while a scope matches its selector.
pub fn scoped_applies(p: &CompiledPolicy, live: &[scoped::ScopeActivation]) -> bool {
    p.during
        .as_ref()
        .is_none_or(|d| live.iter().any(|a| d.matches(a)))
}

/// The selector a policy is judged per activation under: a `during` policy
/// of a kind that counts events. A `consumes` keeps its run-wide record
/// ledger (a record consumed in the run is consumed, stricter), and a
/// `confines` reads no events.
fn scoped_selector(p: &CompiledPolicy) -> Option<&scoped::During> {
    p.during
        .as_ref()
        .filter(|_| p.kind != Kind::Consumes && p.kind.reads_history())
}

/// A `confines` policy on the step: inside its allow-list, or not.
fn judge_confines(p: &CompiledPolicy, ctx: &StepCtx<'_>) -> PolicyVerdict {
    let inside = p.confines.as_ref().is_some_and(|c| c.allows(ctx.action));
    if inside {
        verdict_of(p, Verdict::Pass, None, Vec::new(), None)
    } else {
        verdict_of(
            p,
            p.effect.verdict(),
            Some(Reason::OutsideConfines),
            Vec::new(),
            None,
        )
    }
}

/// [`judge_step`], with what the policies' conditions read of the caller and
/// the chain.
pub fn judge_step_with(
    ctx: &StepCtx<'_>,
    cstep: &ConditionStep<'_>,
    history: &RunHistory,
    policies: &[&CompiledPolicy],
    state: HistoryState,
) -> RunVerdict {
    // A skill-scoped policy applies only while a scope of the step matches
    // its selector (`scoped`); a baseline policy always does.
    let mut app: Vec<&CompiledPolicy> = policies
        .iter()
        .copied()
        .filter(|p| p.applies(ctx.action) && scoped_applies(p, ctx.live))
        .collect();
    // `confines` reads no history: judged on the step alone, whatever the
    // history's state.
    let confined: Vec<PolicyVerdict> = app
        .iter()
        .filter(|p| p.kind == Kind::Confines)
        .map(|p| judge_confines(p, ctx))
        .collect();
    app.retain(|p| p.kind.reads_history());
    // The conditions read one context, built once for the decision.
    let mut refs = crate::services::cel_profile::References::default();
    for p in &app {
        for c in std::iter::once(&p.condition)
            .flatten()
            .chain(p.event_conditions())
            .filter_map(Condition::compiled)
        {
            refs.extend(&c.refs);
        }
    }
    let llm_args = (surface_of(ctx.action) == "llm")
        .then(|| ctx.args.map(crate::services::cel_profile::llm_request_args))
        .flatten();
    let scope = crate::services::cel_profile::StepScope::new(
        &crate::services::cel_profile::StepInput {
            action: ctx.action,
            surface: surface_of(ctx.action),
            args: llm_args.as_ref().or(ctx.args),
            principal: cstep.principal,
            chain: cstep.chain,
            unix: ctx.now_ms.div_euclid(1000),
        },
        &refs,
    );
    // Rule conditions: false, the rule does not apply to the step; one that
    // cannot decide keeps it, and its refusal says so.
    let mut undecided: BTreeSet<&str> = BTreeSet::new();
    app.retain(|p| match &p.condition {
        None => true,
        Some(c) => match c
            .compiled()
            .map(|c| crate::services::cel_profile::judge_rule(c, &scope))
        {
            Some(j) if j.reason.is_none() => j.applies,
            _ => {
                undecided.insert(p.id.as_str());
                true
            }
        },
    });
    let conditioned = app
        .iter()
        .filter(|p| !p.event_conditions().is_empty())
        .count();
    let share = crate::services::cel_profile::MatcherBudget::share(conditioned).remaining();
    app.sort_by(|a, b| a.id.as_bytes().cmp(b.id.as_bytes()));
    if app.is_empty() {
        let acting = compose(&confined);
        return RunVerdict {
            per_policy: confined,
            acting,
            alerts: Vec::new(),
        };
    }
    let rcor = ctx.records.correlator();
    let cc = CondCtx {
        scope: &scope,
        share,
    };
    // A scoped count reads its activations' own events, which the hot
    // window holds while nothing after their issue was folded (`scoped`).
    let covered = |p: &CompiledPolicy| match scoped_selector(p) {
        Some(d) => d
            .matching(ctx.live)
            .iter()
            .all(|a| history.compacted_through <= a.issued_seq),
        None => {
            history.compacted_through == 0
                || history
                    .summaries
                    .get(&p.cfp)
                    .is_some_and(|s| s.kind == p.kind && s.through >= history.compacted_through)
        }
    };
    let state = if state == HistoryState::Ok && !app.iter().all(|p| covered(p)) {
        HistoryState::Unavailable
    } else {
        state
    };
    if state == HistoryState::Unavailable
        && let Some(first) = app.iter().find(|p| p.mode == Mode::Enforce)
    {
        return RunVerdict {
            per_policy: Vec::new(),
            acting: Acting::Unavailable {
                policy_id: first.id.clone(),
                reason: Reason::Unavailable,
            },
            alerts: Vec::new(),
        };
    }
    let index = HotIndex::of(&history.hot, ctx.ai_system_id);
    let per: Vec<PolicyVerdict> = app
        .iter()
        .map(|p| {
            let cref = || correlation_ref(p, ctx.args, ctx.keys);
            match state {
                HistoryState::LimitReached(_) => {
                    let v = if PAST_LIMIT_DENIES {
                        Verdict::Deny
                    } else {
                        p.effect.verdict()
                    };
                    verdict_of(p, v, Some(Reason::HistoryLimitReached), Vec::new(), cref())
                }
                HistoryState::Incomplete if p.mode == Mode::Enforce => verdict_of(
                    p,
                    Verdict::Deny,
                    Some(Reason::HistoryIncomplete),
                    Vec::new(),
                    cref(),
                ),
                HistoryState::Incomplete | HistoryState::Unavailable => {
                    let mut v = judge_policy_with(
                        p,
                        &[],
                        &HotIndex::of(&[], ctx.ai_system_id),
                        None,
                        ctx,
                        &rcor,
                        Some(cc),
                    );
                    v.reason = Some(Reason::HistoryUnavailable);
                    v
                }
                HistoryState::Ok => match scoped_selector(p) {
                    // Once per activation the selector names, over that
                    // activation's events alone: the strictest decides.
                    Some(d) => {
                        let mut verdicts = d.matching(ctx.live).into_iter().map(|a| {
                            let hot: Vec<RunEvent> = history
                                .hot
                                .iter()
                                .filter(|e| e.activation_ids.contains(&a.id))
                                .cloned()
                                .collect();
                            match &p.event.condition {
                                Some(c) if p.capped.is_none() => {
                                    judge_conditioned(p, c, &hot, None, ctx, &scope, share)
                                }
                                _ => judge_policy_with(
                                    p,
                                    &hot,
                                    &HotIndex::of(&hot, ctx.ai_system_id),
                                    None,
                                    ctx,
                                    &rcor,
                                    Some(cc),
                                ),
                            }
                        });
                        let first = verdicts.next();
                        first
                            .map(|v| {
                                if v.verdict != Verdict::Pass {
                                    return v;
                                }
                                verdicts.find(|v| v.verdict != Verdict::Pass).unwrap_or(v)
                            })
                            // `scoped_applies` kept it: a scope matches.
                            .unwrap_or_else(|| {
                                verdict_of(
                                    p,
                                    p.effect.verdict(),
                                    Some(Reason::PolicyUnreadable),
                                    Vec::new(),
                                    None,
                                )
                            })
                    }
                    None => match &p.event.condition {
                        Some(c) if p.capped.is_none() => judge_conditioned(
                            p,
                            c,
                            &history.hot,
                            history.summaries.get(&p.cfp),
                            ctx,
                            &scope,
                            share,
                        ),
                        _ => judge_policy_with(
                            p,
                            &history.hot,
                            &index,
                            history.summaries.get(&p.cfp),
                            ctx,
                            &rcor,
                            Some(cc),
                        ),
                    },
                },
            }
        })
        .map(|mut v| {
            if v.verdict != Verdict::Pass && undecided.contains(v.policy_id.as_str()) {
                v.reason = Some(Reason::ConditionError);
            }
            v
        })
        .chain(confined)
        .collect();
    let acting = compose(&per);
    RunVerdict {
        per_policy: per,
        acting,
        alerts: if rcor.key_unavailable() {
            vec![consumes::KEY_UNAVAILABLE_ALERT]
        } else {
            Vec::new()
        },
    }
}

// ---------------------------------------------------------------------------
// Model-emitted tool calls
// ---------------------------------------------------------------------------

/// One function call a model emitted.
#[derive(Debug, Clone, PartialEq)]
pub struct ModelCall {
    pub function: String,
    pub args: Option<Value>,
}

/// One call's judgement and the event it leaves.
#[derive(Debug, Clone, PartialEq)]
pub struct ModelCallVerdict {
    pub action: String,
    pub verdict: RunVerdict,
    pub event: RunEvent,
}

/// The judgement of a model response's tool calls.
#[derive(Debug, Clone, PartialEq)]
pub struct ModelCallsVerdict {
    pub calls: Vec<ModelCallVerdict>,
    /// The first refused call's acting policy: the response is refused.
    pub refused_by: Option<String>,
    /// Every warning policy of every call, sorted.
    pub warnings: Vec<String>,
}

/// Judge every `model:<function>` call of one response, in order, each
/// seeing the earlier calls as final `request` events, on a history in
/// `state` (an unreadable one for audit policies only: they record
/// `history_unavailable`); the events are
/// numbered from `first_seq` (the run's next seq) and are what the one
/// append of the response writes.
#[allow(clippy::too_many_arguments)]
pub fn judge_model_calls(
    set_policies: &[&CompiledPolicy],
    history: &RunHistory,
    state: HistoryState,
    ai_system_id: &str,
    calls: &[ModelCall],
    now_ms: i64,
    keys: &FactsKeys,
    records: RecordKeys<'_>,
    live: &[scoped::ScopeActivation],
    first_seq: u32,
    log_id: &str,
) -> ModelCallsVerdict {
    let mut hist = history.clone();
    let mut out = Vec::new();
    let mut warnings = BTreeSet::new();
    let mut refused_by = None;
    for (i, c) in calls.iter().enumerate() {
        let action = format!("model:{}", c.function);
        let ctx = StepCtx {
            action: &action,
            ai_system_id,
            args: c.args.as_ref(),
            now_ms,
            keys,
            records,
            live,
        };
        let verdict = judge_step(&ctx, &hist, set_policies, state);
        let decision = if matches!(verdict.acting, Acting::Deny(_)) {
            Decision::Refused
        } else {
            Decision::Allowed
        };
        if let Acting::Warn(ids) = &verdict.acting {
            warnings.extend(ids.iter().cloned());
        }
        if let (Decision::Refused, None, Acting::Deny(id)) =
            (decision, &refused_by, &verdict.acting)
        {
            refused_by = Some(id.clone());
        }
        let mut event = RunEvent {
            seq: first_seq + i as u32,
            action: action.clone(),
            ai_system_id: ai_system_id.to_owned(),
            decision,
            phase: Phase::Request,
            state: State::Final,
            provenance: Provenance::GatewayObserved,
            requested_at_ms: now_ms,
            completed_at_ms: None,
            inputs: run_facts::record_inputs(
                &input_pointers(set_policies, &action),
                c.args.as_ref(),
                keys,
            ),
            facts: BTreeMap::new(),
            facts_state: run_history::FactsState::None,
            proxy_log_id: log_id.to_owned(),
            inputs_hmac_kid: None,
            facts_hmac_kid: None,
            final_reason: None,
            activation_ids: live.iter().map(|a| a.id.clone()).collect(),
        };
        event.inputs_hmac_kid = run_facts::hmac_kid(&event.inputs, keys);
        hist.hot.push(event.clone());
        out.push(ModelCallVerdict {
            action,
            verdict,
            event,
        });
    }
    ModelCallsVerdict {
        calls: out,
        refused_by,
        warnings: warnings.into_iter().collect(),
    }
}

// ---------------------------------------------------------------------------
// Inputs, named actions, protected actions
// ---------------------------------------------------------------------------

/// The argument pointers a step of `action` records (`pointer → sensitive`):
/// every `event_input` of an enabled policy's `event` or `invalidated_by`
/// on this action; sensitive when any pair naming it is; the first eight in
/// byte order.
pub fn input_pointers(policies: &[&CompiledPolicy], action: &str) -> BTreeMap<String, bool> {
    let mut out: BTreeMap<String, bool> = BTreeMap::new();
    for p in policies.iter().filter(|p| p.enabled) {
        // A capped kind records its own pointers; `consumes` records none
        // (its record argument is the clear id, never recorded).
        if let Some(c) = &p.capped {
            for (ptr, sensitive) in c.input_pointers(action) {
                let s = out.entry(ptr).or_insert(false);
                *s = *s || sensitive;
            }
        }
        let matchers = if p.capped.is_some() || p.consumes.is_some() {
            None
        } else {
            Some(std::iter::once(&p.event).chain(p.invalidated_by.as_ref()))
        };
        for m in matchers.into_iter().flatten() {
            if m.action != action {
                continue;
            }
            for pair in &m.pairs {
                if let Side::Input(ptr) = &pair.side {
                    let s = out.entry(ptr.clone()).or_insert(false);
                    *s = *s || pair.sensitive;
                }
            }
            // What an event condition reads of the event's own step.
            if let Some(c) = m.condition.as_ref().and_then(Condition::compiled) {
                for ptr in &c.refs.event_input_paths {
                    out.entry(ptr.clone()).or_insert(false);
                }
            }
        }
        // What a rule condition reads of a step it applies to, so a recorded
        // step replays to the same decision.
        if p.applies(action)
            && let Some(c) = p.condition.as_ref().and_then(Condition::compiled)
        {
            for ptr in &c.refs.arg_paths {
                out.entry(ptr.clone()).or_insert(false);
            }
        }
    }
    out.into_iter()
        .take(run_facts::INPUT_POINTERS_PER_ACTION)
        .collect()
}

/// The action patterns a set of rules (as written) references: the patterns
/// whose steps are appended durably and synchronously.
pub fn referenced_patterns(rules: &[Value]) -> Vec<String> {
    let mut pats = BTreeSet::new();
    for r in rules {
        for a in [
            &r["applies_to"]["action"],
            &r["event"]["action"],
            &r["invalidated_by"]["action"],
        ] {
            if let Some(a) = a.as_str() {
                pats.insert(a.to_owned());
            }
        }
    }
    pats.into_iter().collect()
}

/// The named rows after a policy write: the referenced patterns, a pattern
/// already named keeping its time, a new one named `now_ms`; with the
/// inserted and the deleted patterns.
pub fn named_rows(
    before: &[NamedPattern],
    rules: &[Value],
    now_ms: i64,
) -> (Vec<NamedPattern>, Vec<String>, Vec<String>) {
    let pats = referenced_patterns(rules);
    let old: BTreeMap<&str, i64> = before
        .iter()
        .map(|n| (n.pattern.as_str(), n.named_at_ms))
        .collect();
    let rows = pats
        .iter()
        .map(|p| NamedPattern {
            pattern: p.clone(),
            named_at_ms: old.get(p.as_str()).copied().unwrap_or(now_ms),
        })
        .collect();
    let inserted = pats
        .iter()
        .filter(|p| !old.contains_key(p.as_str()))
        .cloned()
        .collect();
    let deleted = old
        .keys()
        .filter(|p| !pats.iter().any(|x| x == *p))
        .map(|p| (*p).to_owned())
        .collect();
    (rows, inserted, deleted)
}

/// Whether a step of `action` is a named step (appended durably and
/// synchronously).
pub fn is_named(rows: &[NamedPattern], action: &str) -> bool {
    rows.iter().any(|r| glob_match(&r.pattern, action))
}

/// What protection reads of a policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectRule<'a> {
    pub applies_to: &'a str,
    pub effect: Effect,
    pub mode: Mode,
    pub enabled: bool,
}

fn enforces(r: &ProtectRule<'_>) -> bool {
    r.enabled
        && r.mode == Mode::Enforce
        && matches!(r.effect, Effect::Deny | Effect::ApprovalRequired)
}

/// An enabled, enforced run policy that denies or holds: run continuity's
/// lifecycle default then applies to the system.
pub fn has_enforce_rule(rules: &[ProtectRule<'_>]) -> bool {
    rules.iter().any(enforces)
}

/// Whether a step is a protected action because of a run policy: an action
/// (a tool, skill or agent call) or a model call (`llm:<model>`) matched by
/// an enforced deny or hold policy's `applies_to`. A `model:` rule protects
/// nothing.
pub fn run_policy_protects(rules: &[ProtectRule<'_>], model_call: bool, action: &str) -> bool {
    if model_call {
        if !action.starts_with("llm:") {
            return false;
        }
    } else if is_model_action(action) {
        return false;
    }
    rules
        .iter()
        .any(|r| enforces(r) && !is_model_action(r.applies_to) && glob_match(r.applies_to, action))
}

// ---------------------------------------------------------------------------
// Refusals
// ---------------------------------------------------------------------------

/// What a refusal is rendered from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusalCtx {
    pub policy_id: String,
    pub policy_version: i32,
    pub kind: Kind,
    pub reason: Reason,
    pub message: String,
    /// What the refused step is missing (`PolicyVerdict::missing`).
    pub missing_action: Option<String>,
    /// The clause after the policy id (`PolicyVerdict::clause`).
    pub clause: Option<String>,
    /// The published limit (`history_limit_reached`).
    pub limit: Option<Limit>,
    /// The rebuild waits for a lost row (`rebuilding`).
    pub lost_row: bool,
}

/// A run-policy refusal as every family carries it.
#[derive(Debug, Clone, PartialEq)]
pub struct RunPolicyRefusal {
    pub status: u16,
    pub code: &'static str,
    /// The sentence after `"<code>: "`.
    pub sentence: String,
    /// The `run_requirement` member.
    pub member: Value,
    pub requirement_header: String,
    pub retry_after: Option<u32>,
}

pub const HEADER_REQUIREMENT: &str = "brutor-run-requirement";

impl RunPolicyRefusal {
    /// Render the refusal of `c`.
    pub fn render(c: &RefusalCtx) -> Self {
        let id = &c.policy_id;
        let (status, code, anchor, sentence, retry, member_msg) = if c.reason.is_unavailable() {
            let s = match c.reason {
                Reason::Unavailable => format!(
                    "the run's history cannot be read, so run policy '{id}' cannot be decided; retry"
                ),
                Reason::Rebuilding => {
                    "the run's history is being rebuilt; retry in a few seconds".into()
                }
                Reason::Contended => {
                    "the run's history changed while this call was judged; retry".into()
                }
                Reason::Compacting => "the run's history is being compacted; retry".into(),
                Reason::DurableAppendFailed => {
                    "the step could not be recorded durably, so it was not run; retry".into()
                }
                _ => format!("run policy '{id}' cannot be read"),
            };
            let retry = if c.reason == Reason::Rebuilding && c.lost_row {
                5
            } else {
                1
            };
            (
                503,
                "RUN_HISTORY_UNAVAILABLE",
                "#run_history_unavailable",
                s,
                Some(retry),
                None,
            )
        } else {
            let s = match c.reason {
                Reason::HistoryLimitReached => format!(
                    "this run reached the run history limit of {}; start a new run (run policy '{id}')",
                    c.limit.unwrap_or(Limit::Events).text()
                ),
                Reason::HistoryIncomplete => format!(
                    "rows of this run's history were lost, so run policy '{id}' cannot be decided for it; start a new run"
                ),
                _ => match &c.clause {
                    Some(clause) => format!("{} (run policy '{id}'; {clause})", c.message),
                    None => format!("{} (run policy '{id}')", c.message),
                },
            };
            (
                403,
                "RUN_POLICY_DENIED",
                "#run_policy_denied",
                s,
                None,
                Some(c.message.clone()),
            )
        };
        let missing = (status == 403
            && matches!(c.kind, Kind::Requires | Kind::OncePer | Kind::Consumes))
        .then(|| c.missing_action.clone())
        .flatten();
        let docs_url = if c.kind == Kind::Consumes && status == 403 {
            format!("{}{}", consumes::DOCS_BASE, c.reason.as_str())
        } else {
            format!("{DOCS_BASE}{anchor}")
        };
        let member = json!({
            "policy_id": id,
            "policy_version": c.policy_version,
            "kind": c.kind.as_str(),
            "missing": missing,
            "reason": c.reason.as_str(),
            "message": member_msg,
            "docs_url": docs_url,
        });
        Self {
            status,
            code,
            sentence,
            member,
            requirement_header: id.clone(),
            retry_after: retry,
        }
    }

    /// The message every envelope carries.
    pub fn message(&self) -> String {
        format!("{}: {}", self.code, self.sentence)
    }

    /// The refusal for the surfaces' shared envelope module.
    pub fn to_refusal(&self) -> crate::services::refusal_envelope::Refusal<'static> {
        use axum::http::{HeaderName, HeaderValue, StatusCode};
        crate::services::refusal_envelope::Refusal {
            status: StatusCode::from_u16(self.status).unwrap_or(StatusCode::FORBIDDEN),
            code: self.code,
            sentence: self.sentence.clone(),
            member: Some(("run_requirement", self.member.clone())),
            detail_type: Some("type.brutor.ai/RunRequirement"),
            fields: Vec::new(),
            header: HeaderValue::from_str(&self.requirement_header)
                .ok()
                .map(|v| (HeaderName::from_static(HEADER_REQUIREMENT), v)),
        }
    }

    /// The MCP answer of a `RUN_POLICY_DENIED`: a JSON-RPC result the model
    /// sees (`isError: true`), so it can do the missing step. A 503 is not
    /// a tool result: `None`.
    pub fn mcp_tool_result(&self, id: &Value) -> Option<Value> {
        (self.status == 403).then(|| {
            json!({"jsonrpc": "2.0", "id": id, "result": {
                "content": [{"type": "text", "text": self.message()}],
                "isError": true,
                "structuredContent": {"run_requirement": self.member},
            }})
        })
    }

    /// The refused step's row: `error_type` and the logged status.
    pub fn row_error_type(&self) -> &'static str {
        if self.status == 403 {
            ROW_ERROR_POLICY
        } else {
            ROW_ERROR_HISTORY
        }
    }
}

/// The `error_type` of a step a run policy refused.
pub const ROW_ERROR_POLICY: &str = "run_policy";
/// The `error_type` of a step refused because its run's history cannot be
/// read or written for an enforced policy.
pub const ROW_ERROR_HISTORY: &str = "run_history";

/// The header a step that enforced `warn` policies proceeds with.
pub const HEADER_WARNING: &str = "brutor-run-policy-warning";

/// Name the enforced `warn` policies that judged a dispatched step on its
/// answer (`value` from `StepRecord::warning_header`); nothing when none did.
pub fn stamp_warning(headers: &mut axum::http::HeaderMap, value: Option<&str>) {
    if let Some(v) = value.and_then(|v| axum::http::HeaderValue::from_str(v).ok()) {
        headers.insert(axum::http::HeaderName::from_static(HEADER_WARNING), v);
    }
}

/// The value of [`HEADER_WARNING`]: the warning policies, sorted, joined
/// by commas.
pub fn warning_header(ids: &[String]) -> String {
    let mut ids: Vec<&str> = ids.iter().map(String::as_str).collect();
    ids.sort_unstable();
    ids.dedup();
    ids.join(",")
}

/// What a hold that run policies joined records beside the grants' and
/// argument bands' reasons: the holding policies, sorted.
pub fn hold_metadata(holding: &[String]) -> Value {
    let mut ids: Vec<&str> = holding.iter().map(String::as_str).collect();
    ids.sort_unstable();
    ids.dedup();
    json!({"run_policy_ids": ids})
}

// ---------------------------------------------------------------------------
// Decision records
// ---------------------------------------------------------------------------

/// One applicable policy's decision on one step, as `run_policy_decisions`
/// keeps it and the step's row seals it (`proxy_logs.run_policy_decisions`,
/// in the audit chain): exactly these members, `reason` and
/// `correlation_ref` left out when there is none, `decided_at` in UTC with
/// microseconds.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DecisionRecord {
    pub seq: u32,
    pub policy_id: String,
    pub policy_version: i32,
    pub ai_system_id: String,
    pub kind: String,
    pub mode: String,
    pub verdict: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Ascending, at most 64.
    pub relied_on_seqs: Vec<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation_ref: Option<String>,
    /// `YYYY-MM-DDTHH:MM:SS.ffffffZ`.
    pub decided_at: String,
}

/// A decision time in the sealed form: UTC, six fraction digits, `Z`. A
/// time outside the representable range is the sentinel this form has
/// always carried for one (chrono's earliest instant).
pub fn sealed_time(ms: i64) -> String {
    match brutor_time::UtcDateTime::from_unix_millis(ms) {
        Some(t) => t.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string(),
        None => SEALED_TIME_OUT_OF_RANGE.to_string(),
    }
}

/// [`sealed_time`] of a time outside the range.
const SEALED_TIME_OUT_OF_RANGE: &str = "-262143-01-01T00:00:00.000000Z";

impl DecisionRecord {
    /// The record of `v` on the step whose event is `seq`, decided by
    /// `ai_system_id`'s set at `decided_at_ms`.
    pub fn of(seq: u32, ai_system_id: &str, decided_at_ms: i64, v: &PolicyVerdict) -> Self {
        Self {
            seq,
            policy_id: v.policy_id.clone(),
            policy_version: v.policy_version,
            ai_system_id: ai_system_id.to_owned(),
            kind: v.kind.as_str().into(),
            mode: v.mode.as_str().into(),
            verdict: v.verdict.as_str().into(),
            reason: v.reason.map(|r| r.as_str().into()),
            relied_on_seqs: v.relied_on.clone(),
            correlation_ref: v.correlation_ref.clone(),
            decided_at: sealed_time(decided_at_ms),
        }
    }
}

/// The sealed form of a step's decisions: ordered by `(seq, policy_id)`,
/// `None` when no policy applied (the column stays NULL).
pub fn sealed_decisions(records: &[DecisionRecord]) -> Option<Value> {
    if records.is_empty() {
        return None;
    }
    let mut sorted: Vec<&DecisionRecord> = records.iter().collect();
    sorted.sort_by(|a, b| (a.seq, a.policy_id.as_bytes()).cmp(&(b.seq, b.policy_id.as_bytes())));
    serde_json::to_value(sorted).ok()
}

// ---------------------------------------------------------------------------
// The policy set
// ---------------------------------------------------------------------------

/// An AI System's compiled policy set.
#[derive(Debug, Clone, PartialEq)]
pub struct CompiledSet {
    pub tenant_id: String,
    pub ai_system_id: String,
    /// Enabled policies, by id.
    pub policies: Vec<Arc<CompiledPolicy>>,
    pub unreadable: Vec<Unreadable>,
    pub extractors: Vec<Extractor>,
    /// The patterns whose steps are appended synchronously, with their time.
    pub named: Vec<NamedPattern>,
    /// The set's Redis epoch when it was loaded.
    pub epoch: u64,
    /// The fact-key versions the sensitive operands were prepared under.
    pub kids: Vec<String>,
    /// The AI System's A2A pending timeout setting (`None`: the default).
    pub a2a_pending_timeout_secs: Option<i64>,
    /// The delegations its outbound steps make, by agent card id: the
    /// system's declared `shared_service` dependency a card resolves
    /// through (the first by dependency id) and the delegate's AI System.
    pub delegations: BTreeMap<String, crate::services::run_history::Delegation>,
}

/// A step of a set with an unreadable policy that may apply to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyUnreadable {
    pub policy_id: String,
}

impl CompiledSet {
    /// Compile a system's stored rows.
    #[allow(clippy::too_many_arguments)]
    pub fn compile(
        tenant_id: &str,
        ai_system_id: &str,
        stored: &[StoredPolicy],
        extractors: Vec<Extractor>,
        named: Vec<NamedPattern>,
        provenances: &[String],
        keys: &FactsKeys,
        cards: &DependencyCards,
        epoch: u64,
    ) -> Self {
        let mut policies = Vec::new();
        let mut unreadable = Vec::new();
        for s in stored.iter().filter(|s| s.enabled) {
            match compile(s, &extractors, provenances, ai_system_id, keys, cards) {
                Ok(p) => policies.push(Arc::new(p)),
                Err(u) => {
                    tracing::error!(
                        ai_system_id,
                        policy_id = %u.id,
                        "a stored run policy cannot be compiled; the steps it may apply to are refused"
                    );
                    unreadable.push(u);
                }
            }
        }
        policies.sort_by(|a, b| a.id.as_bytes().cmp(b.id.as_bytes()));
        Self {
            tenant_id: tenant_id.to_owned(),
            ai_system_id: ai_system_id.to_owned(),
            policies,
            unreadable,
            extractors,
            named,
            epoch,
            kids: keys.kids().into_iter().map(str::to_owned).collect(),
            a2a_pending_timeout_secs: None,
            delegations: BTreeMap::new(),
        }
    }

    /// Every step of a governed AI System is recorded, whether or not a
    /// policy applies to it: a policy added mid-run then judges on the whole
    /// run, not only on what came after it.
    pub fn records(&self) -> bool {
        true
    }

    /// The enabled policies applying to a step of `action`, or the
    /// unreadable policy that may apply to it.
    pub fn applicable(&self, action: &str) -> Result<Vec<&CompiledPolicy>, PolicyUnreadable> {
        if let Some(u) = self.unreadable.iter().find(|u| u.may_apply(action)) {
            return Err(PolicyUnreadable {
                policy_id: u.id.clone(),
            });
        }
        Ok(self
            .policies
            .iter()
            .map(Arc::as_ref)
            .filter(|p| p.applies(action))
            .collect())
    }

    /// Every compiled policy (what a replay judges).
    pub fn all(&self) -> Vec<&CompiledPolicy> {
        self.policies.iter().map(Arc::as_ref).collect()
    }

    /// The policies the run's history keeps clauses for: every one that
    /// reads history (a `confines` reads none). What a compaction folds
    /// into, a rebuild summarises and a read reads.
    pub fn history_clauses(&self) -> Vec<&CompiledPolicy> {
        self.policies
            .iter()
            .map(Arc::as_ref)
            .filter(|p| p.kind.reads_history())
            .collect()
    }

    /// The actions `applicable` reads: the hot lists a step reads.
    pub fn referenced_actions(applicable: &[&CompiledPolicy]) -> Vec<String> {
        let set: BTreeSet<&str> = applicable.iter().flat_map(|p| p.reads()).collect();
        set.into_iter().map(str::to_owned).collect()
    }

    /// The argument pointers a step of `action` records.
    pub fn input_pointers(&self, action: &str) -> BTreeMap<String, bool> {
        input_pointers(&self.all(), action)
    }

    /// Whether a step of `action` is appended durably before it acts.
    pub fn is_named(&self, action: &str) -> bool {
        is_named(&self.named, action)
    }

    /// The system's extractor for `(action, phase)`.
    pub fn extractor(&self, action: &str, phase: ExtractorPhase) -> Option<&Extractor> {
        self.extractors
            .iter()
            .find(|e| e.action == action && e.phase == phase)
    }

    /// Protection's view of the set.
    pub fn protect_rules<'a>(&'a self) -> Vec<ProtectRule<'a>> {
        self.policies
            .iter()
            .flat_map(|p| p.protect_rules())
            .collect()
    }
}

/// The Redis key of a system's policy-set epoch: the control plane
/// increments it with every policy, extractor or named-action write, before
/// it publishes the invalidation.
pub fn epoch_key(tenant_id: &str, ai_system_id: &str) -> String {
    format!("brutor:runpol:epoch:{tenant_id}:{ai_system_id}")
}

/// The policy set could not be loaded: every step of the system that a
/// policy may apply to is refused (`policy_unreadable`); never "no
/// policies", and never cached.
#[derive(Debug, thiserror::Error)]
pub enum SetError {
    #[error("the run policies cannot be read: {0}")]
    Database(#[from] sqlx::Error),
    #[error("the policy-set epoch cannot be read: {0}")]
    Epoch(#[from] redis::RedisError),
    #[error(transparent)]
    Keys(#[from] run_facts::FactsKeyError),
}

/// Load and compile a system's set from the database, under the epoch read
/// first (a write that lands in between moves the epoch, so the set is
/// reloaded at its next use).
pub async fn load_set(
    pool: &sqlx::PgPool,
    redis: &mut crate::services::cache::usage_state::store::StoreConn,
    tenant_id: &str,
    ai_system_id: &str,
    provenances: &[String],
    keys: &FactsKeys,
) -> Result<CompiledSet, SetError> {
    let epoch: Option<u64> = redis::cmd("GET")
        .arg(epoch_key(tenant_id, ai_system_id))
        .query_async(redis)
        .await?;
    load_set_at(
        pool,
        tenant_id,
        ai_system_id,
        provenances,
        keys,
        epoch.unwrap_or(0),
    )
    .await
}

/// [`load_set`] at a known epoch: the database half.
async fn load_set_at(
    pool: &sqlx::PgPool,
    tenant_id: &str,
    ai_system_id: &str,
    provenances: &[String],
    keys: &FactsKeys,
    epoch: u64,
) -> Result<CompiledSet, SetError> {
    let rows: Vec<(String, String, Value, String, String, i32, bool)> = sqlx::query_as(
        "SELECT id, kind, definition, effect, mode, version, enabled FROM run_policies \
         WHERE tenant_id = $1 AND group_id = $2 AND enabled ORDER BY id",
    )
    .bind(tenant_id)
    .bind(ai_system_id)
    .fetch_all(pool)
    .await?;
    let stored: Vec<StoredPolicy> = rows
        .into_iter()
        .map(
            |(id, kind, definition, effect, mode, version, enabled)| StoredPolicy {
                id,
                kind,
                definition,
                effect,
                mode,
                version,
                enabled,
            },
        )
        .collect();
    let ex_rows: Vec<(String, String, Value)> = sqlx::query_as(
        "SELECT action, phase, facts FROM run_fact_extractors \
         WHERE tenant_id = $1 AND group_id = $2 ORDER BY action, phase",
    )
    .bind(tenant_id)
    .bind(ai_system_id)
    .fetch_all(pool)
    .await?;
    let mut extractors = Vec::new();
    let mut broken_extractor = false;
    // A stored extractor of a family this composition does not register (a
    // host tool's on a gateway without the runtime hooks) cannot be read.
    let sources = registered_sources(provenances);
    for (action, phase, facts) in ex_rows {
        match Extractor::from_json_registered(
            &json!({"action": action, "phase": phase, "facts": facts}),
            &sources,
        ) {
            Some(e) => extractors.push(e),
            None => {
                tracing::error!(ai_system_id, %action, %phase, "a stored fact extractor cannot be read");
                broken_extractor = true;
            }
        }
    }
    let named_rows: Vec<(String, UtcDateTime)> = sqlx::query_as(
        "SELECT pattern, named_at FROM run_policy_named_actions \
         WHERE tenant_id = $1 AND group_id = $2 ORDER BY pattern",
    )
    .bind(tenant_id)
    .bind(ai_system_id)
    .fetch_all(pool)
    .await?;
    let named = named_rows
        .into_iter()
        .map(|(pattern, at)| NamedPattern {
            pattern,
            named_at_ms: at.unix_millis(),
        })
        .collect();
    // The delegate cards a `consumes` policy's dependency resolves to: the
    // system's declared `shared_service` edges and their cards. A policy
    // reads the delegate's steps by the card's name (run policies name an
    // A2A step `a2a:<card name>`, the name the step is recorded under, as
    // the backtest's `CARDS_SQL` reads them); an outbound step finds its
    // delegation by the card's id (its canonical action `a2a:<card id>`),
    // with the delegate's AI System its delegate event records.
    let card_rows: Vec<(String, String, String, Option<String>)> = sqlx::query_as(
        "SELECT d.id, c.id, c.name, d.depends_on_system_id FROM ai_system_dependencies d \
           JOIN agent_cards c ON c.id = d.agent_card_id AND c.tenant_id = d.tenant_id \
          WHERE d.tenant_id = $1 AND d.ai_system_id = $2 AND d.role = 'shared_service' \
          ORDER BY d.id",
    )
    .bind(tenant_id)
    .bind(ai_system_id)
    .fetch_all(pool)
    .await?;
    let mut delegations = BTreeMap::new();
    for (dep, card_id, _, delegate) in &card_rows {
        if let Some(delegate) = delegate {
            delegations.entry(card_id.clone()).or_insert_with(|| {
                crate::services::run_history::Delegation {
                    dependency_id: dep.clone(),
                    delegate_system_id: delegate.clone(),
                }
            });
        }
    }
    let cards: DependencyCards = card_rows
        .into_iter()
        .map(|(dep, _, card_name, _)| (dep, card_name))
        .collect();
    let mut set = CompiledSet::compile(
        tenant_id,
        ai_system_id,
        &stored,
        extractors,
        named,
        provenances,
        keys,
        &cards,
        epoch,
    );
    set.a2a_pending_timeout_secs = sqlx::query_scalar::<_, Option<i32>>(
        "SELECT a2a_pending_timeout_seconds FROM resource_groups WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(ai_system_id)
    .fetch_optional(pool)
    .await?
    .flatten()
    .map(i64::from);
    set.delegations = delegations;
    if broken_extractor {
        // A fact the policies may rely on cannot be extracted: every
        // policy's steps are refused rather than judged without it.
        for p in std::mem::take(&mut set.policies) {
            set.unreadable.push(Unreadable {
                id: p.id.clone(),
                applies_to: Some(p.applies_to.clone()),
                mode: Some(p.mode),
            });
        }
    }
    refuse_unresolved_names(pool, tenant_id, &stored, &mut set).await?;
    Ok(set)
}

/// The MCP servers, skills and agent cards of a tenant, by the names run
/// policies write in their actions.
#[derive(Debug, Default)]
pub struct TenantNames {
    pub servers: BTreeSet<String>,
    pub skills: BTreeSet<String>,
    pub cards: BTreeSet<String>,
}

/// Whether the exact `action` names an MCP server, a skill or an agent card
/// the tenant does not have (`mcp:<server name>/...`, `skill:<name>`,
/// `a2a:<name>`, the object's part written without `*` or `?`). A pattern
/// over the object's name, and every other family, names nothing to check.
pub fn names_nothing(action: &str, names: &TenantNames) -> bool {
    let (object, known) = if let Some(rest) = action.strip_prefix("mcp:") {
        (
            rest.split_once('/').map_or(rest, |(server, _)| server),
            &names.servers,
        )
    } else if let Some(rest) = action.strip_prefix("skill:") {
        (rest, &names.skills)
    } else if let Some(rest) = action.strip_prefix("a2a:") {
        (rest, &names.cards)
    } else {
        return false;
    };
    !object.is_empty() && !object.contains(['*', '?']) && !known.contains(object)
}

/// The actions of a stored policy whose missing name would let a step the
/// policy was written to refuse through: its `applies_to`, `event`
/// (but a `requires` or a `consumes` rule's, whose missing event already
/// refuses), `invalidated_by` and `per` actions and an `exclusive` rule's
/// sides.
fn stored_actions(rule: &Value) -> Vec<&str> {
    let refuses_without_its_event = matches!(rule["kind"].as_str(), Some("requires" | "consumes"));
    let mut out: Vec<&str> = ["applies_to", "event", "invalidated_by", "per"]
        .iter()
        .filter(|k| !(refuses_without_its_event && **k == "event"))
        .filter_map(|k| rule[*k]["action"].as_str())
        .collect();
    if let Some(sides) = rule["sides"].as_array() {
        out.extend(sides.iter().filter_map(|s| s["action"].as_str()));
    }
    out
}

/// An enforced policy whose action names an MCP server, a skill or an agent
/// card the tenant does not have (deleted, renamed, misspelt) would match
/// no step of what it was written for, and its deny or limit would stop
/// applying: it is unreadable instead (fail closed), refusing the steps it
/// may apply to, every step of its family when the missing name is its
/// `applies_to` (the renamed object's steps carry another name). An audit
/// policy refuses nothing: it is logged.
async fn refuse_unresolved_names(
    pool: &sqlx::PgPool,
    tenant_id: &str,
    stored: &[StoredPolicy],
    set: &mut CompiledSet,
) -> Result<(), sqlx::Error> {
    let names_of = |sql: &'static str| async move {
        sqlx::query_scalar::<_, String>(sql)
            .bind(tenant_id)
            .fetch_all(pool)
            .await
            .map(|v| v.into_iter().collect::<BTreeSet<String>>())
    };
    let names = TenantNames {
        servers: names_of("SELECT name FROM mcp_servers WHERE tenant_id = $1").await?,
        skills: names_of("SELECT DISTINCT name FROM agent_skills WHERE tenant_id = $1").await?,
        cards: names_of("SELECT name FROM agent_cards WHERE tenant_id = $1").await?,
    };
    for policy in stored.iter().filter(|p| p.enabled) {
        let rule = policy.rule();
        let missing: Vec<&str> = stored_actions(&rule)
            .into_iter()
            .filter(|a| names_nothing(a, &names))
            .collect();
        if missing.is_empty() {
            continue;
        }
        if Mode::parse(&policy.mode) != Some(Mode::Enforce) {
            tracing::warn!(ai_system_id = %set.ai_system_id, policy_id = %policy.id, actions = ?missing, "an audit run policy names what the tenant does not have; it records nothing for it");
            continue;
        }
        let applies_to = rule["applies_to"]["action"].as_str().map(|a| {
            if missing.contains(&a) {
                format!("{}:*", a.split_once(':').map_or(a, |(family, _)| family))
            } else {
                a.to_owned()
            }
        });
        tracing::error!(ai_system_id = %set.ai_system_id, policy_id = %policy.id, actions = ?missing, "an enforced run policy names what the tenant does not have; the steps it may apply to are refused (fail closed)");
        set.policies.retain(|p| p.id != policy.id);
        set.unreadable.retain(|u| u.id != policy.id);
        set.unreadable.push(Unreadable {
            id: policy.id.clone(),
            applies_to,
            mode: Some(Mode::Enforce),
        });
    }
    Ok(())
}

/// The per-system cache of compiled sets: 30 s, dropped by the
/// `run_policy` invalidation, and checked against the set's epoch on every
/// use ([`SetCache::get`] reads it; the append checks it again atomically).
pub struct SetCache {
    cache: moka::future::Cache<(String, String), Arc<CompiledSet>>,
}

impl Default for SetCache {
    fn default() -> Self {
        Self::new()
    }
}

impl SetCache {
    pub fn new() -> Self {
        Self {
            cache: moka::future::Cache::builder()
                .max_capacity(10_000)
                .time_to_live(std::time::Duration::from_secs(SET_CACHE_SECS))
                .support_invalidation_closures()
                .build(),
        }
    }

    /// The system's set: the cached one when its epoch and key versions are
    /// current, else a fresh load. An error is returned, never cached.
    pub async fn get(
        &self,
        pool: &sqlx::PgPool,
        redis: &mut crate::services::cache::usage_state::store::StoreConn,
        tenant_id: &str,
        ai_system_id: &str,
        provenances: &[String],
        keys: &FactsKeys,
    ) -> Result<Arc<CompiledSet>, SetError> {
        let id = (tenant_id.to_owned(), ai_system_id.to_owned());
        if let Some(set) = self.cache.get(&id).await {
            let epoch: Option<u64> = redis::cmd("GET")
                .arg(epoch_key(tenant_id, ai_system_id))
                .query_async(redis)
                .await?;
            let kids: Vec<&str> = keys.kids();
            if epoch.unwrap_or(0) == set.epoch && set.kids.iter().map(String::as_str).eq(kids) {
                return Ok(set);
            }
        }
        let set =
            Arc::new(load_set(pool, redis, tenant_id, ai_system_id, provenances, keys).await?);
        self.cache.insert(id, set.clone()).await;
        Ok(set)
    }

    /// Drop a system's set (the `run_policy` invalidation), or every set of
    /// the tenant when `ai_system_id` is `None`.
    /// The set on a gateway without a shared store: no epoch to check, so a
    /// set is kept for [`SET_CACHE_SECS`] unless the invalidation drops it.
    /// Such a gateway is one replica, which control's change notifications
    /// reach directly.
    pub async fn get_unshared(
        &self,
        pool: &sqlx::PgPool,
        tenant_id: &str,
        ai_system_id: &str,
        provenances: &[String],
        keys: &FactsKeys,
    ) -> Result<Arc<CompiledSet>, SetError> {
        let id = (tenant_id.to_owned(), ai_system_id.to_owned());
        if let Some(set) = self.cache.get(&id).await
            && set.kids.iter().map(String::as_str).eq(keys.kids())
        {
            return Ok(set);
        }
        let set = Arc::new(load_set_at(pool, tenant_id, ai_system_id, provenances, keys, 0).await?);
        self.cache.insert(id, set.clone()).await;
        Ok(set)
    }

    /// Drop every set (a resubscribe may have missed a change).
    pub fn invalidate_all(&self) {
        self.cache.invalidate_all();
    }

    pub async fn invalidate(&self, tenant_id: &str, ai_system_id: Option<&str>) {
        match ai_system_id {
            Some(sys) => {
                self.cache
                    .invalidate(&(tenant_id.to_owned(), sys.to_owned()))
                    .await;
            }
            None => {
                let t = tenant_id.to_owned();
                if let Err(e) = self.cache.invalidate_entries_if(move |k, _| k.0 == t) {
                    // Cannot happen (closures are enabled at build); if it
                    // did, drop every set rather than keep a stale one.
                    tracing::error!(error = %e, "run policy set invalidation; dropping every set");
                    self.cache.invalidate_all();
                }
            }
        }
    }
}

/// The gateway's policy sets: one cache per process, dropped per AI System by
/// the `run_policy` invalidation (`cache::mod`), checked against the
/// system's epoch on every hit.
pub fn sets() -> &'static SetCache {
    static SETS: std::sync::LazyLock<SetCache> = std::sync::LazyLock::new(SetCache::new);
    &SETS
}

impl CompiledSet {
    /// A history-keeping AI System: one with a run policy (enabled or not,
    /// readable or not) or a fact extractor. Its every step is recorded;
    /// any other system's steps cost one cached lookup and write nothing.
    pub fn keeps_history(&self) -> bool {
        !self.policies.is_empty() || !self.unreadable.is_empty() || !self.extractors.is_empty()
    }
}

impl RunPolicyRefusal {
    /// The canonical envelope of the refusal, with `Retry-After` on a 503.
    pub fn canonical(&self) -> axum::response::Response {
        self.with_retry(crate::services::refusal_envelope::canonical(
            &self.to_refusal(),
        ))
    }

    /// The coded envelope `{"error": "<sentence>", "code", "run_requirement"}`
    /// (the skills family), with its header and `Retry-After`.
    pub fn coded_response(&self) -> axum::response::Response {
        use crate::services::refusal_envelope;
        let refusal = self.to_refusal();
        let mut body = json!({"error": refusal.message()});
        refusal_envelope::attach(&mut body, &refusal);
        let mut response =
            axum::response::IntoResponse::into_response((refusal.status, axum::Json(body)));
        refusal_envelope::attach_header(&mut response, &refusal);
        self.with_retry(response)
    }

    /// `response` with the refusal's `Retry-After`, when it has one.
    pub fn with_retry(&self, mut response: axum::response::Response) -> axum::response::Response {
        if let Some(secs) = self.retry_after {
            response.headers_mut().insert(
                axum::http::header::RETRY_AFTER,
                axum::http::HeaderValue::from(secs),
            );
        }
        response
    }

    /// The refusal's requirement header, for an answer built by hand (the
    /// MCP tool result).
    pub fn requirement_header(&self) -> Option<(axum::http::HeaderName, axum::http::HeaderValue)> {
        axum::http::HeaderValue::from_str(&self.requirement_header)
            .ok()
            .map(|v| (axum::http::HeaderName::from_static(HEADER_REQUIREMENT), v))
    }
}

/// Put a step's decision records on its row: the records the writer stores
/// in `run_policy_decisions` and the sealed column built from the same
/// records, so the two cannot differ. Set before the row reaches the writer
/// (the writer seals the row when it stamps the batch).
pub fn attach_decisions(log: &mut crate::models::db::ProxyLogInsert, records: &[DecisionRecord]) {
    log.run_policy_decisions = sealed_decisions(records);
    log.run_policy_decision_records = records.to_vec();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_exact_action_on_a_missing_server_skill_or_card_names_nothing() {
        let names = TenantNames {
            servers: ["crm".to_string()].into(),
            skills: ["refunds".to_string()].into(),
            cards: ["kyc-agent".to_string()].into(),
        };
        for gone in [
            "mcp:old-crm/refund",
            "skill:old",
            "a2a:old-agent",
            "mcp:old-crm/*",
        ] {
            assert!(names_nothing(gone, &names), "{gone}");
        }
        for fine in [
            "mcp:crm/refund",
            "mcp:crm/*",
            "mcp:*/refund",
            "mcp:cr?/x",
            "skill:refunds",
            "skill:*",
            "a2a:kyc-agent",
            "system:search",
            "llm:gpt",
        ] {
            assert!(!names_nothing(fine, &names), "{fine}");
        }
    }

    /// The sealed form is signed: its digits never change. A time outside
    /// the range is the sentinel it has always been.
    #[test]
    fn sealed_time_writes_six_fraction_digits_and_its_sentinel() {
        assert_eq!(
            sealed_time(1_796_126_400_123),
            "2026-12-01T12:00:00.123000Z"
        );
        assert_eq!(sealed_time(0), "1970-01-01T00:00:00.000000Z");
        assert_eq!(sealed_time(-1), "1969-12-31T23:59:59.999000Z");
        assert_eq!(sealed_time(i64::MAX), "-262143-01-01T00:00:00.000000Z");
        assert_eq!(sealed_time(i64::MIN), "-262143-01-01T00:00:00.000000Z");
    }

    #[test]
    fn glob_matches_star_and_question_mark_only() {
        assert!(glob_match("mcp:crm/export_*", "mcp:crm/export_all"));
        assert!(glob_match("mcp:crm/export_*", "mcp:crm/export_"));
        assert!(!glob_match("mcp:crm/export_*", "mcp:crm/import"));
        assert!(glob_match("llm:gpt-4?", "llm:gpt-4o"));
        assert!(!glob_match("llm:gpt-4?", "llm:gpt-4"));
        assert!(glob_match("a*b*c", "aXXbYYc"));
        assert!(!glob_match("a*b*c", "aXXbYY"));
        assert!(glob_match("[x]", "[x]"));
        // `?` is one character, never the separator.
        assert!(!glob_match("mcp:crm?tool", "mcp:crm/tool"));
        assert!(glob_match("mcp:crm/too?", "mcp:crm/tool"));
        assert!(!glob_match("mcp:a?b", "mcp:a/b"));
        assert!(glob_match("mcp:a*b", "mcp:a/b"), "a star still crosses it");
        assert!(!glob_match("?", "/"));
        assert!(!glob_match("[x]", "x"));
    }

    #[test]
    fn within_takes_hours_minutes_seconds_in_order() {
        assert_eq!(within_secs("PT30M"), Some(1800));
        assert_eq!(within_secs("PT1H30M5S"), Some(5405));
        assert_eq!(within_secs("PT24H"), Some(86_400));
        assert_eq!(within_secs("PT25H"), None);
        assert_eq!(within_secs("PT0S"), None);
        assert_eq!(within_secs("PT"), None);
        assert_eq!(within_secs("PT5S1M"), None);
        assert_eq!(within_secs("P1D"), None);
        assert_eq!(within_secs("PT99999999999999999999H"), None);
    }

    #[test]
    fn strictest_wins_and_names_the_lowest_id() {
        let v = |id: &str, mode, verdict| PolicyVerdict {
            policy_id: id.into(),
            policy_version: 1,
            kind: Kind::Requires,
            mode,
            verdict,
            reason: None,
            relied_on: vec![],
            correlation_ref: None,
            missing: None,
            message: String::new(),
            clause: None,
        };
        let per = [
            v("b", Mode::Enforce, Verdict::Deny),
            v("a", Mode::Enforce, Verdict::Deny),
            v("0", Mode::Audit, Verdict::Deny),
            v("c", Mode::Enforce, Verdict::ApprovalRequired),
        ];
        assert_eq!(compose(&per), Acting::Deny("a".into()));
        let per = [v("x", Mode::Audit, Verdict::Deny)];
        assert_eq!(compose(&per), Acting::Pass);
    }

    #[test]
    fn decisions_seal_in_seq_then_id_order_and_null_when_none() {
        assert_eq!(sealed_decisions(&[]), None);
        let r = |seq, id: &str| DecisionRecord {
            seq,
            policy_id: id.into(),
            policy_version: 1,
            ai_system_id: "sys".into(),
            decided_at: sealed_time(1_796_126_400_123),
            kind: "requires".into(),
            mode: "enforce".into(),
            verdict: "pass".into(),
            reason: None,
            relied_on_seqs: vec![1],
            correlation_ref: None,
        };
        let v = sealed_decisions(&[r(2, "a"), r(1, "b"), r(1, "a")]).unwrap();
        let order: Vec<(u64, &str)> = v
            .as_array()
            .unwrap()
            .iter()
            .map(|x| (x["seq"].as_u64().unwrap(), x["policy_id"].as_str().unwrap()))
            .collect();
        assert_eq!(order, vec![(1, "a"), (1, "b"), (2, "a")]);
        assert!(v[0].get("reason").is_none());
        assert_eq!(v[0]["decided_at"], "2026-12-01T12:00:00.123000Z");
    }

    fn denial(reason: Reason) -> RunPolicyRefusal {
        RunPolicyRefusal::render(&RefusalCtx {
            policy_id: "verify-first".into(),
            policy_version: 2,
            kind: Kind::Requires,
            reason,
            message: "Verify first.".into(),
            missing_action: Some("mcp:srv/verify".into()),
            clause: None,
            limit: None,
            lost_row: false,
        })
    }

    async fn body_of(r: axum::response::Response) -> (u16, axum::http::HeaderMap, Value) {
        use http_body_util::BodyExt;
        let status = r.status().as_u16();
        let headers = r.headers().clone();
        let bytes = r.into_body().collect().await.unwrap().to_bytes();
        (status, headers, serde_json::from_slice(&bytes).unwrap())
    }

    /// The skills family's coded envelope and the canonical one carry the
    /// member and the requirement header; a 503 adds `Retry-After`.
    #[tokio::test]
    async fn the_envelopes_carry_the_member_the_header_and_the_retry() {
        let (status, headers, body) = body_of(denial(Reason::NoEvent).coded_response()).await;
        assert_eq!(status, 403);
        assert_eq!(body["code"], "RUN_POLICY_DENIED");
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .starts_with("RUN_POLICY_DENIED: Verify first.")
        );
        assert_eq!(body["run_requirement"]["missing"], "mcp:srv/verify");
        assert_eq!(headers["brutor-run-requirement"], "verify-first");
        assert!(headers.get("retry-after").is_none());

        let (status, headers, body) = body_of(denial(Reason::Unavailable).canonical()).await;
        assert_eq!(status, 503);
        assert_eq!(body["error"]["code"], "RUN_HISTORY_UNAVAILABLE");
        assert_eq!(body["error"]["run_requirement"]["reason"], "unavailable");
        assert_eq!(body["error"]["run_requirement"]["missing"], Value::Null);
        assert_eq!(headers["retry-after"], "1");
        assert!(
            denial(Reason::Unavailable)
                .mcp_tool_result(&json!(1))
                .is_none()
        );
        let tool = denial(Reason::NoEvent).mcp_tool_result(&json!(7)).unwrap();
        assert_eq!(tool["result"]["isError"], true);
        assert_eq!(tool["id"], 7);
    }

    /// The sealed column and the records come from the same records.
    #[test]
    fn the_sealed_column_and_the_records_are_the_same_decisions() {
        let mut log = crate::services::proxy_logger::build_proxy_log(
            "mcp",
            &crate::models::auth::make_auth_context(crate::models::auth::AuthType::ApiKey, "t"),
            "POST",
            "/mcp",
            None,
            None,
            200,
            1.0,
            true,
            None,
            "c",
        );
        let v = PolicyVerdict {
            policy_id: "b".into(),
            policy_version: 1,
            kind: Kind::Requires,
            mode: Mode::Enforce,
            verdict: Verdict::Pass,
            reason: None,
            relied_on: vec![1],
            correlation_ref: None,
            missing: None,
            message: String::new(),
            clause: None,
        };
        let records = [
            DecisionRecord::of(2, "sys", 0, &v),
            DecisionRecord::of(
                2,
                "sys",
                0,
                &PolicyVerdict {
                    policy_id: "a".into(),
                    ..v.clone()
                },
            ),
        ];
        attach_decisions(&mut log, &records);
        assert_eq!(log.run_policy_decision_records, records.to_vec());
        assert_eq!(log.run_policy_decisions, sealed_decisions(&records));
        assert_eq!(
            log.run_policy_decisions.as_ref().unwrap()[0]["policy_id"],
            "a"
        );
        let mut empty = log.clone();
        attach_decisions(&mut empty, &[]);
        assert_eq!(empty.run_policy_decisions, None);
    }
}
