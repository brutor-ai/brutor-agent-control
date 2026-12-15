// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The bounded CEL profile: the one place the gateway compiles and
//! evaluates CEL.
//!
//! Three profiles share one engine (the `cel` crate) and one function list:
//!
//! * `ledger`: the Continuous Assurance Checks, over the pinned `run` facts
//!   of a finished run (`services::assurance_checks`). Free identifiers and
//!   named functions come from the crate's reference list; like a run
//!   policy, comprehensions do not nest, a `matches` pattern is a literal
//!   that compiles, and the worst-case cost of one evaluation is estimated
//!   statically and capped ([`LEDGER_MAX_COST`]). The estimate holds at run
//!   time because a run fact larger than the profile presents
//!   ([`LEDGER_MAX_VALUE_BYTES`], [`LEDGER_MAX_RANGE`]) is absent from the
//!   `run` context, and the checks of one run share a budget
//!   ([`LedgerBudget`]).
//! * `run_policy_rule`: a run policy's `condition`, judged against the
//!   pending step (`action`, `principal`, `chain`, `time`).
//! * `run_policy_event`: a matcher's `condition`, judged against one
//!   candidate event (`event`) and, where the matcher is judged at decision
//!   time, the pending step.
//!
//! The run-policy profiles are stricter at compile time, because a run
//! policy is enforcement: the expression depth is capped, comprehensions do
//! not nest, every argument, input and fact a condition reads is a literal
//! path (so the gateway records exactly those values and a decision
//! replays), a `matches` pattern is a literal that compiles, nothing marked
//! sensitive is read, and the worst-case cost of one evaluation is
//! estimated statically and capped.
//!
//! At run time a condition never decides alone: an error, a non-boolean
//! result or an exhausted budget resolves to whichever value makes its rule
//! stricter ([`restrictive`]). The candidate events of a matcher are
//! narrowed by a native index before any CEL runs ([`CandidateIndex`]), and
//! their evaluation is bounded by a cost budget per matcher and decision
//! ([`MatcherBudget`]), not by a count: a cheap condition looks back over
//! many more events than an expensive one.
//!
//! No time function reads a clock: time comes from the `time` variable, so
//! a decision replays to the same verdict.
//!
//! `+` takes no map, as the CEL specification defines it: the crate's list
//! `+` accepts any iterable on its right, so `[1] + m` would append the
//! map's keys in its hash order, which differs from one evaluation to the
//! next. A map literal beside `+` is refused at compile time and any other
//! map at evaluation, both as `no_matching_overload` ([`add_of`]).

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, LazyLock};

use cel::common::ast::{EntryExpr, Expr, LiteralValue, operators};
use cel::common::types::Kind;
use cel::extractors::This;
use cel::{ExecutionError, FunctionContext, IdedExpr, Value as CelValue};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

// ---------------------------------------------------------------------------
// Published limits
// ---------------------------------------------------------------------------

/// Source length of one expression, in bytes.
pub const MAX_EXPRESSION_BYTES: usize = 4096;
/// AST nesting of a run-policy condition.
pub const MAX_DEPTH: usize = 32;
/// Distinct argument and input paths one run-policy condition reads.
pub const MAX_CONDITION_ARG_PATHS: usize = 16;
/// Length of a `matches` pattern, in bytes.
pub const MAX_PATTERN_BYTES: usize = 256;
/// Rules with at least one event condition, per AI System.
pub const MAX_EVENT_CONDITION_RULES: usize = 8;
/// What one decision may spend on event conditions, in cost units (one unit
/// is about 50 ns of evaluation). The matchers of a decision that carry a
/// condition share it equally ([`MatcherBudget::share`]): the bound holds
/// whatever the policies, and no policy's share depends on their order.
pub const DECISION_EVENT_COST_BUDGET: u64 = 10_240;
/// What one matcher may spend in one decision, at most. A matcher evaluates
/// its condition over the candidate events, newest first, while the next
/// evaluation fits its share; the rest resolve restrictively
/// (`condition_budget`). A cheap condition is evaluated over many more
/// candidates than an expensive one.
pub const MATCHER_COST_BUDGET: u64 = 4_096;
/// What the rule conditions of one AI System may cost together, in cost
/// units: each is evaluated once per step its rule applies to.
pub const MAX_RULE_CONDITION_COST_PER_SYSTEM: u64 = 6_144;
/// The estimated worst-case cost of one evaluation of a rule condition, in
/// cost units. A condition above it is refused when it is saved.
pub const MAX_RULE_CONDITION_COST: u64 = MAX_RULE_CONDITION_COST_PER_SYSTEM;
/// The same for an event condition: one evaluation must fit a matcher's
/// budget, or the condition could never decide.
pub const MAX_EVENT_CONDITION_COST: u64 = MATCHER_COST_BUDGET - EVAL_OVERHEAD - CANDIDATE_OVERHEAD;
/// The fixed cost of one evaluation (the context lookup and the result).
pub const EVAL_OVERHEAD: u64 = 8;
/// The cost of presenting one candidate event to a condition.
pub const CANDIDATE_OVERHEAD: u64 = 24;
/// Below this many candidate events per matcher and decision at the
/// published limits, compiling an event condition warns
/// (`condition_costly`): it looks back over few events.
pub const MIN_EVENT_CONDITION_EVALS: u64 = 32;
/// An argument, input or fact value larger than this (serialised JSON) is
/// absent from a condition's context.
pub const MAX_VALUE_BYTES: usize = 1024;
/// The context schema of the run-policy profiles.
pub const RUN_POLICY_PROFILE_VERSION: u32 = 1;

/// The named functions every profile allows. Comprehension macros (`all`,
/// `exists`, …) and `has` are listed because the ledger profile reads them
/// from the crate's reference list. Everything else, including anything a
/// later version of the crate adds, is refused at compile time.
pub const ALLOWED_FUNCTIONS: &[&str] = &[
    "has",
    "size",
    "exists",
    "exists_one",
    "all",
    "filter",
    "map",
    "contains",
    "matches",
    "startsWith",
    "endsWith",
    "string",
    "int",
    "double",
    "uint",
    // Strings.
    "lowerAscii",
    "upperAscii",
    "split",
    // Time: parsing a literal, and reading a timestamp or a duration. No
    // function reads a clock.
    "timestamp",
    "duration",
    "getFullYear",
    "getMonth",
    "getDayOfYear",
    "getDayOfMonth",
    "getDate",
    "getDayOfWeek",
    "getHours",
    "getMinutes",
    "getSeconds",
    "getMilliseconds",
    // Network addresses.
    "ip",
    "isIP",
    "cidr",
    "isCIDR",
    "containsIP",
];

/// The operators the run-policy profiles allow (the crate's internal
/// names). The optional-chaining operators are not among them.
const RUN_POLICY_OPERATORS: &[&str] = &[
    "_?_:_",
    "_&&_",
    "_||_",
    "!_",
    "-_",
    "_-_",
    "_+_",
    "_*_",
    "_/_",
    "_%_",
    "_==_",
    "_!=_",
    "_>=_",
    "_<=_",
    "_>_",
    "_<_",
    "_[_]",
    "@in",
    "@not_strictly_false",
];

// ---------------------------------------------------------------------------
// Profiles
// ---------------------------------------------------------------------------

/// Which compile rules a profile applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rules {
    /// The assurance checks' rules: free identifiers and named functions.
    Ledger,
    /// The run-policy rules (module docs).
    RunPolicy,
}

/// One instantiation of the profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Profile {
    pub name: &'static str,
    /// The only free identifiers.
    pub variables: &'static [&'static str],
    /// The context schema version (published).
    pub version: u32,
    pub rules: Rules,
}

pub const LEDGER: Profile = Profile {
    name: "ledger",
    variables: &["run"],
    version: crate::services::run_ledger::RUN_FACTS_VERSION,
    rules: Rules::Ledger,
};

pub const RUN_POLICY_RULE: Profile = Profile {
    name: "run_policy_rule",
    variables: &["action", "principal", "chain", "time"],
    version: RUN_POLICY_PROFILE_VERSION,
    rules: Rules::RunPolicy,
};

pub const RUN_POLICY_EVENT: Profile = Profile {
    name: "run_policy_event",
    variables: &["event", "action", "principal", "chain", "time"],
    version: RUN_POLICY_PROFILE_VERSION,
    rules: Rules::RunPolicy,
};

/// The run-policy profile of this name.
pub fn run_policy_profile(name: &str) -> Option<&'static Profile> {
    match name {
        "run_policy_rule" => Some(&RUN_POLICY_RULE),
        "run_policy_event" => Some(&RUN_POLICY_EVENT),
        _ => None,
    }
}

/// The members of each variable of the run-policy profiles, with their CEL
/// types. `args`, `facts` and `inputs` are maps read only through literal
/// paths.
pub const MEMBERS: &[(&str, &[(&str, &str)])] = &[
    (
        "action",
        &[("name", "string"), ("surface", "string"), ("args", "map")],
    ),
    (
        "principal",
        &[
            ("kind", "string"),
            ("ref", "string"),
            ("agent_id", "string"),
            ("credential_kind", "string"),
            ("credential_assurance", "string"),
        ],
    ),
    ("chain", &[("depth", "int"), ("continuity", "string")]),
    (
        "time",
        &[
            ("unix", "int"),
            ("hour", "int"),
            ("weekday", "int"),
            ("timestamp", "timestamp"),
        ],
    ),
    (
        "event",
        &[
            ("action", "string"),
            ("phase", "string"),
            ("decision", "string"),
            ("provenance", "string"),
            ("seq", "int"),
            ("age_seconds", "int"),
            ("timestamp", "timestamp"),
            ("facts", "map"),
            ("inputs", "map"),
        ],
    ),
];

fn members_of(variable: &str) -> Option<&'static [(&'static str, &'static str)]> {
    MEMBERS
        .iter()
        .find(|(v, _)| *v == variable)
        .map(|(_, m)| *m)
}

// ---------------------------------------------------------------------------
// Compile
// ---------------------------------------------------------------------------

/// Where an event condition sits (decides restrictive resolution).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatcherRole {
    Requires,
    InvalidatedBy,
    ForbidsAfter,
    AtMost,
    SumAtMost,
    OncePerEnabling,
    OncePerCounted,
    Exclusive,
}

/// When an event condition is judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Timing {
    /// When a step is decided, over stored events: the step is known.
    Decision,
    /// When the event is charged to a cap: only the event is known.
    Charge,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct Matcher {
    pub role: MatcherRole,
    pub timing: Timing,
}

/// A fact an extractor declares for the matcher's action and phase.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct FactDecl {
    pub name: String,
    #[serde(default, rename = "type")]
    pub kind: Option<String>,
    #[serde(default)]
    pub sensitive: bool,
}

/// What a run-policy compile needs to know beyond the source.
#[derive(Debug, Clone, Default)]
pub struct CompileInput<'a> {
    /// The event profile: where the condition sits.
    pub matcher: Option<Matcher>,
    /// The facts the matcher's action declares; `None` is "not checked".
    pub facts: Option<&'a [FactDecl]>,
    /// JSON Pointers of arguments marked sensitive for the actions concerned.
    pub sensitive_args: &'a [String],
}

/// One compile finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProfileError {
    pub code: &'static str,
    pub message: String,
}

impl ProfileError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// What a condition reads.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct References {
    pub variables: BTreeSet<&'static str>,
    /// JSON Pointers read under `action.args`.
    pub arg_paths: BTreeSet<String>,
    /// JSON Pointers read under `event.inputs`.
    pub event_input_paths: BTreeSet<String>,
    /// Names read under `event.facts`.
    pub event_facts: BTreeSet<String>,
}

impl References {
    /// The union of two reference sets (the context one decision builds).
    pub fn extend(&mut self, other: &References) {
        self.variables.extend(other.variables.iter().copied());
        self.arg_paths.extend(other.arg_paths.iter().cloned());
        self.event_input_paths
            .extend(other.event_input_paths.iter().cloned());
        self.event_facts.extend(other.event_facts.iter().cloned());
    }
}

/// A compiled expression.
#[derive(Debug)]
pub struct Compiled {
    pub profile: &'static str,
    pub program: cel::Program,
    /// What every profile evaluates: the program with every literal-pattern
    /// `matches` routed to the cached engine (the same regex crate and
    /// semantics, each pattern compiled once), `size`, `int` and `uint`
    /// to the profile's own ([`ROUTED`]), and `+` to [`add_of`].
    pub expr: IdedExpr,
    pub refs: References,
    pub source_sha256: String,
    /// The estimated worst-case cost of one evaluation, in cost units.
    pub cost: u64,
}

impl Compiled {
    /// What evaluating this condition over one candidate event costs.
    pub fn candidate_cost(&self) -> u64 {
        self.cost + EVAL_OVERHEAD + CANDIDATE_OVERHEAD
    }

    /// How many candidate events this condition is evaluated over per
    /// decision when its matcher is the only one with a condition (when
    /// that many exist).
    pub fn evaluations_per_matcher(&self) -> u64 {
        MatcherBudget::share(1).remaining() / self.candidate_cost()
    }

    /// The same at the published limit: every rule with an event condition
    /// in the decision.
    pub fn evaluations_at_the_limits(&self) -> u64 {
        MatcherBudget::share(MAX_EVENT_CONDITION_RULES).remaining() / self.candidate_cost()
    }
}

/// The sha256 of a source, hex.
pub fn source_sha256(source: &str) -> String {
    let digest = Sha256::digest(source.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Compile under `profile` with nothing known beyond the source.
pub fn compile(profile: &'static Profile, source: &str) -> Result<Compiled, Vec<ProfileError>> {
    compile_with(profile, source, &CompileInput::default())
}

/// Compile under `profile`.
pub fn compile_with(
    profile: &'static Profile,
    source: &str,
    input: &CompileInput<'_>,
) -> Result<Compiled, Vec<ProfileError>> {
    if source.trim().is_empty() {
        return Err(vec![ProfileError::new(
            "condition_empty",
            "expression is empty",
        )]);
    }
    if source.len() > MAX_EXPRESSION_BYTES {
        return Err(vec![ProfileError::new(
            "condition_too_long",
            format!(
                "expression is {} bytes; the profile caps source at {MAX_EXPRESSION_BYTES} bytes",
                source.len()
            ),
        )]);
    }
    // The crate's parser, its reference walk and its evaluator recurse over
    // the expression with no bound of their own: a deeply nested source
    // overflows a worker thread's stack, which aborts the process (a debug
    // build's parser spends about 150 KB of stack per nested bracket). So
    // the nesting is counted first, without recursion, and a source nested
    // deeper than the profile allows never reaches the parser. What does
    // is compiled on a thread of its own, with a stack several times what
    // the deepest admitted source needs, and its AST is held to the same
    // limit, so the evaluator's walk fits a worker's stack.
    let limit = depth_limit(profile);
    let nesting = source_nesting(source);
    if nesting > limit {
        return Err(vec![ProfileError::new(
            depth_code(profile),
            format!(
                "the expression nests {nesting} levels deep, counted before it is parsed; at \
                 most {limit} are allowed (every bracket, unary operator, selector, index, \
                 call, comparison or arithmetic operator and `?` adds a level to its operand; \
                 a chain of `&&` or `||` adds one per doubling of its terms)"
            ),
        )]);
    }
    let compiled = std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("cel-compile".into())
            .stack_size(COMPILE_STACK_BYTES)
            .spawn_scoped(scope, || compile_on_this_stack(profile, source, input))
            .map(|handle| handle.join())
    });
    match compiled {
        Ok(Ok(result)) => result,
        Ok(Err(_)) => Err(vec![ProfileError::new(
            "condition_parse_error",
            "the expression could not be compiled",
        )]),
        Err(e) => Err(vec![ProfileError::new(
            "condition_compile_unavailable",
            format!("the compiler could not start: {e}"),
        )]),
    }
}

/// The stack a compile runs on: four times what the deepest source the
/// nesting count admits needs in a debug build (pinned by
/// `the_parser_has_room_for_the_deepest_source_the_scan_admits`).
const COMPILE_STACK_BYTES: usize = 64 << 20;

/// The depth limit of `profile`, for its source's nesting and its AST.
fn depth_limit(profile: &Profile) -> usize {
    match profile.rules {
        Rules::Ledger => LEDGER_MAX_DEPTH,
        Rules::RunPolicy => MAX_DEPTH,
    }
}

/// The code a source nested deeper than `profile` allows is refused with.
fn depth_code(profile: &Profile) -> &'static str {
    match profile.rules {
        Rules::Ledger => "expression_too_deep",
        Rules::RunPolicy => "condition_too_deep",
    }
}

/// The AST nesting of a ledger expression: deeper than this, evaluation
/// could exhaust a worker thread's stack.
pub const LEDGER_MAX_DEPTH: usize = 48;

/// A run fact larger than this (serialised JSON) is absent from the `run`
/// context of a ledger expression: reading it is an evaluation error (the
/// check gives no result for that run), so the static cost estimate is a
/// bound of the evaluation.
pub const LEDGER_MAX_VALUE_BYTES: usize = 4096;
/// The longest list (or map) fact a ledger expression sees: one longer is
/// absent, as one past [`LEDGER_MAX_VALUE_BYTES`] is.
pub const LEDGER_MAX_RANGE: u64 = 256;
/// The longest list `split` gives over a ledger fact.
pub const LEDGER_MAX_SPLIT_RANGE: u64 = LEDGER_MAX_VALUE_BYTES as u64 + 1;
/// The estimated worst-case cost of one evaluation of a ledger expression,
/// in cost units (one unit is about 50 ns). An expression above it is
/// refused when it is saved, and skipped (with a warning) if a stored one
/// is loaded.
pub const LEDGER_MAX_COST: u64 = 131_072;
/// What the checks of one finished run may spend together, in cost units:
/// they are evaluated in order while the next one fits; the rest give no
/// result for that run (a warning names each).
pub const LEDGER_RUN_COST_BUDGET: u64 = 1_048_576;
/// The fixed cost of one ledger evaluation (the context lookup and the
/// result's translation).
pub const LEDGER_EVAL_OVERHEAD: u64 = 64;
/// What one iteration of a ledger comprehension costs beyond its body (the
/// inner scope and its variables), measured.
pub const LEDGER_ITERATION_COST: u64 = 4;
/// The run facts that are lists or maps (every other fact is a scalar).
pub const LEDGER_COLLECTION_FACTS: &[&str] = &[
    "models",
    "rag_collections",
    "tools",
    "unpriced_by_kind",
    "via_system_ids",
];

/// The depth of an expression's AST (the root is 1), walked without
/// recursion.
pub fn ast_depth(expr: &IdedExpr) -> usize {
    let mut max = 0;
    let mut stack = vec![(expr, 1usize)];
    while let Some((e, d)) = stack.pop() {
        max = max.max(d);
        for_each_child(e, &mut |c| stack.push((c, d + 1)));
    }
    max
}

// ---------------------------------------------------------------------------
// Nesting, counted before the parse
// ---------------------------------------------------------------------------

/// The nesting of a source, counted in one pass over its bytes, without
/// recursion and without parsing it: an upper bound of the depth the
/// crate's parser, its tree walk and the evaluator recurse to, compared
/// with the profile's depth limit before the parser ever sees the source.
///
/// Every bracket (a parenthesis, a list, a map), every unary operator
/// (`!`, `-`), every selector, index, call and message, every arithmetic,
/// comparison and `in` operator and every `?` adds a level to the operand
/// it is in; `&&` and `||` build a balanced tree, so a chain of them adds
/// one level per doubling of its terms; the items of a list, a map or a
/// call's arguments are siblings. String and bytes literals (raw and
/// triple-quoted too), numbers and `//` comments are one token whatever
/// they hold. A source that does not close its brackets is counted as if
/// it closed them at its end (the parser refuses it).
pub fn source_nesting(source: &str) -> usize {
    let b = source.as_bytes();
    let mut groups = vec![Group::new(0)];
    let mut prev = Prev::Operator;
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        let next = b.get(i + 1).copied();
        let top = groups.last_mut().expect("the root group is never closed");
        let after_operand = matches!(prev, Prev::Operand | Prev::Member);
        match c {
            b' ' | b'\t' | b'\r' | b'\n' | b'\x0c' => {
                i += 1;
                continue;
            }
            b'/' if next == Some(b'/') => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            b'"' | b'\'' => {
                i = skip_string(b, i, false);
                prev = Prev::Operand;
                continue;
            }
            b'0'..=b'9' => {
                i = skip_number(b, i);
                prev = Prev::Operand;
                continue;
            }
            b'.' if next.is_some_and(|n| n.is_ascii_digit()) && !after_operand => {
                i = skip_number(b, i);
                prev = Prev::Operand;
                continue;
            }
            b'_' | b'a'..=b'z' | b'A'..=b'Z' => {
                let start = i;
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                    i += 1;
                }
                let word = &b[start..i];
                prev = if matches!(b.get(i), Some(b'"' | b'\'')) && is_string_prefix(word) {
                    i = skip_string(b, i, word.iter().any(|w| matches!(w, b'r' | b'R')));
                    Prev::Operand
                } else if word == b"in" {
                    top.ops += 1;
                    Prev::Operator
                } else if prev == Prev::Dot {
                    Prev::Member
                } else {
                    Prev::Operand
                };
                continue;
            }
            b'(' | b'[' | b'{' => {
                // A call on a selected member (`x.f(…)`) is the selector's
                // node; any other bracket after an operand is a node of its
                // own (a call, an index, a message) and adds none itself.
                if after_operand && !(c == b'(' && prev == Prev::Member) {
                    top.ops += 1;
                }
                groups.push(Group::new(usize::from(!after_operand)));
                if c == b'[' && next == Some(b'?') {
                    i += 1;
                }
                prev = Prev::Operator;
            }
            b')' | b']' | b'}' => {
                if groups.len() > 1 {
                    close_group(&mut groups);
                }
                prev = Prev::Operand;
            }
            b',' => {
                top.end_item();
                prev = Prev::Operator;
            }
            b'&' if next == Some(b'&') => {
                top.end_and_term();
                i += 1;
                prev = Prev::Operator;
            }
            b'|' if next == Some(b'|') => {
                top.end_or_term();
                i += 1;
                prev = Prev::Operator;
            }
            b'?' => {
                top.end_branch();
                top.tern += 1;
                prev = Prev::Operator;
            }
            b':' => {
                top.end_branch();
                prev = Prev::Operator;
            }
            b'.' => {
                top.ops += 1;
                if next == Some(b'?') {
                    i += 1;
                }
                prev = Prev::Dot;
            }
            b'!' | b'=' | b'<' | b'>' => {
                top.ops += 1;
                if next == Some(b'=') {
                    i += 1;
                }
                prev = Prev::Operator;
            }
            b'+' | b'-' | b'*' | b'/' | b'%' => {
                top.ops += 1;
                prev = Prev::Operator;
            }
            // No token of the language: the parser refuses it.
            _ => prev = Prev::Operator,
        }
        i += 1;
    }
    while groups.len() > 1 {
        close_group(&mut groups);
    }
    groups.pop().expect("the root group").depth()
}

/// What the token before was, as far as the nesting count cares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Prev {
    /// An operator, a separator, an opening bracket or the start.
    Operator,
    /// An identifier, a literal or a closing bracket.
    Operand,
    /// A selector's `.`.
    Dot,
    /// The identifier after a `.`.
    Member,
}

/// Close the innermost open group: its depth is an operand's inner depth
/// in the group around it.
fn close_group(groups: &mut Vec<Group>) {
    let depth = groups.pop().expect("an open group").depth();
    let top = groups.last_mut().expect("the root group is never closed");
    top.inner = top.inner.max(depth);
}

/// One open bracket of the scan (the root is one without a bracket), and
/// the deepest of what it holds so far: its items (`,`), each item's
/// conditional branches (`?`, `:`), each branch's `||` terms, each term's
/// `&&` terms, and the operand being read.
struct Group {
    /// The level the bracket itself adds: one for a parenthesis, a list or
    /// a map, none for a call's, an index's or a message's (counted as an
    /// operator of the operand before it).
    extra: usize,
    items: usize,
    tern: usize,
    branches: usize,
    or_terms: usize,
    ors: usize,
    and_terms: usize,
    ands: usize,
    ops: usize,
    inner: usize,
}

/// The levels a balanced tree of `operators + 1` terms adds.
fn balanced_levels(operators: usize) -> usize {
    (usize::BITS - operators.leading_zeros()) as usize
}

impl Group {
    fn new(extra: usize) -> Self {
        Self {
            extra,
            items: 0,
            tern: 0,
            branches: 0,
            or_terms: 0,
            ors: 0,
            and_terms: 0,
            ands: 0,
            ops: 0,
            inner: 0,
        }
    }
    fn operand(&self) -> usize {
        self.ops + self.inner.max(1)
    }
    fn and_term(&self) -> usize {
        balanced_levels(self.and_terms) + self.ands.max(self.operand())
    }
    fn branch(&self) -> usize {
        balanced_levels(self.or_terms) + self.ors.max(self.and_term())
    }
    fn item(&self) -> usize {
        self.tern + self.branches.max(self.branch())
    }
    fn depth(&self) -> usize {
        self.extra + self.items.max(self.item())
    }
    fn end_and_term(&mut self) {
        self.ands = self.ands.max(self.operand());
        self.and_terms += 1;
        (self.ops, self.inner) = (0, 0);
    }
    fn end_or_term(&mut self) {
        self.ors = self.ors.max(self.and_term());
        self.or_terms += 1;
        (self.and_terms, self.ands, self.ops, self.inner) = (0, 0, 0, 0);
    }
    fn end_branch(&mut self) {
        self.branches = self.branches.max(self.branch());
        (self.or_terms, self.ors) = (0, 0);
        (self.and_terms, self.ands, self.ops, self.inner) = (0, 0, 0, 0);
    }
    fn end_item(&mut self) {
        self.items = self.items.max(self.item());
        (self.tern, self.branches) = (0, 0);
        (self.or_terms, self.ors) = (0, 0);
        (self.and_terms, self.ands, self.ops, self.inner) = (0, 0, 0, 0);
    }
}

/// Whether `word` directly before a quote makes a string a raw or a bytes
/// literal (`r`, `b`, `rb`, `br`, any case).
fn is_string_prefix(word: &[u8]) -> bool {
    match word {
        [a] => matches!(a, b'r' | b'R' | b'b' | b'B'),
        [a, b] => {
            let raw = |c: &u8| matches!(c, b'r' | b'R');
            let bytes = |c: &u8| matches!(c, b'b' | b'B');
            (raw(a) && bytes(b)) || (bytes(a) && raw(b))
        }
        _ => false,
    }
}

/// The index after the string literal whose quote is at `at`: triple or
/// single quoted, with escapes unless `raw`. An unterminated one ends the
/// source (or, single-quoted, its line).
fn skip_string(b: &[u8], at: usize, raw: bool) -> usize {
    let q = b[at];
    let triple = b.len() >= at + 3 && b[at + 1] == q && b[at + 2] == q;
    let mut i = at + if triple { 3 } else { 1 };
    while i < b.len() {
        match b[i] {
            b'\\' if !raw => i += 2,
            c if c == q && !triple => return i + 1,
            c if c == q && b.len() >= i + 3 && b[i + 1] == q && b[i + 2] == q => return i + 3,
            b'\n' if !triple => return i,
            _ => i += 1,
        }
    }
    b.len()
}

/// The index after the number literal at `at` (`12`, `1.5e+3`, `.5`,
/// `0x1F`, `7u`).
fn skip_number(b: &[u8], at: usize) -> usize {
    let hex = b[at] == b'0' && matches!(b.get(at + 1), Some(b'x' | b'X'));
    let mut i = at + 1;
    while i < b.len() {
        let c = b[i];
        let exponent_sign = !hex && matches!(c, b'+' | b'-') && matches!(b[i - 1], b'e' | b'E');
        let fraction = c == b'.' && b.get(i + 1).is_some_and(u8::is_ascii_digit);
        if c.is_ascii_alphanumeric() || c == b'_' || exponent_sign || fraction {
            i += 1;
        } else {
            break;
        }
    }
    i
}

fn compile_on_this_stack(
    profile: &'static Profile,
    source: &str,
    input: &CompileInput<'_>,
) -> Result<Compiled, Vec<ProfileError>> {
    let program = match cel::Program::compile(source) {
        Ok(p) => p,
        Err(e) => {
            return Err(vec![ProfileError::new(
                "condition_parse_error",
                format!("parse error: {e}"),
            )]);
        }
    };
    let limit = depth_limit(profile);
    if ast_depth(program.expression()) > limit {
        return Err(vec![ProfileError::new(
            depth_code(profile),
            format!("the expression nests deeper than {limit} levels"),
        )]);
    }
    let (refs, mut errors) = match profile.rules {
        Rules::Ledger => check_ledger(profile, &program),
        Rules::RunPolicy => check_run_policy(profile, &program, input),
    };
    errors.extend(map_addends(program.expression()));
    if !errors.is_empty() {
        return Err(errors);
    }
    let model = match profile.rules {
        Rules::Ledger => &LEDGER_COSTS,
        Rules::RunPolicy => &RUN_POLICY_COSTS,
    };
    let cost = estimate_cost_with(model, program.expression());
    let (cap, what) = if profile.name == RUN_POLICY_EVENT.name {
        (MAX_EVENT_CONDITION_COST, "matcher's condition")
    } else if profile.rules == Rules::RunPolicy {
        (MAX_RULE_CONDITION_COST, "rule condition")
    } else {
        (LEDGER_MAX_COST, "check expression")
    };
    if cost > cap {
        return Err(vec![ProfileError::new(
            "condition_too_costly",
            format!(
                "the worst case of one evaluation is estimated at {cost} cost units; a {what} \
                 may cost at most {cap} (iterating over a list multiplies the cost of the \
                 body by the list's longest possible length ({}), building a list with map \
                 or filter copies it at every step, `in` walks its list and `+` copies both \
                 sides; matches costs {} units)",
                model.max_range,
                MATCHES_COST * model.value_scale
            ),
        )]);
    }
    let mut expr = program.expression().clone();
    route_calls(&mut expr);
    Ok(Compiled {
        profile: profile.name,
        program,
        expr,
        refs,
        source_sha256: source_sha256(source),
        cost,
    })
}

/// A map literal beside `+`: CEL has no `+` that takes a map, so the
/// expression can only fail. Every other map is refused when it is
/// evaluated ([`add_of`]). Walked without recursion.
fn map_addends(expr: &IdedExpr) -> Option<ProfileError> {
    let mut stack = vec![expr];
    while let Some(e) = stack.pop() {
        if let Expr::Call(c) = &e.expr
            && c.func_name == operators::ADD
            && c.target.is_none()
            && c.args.iter().any(|a| matches!(a.expr, Expr::Map(_)))
        {
            return Some(ProfileError::new(NO_MATCHING_OVERLOAD, NO_MAP_ADDEND));
        }
        for_each_child(e, &mut |c| stack.push(c));
    }
    None
}

/// The ledger rules, exactly as the assurance checks have always applied
/// them: free identifiers and named functions from the crate's reference
/// list.
fn check_ledger(profile: &Profile, program: &cel::Program) -> (References, Vec<ProfileError>) {
    let mut errors = Vec::new();
    // Comprehension-bound identifiers (`m` in `all(m, ...)`, plus the
    // internal accumulator) are lexically scoped, not context variables:
    // the crate's `references()` reports them as free, so subtract them.
    let mut bound: std::collections::HashSet<String> = std::collections::HashSet::new();
    collect_bound_vars(program.expression(), &mut bound);
    let mut refs = References::default();
    let crate_refs = program.references();
    for var in crate_refs.variables() {
        if bound.contains(var) || var.starts_with("__") {
            continue;
        }
        match profile.variables.iter().find(|v| **v == var) {
            Some(v) => {
                refs.variables.insert(v);
            }
            None => errors.push(ProfileError::new(
                "condition_unknown_variable",
                format!(
                    "unknown variable '{var}' — only '{}' is available at the ledger \
                     evaluation point",
                    profile.variables.join("', '")
                ),
            )),
        }
    }
    ledger_shape(program.expression(), false, &mut errors);
    for func in crate_refs.functions() {
        // Operators surface as function references with mangled names
        // (`_&&_`, `_>_`, `!_`, `-_`, `_?_:_`, `_[_]`, `@in`). Comparison
        // and logic are part of the profile; only *named* functions go
        // through the list.
        let is_operator = func.starts_with('_')
            || func.starts_with('!')
            || func.starts_with('-')
            || func.starts_with('@')
            || func == "in";
        if !is_operator && !ALLOWED_FUNCTIONS.contains(&func) {
            errors.push(ProfileError::new(
                "condition_function_not_allowed",
                format!("function '{func}' is outside the bounded profile"),
            ));
        }
    }
    (refs, errors)
}

/// The ledger's shape rules: comprehensions do not nest (nested over list
/// facts the work is the product of their lengths, and over literal lists
/// it needs no fact at all), and a `matches` pattern is a literal that
/// compiles. The depth is already bounded, so the walk is too.
fn ledger_shape(expr: &IdedExpr, in_comprehension: bool, errors: &mut Vec<ProfileError>) {
    let push = |e: ProfileError, errors: &mut Vec<ProfileError>| {
        if !errors.contains(&e) {
            errors.push(e);
        }
    };
    match &expr.expr {
        Expr::Comprehension(comp) => {
            if in_comprehension {
                push(nested_comprehension(), errors);
                return;
            }
            ledger_shape(&comp.iter_range, false, errors);
            for part in [
                &comp.accu_init,
                &comp.loop_cond,
                &comp.loop_step,
                &comp.result,
            ] {
                ledger_shape(part, true, errors);
            }
        }
        Expr::Call(c) => {
            if c.func_name == "matches"
                && let Some(e) = pattern_error(c.args.last())
            {
                push(e, errors);
            }
            for_each_child(expr, &mut |ch| ledger_shape(ch, in_comprehension, errors));
        }
        _ => for_each_child(expr, &mut |ch| ledger_shape(ch, in_comprehension, errors)),
    }
}

fn nested_comprehension() -> ProfileError {
    ProfileError::new(
        "condition_nested_comprehension",
        "a comprehension (all, exists, exists_one, map, filter) may not sit inside another",
    )
}

/// Why a `matches` pattern is refused: it must be a string literal of at
/// most [`MAX_PATTERN_BYTES`] that compiles.
fn pattern_error(pattern: Option<&IdedExpr>) -> Option<ProfileError> {
    let Some(Expr::Literal(LiteralValue::String(p))) = pattern.map(|p| &p.expr) else {
        return Some(ProfileError::new(
            "condition_pattern_not_literal",
            "matches takes a string literal as its pattern",
        ));
    };
    let p = p.inner();
    if p.len() > MAX_PATTERN_BYTES {
        return Some(ProfileError::new(
            "condition_pattern_invalid",
            format!(
                "the pattern is {} bytes; at most {MAX_PATTERN_BYTES}",
                p.len()
            ),
        ));
    }
    regex_check(p).err().map(|e| {
        ProfileError::new(
            "condition_pattern_invalid",
            format!("the pattern does not compile: {e}"),
        )
    })
}

/// Walk the AST collecting every comprehension-bound identifier.
fn collect_bound_vars(expr: &IdedExpr, out: &mut std::collections::HashSet<String>) {
    for_each_child(expr, &mut |child| collect_bound_vars(child, out));
    if let Expr::Comprehension(c) = &expr.expr {
        out.insert(c.iter_var.clone());
        if let Some(v2) = &c.iter_var2 {
            out.insert(v2.clone());
        }
        out.insert(c.accu_var.clone());
    }
}

/// Call `f` on every direct child of `expr`.
fn for_each_child<'e>(expr: &'e IdedExpr, f: &mut dyn FnMut(&'e IdedExpr)) {
    match &expr.expr {
        Expr::Call(c) => {
            if let Some(target) = &c.target {
                f(target);
            }
            for arg in &c.args {
                f(arg);
            }
        }
        Expr::Comprehension(c) => {
            f(&c.iter_range);
            f(&c.accu_init);
            f(&c.loop_cond);
            f(&c.loop_step);
            f(&c.result);
        }
        Expr::List(l) => {
            for e in &l.elements {
                f(e);
            }
        }
        Expr::Map(m) => {
            for entry in &m.entries {
                match &entry.expr {
                    EntryExpr::StructField(sf) => f(&sf.value),
                    EntryExpr::MapEntry(me) => {
                        f(&me.key);
                        f(&me.value);
                    }
                }
            }
        }
        Expr::Struct(s) => {
            for entry in &s.entries {
                match &entry.expr {
                    EntryExpr::StructField(sf) => f(&sf.value),
                    EntryExpr::MapEntry(me) => {
                        f(&me.key);
                        f(&me.value);
                    }
                }
            }
        }
        Expr::Select(s) => f(&s.operand),
        Expr::Unspecified | Expr::Ident(_) | Expr::Literal(_) => {}
    }
}

/// One segment of a literal path.
fn literal_key(expr: &IdedExpr) -> Option<String> {
    match &expr.expr {
        Expr::Literal(LiteralValue::String(s)) => Some(s.inner().to_string()),
        Expr::Literal(LiteralValue::Int(i)) => Some(i.inner().to_string()),
        Expr::Literal(LiteralValue::UInt(u)) => Some(u.inner().to_string()),
        _ => None,
    }
}

/// A JSON Pointer of these segments.
pub fn json_pointer<S: AsRef<str>>(segments: &[S]) -> String {
    let mut p = String::new();
    for s in segments {
        p.push('/');
        p.push_str(&s.as_ref().replace('~', "~0").replace('/', "~1"));
    }
    p
}

/// How a member chain from a profile variable resolved.
enum PathOf {
    /// Not rooted at a profile variable (a comprehension variable, a call).
    NotRooted,
    /// `root` then these segments, every one literal.
    Literal(String, Vec<String>),
    /// Rooted at a profile variable, but a segment is not a literal.
    Dynamic(String),
}

/// Resolve `expr` as a chain of selects and literal indexes from an
/// identifier.
fn path_of(expr: &IdedExpr, bound: &[String]) -> PathOf {
    match &expr.expr {
        Expr::Ident(name) => {
            if bound.iter().any(|b| b == name) {
                PathOf::NotRooted
            } else {
                PathOf::Literal(name.clone(), Vec::new())
            }
        }
        Expr::Select(s) => match path_of(&s.operand, bound) {
            PathOf::Literal(root, mut segs) => {
                segs.push(s.field.clone());
                PathOf::Literal(root, segs)
            }
            other => other,
        },
        Expr::Call(c) if c.func_name == "_[_]" && c.target.is_none() && c.args.len() == 2 => {
            match path_of(&c.args[0], bound) {
                PathOf::Literal(root, mut segs) => match literal_key(&c.args[1]) {
                    Some(k) => {
                        segs.push(k);
                        PathOf::Literal(root, segs)
                    }
                    None => PathOf::Dynamic(root),
                },
                other => other,
            }
        }
        _ => PathOf::NotRooted,
    }
}

struct RunPolicyCheck<'a> {
    profile: &'static Profile,
    input: &'a CompileInput<'a>,
    refs: References,
    errors: Vec<ProfileError>,
    seen: BTreeSet<(&'static str, String)>,
}

impl RunPolicyCheck<'_> {
    fn error(&mut self, code: &'static str, message: String) {
        if self.seen.insert((code, message.clone())) {
            self.errors.push(ProfileError::new(code, message));
        }
    }

    fn charge_time(&self) -> bool {
        self.input
            .matcher
            .is_some_and(|m| m.timing == Timing::Charge)
    }

    /// The root identifier is a profile variable available here.
    fn variable(&mut self, root: &str) -> Option<&'static str> {
        let known = ["event", "action", "principal", "chain", "time"];
        let Some(var) = known.iter().copied().find(|v| *v == root) else {
            self.error(
                "condition_unknown_variable",
                format!(
                    "unknown variable '{root}': a {} condition reads {}",
                    self.profile.name,
                    self.profile.variables.join(", ")
                ),
            );
            return None;
        };
        if !self.profile.variables.contains(&var) {
            self.error(
                "condition_variable_not_available",
                format!(
                    "'{var}' is not available in a rule condition: only a matcher's \
                     condition reads the candidate event"
                ),
            );
            return None;
        }
        if var != "event" && self.charge_time() {
            self.error(
                "condition_variable_not_available",
                format!(
                    "'{var}' is not available in this matcher: it is judged when the event \
                     is charged, with no pending step; read the event's own step through \
                     event.inputs"
                ),
            );
            return None;
        }
        self.refs.variables.insert(var);
        Some(var)
    }

    fn sensitive(&mut self, pointer: &str, what: &str) {
        let hit = self.input.sensitive_args.iter().any(|s| {
            let s = s.as_str();
            pointer == s
                || pointer.starts_with(&format!("{s}/"))
                || s.starts_with(&format!("{pointer}/"))
        });
        if hit {
            self.error(
                "condition_reads_sensitive",
                format!(
                    "{what} {pointer} is (or holds) a sensitive value; a condition may not \
                     read it (compare it with correlate instead)"
                ),
            );
        }
    }

    /// A literal path from a profile variable.
    fn path(&mut self, root: &str, segs: &[String]) {
        let Some(var) = self.variable(root) else {
            return;
        };
        let Some(first) = segs.first() else {
            self.error(
                "condition_dynamic_access",
                format!("'{var}' is read whole; read one of its members"),
            );
            return;
        };
        let members = members_of(var).unwrap_or(&[]);
        if !members.iter().any(|(m, _)| m == first) {
            self.error(
                "condition_unknown_member",
                format!(
                    "'{var}' has no member '{first}' (members: {})",
                    members
                        .iter()
                        .map(|(m, _)| *m)
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            );
            return;
        }
        let rest = &segs[1..];
        match (var, first.as_str()) {
            ("action", "args") => {
                if rest.is_empty() {
                    self.error(
                        "condition_dynamic_access",
                        "action.args is read whole; read a named argument \
                         (action.args.amount, action.args[\"a-b\"])"
                            .to_string(),
                    );
                    return;
                }
                let p = json_pointer(rest);
                self.sensitive(&p, "argument");
                self.refs.arg_paths.insert(p);
            }
            ("event", "inputs") => {
                if rest.is_empty() {
                    self.error(
                        "condition_dynamic_access",
                        "event.inputs is read whole; read a named input".to_string(),
                    );
                    return;
                }
                let p = json_pointer(rest);
                self.sensitive(&p, "input");
                self.refs.event_input_paths.insert(p);
            }
            ("event", "facts") => {
                let Some(name) = rest.first() else {
                    self.error(
                        "condition_dynamic_access",
                        "event.facts is read whole; read a named fact".to_string(),
                    );
                    return;
                };
                if let Some(facts) = self.input.facts {
                    match facts.iter().find(|f| &f.name == name) {
                        None => self.error(
                            "condition_unknown_fact",
                            format!(
                                "no extractor of the matcher's action declares the fact \
                                 '{name}'"
                            ),
                        ),
                        Some(f) if f.sensitive => self.error(
                            "condition_reads_sensitive",
                            format!(
                                "the fact '{name}' is sensitive; a condition may not read it \
                                 (compare it with correlate instead)"
                            ),
                        ),
                        Some(_) => {}
                    }
                }
                self.refs.event_facts.insert(name.clone());
            }
            _ => {
                if !rest.is_empty() {
                    self.error(
                        "condition_unknown_member",
                        format!("{var}.{first} has no members"),
                    );
                }
            }
        }
    }

    fn walk(&mut self, expr: &IdedExpr, depth: usize, in_comprehension: bool, bound: &[String]) {
        if depth > MAX_DEPTH {
            self.error(
                "condition_too_deep",
                format!("the expression nests deeper than {MAX_DEPTH} levels"),
            );
            return;
        }
        match &expr.expr {
            Expr::Ident(_) | Expr::Select(_) => {
                match path_of(expr, bound) {
                    PathOf::Literal(root, segs) => {
                        if root.starts_with("__") {
                            return;
                        }
                        self.path(&root, &segs);
                        return;
                    }
                    PathOf::Dynamic(root) => {
                        self.dynamic(&root);
                        return;
                    }
                    PathOf::NotRooted => {}
                }
                for_each_child(expr, &mut |c| {
                    self.walk(c, depth + 1, in_comprehension, bound);
                });
            }
            Expr::Call(c) => {
                if c.func_name == "_[_]" {
                    match path_of(expr, bound) {
                        PathOf::Literal(root, segs) => {
                            self.path(&root, &segs);
                            return;
                        }
                        PathOf::Dynamic(root) => {
                            self.dynamic(&root);
                            // The key expression is still checked.
                            if let Some(key) = c.args.get(1) {
                                self.walk(key, depth + 1, in_comprehension, bound);
                            }
                            return;
                        }
                        PathOf::NotRooted => {}
                    }
                }
                let name = c.func_name.as_str();
                let operator = RUN_POLICY_OPERATORS.contains(&name);
                if !operator && !ALLOWED_FUNCTIONS.contains(&name) {
                    self.error(
                        "condition_function_not_allowed",
                        format!("function '{name}' is outside the bounded profile"),
                    );
                }
                if name == "matches" {
                    self.pattern(c.args.last());
                }
                for_each_child(expr, &mut |ch| {
                    self.walk(ch, depth + 1, in_comprehension, bound);
                });
            }
            Expr::Comprehension(comp) => {
                if in_comprehension {
                    let e = nested_comprehension();
                    self.error(e.code, e.message);
                    return;
                }
                // The range is outside the comprehension's scope.
                self.walk(&comp.iter_range, depth + 1, false, bound);
                let mut inner = bound.to_vec();
                inner.push(comp.iter_var.clone());
                if let Some(v2) = &comp.iter_var2 {
                    inner.push(v2.clone());
                }
                inner.push(comp.accu_var.clone());
                for part in [
                    &comp.accu_init,
                    &comp.loop_cond,
                    &comp.loop_step,
                    &comp.result,
                ] {
                    self.walk(part, depth + 1, true, &inner);
                }
            }
            Expr::Struct(_) => self.error(
                "condition_function_not_allowed",
                "message construction is outside the bounded profile".to_string(),
            ),
            _ => for_each_child(expr, &mut |c| {
                self.walk(c, depth + 1, in_comprehension, bound);
            }),
        }
    }

    fn dynamic(&mut self, root: &str) {
        if self.variable(root).is_some() {
            self.error(
                "condition_dynamic_access",
                format!(
                    "a key under '{root}' is computed; a condition reads arguments, inputs \
                     and facts by literal names only"
                ),
            );
        }
    }

    fn pattern(&mut self, pattern: Option<&IdedExpr>) {
        if let Some(e) = pattern_error(pattern) {
            self.error(e.code, e.message);
        }
    }
}

/// Whether a pattern compiles under the engine's own `matches`.
fn regex_check(pattern: &str) -> Result<(), String> {
    static PROBE: LazyLock<cel::Program> =
        LazyLock::new(|| cel::Program::compile("s.matches(p)").expect("the probe parses"));
    let mut ctx = base_context();
    ctx.add_variable_from_value("s", "");
    ctx.add_variable_from_value("p", pattern);
    PROBE.execute(&ctx).map(|_| ()).map_err(|e| e.to_string())
}

fn check_run_policy(
    profile: &'static Profile,
    program: &cel::Program,
    input: &CompileInput<'_>,
) -> (References, Vec<ProfileError>) {
    let mut check = RunPolicyCheck {
        profile,
        input,
        refs: References::default(),
        errors: Vec::new(),
        seen: BTreeSet::new(),
    };
    check.walk(program.expression(), 1, false, &[]);
    let paths = check.refs.arg_paths.len() + check.refs.event_input_paths.len();
    if paths > MAX_CONDITION_ARG_PATHS {
        check.error(
            "condition_too_many_arguments",
            format!(
                "the condition reads {paths} argument and input paths; at most \
                 {MAX_CONDITION_ARG_PATHS}"
            ),
        );
    }
    (check.refs, check.errors)
}

// ---------------------------------------------------------------------------
// Cost
// ---------------------------------------------------------------------------

/// The longest list a comprehension over a value can range over: a list
/// argument, input or fact is at most [`MAX_VALUE_BYTES`] of JSON, two bytes
/// an element.
pub const MAX_RANGE: u64 = MAX_VALUE_BYTES as u64 / 2;
/// The longest list `split` gives: one more element than the string (at
/// most [`MAX_VALUE_BYTES`]) has bytes.
pub const MAX_SPLIT_RANGE: u64 = MAX_VALUE_BYTES as u64 + 1;

/// The cost of one cached `matches` over a value of at most
/// [`MAX_VALUE_BYTES`], measured by the `cel_profile` benchmark.
pub const MATCHES_COST: u64 = 16;

/// The cost of a function call beyond its arguments, in cost units (about
/// 50 ns each, measured by the `cel_profile` benchmark), for a value of at
/// most [`MAX_VALUE_BYTES`].
fn call_cost(name: &str) -> u64 {
    match name {
        // Routed to the cached engine (each pattern compiled once): a search
        // of at most a 1 KiB value.
        "matches" | CACHED_MATCHES => MATCHES_COST,
        "contains" | "startsWith" | "endsWith" | "lowerAscii" | "upperAscii" | "split" | "@in"
        | "_+_" | "timestamp" | "duration" | "ip" | "isIP" | "cidr" | "isCIDR" | "containsIP"
        | "string" => 4,
        _ => 1,
    }
}

/// What a profile's values can be, for the cost estimate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CostModel {
    /// The longest list (or map) a value can be.
    pub max_range: u64,
    /// The longest list `split` gives.
    pub max_split_range: u64,
    /// How many [`MAX_VALUE_BYTES`] the longest string is: a function that
    /// walks a string costs this many times its listed cost.
    pub value_scale: u64,
    /// What one iteration of a comprehension costs beyond its body.
    pub iteration: u64,
    /// `run.<fact>` is a list or a map only for these facts (the ledger's
    /// typed context); `None`: any value may be a list.
    pub collections: Option<&'static [&'static str]>,
}

/// The run-policy profiles: an argument, input or fact of at most
/// [`MAX_VALUE_BYTES`].
pub const RUN_POLICY_COSTS: CostModel = CostModel {
    max_range: MAX_RANGE,
    max_split_range: MAX_SPLIT_RANGE,
    value_scale: 1,
    iteration: 0,
    collections: None,
};

/// The ledger profile: a run fact of at most [`LEDGER_MAX_VALUE_BYTES`] and,
/// a list or a map, [`LEDGER_MAX_RANGE`] elements.
pub const LEDGER_COSTS: CostModel = CostModel {
    max_range: LEDGER_MAX_RANGE,
    max_split_range: LEDGER_MAX_SPLIT_RANGE,
    value_scale: (LEDGER_MAX_VALUE_BYTES / MAX_VALUE_BYTES) as u64,
    iteration: LEDGER_ITERATION_COST,
    collections: Some(LEDGER_COLLECTION_FACTS),
};

/// The comprehension variables in scope, with the longest list each can
/// be: an accumulator grows to its range (a `map` or `filter` appends at
/// most once per iteration), an iteration variable is one element of it.
type Accumulators<'e> = Vec<(&'e str, u64)>;

/// The most elements one element of `range` can have, if it is a list.
fn element_bound(model: &CostModel, range: &IdedExpr, accu: &Accumulators<'_>) -> u64 {
    match &range.expr {
        Expr::List(l) => l
            .elements
            .iter()
            .map(|e| size_bound(model, e, accu))
            .max()
            .unwrap_or(1),
        // The ledger's collection facts hold strings (a map's keys are).
        Expr::Select(sel)
            if model.collections.is_some()
                && matches!(&sel.operand.expr, Expr::Ident(root) if root == "run") =>
        {
            1
        }
        _ => model.max_range,
    }
}

/// The most elements `expr` can evaluate to, if it is a list: what `in`
/// walks, `+` copies and a comprehension iterates.
fn size_bound(model: &CostModel, expr: &IdedExpr, accu: &Accumulators<'_>) -> u64 {
    match &expr.expr {
        Expr::List(l) => l.elements.len() as u64,
        Expr::Literal(_) => 1,
        Expr::Ident(name) => accu
            .iter()
            .rev()
            .find(|(a, _)| a == name)
            .map_or(model.max_range, |(_, n)| *n),
        Expr::Select(sel) => match (&sel.operand.expr, model.collections) {
            (Expr::Ident(root), Some(collections)) if root == "run" => {
                if collections.contains(&sel.field.as_str()) {
                    model.max_range
                } else {
                    1
                }
            }
            _ => model.max_range,
        },
        Expr::Call(c) if c.func_name == "_+_" && c.args.len() == 2 => {
            size_bound(model, &c.args[0], accu).saturating_add(size_bound(model, &c.args[1], accu))
        }
        Expr::Call(c) if c.func_name == "_?_:_" && c.args.len() == 3 => {
            size_bound(model, &c.args[1], accu).max(size_bound(model, &c.args[2], accu))
        }
        Expr::Call(c) if c.func_name == "split" => model.max_split_range,
        // A map or filter is at most as long as what it iterates.
        Expr::Comprehension(c) => size_bound(model, &c.iter_range, accu),
        _ => model.max_range,
    }
}

/// The estimated worst-case cost of one evaluation of `expr` under the
/// run-policy profiles' values, in cost units.
pub fn estimate_cost(expr: &IdedExpr) -> u64 {
    estimate_cost_with(&RUN_POLICY_COSTS, expr)
}

/// The estimated worst-case cost of one evaluation of `expr`, in cost
/// units: one unit a node, a function its share for the length it walks,
/// `in` the list it walks, `+` the elements it copies, a comprehension its
/// body (and the copy of a growing accumulator) times the longest possible
/// range.
pub fn estimate_cost_with(model: &CostModel, expr: &IdedExpr) -> u64 {
    cost_of(model, expr, &mut Vec::new())
}

fn cost_of<'e>(model: &CostModel, expr: &'e IdedExpr, accu: &mut Accumulators<'e>) -> u64 {
    match &expr.expr {
        Expr::Comprehension(c) => {
            let range = size_bound(model, &c.iter_range, accu);
            let outside = cost_of(model, &c.iter_range, accu).saturating_add(cost_of(
                model,
                &c.accu_init,
                accu,
            ));
            let element = element_bound(model, &c.iter_range, accu);
            accu.push((c.iter_var.as_str(), element));
            if let Some(v2) = &c.iter_var2 {
                accu.push((v2.as_str(), element));
            }
            accu.push((c.accu_var.as_str(), range));
            let body = cost_of(model, &c.loop_cond, accu)
                .saturating_add(cost_of(model, &c.loop_step, accu))
                .saturating_add(model.iteration);
            let result = cost_of(model, &c.result, accu);
            accu.truncate(accu.len() - 2 - usize::from(c.iter_var2.is_some()));
            outside
                .saturating_add(range.saturating_mul(body))
                .saturating_add(result)
        }
        Expr::Call(c) => {
            let listed = call_cost(&c.func_name);
            let mut cost = if listed > 1 {
                listed.saturating_mul(model.value_scale)
            } else {
                listed
            };
            match (c.func_name.as_str(), c.args.as_slice()) {
                ("@in", [_, list]) => cost = cost.saturating_add(size_bound(model, list, accu)),
                ("_+_", [a, b]) => {
                    cost = cost
                        .saturating_add(size_bound(model, a, accu))
                        .saturating_add(size_bound(model, b, accu));
                }
                _ => {}
            }
            for_each_child(expr, &mut |ch| {
                cost = cost.saturating_add(cost_of(model, ch, accu))
            });
            cost
        }
        _ => {
            let mut cost = 1u64;
            for_each_child(expr, &mut |ch| {
                cost = cost.saturating_add(cost_of(model, ch, accu))
            });
            cost
        }
    }
}

// ---------------------------------------------------------------------------
// Functions beyond the crate's standard library
// ---------------------------------------------------------------------------

static STDLIB: LazyLock<Arc<cel::Env>> = LazyLock::new(|| Arc::new(cel::Env::stdlib()));

/// A root context with the standard library and the profile's own
/// functions, and no variables.
pub fn base_context() -> cel::Context<'static> {
    let mut ctx = cel::Context::with_env(STDLIB.clone());
    register_functions(&mut ctx);
    ctx
}

type FnResult = Result<CelValue, ExecutionError>;

fn lower_ascii(This(s): This<Arc<String>>) -> FnResult {
    Ok(CelValue::String(Arc::new(s.to_ascii_lowercase())))
}

fn upper_ascii(This(s): This<Arc<String>>) -> FnResult {
    Ok(CelValue::String(Arc::new(s.to_ascii_uppercase())))
}

fn split(This(s): This<Arc<String>>, sep: Arc<String>) -> FnResult {
    let parts: Vec<CelValue> = if sep.is_empty() {
        s.chars()
            .map(|c| CelValue::String(Arc::new(c.to_string())))
            .collect()
    } else {
        s.split(sep.as_str())
            .map(|p| CelValue::String(Arc::new(p.to_string())))
            .collect()
    };
    Ok(CelValue::List(Arc::new(parts)))
}

fn parse_ip(s: &str) -> Option<IpAddr> {
    s.parse::<IpAddr>().ok().map(|ip| ip.to_canonical())
}

/// `addr/len`, canonical; the host bits may be set (`containsIP` masks).
fn parse_cidr(s: &str) -> Option<(IpAddr, u8)> {
    let (addr, len) = s.split_once('/')?;
    let addr = addr.parse::<IpAddr>().ok()?;
    if len.is_empty() || !len.bytes().all(|b| b.is_ascii_digit()) || len.len() > 3 {
        return None;
    }
    let len: u8 = len.parse().ok()?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    (len <= max).then_some((addr, len))
}

fn ip(ftx: &FunctionContext, s: Arc<String>) -> FnResult {
    parse_ip(&s)
        .map(|ip| CelValue::String(Arc::new(ip.to_string())))
        .ok_or_else(|| ftx.error(format!("'{s}' is not an IP address")))
}

fn is_ip(s: Arc<String>) -> FnResult {
    Ok(CelValue::Bool(parse_ip(&s).is_some()))
}

fn cidr(ftx: &FunctionContext, s: Arc<String>) -> FnResult {
    parse_cidr(&s)
        .map(|(a, l)| CelValue::String(Arc::new(format!("{a}/{l}"))))
        .ok_or_else(|| ftx.error(format!("'{s}' is not a CIDR range")))
}

fn is_cidr(s: Arc<String>) -> FnResult {
    Ok(CelValue::Bool(parse_cidr(&s).is_some()))
}

/// Whether `ip` lies in the range `this`.
pub fn cidr_contains(range: &str, ip: &str) -> Option<bool> {
    let (net, len) = parse_cidr(range)?;
    let ip = parse_ip(ip)?;
    Some(match (net, ip) {
        (IpAddr::V4(n), IpAddr::V4(a)) => {
            let mask = if len == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(len))
            };
            (u32::from(n) & mask) == (u32::from(a) & mask)
        }
        (IpAddr::V6(n), IpAddr::V6(a)) => {
            let mask = if len == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(len))
            };
            (u128::from(n) & mask) == (u128::from(a) & mask)
        }
        _ => false,
    })
}

fn contains_ip(ftx: &FunctionContext, This(range): This<Arc<String>>, ip: Arc<String>) -> FnResult {
    cidr_contains(&range, &ip)
        .map(CelValue::Bool)
        .ok_or_else(|| ftx.error(format!("'{range}' is not a CIDR range or '{ip}' not an IP")))
}

/// The function a literal-pattern `matches` is routed to. A name no source
/// can use: the profile refuses any function outside its list.
const CACHED_MATCHES: &str = "__brutor_matches";

/// The compiled patterns, shared by every condition (at most this many; a
/// pattern evicted is compiled again, to the same result).
fn regex_cache() -> &'static moka::sync::Cache<String, Arc<regex::Regex>> {
    static CACHE: LazyLock<moka::sync::Cache<String, Arc<regex::Regex>>> =
        LazyLock::new(|| moka::sync::Cache::new(4096));
    &CACHE
}

fn cached_regex(pattern: &str) -> Result<Arc<regex::Regex>, String> {
    if let Some(re) = regex_cache().get(pattern) {
        return Ok(re);
    }
    let re = Arc::new(regex::Regex::new(pattern).map_err(|e| e.to_string())?);
    regex_cache().insert(pattern.to_string(), re.clone());
    Ok(re)
}

/// What `size`, `int` and `uint` are routed to: the crate's standard
/// library (whose overloads come before any function a context adds)
/// counts a string's bytes, and converts with a cast, so `uint(-1)` is
/// 18446744073709551615 and `int(1e30)` is 9223372036854775807. These are
/// the CEL specification's: a string's size is its code points, and a
/// conversion out of range is an error.
const ROUTED: &[(&str, &str)] = &[
    ("size", "__brutor_size"),
    ("int", "__brutor_int"),
    ("uint", "__brutor_uint"),
];

/// What `+` is routed to ([`add_of`]). A name no source can use.
const ROUTED_ADD: &str = "__brutor_add";

/// The code of a `+` over a map, at compile time and in the evaluation's
/// error: the CEL specification's.
const NO_MATCHING_OVERLOAD: &str = "no_matching_overload";

/// Why `+` refuses a map.
const NO_MAP_ADDEND: &str = "`+` takes no map: a map's keys have no fixed order, so a list built      from them would not replay (join lists: `list + [value]`)";

/// Route every call the profile defines itself ([`ROUTED`]), `+` to
/// [`add_of`], and every `s.matches("<literal>")` (and
/// `matches(s, "<literal>")`) to the cached engine. The profile has already
/// required the pattern to be a literal that compiles; the depth is
/// bounded, so the walk is too. A routed call has the arguments the call
/// had, so the evaluator's depth is the source's.
fn route_calls(expr: &mut IdedExpr) {
    if let Expr::Call(c) = &mut expr.expr
        && let Some((_, routed)) = ROUTED.iter().find(|(name, _)| c.func_name == *name)
    {
        c.func_name = (*routed).to_string();
    }
    if let Expr::Call(c) = &mut expr.expr
        && c.func_name == operators::ADD
        && c.target.is_none()
        && c.args.len() == 2
    {
        c.func_name = ROUTED_ADD.to_string();
    }
    if let Expr::Call(c) = &mut expr.expr
        && c.func_name == "matches"
    {
        let literal = |e: &IdedExpr| matches!(&e.expr, Expr::Literal(LiteralValue::String(_)));
        if c.target.is_some() && c.args.len() == 1 && literal(&c.args[0]) {
            c.func_name = CACHED_MATCHES.to_string();
        } else if c.target.is_none() && c.args.len() == 2 && literal(&c.args[1]) {
            let subject = c.args.remove(0);
            c.target = Some(Box::new(subject));
            c.func_name = CACHED_MATCHES.to_string();
        }
        if let Expr::Literal(LiteralValue::String(p)) = &c.args[0].expr {
            // Compiled now, at policy load, not on the first call.
            let _ = cached_regex(p.inner());
        }
    }
    match &mut expr.expr {
        Expr::Call(c) => {
            if let Some(t) = c.target.as_deref_mut() {
                route_calls(t);
            }
            for a in &mut c.args {
                route_calls(a);
            }
        }
        Expr::Comprehension(c) => {
            for part in [
                &mut c.iter_range,
                &mut c.accu_init,
                &mut c.loop_cond,
                &mut c.loop_step,
                &mut c.result,
            ] {
                route_calls(part);
            }
        }
        Expr::List(l) => l.elements.iter_mut().for_each(route_calls),
        Expr::Map(m) => {
            for entry in &mut m.entries {
                match &mut entry.expr {
                    EntryExpr::StructField(sf) => route_calls(&mut sf.value),
                    EntryExpr::MapEntry(me) => {
                        route_calls(&mut me.key);
                        route_calls(&mut me.value);
                    }
                }
            }
        }
        Expr::Struct(st) => {
            for entry in &mut st.entries {
                match &mut entry.expr {
                    EntryExpr::StructField(sf) => route_calls(&mut sf.value),
                    EntryExpr::MapEntry(me) => {
                        route_calls(&mut me.key);
                        route_calls(&mut me.value);
                    }
                }
            }
        }
        Expr::Select(sel) => route_calls(&mut sel.operand),
        Expr::Unspecified | Expr::Ident(_) | Expr::Literal(_) => {}
    }
}

fn matches_cached(
    ftx: &FunctionContext,
    This(s): This<Arc<String>>,
    pattern: Arc<String>,
) -> FnResult {
    cached_regex(&pattern)
        .map(|re| CelValue::Bool(re.is_match(&s)))
        .map_err(|e| ftx.error(format!("'{pattern}' not a valid regex:\n{e}")))
}

fn register_functions(ctx: &mut cel::Context<'_>) {
    ctx.add_function("lowerAscii", lower_ascii);
    ctx.add_function("upperAscii", upper_ascii);
    ctx.add_function("split", split);
    ctx.add_function("ip", ip);
    ctx.add_function("isIP", is_ip);
    ctx.add_function("cidr", cidr);
    ctx.add_function("isCIDR", is_cidr);
    ctx.add_function("containsIP", contains_ip);
    ctx.add_function(CACHED_MATCHES, matches_cached);
    ctx.add_function("__brutor_size", size_of);
    ctx.add_function("__brutor_int", int_of);
    ctx.add_function("__brutor_uint", uint_of);
    ctx.add_function(ROUTED_ADD, add_of);
}

/// `+`: the crate's own (the interpreter's `_+_`: the left operand's adder
/// applied to the right), except that neither operand may be a map. CEL
/// has no `+` over a map; the crate's list `+` takes any iterable on its
/// right and would append a map's keys in its hash order.
fn add_of(ftx: &FunctionContext) -> FnResult {
    let [left, right] = ftx.args.as_slice() else {
        return Err(ftx.error(NO_MAP_ADDEND));
    };
    if [left, right]
        .iter()
        .any(|v| v.get_type().kind() == Kind::Map)
    {
        return Err(ftx.error(NO_MAP_ADDEND));
    }
    let sum = left
        .as_adder()
        .ok_or_else(|| {
            ExecutionError::UnsupportedBinaryOperator(
                "add",
                left.as_ref().try_into().unwrap_or(CelValue::Null),
                right.as_ref().try_into().unwrap_or(CelValue::Null),
            )
        })?
        .add(right.as_ref())?;
    sum.as_ref().try_into()
}

/// `size`: a string's code points, a bytes value's bytes, a list's or a
/// map's elements.
fn size_of(ftx: &FunctionContext, This(this): This<CelValue>) -> FnResult {
    let n = match &this {
        CelValue::String(s) => s.chars().count(),
        CelValue::Bytes(b) => b.len(),
        CelValue::List(l) => l.len(),
        CelValue::Map(m) => m.map.len(),
        other => {
            return Err(ftx.error(format!("no size for a value of type {:?}", other.type_of())));
        }
    };
    i64::try_from(n)
        .map(CelValue::Int)
        .map_err(|_| ftx.error("size overflow"))
}

/// 2^63 and 2^64 as doubles (exact).
const TWO_POW_63: f64 = 9_223_372_036_854_775_808.0;
const TWO_POW_64: f64 = 18_446_744_073_709_551_616.0;

/// `int`: an int; a uint within range; a double truncated toward zero,
/// within range; a string of an int.
fn int_of(ftx: &FunctionContext, This(this): This<CelValue>) -> FnResult {
    let out = match &this {
        CelValue::Int(i) => Some(*i),
        CelValue::UInt(u) => i64::try_from(*u).ok(),
        // NaN fails both comparisons.
        CelValue::Float(d) if d.trunc() >= -TWO_POW_63 && d.trunc() < TWO_POW_63 => {
            Some(d.trunc() as i64)
        }
        CelValue::Float(_) => None,
        CelValue::String(s) => {
            return s
                .parse::<i64>()
                .map(CelValue::Int)
                .map_err(|e| ftx.error(format!("string parse error: {e}")));
        }
        other => {
            return Err(ftx.error(format!("cannot convert {:?} to int", other.type_of())));
        }
    };
    out.map(CelValue::Int)
        .ok_or_else(|| ftx.error("integer overflow: the value is out of int's range"))
}

/// `uint`: a uint; a non-negative int; a non-negative double truncated
/// toward zero, within range; a string of a uint.
fn uint_of(ftx: &FunctionContext, This(this): This<CelValue>) -> FnResult {
    let out = match &this {
        CelValue::UInt(u) => Some(*u),
        CelValue::Int(i) => u64::try_from(*i).ok(),
        // NaN fails both comparisons; a negative double is out of range
        // even where it truncates to zero.
        CelValue::Float(d) if *d >= 0.0 && *d < TWO_POW_64 => Some(*d as u64),
        CelValue::Float(_) => None,
        CelValue::String(s) => {
            return s
                .parse::<u64>()
                .map(CelValue::UInt)
                .map_err(|e| ftx.error(format!("string parse error: {e}")));
        }
        other => {
            return Err(ftx.error(format!("cannot convert {:?} to uint", other.type_of())));
        }
    };
    out.map(CelValue::UInt)
        .ok_or_else(|| ftx.error("unsigned integer overflow: the value is out of uint's range"))
}

// ---------------------------------------------------------------------------
// Evaluate
// ---------------------------------------------------------------------------

/// The `run` context of the ledger profile, built once per run: every fact
/// within [`LEDGER_MAX_VALUE_BYTES`] and, a list or a map, within
/// [`LEDGER_MAX_RANGE`] elements. A larger fact is absent, so an expression
/// that reads it fails (it gives no result for the run) instead of
/// evaluating past its estimated cost.
pub struct LedgerFacts {
    run: CelValue,
    /// The facts left out, by name.
    pub absent: Vec<String>,
}

/// The `run` context of `facts` (a JSON object).
pub fn ledger_facts(facts: &Value) -> Result<LedgerFacts, String> {
    let Value::Object(all) = facts else {
        return Err("context build failed: the run facts are not an object".into());
    };
    let mut kept = serde_json::Map::new();
    let mut absent = Vec::new();
    for (name, value) in all {
        let elements = match value {
            Value::Array(a) => a.len(),
            Value::Object(o) => o.len(),
            _ => 0,
        };
        let bytes = serde_json::to_vec(value).map_or(usize::MAX, |b| b.len());
        if bytes > LEDGER_MAX_VALUE_BYTES || elements as u64 > LEDGER_MAX_RANGE {
            absent.push(name.clone());
        } else {
            kept.insert(name.clone(), value.clone());
        }
    }
    // The profile's own conversion, as in the run-policy profiles: an
    // integer is an `int` (the crate's would make a non-negative one a
    // `uint`, and `run.tool_call_count * 2` an error).
    let run = json_to_cel(&Value::Object(kept));
    Ok(LedgerFacts { run, absent })
}

/// Evaluate a ledger expression against a run's context.
pub fn evaluate_ledger(c: &Compiled, facts: &LedgerFacts) -> Result<Value, String> {
    let mut ctx = base_context();
    ctx.add_variable_from_value(LEDGER.variables[0], facts.run.clone());
    let out = ctx.resolve(&c.expr).map_err(|e| {
        let e = execution_error_text(&e);
        if facts.absent.is_empty() {
            e
        } else {
            format!(
                "{e} (absent from this run's context, larger than the profile presents: {})",
                facts.absent.join(", ")
            )
        }
    })?;
    out.json()
        .map_err(|e| format!("untranslatable result: {e}"))
}

/// Evaluate a ledger expression against a facts object.
pub fn evaluate(c: &Compiled, facts: &Value) -> Result<Value, String> {
    evaluate_ledger(c, &ledger_facts(facts)?)
}

/// What the checks of one finished run may still spend
/// ([`LEDGER_RUN_COST_BUDGET`]).
#[derive(Debug, Clone)]
pub struct LedgerBudget {
    remaining: u64,
}

impl Default for LedgerBudget {
    fn default() -> Self {
        Self::new()
    }
}

impl LedgerBudget {
    pub fn new() -> Self {
        Self {
            remaining: LEDGER_RUN_COST_BUDGET,
        }
    }

    /// Charge one evaluation of an expression of this estimated cost, if it
    /// fits; `false` (and nothing charged) if it does not.
    pub fn try_spend(&mut self, cost: u64) -> bool {
        let charge = cost.saturating_add(LEDGER_EVAL_OVERHEAD);
        if charge > self.remaining {
            return false;
        }
        self.remaining -= charge;
        true
    }

    pub fn remaining(&self) -> u64 {
        self.remaining
    }
}

/// The text of an evaluation error. A `+` over a map is the CEL
/// specification's `no_matching_overload` ([`add_of`]), never the name of
/// the function `+` is routed to.
fn execution_error_text(e: &ExecutionError) -> String {
    match e {
        ExecutionError::FunctionError { function, message } if function == ROUTED_ADD => {
            format!("{NO_MATCHING_OVERLOAD}: {message}")
        }
        other => other.to_string(),
    }
}

/// Why a condition did not give a boolean.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvalError {
    /// Evaluation failed (a missing argument, a type mismatch, …).
    Error(String),
    /// It gave a value that is not a boolean.
    NotBoolean(String),
}

/// Evaluate a run-policy condition in `ctx` (a [`StepScope`] context, or an
/// event context made from one).
pub fn evaluate_bool(c: &Compiled, ctx: &cel::Context<'_>) -> Result<bool, EvalError> {
    match ctx.resolve(&c.expr) {
        Ok(CelValue::Bool(b)) => Ok(b),
        Ok(other) => Err(EvalError::NotBoolean(format!("{:?}", other.type_of()))),
        Err(e) => Err(EvalError::Error(execution_error_text(&e))),
    }
}

/// The caller of a step, as a condition reads it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PrincipalInput {
    pub kind: String,
    pub principal_ref: String,
    pub agent_id: Option<String>,
    pub credential_kind: Option<String>,
    pub credential_assurance: Option<String>,
}

/// The pending step, as a condition reads it. `args` holds the step's
/// arguments: only the paths the conditions read reach the context.
#[derive(Debug, Clone)]
pub struct StepInput<'a> {
    pub action: &'a str,
    pub surface: &'a str,
    pub args: Option<&'a Value>,
    /// `None` for callers without a principal reference.
    pub principal: Option<&'a PrincipalInput>,
    /// The verified chain depth and the continuity; `None` where the caller
    /// does not know them (a condition that reads `chain` then errors).
    pub chain: Option<(i64, &'a str)>,
    /// The step's gateway time, Unix seconds.
    pub unix: i64,
}

/// One candidate event, as a condition reads it.
#[derive(Debug, Clone)]
pub struct EventInput<'a> {
    pub seq: u64,
    pub action: &'a str,
    pub phase: &'a str,
    pub decision: &'a str,
    pub provenance: &'a str,
    /// The event's gateway time, Unix seconds.
    pub ts: i64,
    /// Facts by name.
    pub facts: Option<&'a serde_json::Map<String, Value>>,
    /// The recorded inputs, as one object rebuilt from their pointers.
    pub inputs: Option<&'a Value>,
}

/// The members of an LLM request body that carry message content; every
/// other top-level member (model, max_tokens, temperature, tools, …) is an
/// argument a condition may read as `action.args`.
pub const LLM_CONTENT_MEMBERS: &[&str] = &[
    "messages",
    "input",
    "prompt",
    "contents",
    "system",
    "instructions",
    "systemInstruction",
];

/// `action.args` of an `llm:` action: the request's top-level parameters
/// without its message content.
pub fn llm_request_args(body: &Value) -> Value {
    match body {
        Value::Object(m) => Value::Object(
            m.iter()
                .filter(|(k, _)| !LLM_CONTENT_MEMBERS.contains(&k.as_str()))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        ),
        _ => Value::Object(serde_json::Map::new()),
    }
}

/// Only the values at `paths` of `value`, each at most [`MAX_VALUE_BYTES`],
/// rebuilt as one object. An array on the way is kept whole (when it fits).
pub fn prune(value: &Value, paths: &BTreeSet<String>) -> Value {
    let mut out = Value::Object(serde_json::Map::new());
    for p in paths {
        let segs: Vec<String> = p
            .split('/')
            .skip(1)
            .map(|s| s.replace("~1", "/").replace("~0", "~"))
            .collect();
        let mut src = value;
        let mut dst = &mut out;
        let mut copied = false;
        for (i, seg) in segs.iter().enumerate() {
            let next = match src {
                Value::Object(m) => m.get(seg),
                _ => None,
            };
            let Some(next) = next else { break };
            let last = i + 1 == segs.len();
            if last || next.is_array() {
                if serde_json::to_vec(next).is_ok_and(|b| b.len() <= MAX_VALUE_BYTES)
                    && let Value::Object(m) = dst
                {
                    m.insert(seg.clone(), next.clone());
                }
                copied = true;
                break;
            }
            let Value::Object(m) = dst else { break };
            dst = m
                .entry(seg.clone())
                .or_insert_with(|| Value::Object(serde_json::Map::new()));
            src = next;
        }
        let _ = copied;
    }
    out
}

/// The member names of the context maps, allocated once.
fn key(name: &'static str) -> cel::objects::Key {
    static KEYS: LazyLock<HashMap<&'static str, Arc<String>>> = LazyLock::new(|| {
        MEMBERS
            .iter()
            .flat_map(|(_, m)| m.iter().map(|(k, _)| *k))
            .map(|k| (k, Arc::new(k.to_string())))
            .collect()
    });
    cel::objects::Key::String(
        KEYS.get(name)
            .cloned()
            .unwrap_or_else(|| Arc::new(name.to_string())),
    )
}

fn map_value(pairs: Vec<(&'static str, CelValue)>) -> CelValue {
    let map: HashMap<cel::objects::Key, CelValue> =
        pairs.into_iter().map(|(k, v)| (key(k), v)).collect();
    CelValue::Map(cel::objects::Map { map: Arc::new(map) })
}

/// Whether a JSON value is at most [`MAX_VALUE_BYTES`] serialised; scalars
/// are measured without serialising.
fn fits(v: &Value) -> bool {
    match v {
        Value::Null | Value::Bool(_) | Value::Number(_) => true,
        Value::String(s) => s.len() + 2 <= MAX_VALUE_BYTES,
        _ => serde_json::to_vec(v).is_ok_and(|b| b.len() <= MAX_VALUE_BYTES),
    }
}

/// CEL's timestamp value is a chrono type (`cel::Value::Timestamp`): this
/// is the one place the gateway names chrono (tests/chrono_guard.rs).
fn timestamp_of(unix: i64) -> CelValue {
    match chrono::DateTime::from_timestamp(unix, 0) {
        Some(t) => CelValue::Timestamp(t.fixed_offset()),
        None => CelValue::Null,
    }
}

/// A JSON value as CEL reads it in the run-policy profiles: an integer
/// that fits is an `int` (a larger one a `uint`), any other number a
/// `double`, so a condition can do arithmetic on an argument.
pub fn json_to_cel(v: &Value) -> CelValue {
    match v {
        Value::Null => CelValue::Null,
        Value::Bool(b) => CelValue::Bool(*b),
        Value::Number(n) => match (n.as_i64(), n.as_u64(), n.as_f64()) {
            (Some(i), _, _) => CelValue::Int(i),
            (None, Some(u), _) => CelValue::UInt(u),
            (_, _, Some(f)) => CelValue::Float(f),
            _ => CelValue::Null,
        },
        Value::String(s) => CelValue::String(Arc::new(s.clone())),
        Value::Array(a) => CelValue::List(Arc::new(a.iter().map(json_to_cel).collect())),
        Value::Object(m) => {
            let map: HashMap<String, CelValue> =
                m.iter().map(|(k, v)| (k.clone(), json_to_cel(v))).collect();
            map.into()
        }
    }
}

/// The context one decision builds for its step, once, and reuses for
/// every condition and every candidate event.
pub struct StepScope {
    ctx: cel::Context<'static>,
    unix: i64,
    /// What the decision's conditions read of an event.
    refs: References,
    /// Each candidate event's value, built once per decision and shared by
    /// every condition that reads it, by its `seq` (unique in a run).
    events: std::cell::RefCell<HashMap<u64, CelValue>>,
}

impl StepScope {
    /// The step's variables, only those `refs` (the union of the decision's
    /// conditions) reads; `action.args` holds only their paths.
    pub fn new(step: &StepInput<'_>, refs: &References) -> Self {
        let mut ctx = base_context();
        if refs.variables.contains("action") {
            let mut action = vec![
                ("name", CelValue::from(step.action)),
                ("surface", CelValue::from(step.surface)),
            ];
            if let Some(args) = step.args {
                action.push(("args", json_to_cel(&prune(args, &refs.arg_paths))));
            }
            ctx.add_variable_from_value("action", map_value(action));
        }
        if refs.variables.contains("principal")
            && let Some(p) = step.principal
        {
            let mut m = vec![
                ("kind", CelValue::from(p.kind.as_str())),
                ("ref", CelValue::from(p.principal_ref.as_str())),
            ];
            if let Some(a) = &p.agent_id {
                m.push(("agent_id", CelValue::from(a.as_str())));
            }
            if let Some(k) = &p.credential_kind {
                m.push(("credential_kind", CelValue::from(k.as_str())));
            }
            if let Some(a) = &p.credential_assurance {
                m.push(("credential_assurance", CelValue::from(a.as_str())));
            }
            ctx.add_variable_from_value("principal", map_value(m));
        }
        if refs.variables.contains("chain")
            && let Some((depth, continuity)) = step.chain
        {
            ctx.add_variable_from_value(
                "chain",
                map_value(vec![
                    ("depth", CelValue::Int(depth)),
                    ("continuity", CelValue::from(continuity)),
                ]),
            );
        }
        if refs.variables.contains("time") {
            ctx.add_variable_from_value("time", time_value(step.unix));
        }
        Self {
            ctx,
            unix: step.unix,
            refs: refs.clone(),
            events: Default::default(),
        }
    }

    /// A scope with no step (a charge-time matcher, which reads only the
    /// event), at the event's own time.
    pub fn without_step(unix: i64, refs: &References) -> Self {
        Self {
            ctx: base_context(),
            unix,
            refs: refs.clone(),
            events: Default::default(),
        }
    }

    pub fn context(&self) -> &cel::Context<'static> {
        &self.ctx
    }

    /// The step's context with `event` added.
    pub fn with_event(&self, event: &EventInput<'_>) -> cel::Context<'_> {
        let value = self
            .events
            .borrow_mut()
            .entry(event.seq)
            .or_insert_with(|| event_value(event, self.unix, &self.refs))
            .clone();
        let mut ctx = self.ctx.new_inner_scope();
        ctx.add_variable_from_value("event", value);
        ctx
    }
}

/// `time` at `unix`: Unix seconds, the UTC hour, the UTC weekday
/// (Monday = 0) and the timestamp.
pub fn time_value(unix: i64) -> CelValue {
    let (hour, weekday) = match brutor_time::UtcDateTime::from_unix(unix, 0) {
        Some(t) => (i64::from(t.hour()), i64::from(t.days_from_monday())),
        None => (0, 0),
    };
    map_value(vec![
        ("unix", CelValue::Int(unix)),
        ("hour", CelValue::Int(hour)),
        ("weekday", CelValue::Int(weekday)),
        ("timestamp", timestamp_of(unix)),
    ])
}

fn event_value(e: &EventInput<'_>, now: i64, refs: &References) -> CelValue {
    let mut m = vec![
        ("action", CelValue::from(e.action)),
        ("phase", CelValue::from(e.phase)),
        ("decision", CelValue::from(e.decision)),
        ("provenance", CelValue::from(e.provenance)),
        (
            "seq",
            CelValue::Int(i64::try_from(e.seq).unwrap_or(i64::MAX)),
        ),
        (
            "age_seconds",
            CelValue::Int(now.saturating_sub(e.ts).max(0)),
        ),
        ("timestamp", timestamp_of(e.ts)),
    ];
    let facts: HashMap<String, CelValue> = e
        .facts
        .map(|f| {
            f.iter()
                .filter(|(k, v)| refs.event_facts.contains(k.as_str()) && fits(v))
                .map(|(k, v)| (k.clone(), json_to_cel(v)))
                .collect()
        })
        .unwrap_or_default();
    m.push(("facts", facts.into()));
    m.push((
        "inputs",
        match e.inputs {
            Some(inputs) => json_to_cel(&prune(inputs, &refs.event_input_paths)),
            None => map_value(Vec::new()),
        },
    ));
    map_value(m)
}

// ---------------------------------------------------------------------------
// Restrictive resolution and the matcher budget
// ---------------------------------------------------------------------------

/// Where a condition sits, for restrictive resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Site {
    Rule,
    Matcher(MatcherRole),
}

/// What a condition that could not decide resolves to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Resolution {
    /// The rule applies to the step.
    Applies,
    /// The candidate event matches (counts, forbids, invalidates).
    Matches,
    /// The candidate event does not match (does not satisfy).
    DoesNotMatch,
}

/// The stricter value at `site`: an error, a non-boolean result or an
/// exhausted budget never loosens a rule.
pub fn restrictive(site: Site) -> Resolution {
    match site {
        Site::Rule => Resolution::Applies,
        Site::Matcher(MatcherRole::Requires | MatcherRole::OncePerEnabling) => {
            Resolution::DoesNotMatch
        }
        Site::Matcher(_) => Resolution::Matches,
    }
}

/// The reason a refusal carries when a condition resolved restrictively.
pub const REASON_ERROR: &str = "condition_error";
pub const REASON_BUDGET: &str = "condition_budget";

/// The judgement of a rule condition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleJudgement {
    pub applies: bool,
    /// Set when it resolved restrictively.
    pub reason: Option<&'static str>,
}

/// Judge a rule condition against its step.
pub fn judge_rule(c: &Compiled, scope: &StepScope) -> RuleJudgement {
    match evaluate_bool(c, scope.context()) {
        Ok(applies) => RuleJudgement {
            applies,
            reason: None,
        },
        Err(_) => RuleJudgement {
            applies: true,
            reason: Some(REASON_ERROR),
        },
    }
}

/// Judge a charge-time event condition: whether the event is charged.
pub fn judge_charge(c: &Compiled, event: &EventInput<'_>) -> RuleJudgement {
    let scope = StepScope::without_step(event.ts, &c.refs);
    match evaluate_bool(c, &scope.with_event(event)) {
        Ok(charged) => RuleJudgement {
            applies: charged,
            reason: None,
        },
        Err(_) => RuleJudgement {
            applies: true,
            reason: Some(REASON_ERROR),
        },
    }
}

/// The cost units one matcher may spend in one decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MatcherBudget {
    remaining: u64,
}

impl Default for MatcherBudget {
    fn default() -> Self {
        Self::share(1)
    }
}

impl MatcherBudget {
    pub fn new(units: u64) -> Self {
        Self { remaining: units }
    }

    /// One matcher's share when `matchers` matchers of the decision carry a
    /// condition: an equal part of [`DECISION_EVENT_COST_BUDGET`], at most
    /// [`MATCHER_COST_BUDGET`].
    pub fn share(matchers: usize) -> Self {
        let n = u64::try_from(matchers.max(1)).unwrap_or(u64::MAX);
        Self::new((DECISION_EVENT_COST_BUDGET / n).min(MATCHER_COST_BUDGET))
    }

    pub fn remaining(&self) -> u64 {
        self.remaining
    }

    /// Spend `cost` if it fits.
    fn spend(&mut self, cost: u64) -> bool {
        if cost > self.remaining {
            return false;
        }
        self.remaining -= cost;
        true
    }
}

/// The judgement of a matcher's condition over its candidate events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatcherJudgement {
    /// Whether a candidate matched (for `requires`: satisfied; elsewhere:
    /// counts, forbids or invalidates), on its value or restrictively.
    pub matched: bool,
    /// The event it matched on, when one did.
    pub relied_on_seq: Option<u64>,
    /// Set when the outcome was resolved restrictively.
    pub reason: Option<&'static str>,
    /// How many candidates were evaluated.
    pub evaluated: u64,
}

/// Judge a decision-time matcher's condition over its candidates, newest
/// first, stopping as soon as the outcome is fixed and while the budget
/// lasts. The candidates are the ones every other member of the matcher
/// already admitted ([`CandidateIndex`] narrows them first).
pub fn judge_matcher<'e, I>(
    c: &Compiled,
    role: MatcherRole,
    scope: &StepScope,
    candidates: I,
    budget: &mut MatcherBudget,
) -> MatcherJudgement
where
    I: IntoIterator<Item = EventInput<'e>>,
{
    let restrictive = restrictive(Site::Matcher(role));
    let mut evaluated = 0u64;
    let mut erred = false;
    for event in candidates {
        if !budget.spend(c.candidate_cost()) {
            // Candidates remain that were never looked at.
            return MatcherJudgement {
                matched: restrictive == Resolution::Matches,
                relied_on_seq: None,
                reason: Some(REASON_BUDGET),
                evaluated,
            };
        }
        evaluated += 1;
        match evaluate_bool(c, &scope.with_event(&event)) {
            Ok(true) => {
                return MatcherJudgement {
                    matched: true,
                    relied_on_seq: Some(event.seq),
                    reason: None,
                    evaluated,
                };
            }
            Ok(false) => {}
            Err(_) => match restrictive {
                Resolution::Matches => {
                    return MatcherJudgement {
                        matched: true,
                        relied_on_seq: Some(event.seq),
                        reason: Some(REASON_ERROR),
                        evaluated,
                    };
                }
                _ => erred = true,
            },
        }
    }
    MatcherJudgement {
        matched: false,
        relied_on_seq: None,
        reason: erred.then_some(REASON_ERROR),
        evaluated,
    }
}

// ---------------------------------------------------------------------------
// Index pre-filter
// ---------------------------------------------------------------------------

/// What the index reads of an event.
pub trait IndexedEvent {
    fn seq(&self) -> u64;
    fn action(&self) -> &str;
    /// A recorded fact or input, by name, for record correlation.
    fn record_value(&self, key: &str) -> Option<&Value>;
}

/// The events of one history indexed by action (newest first), so a
/// matcher's condition runs only over events of its action and, when it
/// correlates, of its record, never over the whole history.
pub struct CandidateIndex<'e, E> {
    events: &'e [E],
    by_action: HashMap<&'e str, Vec<usize>>,
}

impl<'e, E: IndexedEvent> CandidateIndex<'e, E> {
    pub fn new(events: &'e [E]) -> Self {
        let mut by_action: HashMap<&'e str, Vec<usize>> = HashMap::new();
        for (i, e) in events.iter().enumerate() {
            by_action.entry(e.action()).or_default().push(i);
        }
        for list in by_action.values_mut() {
            list.sort_by_key(|i| std::cmp::Reverse(events[*i].seq()));
        }
        Self { events, by_action }
    }

    /// The events of `action` (a canonical action, or a pattern with `*`),
    /// newest first; with `record`, only those whose `record.0` equals
    /// `record.1`.
    pub fn candidates(&self, action: &str, record: Option<(&str, &Value)>) -> Vec<&'e E> {
        let mut idx: Vec<usize> = if action.contains('*') {
            let mut all: Vec<usize> = self
                .by_action
                .iter()
                .filter(|(a, _)| crate::services::agent_authz::glob_match(action, a))
                .flat_map(|(_, l)| l.iter().copied())
                .collect();
            all.sort_by_key(|i| std::cmp::Reverse(self.events[*i].seq()));
            all
        } else {
            self.by_action.get(action).cloned().unwrap_or_default()
        };
        if let Some((key, want)) = record {
            idx.retain(|i| self.events[*i].record_value(key) == Some(want));
        }
        idx.into_iter().map(|i| &self.events[i]).collect()
    }
}

// ---------------------------------------------------------------------------
// Author-time checks: samples
// ---------------------------------------------------------------------------

/// A typed placeholder for a JSON Schema type (or a fact type).
fn placeholder(kind: Option<&str>) -> Value {
    match kind {
        Some("number") => Value::from(1),
        Some("integer") => Value::from(1),
        Some("boolean") => Value::Bool(true),
        Some("array") => Value::Array(Vec::new()),
        Some("object") => Value::Object(serde_json::Map::new()),
        _ => Value::from("sample"),
    }
}

/// The type the JSON Schema declares at `pointer`: `Some(None)` when it
/// declares the path without a type, `None` when it does not declare the
/// path.
pub fn schema_type_at(schema: &Value, pointer: &str) -> Option<Option<String>> {
    let mut node = schema;
    for seg in pointer.split('/').skip(1) {
        let seg = seg.replace("~1", "/").replace("~0", "~");
        let props = node.get("properties").and_then(|p| p.get(&seg));
        let items = node
            .get("items")
            .filter(|_| seg.bytes().all(|b| b.is_ascii_digit()));
        node = props.or(items)?;
    }
    Some(
        node.get("type")
            .and_then(|t| t.as_str())
            .map(str::to_string),
    )
}

fn insert_at(out: &mut Value, pointer: &str, value: Value) {
    let segs: Vec<String> = pointer
        .split('/')
        .skip(1)
        .map(|s| s.replace("~1", "/").replace("~0", "~"))
        .collect();
    let mut node = out;
    for (i, seg) in segs.iter().enumerate() {
        let Value::Object(m) = node else { return };
        if i + 1 == segs.len() {
            m.insert(seg.clone(), value);
            return;
        }
        node = m
            .entry(seg.clone())
            .or_insert_with(|| Value::Object(serde_json::Map::new()));
    }
}

/// The two samples of an author-time compile: every path bound to a typed
/// placeholder (`present`), and none bound (`absent`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Samples {
    pub present: Result<bool, EvalError>,
    pub absent: Result<bool, EvalError>,
}

/// The fixture clock of the samples: 2026-12-01T12:00:00Z, a Tuesday.
pub const SAMPLE_UNIX: i64 = 1_796_126_400;

/// Evaluate the samples of a run-policy condition.
pub fn samples(c: &Compiled, facts: &[FactDecl], arg_schema: Option<&Value>) -> Samples {
    let principal = PrincipalInput {
        kind: "agent".into(),
        principal_ref: "agent:sample".into(),
        agent_id: Some("sample".into()),
        credential_kind: Some("workload_token".into()),
        credential_assurance: Some("workload".into()),
    };
    let run = |present: bool| -> Result<bool, EvalError> {
        let mut args = Value::Object(serde_json::Map::new());
        let mut inputs = Value::Object(serde_json::Map::new());
        let mut fact_map = serde_json::Map::new();
        if present {
            for p in &c.refs.arg_paths {
                let kind = arg_schema.and_then(|s| schema_type_at(s, p).flatten());
                insert_at(&mut args, p, placeholder(kind.as_deref()));
            }
            for p in &c.refs.event_input_paths {
                insert_at(&mut inputs, p, placeholder(None));
            }
            for name in &c.refs.event_facts {
                let kind = facts
                    .iter()
                    .find(|f| &f.name == name)
                    .and_then(|f| f.kind.as_deref());
                fact_map.insert(name.clone(), placeholder(kind));
            }
        }
        let step = StepInput {
            action: "mcp:sample/tool",
            surface: "mcp",
            args: Some(&args),
            principal: Some(&principal),
            chain: Some((0, "handle")),
            unix: SAMPLE_UNIX,
        };
        let scope = StepScope::new(&step, &c.refs);
        if c.refs.variables.contains("event") {
            let event = EventInput {
                seq: 1,
                action: "mcp:sample/tool",
                phase: "response",
                decision: "allowed",
                provenance: "gateway_observed",
                ts: SAMPLE_UNIX - 60,
                facts: Some(&fact_map),
                inputs: Some(&inputs),
            };
            evaluate_bool(c, &scope.with_event(&event))
        } else {
            evaluate_bool(c, scope.context())
        }
    };
    Samples {
        present: run(true),
        absent: run(false),
    }
}

/// The value of a condition that reads no variable, when it has one.
pub fn constant_value(c: &Compiled) -> Option<bool> {
    if !c.refs.variables.is_empty() {
        return None;
    }
    evaluate_bool(c, &base_context()).ok()
}

// ---------------------------------------------------------------------------
// The published schema
// ---------------------------------------------------------------------------

/// The run-policy profiles' variables, members, functions and limits.
pub fn schema() -> Value {
    let profile = |p: &Profile| {
        let variables: Vec<Value> = p
            .variables
            .iter()
            .map(|v| {
                let members: Vec<Value> = members_of(v)
                    .unwrap_or(&[])
                    .iter()
                    .map(|(m, t)| serde_json::json!({ "name": m, "type": t }))
                    .collect();
                serde_json::json!({ "name": v, "members": members })
            })
            .collect();
        serde_json::json!({
            "name": p.name,
            "profile_version": p.version,
            "variables": variables,
        })
    };
    serde_json::json!({
        "profile_version": RUN_POLICY_PROFILE_VERSION,
        "profiles": [profile(&RUN_POLICY_RULE), profile(&RUN_POLICY_EVENT)],
        "functions": ALLOWED_FUNCTIONS,
        "charge_time_variables": ["event"],
        "limits": {
            "max_expression_bytes": MAX_EXPRESSION_BYTES,
            "max_depth": MAX_DEPTH,
            "max_comprehension_nesting": 1,
            "max_condition_arg_paths": MAX_CONDITION_ARG_PATHS,
            "max_pattern_bytes": MAX_PATTERN_BYTES,
            "max_event_condition_rules": MAX_EVENT_CONDITION_RULES,
            "max_rule_condition_cost": MAX_RULE_CONDITION_COST,
            "max_event_condition_cost": MAX_EVENT_CONDITION_COST,
            "decision_event_cost_budget": DECISION_EVENT_COST_BUDGET,
            "matcher_cost_budget": MATCHER_COST_BUDGET,
            "max_rule_condition_cost_per_system": MAX_RULE_CONDITION_COST_PER_SYSTEM,
            "eval_overhead": EVAL_OVERHEAD,
            "matches_cost": MATCHES_COST,
            "ledger_max_depth": LEDGER_MAX_DEPTH,
            "llm_content_members": LLM_CONTENT_MEMBERS,
            "candidate_overhead": CANDIDATE_OVERHEAD,
            "min_event_condition_evals": MIN_EVENT_CONDITION_EVALS,
            "max_value_bytes": MAX_VALUE_BYTES,
        },
    })
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod conformance;
