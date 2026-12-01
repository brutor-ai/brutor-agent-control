// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # The capped kinds: `sum_at_most`, `exclusive`, `once_per`
//!
//! * `sum_at_most`: the amounts a run's steps of one action carry (an
//!   argument), summed per correlation key, may not pass `max`. Amounts are
//!   exact decimals in integer micro-units (six places), each rounded up, so
//!   `0.1 + 0.2` is `0.3` and a sum can never be shaved below its true value.
//! * `exclusive`: of two actions, a run may take one per correlation key,
//!   never both.
//! * `once_per`: each enabling event (`per`) allows one attempt of the
//!   action; a newer enabling event supersedes an older one.
//!
//! Like every kind they are judged on the run's history in the step's one
//! admission: the history's version is the admission's compare-and-set, so
//! "judge then append" is atomic across replicas and no counter of their own
//! is needed. A pending event never enables and always counts against.
//!
//! Each kind keeps an exact summary of the events folded out of the hot
//! window ([`SumEntry`], [`ExclusiveEntry`], [`OncePerEntry`]): the verdict
//! over the hot events plus the summary equals the verdict over the whole
//! history.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use super::{
    Matcher, Pair, Side, action_side, compile_matcher, matcher_ckeys, matcher_holds,
    pair_holds_for, pairs_correlation_ref,
};
use crate::services::jcs;
use crate::services::run_facts::{Extractor, FactsKeys};
use crate::services::run_history::{RunEvent, SUMMARY_RETAINED, Scalar, ckey_of, event_ckey};

use super::freshness::Deadline;

/// The decimal places of an amount.
pub const MICRO_SCALE: u32 = 6;
const MICRO: i128 = 1_000_000;
/// The largest `max`.
pub const MAX_BOUND_MICRO: i128 = 1_000_000_000_000 * MICRO;

/// The reasons of the capped kinds.
pub mod reasons {
    pub const LIMIT_REACHED: &str = "limit_reached";
    pub const ARGUMENT_MISSING: &str = "argument_missing";
    pub const ARGUMENT_UNREADABLE: &str = "argument_unreadable";
    pub const ARGUMENT_NEGATIVE: &str = "argument_negative";
    pub const CORRELATION_MISSING: &str = "correlation_missing";
    pub const OTHER_SIDE_TAKEN: &str = "other_side_taken";
    pub const NO_ENABLING_EVENT: &str = "no_enabling_event";
    pub const ALREADY_USED: &str = "already_used";
}

// ---------------------------------------------------------------------------
// Amounts
// ---------------------------------------------------------------------------

/// An exact decimal: `negative`, `digits × 10^exp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Dec {
    negative: bool,
    digits: i128,
    exp: i32,
}

impl Dec {
    /// A decimal text: `-?D+(.D+)?([eE][+-]?D+)?`. `None` for anything else,
    /// or digits beyond what an amount can need (38).
    fn parse(t: &str) -> Option<Self> {
        let (negative, t) = match t.strip_prefix('-') {
            Some(r) => (true, r),
            None => (false, t),
        };
        let (mant, exp) = match t.find(['e', 'E']) {
            Some(i) => (&t[..i], t[i + 1..].parse::<i32>().ok()?),
            None => (t, 0),
        };
        let (int, frac) = match mant.split_once('.') {
            Some((a, b)) => (a, b),
            None => (mant, ""),
        };
        if int.is_empty()
            || !int.bytes().all(|b| b.is_ascii_digit())
            || !frac.bytes().all(|b| b.is_ascii_digit())
            || (mant.contains('.') && frac.is_empty())
        {
            return None;
        }
        let all = format!("{int}{frac}");
        let all = all.trim_start_matches('0');
        if all.len() > 38 {
            return None;
        }
        Some(Self {
            negative,
            digits: if all.is_empty() { 0 } else { all.parse().ok()? },
            exp: exp.checked_sub(i32::try_from(frac.len()).ok()?)?,
        })
    }

    fn is_negative(&self) -> bool {
        self.negative && self.digits != 0
    }

    /// Integer micro-units, rounded up (towards +∞); saturating.
    fn to_micro(self) -> i128 {
        let e = self.exp + MICRO_SCALE as i32;
        let mag = if e >= 0 {
            10i128
                .checked_pow(e as u32)
                .and_then(|p| self.digits.checked_mul(p))
                .unwrap_or(i128::MAX / 4)
        } else {
            let div = 10i128.checked_pow((-e) as u32);
            match div {
                None => i128::from(self.digits != 0 && !self.negative),
                Some(d) => {
                    let q = self.digits / d;
                    let r = self.digits % d;
                    // Up for a positive amount; towards zero is up for a
                    // negative one.
                    if r != 0 && !self.negative { q + 1 } else { q }
                }
            }
        };
        if self.negative { -mag } else { mag }
    }

    /// Whether the value is a whole number of micro-units.
    fn is_micro_exact(self) -> bool {
        let e = self.exp + MICRO_SCALE as i32;
        e >= 0
            || 10i128
                .checked_pow((-e) as u32)
                .is_none_or(|d| self.digits % d == 0)
    }
}

/// The amount pattern of a string: `^-?[0-9]{1,13}(\.[0-9]{1,18})?$`.
fn amount_string_ok(s: &str) -> bool {
    let s = s.strip_prefix('-').unwrap_or(s);
    let (int, frac) = match s.split_once('.') {
        Some((a, b)) => (a, Some(b)),
        None => (s, None),
    };
    (1..=13).contains(&int.len())
        && int.bytes().all(|b| b.is_ascii_digit())
        && frac.is_none_or(|f| (1..=18).contains(&f.len()) && f.bytes().all(|b| b.is_ascii_digit()))
}

/// A value's amount: a JSON number (by its shortest round-trip decimal
/// text) or a string of the amount pattern. `None`: not an amount.
fn amount_of_json(v: &Value) -> Option<Dec> {
    match v {
        Value::String(s) if amount_string_ok(s) => Dec::parse(s),
        Value::Number(n) => Dec::parse(&n.to_string()),
        _ => None,
    }
}

/// A recorded input's amount.
fn amount_of_scalar(v: &Scalar) -> Option<Dec> {
    match v {
        Scalar::Str(s) if amount_string_ok(s) => Dec::parse(s),
        Scalar::Int(i) => Dec::parse(&i.to_string()),
        Scalar::Num(f) if f.is_finite() => {
            serde_json::Number::from_f64(*f).and_then(|n| Dec::parse(&n.to_string()))
        }
        _ => None,
    }
}

/// Micro-units as the operator's decimal text: no exponent, no trailing
/// fractional zeros.
pub fn micro_text(m: i128) -> String {
    let sign = if m < 0 { "-" } else { "" };
    let m = m.unsigned_abs();
    let (whole, frac) = (m / MICRO as u128, m % MICRO as u128);
    if frac == 0 {
        format!("{sign}{whole}")
    } else {
        let f = format!("{frac:06}");
        format!("{sign}{whole}.{}", f.trim_end_matches('0'))
    }
}

/// `max` in micro-units: a decimal string of the amount pattern or a JSON
/// number, `0 < max ≤ 10^12`, no finer than a micro-unit. `None`: invalid.
pub fn max_micro(v: &Value) -> Option<i128> {
    let d = match v {
        Value::String(s) if amount_string_ok(s) => Dec::parse(s)?,
        Value::Number(n) => Dec::parse(&n.to_string())?,
        _ => return None,
    };
    if d.is_negative() || d.digits == 0 || !d.is_micro_exact() {
        return None;
    }
    let m = d.to_micro();
    (m <= MAX_BOUND_MICRO).then_some(m)
}

/// `max` in its stored canonical form.
pub fn canonical_max(v: &Value) -> Option<String> {
    max_micro(v).map(micro_text)
}

// ---------------------------------------------------------------------------
// Compiled rules
// ---------------------------------------------------------------------------

/// A compiled `sum_at_most`.
#[derive(Debug, Clone, PartialEq)]
pub struct SumAtMost {
    pub event: Matcher,
    /// The argument summed (a JSON Pointer).
    pub sum: String,
    pub max_micro: i128,
    pub within_ms: Option<i64>,
}

/// A compiled `exclusive`.
#[derive(Debug, Clone, PartialEq)]
pub struct Exclusive {
    pub sides: [Matcher; 2],
}

/// A compiled `once_per`.
#[derive(Debug, Clone, PartialEq)]
pub struct OncePer {
    /// The action each enabling event allows one attempt of.
    pub action: String,
    pub per: Matcher,
    pub within_ms: Option<i64>,
}

/// One of the capped kinds.
#[derive(Debug, Clone, PartialEq)]
pub enum Capped {
    SumAtMost(SumAtMost),
    Exclusive(Exclusive),
    OncePer(OncePer),
}

impl Capped {
    /// The kind's name.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::SumAtMost(_) => "sum_at_most",
            Self::Exclusive(_) => "exclusive",
            Self::OncePer(_) => "once_per",
        }
    }

    /// Compile a validated rule of a capped kind.
    pub fn compile(rule: &Value, exs: &[Extractor], keys: &FactsKeys) -> Option<Self> {
        let within_ms = rule
            .get("within")
            .and_then(Value::as_str)
            .and_then(super::within_secs)
            .map(|s| s * 1000);
        let cor = rule.get("correlate");
        Some(match rule["kind"].as_str()? {
            "sum_at_most" => Self::SumAtMost(SumAtMost {
                event: compile_matcher(&rule["event"], cor, exs, keys)?,
                sum: rule["sum"].as_str()?.to_owned(),
                max_micro: max_micro(&rule["max"])?,
                within_ms,
            }),
            "exclusive" => {
                let s = rule["sides"].as_array().filter(|l| l.len() == 2)?;
                Self::Exclusive(Exclusive {
                    sides: [
                        compile_matcher(&s[0], cor, exs, keys)?,
                        compile_matcher(&s[1], cor, exs, keys)?,
                    ],
                })
            }
            "once_per" => Self::OncePer(OncePer {
                action: rule["applies_to"]["action"].as_str()?.to_owned(),
                per: compile_matcher(&rule["per"], cor, exs, keys)?,
                within_ms,
            }),
            _ => return None,
        })
    }

    /// Whether the policy applies to a step of `action` (`applies_to` of an
    /// `exclusive` is its two sides).
    pub fn applies(&self, applies_to: &str, action: &str) -> bool {
        match self {
            Self::Exclusive(x) => x.sides.iter().any(|s| s.action == action),
            _ => super::glob_match(applies_to, action),
        }
    }

    /// The actions whose events the policy reads.
    pub fn reads(&self) -> Vec<&str> {
        match self {
            Self::SumAtMost(s) => vec![s.event.action.as_str()],
            Self::Exclusive(x) => x.sides.iter().map(|s| s.action.as_str()).collect(),
            Self::OncePer(o) => vec![o.per.action.as_str(), o.action.as_str()],
        }
    }

    /// The pairs the decision's correlation reference is taken over.
    pub fn ref_pairs(&self) -> &[Pair] {
        match self {
            Self::SumAtMost(s) => &s.event.pairs,
            Self::Exclusive(x) => &x.sides[0].pairs,
            Self::OncePer(o) => &o.per.pairs,
        }
    }

    /// The argument pointers a step of `action` records for this policy:
    /// the summed argument, every `event_input`, and for `once_per` every
    /// pair's `action_arg` on its attempts (they correlate on their own
    /// recorded input). `pointer → sensitive`.
    pub fn input_pointers(&self, action: &str) -> BTreeMap<String, bool> {
        let mut out = BTreeMap::new();
        let inputs = |m: &Matcher, out: &mut BTreeMap<String, bool>| {
            if m.action == action {
                for p in &m.pairs {
                    if let Side::Input(ptr) = &p.side {
                        let s = out.entry(ptr.clone()).or_insert(false);
                        *s = *s || p.sensitive;
                    }
                }
                // What its event condition reads of the event's own step.
                if let Some(c) = m.condition.as_ref().and_then(super::Condition::compiled) {
                    for ptr in &c.refs.event_input_paths {
                        out.entry(ptr.clone()).or_insert(false);
                    }
                }
            }
        };
        match self {
            Self::SumAtMost(s) => {
                inputs(&s.event, &mut out);
                if s.event.action == action {
                    out.entry(s.sum.clone()).or_insert(false);
                }
            }
            Self::Exclusive(x) => x.sides.iter().for_each(|m| inputs(m, &mut out)),
            Self::OncePer(o) => {
                inputs(&o.per, &mut out);
                if o.action == action {
                    for p in &o.per.pairs {
                        let s = out.entry(p.arg.clone()).or_insert(false);
                        *s = *s || p.sensitive;
                    }
                }
            }
        }
        out
    }

    /// The members the clause fingerprint is taken over beyond the
    /// matchers: `within`, the summed pointer, the attempted action.
    pub fn clause_members(&self) -> Value {
        match self {
            Self::SumAtMost(s) => json!({"sum": s.sum, "within_ms": s.within_ms}),
            Self::Exclusive(_) => json!({}),
            Self::OncePer(o) => json!({"applies_to": o.action, "within_ms": o.within_ms}),
        }
    }
}

/// A matcher as the clause fingerprint of the new kinds names it: every
/// member a summary depends on.
pub(super) fn clause_matcher(m: &Matcher) -> Value {
    let (fu, ma) = m.fresh.clause_members();
    json!({
        "action": m.action,
        "phase": m.phase.as_str(),
        "where": m.where_.iter().map(|c| {
            let mut o = serde_json::Map::new();
            o.insert("fact".into(), Value::from(c.fact.as_str()));
            o.insert(c.op.into(), c.operand.clone());
            Value::Object(o)
        }).collect::<Vec<_>>(),
        "correlate": m.pairs.iter().map(|p| match &p.side {
            Side::Fact(n) => json!({"event_fact": n, "sensitive": p.sensitive}),
            Side::Input(i) => json!({"event_input": i, "sensitive": p.sensitive}),
        }).collect::<Vec<_>>(),
        "provenance": m.provenance,
        "fresh_until": fu,
        "max_age": ma,
        "correlate_record": null,
        "pending_any": false,
    })
    .as_object()
    .cloned()
    .map(|mut o| {
        // A conditioned clause is a clause of its own: a changed condition
        // rebuilds the summary.
        if let Some(c) = &m.condition {
            o.insert("condition".into(), Value::from(c.source_sha256()));
        }
        Value::Object(o)
    })
    .unwrap_or(Value::Null)
}

/// The clause fingerprint of a capped policy of `ai_system_id`: the first 32
/// hex of the sha256 of the JCS of its matching part, `within`, the summed
/// pointer and the attempted action included (its summary depends on them,
/// so a change of any is a new clause and is backfilled).
pub fn cfp(rule: &Capped, ai_system_id: &str) -> String {
    let mut o = json!({"kind": rule.kind(), "ai_system_id": ai_system_id, "condition": null});
    match rule {
        Capped::SumAtMost(s) => {
            o["event"] = clause_matcher(&s.event);
            o["sum"] = json!(s.sum);
            o["within_ms"] = json!(s.within_ms);
        }
        Capped::Exclusive(x) => {
            o["sides"] = json!([clause_matcher(&x.sides[0]), clause_matcher(&x.sides[1])]);
        }
        Capped::OncePer(op) => {
            o["per"] = clause_matcher(&op.per);
            o["applies_to"] = json!(op.action);
            o["within_ms"] = json!(op.within_ms);
        }
    }
    crate::services::run_history::sha256_hex(jcs::canonicalize(&o).as_bytes())[..32].to_owned()
}

// ---------------------------------------------------------------------------
// Judgement
// ---------------------------------------------------------------------------

/// The step being judged, as the capped kinds read it.
#[derive(Debug, Clone, Copy)]
pub struct Step<'a> {
    pub action: &'a str,
    pub args: Option<&'a Value>,
    pub now_ms: i64,
    pub keys: &'a FactsKeys,
}

/// A capped policy's verdict on one step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judged {
    /// `None`: the step may proceed.
    pub reason: Option<&'static str>,
    pub relied_on: Vec<u32>,
    /// `sum_at_most`'s refusal: `total <sum> + <amount> > <max>`.
    pub clause: Option<String>,
    pub correlation_ref: Option<String>,
}

fn in_window(e: &RunEvent, within_ms: Option<i64>, now_ms: i64) -> bool {
    within_ms.is_none_or(|w| e.time() >= now_ms - w)
}

fn sides_of(m: &Matcher, st: &Step<'_>) -> Option<Vec<super::ActionSide>> {
    m.pairs
        .iter()
        .map(|p| action_side(st.args, p, st.keys))
        .collect()
}

/// The full test of an event against a matcher: action, phase, provenance
/// and conditions, correlation, window, freshness. `negative`: it counts
/// against (a pending event counts).
fn counts(
    m: &Matcher,
    sides: &[super::ActionSide],
    e: &RunEvent,
    within_ms: Option<i64>,
    now_ms: i64,
    negative: bool,
) -> bool {
    if e.action != m.action {
        return false;
    }
    let phase = if negative {
        e.counts_for_negative(m.phase)
    } else {
        e.satisfies(m.phase)
    };
    phase
        && matcher_holds(m, e, sides, negative)
        && in_window(e, within_ms, now_ms)
        && m.fresh.holds(e, now_ms, negative)
}

/// An event's recorded amount in micro-units: `None` when absent, an HMAC,
/// not an amount, or negative (a negative recorded amount can never lower
/// the sum).
fn event_amount(sum: &str, e: &RunEvent) -> Option<i128> {
    let d = amount_of_scalar(e.inputs.get(sum)?)?;
    (!d.is_negative()).then(|| d.to_micro())
}

/// Whether a `once_per` attempt correlates: on its own recorded input at
/// each pair's `action_arg` pointer (an attempt has no facts).
fn attempt_correlates(pairs: &[Pair], e: &RunEvent, st: &Step<'_>) -> bool {
    pairs.iter().all(|p| {
        let own = Pair {
            side: Side::Input(p.arg.clone()),
            arg: p.arg.clone(),
            sensitive: p.sensitive,
        };
        pair_holds_for(&own, e, st.args, st.keys)
    })
}

/// The folded state of one clause for the step, merged over the step's
/// correlation keys (one per fact-key version).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Folded<'a> {
    None,
    Sum(Vec<&'a SumEntry>),
    Exclusive(Vec<&'a ExclusiveEntry>),
    OncePer(Vec<&'a OncePerEntry>),
}

/// What a matcher's event condition says of one event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cond {
    /// No condition, or it is `true`.
    Holds,
    /// It is `false`.
    Fails,
    /// It cannot decide: the reason it resolves strictly under
    /// (`condition_error`, `condition_budget`).
    Undecided(&'static str),
}

/// The reasons a condition that cannot decide gives.
pub mod cond_reasons {
    pub const ERROR: &str = "condition_error";
    pub const BUDGET: &str = "condition_budget";
}

/// The judgement of a capped policy over the hot events of the step's
/// system (`hot`: held steps and other systems left out by the caller) and
/// what was folded, with no step for a decision-time condition to read: such
/// a condition cannot decide (stricter). [`judge_with`] judges them.
pub fn judge(rule: &Capped, hot: &[&RunEvent], folded: &Folded<'_>, st: &Step<'_>) -> Judged {
    judge_with(rule, hot, folded, st, &mut |m, e| match &m.condition {
        None => Cond::Holds,
        Some(c) if matches!(rule, Capped::SumAtMost(_)) => charge_cond(c, e),
        Some(_) => Cond::Undecided(cond_reasons::ERROR),
    })
}

/// A charge-time condition (`sum_at_most.event`) over the event alone: the
/// same pure evaluation at a decision and at a fold.
pub(super) fn charge_cond(c: &super::Condition, e: &RunEvent) -> Cond {
    match super::charge_condition(c, e) {
        Some(true) => Cond::Holds,
        Some(false) => Cond::Fails,
        None => Cond::Undecided(cond_reasons::ERROR),
    }
}

/// Newest first (by time, then seq).
fn newest_first(mut v: Vec<&RunEvent>) -> Vec<&RunEvent> {
    v.sort_by_key(|e| std::cmp::Reverse((e.time(), e.seq)));
    v
}

/// [`judge`] with `cond` judging each matcher's event condition on a
/// candidate event (it holds where the matcher has none). A
/// `sum_at_most.event` condition is charge-time: an event it is `false` for
/// is not counted, one it cannot decide is, and its summary folds the same
/// way. An `exclusive` side's and a `once_per` enabling condition are
/// decision-time, judged newest first: an event of the other side counts
/// unless the condition is `false` for it, and an enabling event enables
/// only where it is `true`; a folded event cannot be judged against the
/// step, so it counts (`exclusive`) or does not enable (`once_per`).
pub fn judge_with(
    rule: &Capped,
    hot: &[&RunEvent],
    folded: &Folded<'_>,
    st: &Step<'_>,
    cond: &mut dyn FnMut(&Matcher, &RunEvent) -> Cond,
) -> Judged {
    let cref = || pairs_correlation_ref(rule.ref_pairs(), st.args, st.keys);
    let fail = |reason, relied: Vec<u32>, clause: Option<String>, cref: Option<String>| Judged {
        reason: Some(reason),
        relied_on: relied,
        clause,
        correlation_ref: cref,
    };
    let pass = |relied: Vec<u32>, cref: Option<String>| Judged {
        reason: None,
        relied_on: relied,
        clause: None,
        correlation_ref: cref,
    };
    // The step's own amount first.
    let own = if let Capped::SumAtMost(s) = rule {
        let Some(v) = st.args.and_then(|a| a.pointer(&s.sum)) else {
            return fail(reasons::ARGUMENT_MISSING, Vec::new(), None, cref());
        };
        let Some(d) = amount_of_json(v) else {
            return fail(reasons::ARGUMENT_UNREADABLE, Vec::new(), None, cref());
        };
        if d.is_negative() {
            return fail(reasons::ARGUMENT_NEGATIVE, Vec::new(), None, cref());
        }
        d.to_micro()
    } else {
        0
    };
    match rule {
        Capped::SumAtMost(s) => {
            let Some(sides) = sides_of(&s.event, st) else {
                return fail(reasons::CORRELATION_MISSING, Vec::new(), None, None);
            };
            let (mut total, mut relied) = (0i128, Vec::new());
            if let Folded::Sum(ents) = folded {
                for ent in ents {
                    let (t, r) = ent.live(st.now_ms);
                    total += t;
                    relied.extend(r);
                }
            }
            for e in hot {
                if counts(&s.event, &sides, e, s.within_ms, st.now_ms, true)
                    && let Some(a) = event_amount(&s.sum, e)
                    && cond(&s.event, e) != Cond::Fails
                {
                    total += a;
                    relied.push(e.seq);
                }
            }
            if total + own > s.max_micro {
                let clause = format!(
                    "total {} + {} > {}",
                    micro_text(total),
                    micro_text(own),
                    micro_text(s.max_micro)
                );
                return fail(reasons::LIMIT_REACHED, relied, Some(clause), cref());
            }
            pass(relied, cref())
        }
        Capped::Exclusive(x) => {
            let i = usize::from(st.action != x.sides[0].action);
            let other = &x.sides[1 - i];
            let (Some(_), Some(sides)) = (sides_of(&x.sides[0], st), sides_of(other, st)) else {
                return fail(reasons::CORRELATION_MISSING, Vec::new(), None, None);
            };
            let mut relied: Vec<u32> = Vec::new();
            if let Folded::Exclusive(ents) = folded {
                for ent in ents {
                    relied.extend(ent.live(1 - i, st.now_ms));
                }
            }
            if other.condition.is_some() {
                // Newest first, the first event the condition does not rule
                // out is taken; folded ones cannot be judged against the
                // step, and count.
                let cands = newest_first(
                    hot.iter()
                        .copied()
                        .filter(|e| counts(other, &sides, e, None, st.now_ms, true))
                        .collect(),
                );
                for e in cands {
                    match cond(other, e) {
                        Cond::Fails => {}
                        Cond::Holds => {
                            return fail(reasons::OTHER_SIDE_TAKEN, vec![e.seq], None, cref());
                        }
                        Cond::Undecided(r) => return fail(r, vec![e.seq], None, cref()),
                    }
                }
                return if relied.is_empty() {
                    pass(Vec::new(), cref())
                } else {
                    fail(cond_reasons::BUDGET, relied, None, cref())
                };
            }
            relied.extend(
                hot.iter()
                    .filter(|e| counts(other, &sides, e, None, st.now_ms, true))
                    .map(|e| e.seq),
            );
            if relied.is_empty() {
                pass(Vec::new(), cref())
            } else {
                fail(reasons::OTHER_SIDE_TAKEN, relied, None, cref())
            }
        }
        Capped::OncePer(o) => {
            let Some(sides) = sides_of(&o.per, st) else {
                return fail(reasons::CORRELATION_MISSING, Vec::new(), None, None);
            };
            let mut cands: Vec<u32> = Vec::new();
            let mut uses_max = 0;
            let conditioned = o.per.condition.is_some();
            if let Folded::OncePer(ents) = folded {
                for ent in ents {
                    // A folded enabling event cannot be judged against the
                    // step: under a condition it does not enable.
                    if !conditioned {
                        cands.extend(ent.live(st.now_ms));
                    }
                    uses_max = uses_max.max(ent.uses);
                }
            }
            let enabling = hot
                .iter()
                .copied()
                .filter(|e| counts(&o.per, &sides, e, o.within_ms, st.now_ms, false));
            let mut undecided = None;
            if conditioned {
                // Newest first, the first it holds for enables; one it
                // cannot decide does not, and past the budget none does.
                for e in newest_first(enabling.collect()) {
                    match cond(&o.per, e) {
                        Cond::Holds => {
                            cands.push(e.seq);
                            break;
                        }
                        Cond::Fails => {}
                        Cond::Undecided(r) => {
                            undecided = Some(r);
                            if r == cond_reasons::BUDGET {
                                break;
                            }
                        }
                    }
                }
            } else {
                cands.extend(enabling.map(|e| e.seq));
            }
            let Some(p) = cands.into_iter().max() else {
                let reason = undecided.unwrap_or(reasons::NO_ENABLING_EVENT);
                return fail(reason, Vec::new(), None, cref());
            };
            let mut used: Vec<u32> = hot
                .iter()
                .filter(|e| {
                    e.action == o.action
                        && e.phase_matches(crate::services::run_history::Phase::Request)
                        && e.seq > p
                        && attempt_correlates(&o.per.pairs, e, st)
                })
                .map(|e| e.seq)
                .collect();
            if uses_max > p {
                used.push(uses_max);
            }
            if used.is_empty() {
                return pass(vec![p], cref());
            }
            let mut relied = vec![p];
            relied.extend(used);
            fail(reasons::ALREADY_USED, relied, None, cref())
        }
    }
}

// ---------------------------------------------------------------------------
// Summaries
// ---------------------------------------------------------------------------

/// The deadline of a folded event under a matcher and a window.
fn deadline(m: &Matcher, e: &RunEvent, within_ms: Option<i64>) -> Deadline {
    let fresh = if m.fresh.is_set() {
        m.fresh.deadline(&e.facts)
    } else {
        Deadline::Never
    };
    fresh.min(Deadline::of_window(e.time(), within_ms))
}

fn fact_only_holds(m: &Matcher, e: &RunEvent) -> bool {
    m.provenance.iter().any(|p| p == e.provenance.as_str())
        && m.where_.iter().all(|c| c.holds(&e.facts))
}

/// One correlation key of a `sum_at_most` clause.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SumEntry {
    /// No window and no freshness: every folded match counts for good.
    Total {
        total: i128,
        /// The newest counted seqs, newest first.
        newest: Vec<u32>,
    },
    /// The folded matches that still count at the fold's `now`, as
    /// `(seq, deadline, amount)` newest first; the amount of those that no
    /// longer can (`pruned`, for the record only); the live seqs.
    Live {
        live: Vec<(u32, i64, i128)>,
        pruned: i128,
        newest: Vec<u32>,
    },
}

impl SumEntry {
    /// What the entry counts at `now`: the total and the seqs.
    pub fn live(&self, now_ms: i64) -> (i128, Vec<u32>) {
        match self {
            Self::Total { total, newest } => (*total, newest.clone()),
            Self::Live { live, .. } => {
                live.iter()
                    .filter(|x| now_ms < x.1)
                    .fold((0, Vec::new()), |(t, mut s), x| {
                        s.push(x.0);
                        (t + x.2, s)
                    })
            }
        }
    }

    pub fn encode(&self) -> String {
        jcs::canonicalize(&match self {
            Self::Total { total, newest } => json!({"t": total.to_string(), "nw": newest}),
            Self::Live {
                live,
                pruned,
                newest,
            } => json!({
                "l": live.iter().map(|(s, d, a)| json!([s, d, a.to_string()])).collect::<Vec<_>>(),
                "p": pruned.to_string(),
                "nw": newest,
            }),
        })
    }

    pub fn decode(s: &str) -> Option<Self> {
        let v: Value = serde_json::from_str(s).ok()?;
        let seqs = |k: &str| -> Option<Vec<u32>> {
            v.get(k)?
                .as_array()?
                .iter()
                .map(|x| x.as_u64().and_then(|n| u32::try_from(n).ok()))
                .collect()
        };
        let int = |x: &Value| -> Option<i128> { x.as_str()?.parse().ok() };
        if let Some(t) = v.get("t") {
            return Some(Self::Total {
                total: int(t)?,
                newest: seqs("nw")?,
            });
        }
        Some(Self::Live {
            live: v
                .get("l")?
                .as_array()?
                .iter()
                .map(|x| {
                    let a = x.as_array().filter(|a| a.len() == 3)?;
                    Some((
                        u32::try_from(a[0].as_u64()?).ok()?,
                        a[1].as_i64()?,
                        int(&a[2])?,
                    ))
                })
                .collect::<Option<_>>()?,
            pruned: int(v.get("p")?)?,
            newest: seqs("nw")?,
        })
    }
}

/// One side of one correlation key of an `exclusive` clause: the highest
/// folded seq, and the newest folded matches with their deadlines.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExclusiveSide {
    pub max_seq: u32,
    pub newest: Vec<(u32, Deadline)>,
}

/// One correlation key of an `exclusive` clause, per side.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExclusiveEntry {
    pub sides: [Option<ExclusiveSide>; 2],
}

impl ExclusiveEntry {
    /// The folded matches of side `i` that still count at `now`.
    pub fn live(&self, i: usize, now_ms: i64) -> Vec<u32> {
        self.sides[i]
            .as_ref()
            .map(|s| {
                s.newest
                    .iter()
                    .filter(|x| x.1.live(now_ms))
                    .map(|x| x.0)
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn encode(&self) -> String {
        let mut o = serde_json::Map::new();
        for (i, s) in self.sides.iter().enumerate() {
            if let Some(s) = s {
                o.insert(
                    i.to_string(),
                    json!({"q": s.max_seq, "nw": s.newest.iter().map(|(q, d)| json!([q, d.to_json()])).collect::<Vec<_>>()}),
                );
            }
        }
        jcs::canonicalize(&Value::Object(o))
    }

    pub fn decode(s: &str) -> Option<Self> {
        let v: Value = serde_json::from_str(s).ok()?;
        let mut out = Self::default();
        for (k, x) in v.as_object()? {
            let i: usize = k.parse().ok().filter(|i| *i < 2)?;
            out.sides[i] = Some(ExclusiveSide {
                max_seq: u32::try_from(x.get("q")?.as_u64()?).ok()?,
                newest: x
                    .get("nw")?
                    .as_array()?
                    .iter()
                    .map(|p| {
                        let a = p.as_array().filter(|a| a.len() == 2)?;
                        Some((
                            u32::try_from(a[0].as_u64()?).ok()?,
                            Deadline::from_json(&a[1])?,
                        ))
                    })
                    .collect::<Option<_>>()?,
            });
        }
        Some(out)
    }
}

/// One correlation key of a `once_per` clause: the highest folded attempt,
/// and the staircase of folded enabling events (walking down by seq, an
/// event is kept only if its deadline is later than every kept later
/// event's: a dominated one can never be the enabling event, since a later
/// one outlives it), those past their deadline pruned.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OncePerEntry {
    pub uses: u32,
    pub enablers: Vec<(u32, Deadline)>,
}

impl OncePerEntry {
    /// The folded enabling events that still count at `now`.
    pub fn live(&self, now_ms: i64) -> Vec<u32> {
        self.enablers
            .iter()
            .filter(|x| x.1.live(now_ms))
            .map(|x| x.0)
            .collect()
    }

    pub fn encode(&self) -> String {
        jcs::canonicalize(&json!({
            "u": self.uses,
            "en": self.enablers.iter().map(|(q, d)| json!([q, d.to_json()])).collect::<Vec<_>>(),
        }))
    }

    pub fn decode(s: &str) -> Option<Self> {
        let v: Value = serde_json::from_str(s).ok()?;
        Some(Self {
            uses: u32::try_from(v.get("u")?.as_u64()?).ok()?,
            enablers: v
                .get("en")?
                .as_array()?
                .iter()
                .map(|p| {
                    let a = p.as_array().filter(|a| a.len() == 2)?;
                    Some((
                        u32::try_from(a[0].as_u64()?).ok()?,
                        Deadline::from_json(&a[1])?,
                    ))
                })
                .collect::<Option<_>>()?,
        })
    }
}

/// A capped clause's summary: the highest seq folded and its entries by
/// correlation key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CappedSummary {
    Sum {
        through: u32,
        entries: BTreeMap<String, SumEntry>,
    },
    Exclusive {
        through: u32,
        entries: BTreeMap<String, ExclusiveEntry>,
    },
    OncePer {
        through: u32,
        entries: BTreeMap<String, OncePerEntry>,
    },
}

impl CappedSummary {
    pub fn empty(rule: &Capped) -> Self {
        match rule {
            Capped::SumAtMost(_) => Self::Sum {
                through: 0,
                entries: BTreeMap::new(),
            },
            Capped::Exclusive(_) => Self::Exclusive {
                through: 0,
                entries: BTreeMap::new(),
            },
            Capped::OncePer(_) => Self::OncePer {
                through: 0,
                entries: BTreeMap::new(),
            },
        }
    }

    pub fn through(&self) -> u32 {
        match self {
            Self::Sum { through, .. }
            | Self::Exclusive { through, .. }
            | Self::OncePer { through, .. } => *through,
        }
    }

    /// Every entry as stored, by key.
    pub fn encoded_entries(&self) -> BTreeMap<String, String> {
        match self {
            Self::Sum { entries, .. } => entries
                .iter()
                .map(|(k, e)| (k.clone(), e.encode()))
                .collect(),
            Self::Exclusive { entries, .. } => entries
                .iter()
                .map(|(k, e)| (k.clone(), e.encode()))
                .collect(),
            Self::OncePer { entries, .. } => entries
                .iter()
                .map(|(k, e)| (k.clone(), e.encode()))
                .collect(),
        }
    }

    /// What the step reads: the entries of its correlation keys.
    pub fn read<'s>(&'s self, rule: &Capped, st: &Step<'_>) -> Folded<'s> {
        let keys = |m: &Matcher| matcher_ckeys(m, st.args, st.keys);
        match (self, rule) {
            (Self::Sum { entries, .. }, Capped::SumAtMost(s)) => Folded::Sum(
                keys(&s.event)
                    .iter()
                    .filter_map(|k| entries.get(k))
                    .collect(),
            ),
            (Self::Exclusive { entries, .. }, Capped::Exclusive(x)) => {
                let i = usize::from(st.action != x.sides[0].action);
                Folded::Exclusive(
                    keys(&x.sides[1 - i])
                        .iter()
                        .filter_map(|k| entries.get(k))
                        .collect(),
                )
            }
            (Self::OncePer { entries, .. }, Capped::OncePer(o)) => {
                Folded::OncePer(keys(&o.per).iter().filter_map(|k| entries.get(k)).collect())
            }
            _ => Folded::None,
        }
    }

    /// Fold final events of `ai_system_id` into the summary, in seq order,
    /// at the fold's `now` (what can no longer count is pruned). Pure and
    /// independent of the batching at one `now`. A pending event is never
    /// folded: it is refused.
    pub fn fold<'e>(
        &mut self,
        rule: &Capped,
        ai_system_id: &str,
        events: impl IntoIterator<Item = &'e RunEvent>,
        now_ms: i64,
    ) -> Result<(), u32> {
        let mut sorted: Vec<&RunEvent> = events.into_iter().collect();
        sorted.sort_by_key(|e| e.seq);
        for e in sorted {
            if e.state != crate::services::run_history::State::Final {
                return Err(e.seq);
            }
            let mine = e.ai_system_id == ai_system_id
                && e.decision != crate::services::run_history::Decision::Held;
            match (&mut *self, rule) {
                (Self::Sum { through, entries }, Capped::SumAtMost(s)) => {
                    *through = (*through).max(e.seq);
                    let m = &s.event;
                    if !(mine
                        && e.action == m.action
                        && e.phase_matches(m.phase)
                        && fact_only_holds(m, e)
                        && m.condition
                            .as_ref()
                            .is_none_or(|c| charge_cond(c, e) != Cond::Fails))
                    {
                        continue;
                    }
                    let (Some(k), Some(a)) = (event_ckey(e, m), event_amount(&s.sum, e)) else {
                        continue;
                    };
                    let list = s.within_ms.is_some() || m.fresh.is_set();
                    let ent = entries.entry(k).or_insert_with(|| {
                        if list {
                            SumEntry::Live {
                                live: Vec::new(),
                                pruned: 0,
                                newest: Vec::new(),
                            }
                        } else {
                            SumEntry::Total {
                                total: 0,
                                newest: Vec::new(),
                            }
                        }
                    });
                    match ent {
                        SumEntry::Total { total, newest } => {
                            *total += a;
                            newest.retain(|q| *q != e.seq);
                            newest.push(e.seq);
                            newest.sort_by(|x, y| y.cmp(x));
                            newest.truncate(SUMMARY_RETAINED);
                        }
                        SumEntry::Live { live, pruned, .. } => match deadline(m, e, s.within_ms) {
                            Deadline::At(d) if d > now_ms => {
                                live.retain(|x| x.0 != e.seq);
                                live.push((e.seq, d, a));
                                live.sort_by_key(|x| std::cmp::Reverse(x.0));
                            }
                            _ => *pruned += a,
                        },
                    }
                }
                (Self::Exclusive { through, entries }, Capped::Exclusive(x)) => {
                    *through = (*through).max(e.seq);
                    if !mine {
                        continue;
                    }
                    for (i, side) in x.sides.iter().enumerate() {
                        if !(e.action == side.action
                            && e.phase_matches(side.phase)
                            && fact_only_holds(side, e))
                        {
                            continue;
                        }
                        let Some(k) = event_ckey(e, side) else {
                            continue;
                        };
                        let d = deadline(side, e, None);
                        if !d.live(now_ms) {
                            continue;
                        }
                        let sd = entries.entry(k).or_default().sides[i]
                            .get_or_insert_with(ExclusiveSide::default);
                        sd.max_seq = sd.max_seq.max(e.seq);
                        sd.newest.retain(|p| p.0 != e.seq);
                        sd.newest.push((e.seq, d));
                        sd.newest.sort_by_key(|x| std::cmp::Reverse(x.0));
                        sd.newest.truncate(SUMMARY_RETAINED);
                    }
                }
                (Self::OncePer { through, entries }, Capped::OncePer(o)) => {
                    *through = (*through).max(e.seq);
                    if !mine {
                        continue;
                    }
                    if e.action == o.action
                        && e.phase_matches(crate::services::run_history::Phase::Request)
                        && let Some(k) = attempt_ckey(e, &o.per.pairs)
                    {
                        let ent = entries.entry(k).or_default();
                        ent.uses = ent.uses.max(e.seq);
                    }
                    let per = &o.per;
                    if !(e.action == per.action
                        && e.phase_matches(per.phase)
                        && fact_only_holds(per, e))
                    {
                        continue;
                    }
                    let Some(k) = event_ckey(e, per) else {
                        continue;
                    };
                    let d = deadline(per, e, o.within_ms);
                    if !d.live(now_ms) {
                        continue;
                    }
                    let ent = entries.entry(k).or_default();
                    // The new event has the highest seq: it dominates every
                    // kept event whose deadline is not later than its own.
                    ent.enablers.retain(|x| x.1 > d);
                    ent.enablers.push((e.seq, d));
                    ent.enablers.sort_by_key(|x| std::cmp::Reverse(x.0));
                }
                _ => return Err(e.seq),
            }
        }
        // What can no longer count at the fold's `now` is pruned.
        match self {
            Self::Sum { entries, .. } => {
                for ent in entries.values_mut() {
                    if let SumEntry::Live {
                        live,
                        pruned,
                        newest,
                    } = ent
                    {
                        *pruned += live
                            .iter()
                            .filter(|x| x.1 <= now_ms)
                            .map(|x| x.2)
                            .sum::<i128>();
                        live.retain(|x| x.1 > now_ms);
                        *newest = live.iter().map(|x| x.0).take(SUMMARY_RETAINED).collect();
                    }
                }
            }
            Self::OncePer { entries, .. } => {
                for ent in entries.values_mut() {
                    ent.enablers.retain(|x| x.1.live(now_ms));
                }
            }
            Self::Exclusive { .. } => {}
        }
        Ok(())
    }
}

/// The correlation key of a `once_per` attempt: its recorded inputs at the
/// pairs' `action_arg` pointers.
pub fn attempt_ckey(e: &RunEvent, pairs: &[Pair]) -> Option<String> {
    let mut vals = Vec::with_capacity(pairs.len());
    for p in pairs {
        let v = e.inputs.get(&p.arg)?;
        if p.sensitive != v.is_hmac() {
            return None;
        }
        vals.push(v.clone());
    }
    Some(ckey_of(&vals))
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

/// The problem texts the new kinds add (by their names).
pub mod problems {
    pub const KIND: &str = "must be requires, forbids_after, at_most, sum_at_most, exclusive, once_per, consumes or confines";
    pub const CAPPED_PHASE: &str = "must be request or response";
    pub const RULESET_COUNT: &str = "must hold 1 to 16 patterns";
    pub const SUM_ACTION_MISMATCH: &str = "sum_action_mismatch";
    pub const SUM_SENSITIVE: &str = "sum_sensitive";
    pub const MAX_INVALID: &str = "max_invalid";
    pub const SIDES_COUNT: &str = "sides_count";
    pub const SIDES_SAME_ACTION: &str = "sides_same_action";
    pub const APPLIES_TO_NOT_ALLOWED: &str = "applies_to_not_allowed";
    pub const PER_SAME_ACTION: &str = "per_same_action";
    pub const WARN_NOT_ALLOWED: &str = "warn_not_allowed";
    pub const RECORD_KIND_INVALID: &str = "record_kind_invalid";
    pub const POINTER_INVALID: &str = "pointer_invalid";
}

/// The kinds this validation decides.
pub const NEW_KINDS: [&str; 4] = ["sum_at_most", "exclusive", "once_per", "consumes"];

pub(super) fn kind_members(kind: &str) -> &'static [&'static str] {
    match kind {
        "sum_at_most" => &["event", "sum", "max", "correlate", "within"],
        "exclusive" => &["sides", "correlate"],
        "once_per" => &["per", "correlate", "within"],
        _ => &["outcome", "match", "max_age_seconds"],
    }
}

fn kind_required(kind: &str) -> &'static [&'static str] {
    match kind {
        "sum_at_most" => &["applies_to", "event", "sum", "max"],
        "exclusive" => &["sides"],
        "once_per" => &["applies_to", "per"],
        _ => &["applies_to", "outcome", "match"],
    }
}

/// An exact action at `path` (`applies_to`): `Some` when it is one.
fn exact_action<'v>(at: &'v Value, path: &str, p: &mut super::Probs) -> Option<&'v str> {
    use super::pm;
    let Some(o) = at.as_object() else {
        p.add(path, pm::OBJECT);
        return None;
    };
    for k in o.keys().filter(|k| *k != "action") {
        p.add(format!("{path}/{k}"), pm::UNKNOWN_MEMBER);
    }
    match o.get("action") {
        None => {
            p.add(format!("{path}/action"), pm::REQUIRED);
            None
        }
        Some(Value::String(a)) if a.contains(['*', '?']) => {
            p.add(format!("{path}/action"), pm::ACTION_EXACT);
            None
        }
        Some(Value::String(a)) if !super::canonical_action_ok(a) => {
            p.add(format!("{path}/action"), pm::ACTION);
            None
        }
        Some(Value::String(a)) => Some(a),
        Some(_) => {
            p.add(format!("{path}/action"), pm::STRING);
            None
        }
    }
}

/// A matcher of a capped kind: the rules and freshness of every matcher, its phase
/// `request` or `response` where `capped`.
fn matcher(
    m: &Value,
    base: &str,
    ctx: &super::RuleCtx<'_>,
    provs: &std::collections::BTreeSet<&str>,
    p: &mut super::Probs,
    capped: bool,
) {
    super::validate_matcher(m, base, ctx, provs, p, false);
    if capped
        && let Some(ph) = m.get("phase").and_then(Value::as_str)
        && matches!(ph, "error")
    {
        p.add(format!("{base}/phase"), problems::CAPPED_PHASE);
    }
}

/// Validate a rule of one of the new kinds as written: every member, the
/// system's extractors for the facts it names. The control plane adds what
/// it alone knows (a `consumes` policy's dependency, the delegate's
/// catalogue, the tool's input schema). `Ok` carries the mode.
pub fn validate(
    r: &serde_json::Map<String, Value>,
    ctx: &super::RuleCtx<'_>,
) -> Result<super::Mode, super::ValidationRefusal> {
    use super::pm;
    let kind = r.get("kind").and_then(Value::as_str).unwrap_or_default();
    let mut p = super::Probs(Vec::new());
    // Every kind takes a rule condition, `consumes` included; `enabled` is
    // the policy's flag beside its definition, never a member of the rule
    // (the control plane saves exactly these members).
    let allowed: Vec<&str> = [
        "id",
        "kind",
        "applies_to",
        "effect",
        "mode",
        "message",
        "condition",
        super::scoped::DURING,
    ]
    .into_iter()
    .chain(kind_members(kind).iter().copied())
    .collect();
    for k in r.keys().filter(|k| !allowed.contains(&k.as_str())) {
        p.add(format!("/{k}"), pm::UNKNOWN_MEMBER);
    }
    super::scoped::validate_during(r.get(super::scoped::DURING), &mut p);
    for k in ["id", "kind", "effect"]
        .iter()
        .chain(kind_required(kind))
        .filter(|k| !r.contains_key(**k))
    {
        p.add(format!("/{k}"), pm::REQUIRED);
    }
    if let Some(id) = r.get("id") {
        match id.as_str() {
            Some(s) if super::policy_id_ok(s) => {
                if ctx.path_id.is_some_and(|pid| pid != s) {
                    p.add("/id", pm::ID_PATH);
                }
            }
            _ => p.add("/id", pm::ID),
        }
    }
    let effect = r.get("effect").and_then(Value::as_str);
    if r.contains_key("effect") {
        if kind == "consumes" && effect == Some("warn") {
            p.add("/effect", problems::WARN_NOT_ALLOWED);
        } else if effect.and_then(super::Effect::parse).is_none() {
            p.add("/effect", pm::EFFECT);
        }
    }
    if r.get("mode")
        .is_some_and(|m| m.as_str().and_then(super::Mode::parse).is_none())
    {
        p.add("/mode", pm::MODE);
    }
    if let Some(c) = r.get("condition")
        && !super::condition_text_ok(c)
    {
        p.add("/condition", pm::CONDITION);
    }
    if let Some(m) = r.get("message") {
        let ok = m
            .as_str()
            .is_some_and(|s| (1..=500).contains(&s.chars().count()) && !super::control_chars(s));
        if !ok {
            p.add("/message", pm::MESSAGE);
        }
    }
    let mut provs: std::collections::BTreeSet<&str> =
        super::COMMUNITY_PROVENANCES.into_iter().collect();
    provs.extend(ctx.provenances.iter().map(String::as_str));
    let mut at_action = None;
    if kind == "exclusive" {
        if r.contains_key("applies_to") {
            p.0.retain(|x| x.path != "/applies_to");
            p.add("/applies_to", problems::APPLIES_TO_NOT_ALLOWED);
        }
    } else if let Some(at) = r.get("applies_to") {
        at_action = exact_action(at, "/applies_to", &mut p);
        if at_action.is_some_and(super::is_model_action) && effect == Some("approval_required") {
            p.add("/effect", pm::MODEL_EFFECT);
        }
    }
    match kind {
        "sum_at_most" => {
            let ev = r.get("event");
            if let Some(ev) = ev {
                matcher(ev, "/event", ctx, &provs, &mut p, true);
                if let (Some(a), Some(e)) = (at_action, ev.get("action").and_then(Value::as_str))
                    && a != e
                {
                    p.add("/event/action", problems::SUM_ACTION_MISMATCH);
                }
            }
            if let Some(c) = r.get("correlate") {
                super::validate_correlate(c, "/correlate", ev, ctx, &mut p);
            }
            if let Some(sum) = r.get("sum") {
                match sum
                    .as_str()
                    .filter(|s| crate::services::run_facts::pointer_ok(s))
                {
                    None => p.add("/sum", pm::POINTER),
                    Some(s) => {
                        let own = super::as_list(r.get("correlate")).into_iter().any(|c| {
                            c.get("event_input").and_then(Value::as_str) == Some(s)
                                && c.get("sensitive") == Some(&Value::Bool(true))
                        });
                        if own {
                            p.add("/sum", problems::SUM_SENSITIVE);
                        }
                    }
                }
            }
            if let Some(m) = r.get("max")
                && canonical_max(m).is_none()
            {
                p.add("/max", problems::MAX_INVALID);
            }
        }
        "exclusive" => {
            if let Some(sides) = r.get("sides") {
                match sides.as_array().filter(|l| l.len() == 2) {
                    None => p.add("/sides", problems::SIDES_COUNT),
                    Some(l) => {
                        for (i, s) in l.iter().enumerate() {
                            matcher(s, &format!("/sides/{i}"), ctx, &provs, &mut p, true);
                        }
                        if l.iter().all(Value::is_object)
                            && l[0].get("action") == l[1].get("action")
                        {
                            p.add("/sides/1/action", problems::SIDES_SAME_ACTION);
                        }
                        if let Some(c) = r.get("correlate") {
                            for s in l {
                                super::validate_correlate(c, "/correlate", Some(s), ctx, &mut p);
                            }
                        }
                    }
                }
            }
        }
        "once_per" => {
            let per = r.get("per");
            if let Some(per) = per {
                matcher(per, "/per", ctx, &provs, &mut p, false);
                if at_action.is_some() && per.get("action").and_then(Value::as_str) == at_action {
                    p.add("/per/action", problems::PER_SAME_ACTION);
                }
            }
            if let Some(c) = r.get("correlate") {
                super::validate_correlate(c, "/correlate", per, ctx, &mut p);
            }
        }
        _ => super::consumes::validate_members(r, &mut p),
    }
    if matches!(kind, "sum_at_most" | "once_per")
        && let Some(w) = r.get("within")
        && w.as_str().and_then(super::within_secs).is_none()
    {
        p.add("/within", pm::WITHIN);
    }
    if ctx.policy_count + 1 > super::POLICIES_PER_SYSTEM {
        p.add("", pm::POLICY_LIMIT);
    }
    if !p.0.is_empty() {
        return Err(super::refusal(422, "run_policy_invalid", p.0));
    }
    Ok(r.get("mode")
        .and_then(Value::as_str)
        .and_then(super::Mode::parse)
        .unwrap_or(super::Mode::Audit))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(v: &str) -> i128 {
        amount_of_json(&serde_json::from_str(v).unwrap())
            .unwrap()
            .to_micro()
    }

    #[test]
    fn amounts_are_exact_micro_units_rounded_up() {
        assert_eq!(m("0.1") + m("0.2"), m("0.3"));
        assert_eq!(m("0.0000001"), 1);
        assert_eq!(m("\"0.0000001\""), 1);
        assert_eq!(m("-0.0000001"), 0);
        assert_eq!(m("25000"), 25_000_000_000);
        assert_eq!(m("1e-7"), 1);
        assert!(amount_of_json(&json!("1e3")).is_none());
        assert!(amount_of_json(&json!("12345678901234")).is_none());
        assert!(amount_of_json(&json!(true)).is_none());
        assert!(amount_of_json(&json!("-0.0000001")).unwrap().is_negative());
        assert!(!amount_of_json(&json!("-0")).unwrap().is_negative());
    }

    #[test]
    fn max_is_canonical_and_no_finer_than_a_micro_unit() {
        assert_eq!(canonical_max(&json!("25000")).as_deref(), Some("25000"));
        assert_eq!(
            canonical_max(&json!("25000.500000")).as_deref(),
            Some("25000.5")
        );
        assert_eq!(canonical_max(&json!(0.25)).as_deref(), Some("0.25"));
        assert_eq!(
            canonical_max(&json!("1000000000000")).as_deref(),
            Some("1000000000000")
        );
        for bad in [
            json!("0"),
            json!("-1"),
            json!("0.0000001"),
            json!("1000000000000.000001"),
            json!(true),
            json!("1e3"),
        ] {
            assert_eq!(canonical_max(&bad), None, "{bad}");
        }
        assert_eq!(micro_text(300_000), "0.3");
        assert_eq!(micro_text(-1), "-0.000001");
    }
}
